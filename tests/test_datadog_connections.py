"""What Datadog's traces show of Kubernetes workloads (ADR 0089): what a workload
states of itself, which statements tie it, what each answer and each failure
makes of its state, and what the Kubernetes source hands over and stamps."""

import json
import unittest
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from unittest.mock import MagicMock, patch

import requests
from _connection_logs import Clock
from _datadog import DAY, NOW, TOKEN, Datadog, Trace, limited, organisation, reader_of
from _testsupport import FakeFlags, FakeResponse
from test_connector_kubernetes import (
    CRON_JOBS,
    DAEMON_SETS,
    DEPLOYMENTS,
    NAMESPACES,
    NODES,
    OTHER_SERVER,
    ROOT,
    STATEFUL_SETS,
    VERSION,
    FakeCluster,
    by_id,
    deployment,
    entry,
    items,
    listed,
    meta,
    namespace,
)
from test_kubernetes_openshift import cluster_version, groups

from ardoq_sync.connectors import datadog_connections as datadog
from ardoq_sync.connectors import kubernetes
from ardoq_sync.connectors import kubernetes_openshift as openshift
from ardoq_sync.connectors.datadog_connections import (
    DatadogConnectionReader,
    Statement,
    Workload,
    statement_of,
)
from ardoq_sync.connectors.kubernetes import KubernetesConnector
from ardoq_sync.connectors.kubernetes_clusters import parse_clusters
from ardoq_sync.connectors.openshift_cluster_manager import ClusterManager
from ardoq_sync.data_flows.observed import (
    CONNECTIONS_FIELD,
    STATUS_FIELD,
    WINDOW_FIELD,
    ReadingTime,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_KUBERNETES,
    FF_FEATURE_CLOUD_OBSERVED_CONNECTIONS,
    FF_FEATURE_DATADOG_OBSERVED_CONNECTIONS,
    FF_FEATURE_KUBERNETES_OPENSHIFT,
    FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER,
)
from ardoq_sync.utils.security import ResponseTooLarge

PAY, STOCK = "APM10001", "APM20002"
MAYBE_A_STORE = datadog.NOTE_NEVER_CALLING
SERVICE_LABEL, ENV_LABEL = "tags.datadoghq.com/service", "tags.datadoghq.com/env"


def container(**variables: str) -> Dict[str, Any]:
    return {"name": "c", "env": [{"name": key, "value": value} for key, value in variables.items()]}


def workload(
    record: str,
    service: str = "",
    keys: Tuple[str, ...] = (PAY,),
    environment: str = "prod",
    cluster: str = "shop",
    reason: str = "",
) -> Workload:
    claims = [frozenset({text} - {""}) for text in (service, environment)]
    said = ("", "", reason) if reason else (service, environment, "")
    return Workload(record, cluster, keys, Statement(*said, *claims))


Fields = Dict[str, Dict[str, Any]]


def connections(fields: Mapping[str, Any]) -> List[Dict[str, Any]]:
    held: List[Dict[str, Any]] = fields.get(CONNECTIONS_FIELD, [])
    return held


class TestWhatAWorkloadStates(unittest.TestCase):
    def states(self, *labels: object, held: Sequence[Mapping[str, Any]] = ()) -> Statement:
        """The statement without its claims, which have a test of their own."""
        said = statement_of(labels, held)
        return Statement(said.service, said.environment, said.reason)

    def test_the_labels_of_the_workload_or_of_its_pod_template(self) -> None:
        both = {SERVICE_LABEL: "Payments", ENV_LABEL: "Prod"}
        said = Statement("payments", "prod")
        self.assertEqual(self.states(both, {}), said)
        self.assertEqual(self.states(None, both), said)
        self.assertEqual(self.states(both, both), said)
        self.assertEqual(self.states({SERVICE_LABEL: "payments"}, {ENV_LABEL: "prod"}), said)

    def test_the_plain_variables_count_as_the_labels_do(self) -> None:
        held = [container(DD_SERVICE=" Payments ", DD_ENV="PROD")]
        self.assertEqual(self.states(held=held), Statement("payments", "prod"))
        self.assertEqual(
            self.states({SERVICE_LABEL: "payments"}, held=[container(DD_ENV="prod")]),
            Statement("payments", "prod"),
        )

    def test_no_other_variable_and_no_value_from_elsewhere_is_read(self) -> None:
        elsewhere = {
            "env": [
                {"name": "DD_SERVICE", "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}},
                {"name": "DD_ENV", "value": "$(STAGE)"},
                {"name": "DD_API_KEY", "value": "never-read"},
                {"name": ["DD_SERVICE"], "value": "a"},
                {"name": "DD_SERVICE", "value": " "},
                "DD_SERVICE",
            ]
        }
        self.assertEqual(self.states(held=[elsewhere]).reason, datadog.REASON_ELSEWHERE)
        labelled = self.states({SERVICE_LABEL: "a", ENV_LABEL: "b"}, held=[elsewhere, {"env": 1}])
        self.assertEqual(labelled, Statement("a", "b"))

    def test_a_part_taken_from_elsewhere_is_said_and_not_read_as_missing(self) -> None:
        taken = {"valueFrom": {"configMapKeyRef": {"name": "s", "key": "k"}}}
        for held in (
            {"env": [{"name": "DD_ENV", **taken}]},
            {"env": [{"name": "DD_ENV", "value": "$(STAGE)"}]},
            {"env": [{"name": "DD_ENV", "value": "x", **taken}]},
            {"env": [{"name": "DD_ENV", "value": 7}]},
        ):
            with self.subTest(held=held):
                said = self.states({SERVICE_LABEL: "web"}, held=[held])
                self.assertEqual(said, Statement(reason=datadog.REASON_ELSEWHERE))
        service = {"env": [{"name": "DD_SERVICE", **taken}]}
        self.assertEqual(
            self.states({ENV_LABEL: "prod"}, held=[service]).reason, datadog.REASON_ELSEWHERE
        )
        # One that is not set at all is nothing taken from elsewhere.
        for unset in ({"name": "DD_ENV"}, {"name": "DD_ENV", "value": ""}):
            with self.subTest(unset=unset):
                self.assertEqual(
                    self.states({SERVICE_LABEL: "web"}, held=[{"env": [unset]}]), Statement("web")
                )

    def test_all_it_states_is_claimed_also_where_a_reason_ties_it_to_none(self) -> None:
        for labels, services, environments in (
            ({SERVICE_LABEL: "Web", ENV_LABEL: "prod"}, ["web"], ["prod"]),
            ({SERVICE_LABEL: "web", "tags.datadoghq.com/c.service": "b"}, ["b", "web"], []),
            ({"tags.datadoghq.com/c.service": "b", ENV_LABEL: "prod"}, ["b"], ["prod"]),
            ({ENV_LABEL: "prod"}, [], ["prod"]),
            ({SERVICE_LABEL: "a", "tags.datadoghq.com/c.env": "test"}, ["a"], ["test"]),
        ):
            with self.subTest(labels=labels):
                said = statement_of([labels], [container(DD_SERVICE="", DD_ENV="")])
                self.assertEqual(sorted(said.claimed_services), services)
                self.assertEqual(sorted(said.claimed_environments), environments)

    def test_a_name_that_only_looks_right_states_nothing(self) -> None:
        for labels in (
            {"app.kubernetes.io/name": "payments", "app": "payments", "service": "payments"},
            {"tags.datadoghq.com/version": "1", "xtags.datadoghq.com/service": "payments"},
            {SERVICE_LABEL: 7, ENV_LABEL: "prod"},
            {SERVICE_LABEL: " ", ENV_LABEL: "prod"},
        ):
            with self.subTest(labels=labels):
                self.assertEqual(self.states(labels).reason, datadog.REASON_NO_SERVICE)

    def test_a_service_without_an_environment_leaves_it_open(self) -> None:
        self.assertEqual(self.states({SERVICE_LABEL: "payments"}), Statement("payments"))

    def test_two_statements_that_disagree_tie_nothing(self) -> None:
        for labels, template, held in (
            ({SERVICE_LABEL: "a"}, {SERVICE_LABEL: "b"}, ()),
            ({SERVICE_LABEL: "a"}, {}, [container(DD_SERVICE="b")]),
            ({SERVICE_LABEL: "a", ENV_LABEL: "x"}, {ENV_LABEL: "y"}, ()),
            ({}, {}, [container(DD_SERVICE="a"), container(DD_SERVICE="b")]),
            ({SERVICE_LABEL: "a", "tags.datadoghq.com/side.service": "b"}, {}, ()),
        ):
            with self.subTest(labels=labels):
                said = self.states(labels, template, held=held)
                self.assertEqual(said, Statement(reason=datadog.REASON_DISAGREE))

    def test_a_label_for_one_container_alone_states_nothing_of_the_workload(self) -> None:
        for labels in (
            {"tags.datadoghq.com/web.service": "a", ENV_LABEL: "prod"},
            {SERVICE_LABEL: "a", "tags.datadoghq.com/web.env": "prod"},
        ):
            with self.subTest(labels=labels):
                said = self.states(labels)
                self.assertEqual(said, Statement(reason=datadog.REASON_ONE_CONTAINER))

    def test_a_value_datadog_would_write_otherwise_is_not_guessed(self) -> None:
        for held in (
            container(DD_SERVICE="Payments API"),
            container(DD_SERVICE="a", DD_ENV="b c"),
            container(DD_SERVICE="pay__ments"),
            container(DD_SERVICE="a" * 101),
            container(DD_SERVICE="a", DD_ENV="e" * 197),
        ):
            self.assertEqual(self.states(held=[held]).reason, datadog.REASON_FORM)
        longest = container(DD_SERVICE="a" * 100, DD_ENV="e" * 196)
        self.assertEqual(self.states(held=[longest]), Statement("a" * 100, "e" * 196))


class ReaderCase(unittest.TestCase):
    def read(
        self,
        workloads: Sequence[Workload],
        *traces: Trace,
        hours: int = 24,
        fake: Optional[Datadog] = None,
        clusters: Optional[Mapping[str, str]] = None,
    ) -> Fields:
        self.fake = fake or Datadog(traces)
        self.clock = Clock()
        reader = reader_of(
            (organisation(clusters=clusters), self.fake), hours=hours, clock=self.clock
        )
        return reader.fields(workloads)

    def not_read(self, reason: str) -> str:
        return f"Not read: {reason}"


class TestTies(ReaderCase):
    def test_a_call_between_two_workloads_is_stated_on_the_one_that_called(self) -> None:
        found = self.read(
            [workload("web", "web"), workload("db", "stock", (STOCK,))],
            Trace("web", "stock"),
            Trace("stock", "x", days_ago=1.5),
            hours=48,
        )
        self.assertEqual(
            found["web"],
            {
                STATUS_FIELD: "Reported",
                WINDOW_FIELD: 1,
                CONNECTIONS_FIELD: [{"destination_record_id": "db"}],
            },
        )
        self.assertEqual(
            found["db"],
            {
                STATUS_FIELD: "Reported",
                WINDOW_FIELD: 2,
                CONNECTIONS_FIELD: [{"destination_name": "x"}],
            },
        )

    def test_a_called_service_that_never_calls_may_be_a_store_of_that_name(self) -> None:
        held = [workload("web", "web"), workload("db", "stock", (STOCK,))]
        for listed_too in ((), (Trace("stock"),)):
            with self.subTest(listed=bool(listed_too)):
                found = self.read(held, Trace("web", "stock"), Trace("web", "mail"), *listed_too)
                self.assertEqual(
                    connections(found["web"]),
                    [
                        {"destination_record_id": "db", "note": MAYBE_A_STORE},
                        {"destination_name": "mail"},
                    ],
                )
        self.assertEqual(
            found["db"],
            {STATUS_FIELD: f"Partly read: {datadog.REASON_NO_CALL}", WINDOW_FIELD: 1},
        )

    def test_no_name_ties_a_workload_that_states_no_service(self) -> None:
        found = self.read(
            [workload("payments", reason=datadog.REASON_NO_SERVICE), workload("web", "web")],
            Trace("web", "payments"),
            Trace("payments", "bank"),
        )
        self.assertEqual(found["payments"][STATUS_FIELD], self.not_read(datadog.REASON_NO_SERVICE))
        self.assertNotIn(CONNECTIONS_FIELD, found["payments"])
        self.assertEqual(connections(found["web"]), [{"destination_name": "payments"}])

    def test_names_that_differ_in_case_are_one_service(self) -> None:
        found = self.read(
            [workload("web", "web"), workload("db", "stock")],
            Trace("Web", "STOCK"),
            Trace("web", "Mail"),
        )
        self.assertEqual(
            connections(found["web"]),
            [
                {"destination_record_id": "db", "note": MAYBE_A_STORE},
                {"destination_name": "mail"},
            ],
        )

    def test_a_service_that_calls_itself_has_no_connection_and_was_read(self) -> None:
        found = self.read([workload("a", "web"), workload("b", "web")], Trace("web", "web"))
        for record in ("a", "b"):
            self.assertEqual(found[record], {STATUS_FIELD: "Reported", WINDOW_FIELD: 1})

    def test_a_shared_name_of_one_application_has_the_calls_on_each_with_a_note(self) -> None:
        found = self.read(
            [
                workload("blue", "web"),
                workload("green", "web"),
                workload("other", "web", cluster="bank"),
                workload("db", "stock", (STOCK,)),
                workload("db-2", "stock", (STOCK,)),
            ],
            Trace("web", "stock"),
            Trace("web", "mail"),
            Trace("batch", "stock"),
            Trace("stock", "mail"),
            clusters={"shop": "", "bank": ""},
        )
        both = (
            "the service that called is stated by 3 workloads; "
            "the service called is stated by 2 workloads"
        )
        for record in ("blue", "green", "other"):
            self.assertEqual(found[record][STATUS_FIELD], "Reported")
            self.assertEqual(
                connections(found[record]),
                [
                    {"destination_record_id": "db", "note": both},
                    {"destination_record_id": "db-2", "note": both},
                    {
                        "destination_name": "mail",
                        "note": "the service that called is stated by 3 workloads",
                    },
                ],
            )

    def test_a_name_of_two_applications_or_of_one_unknown_ties_none(self) -> None:
        for keys in ((STOCK,), (), (PAY, STOCK)):
            with self.subTest(keys=keys):
                found = self.read(
                    [workload("a", "web"), workload("b", "web", keys), workload("c", "cart")],
                    Trace("web", "cart"),
                    Trace("cart", "web"),
                )
                for record in ("a", "b"):
                    self.assertEqual(
                        found[record],
                        {
                            STATUS_FIELD: self.not_read(datadog.REASON_SEVERAL),
                            WINDOW_FIELD: 1,
                        },
                    )
                self.assertEqual(connections(found["c"]), [{"destination_name": "web"}])

    def test_two_that_carry_the_same_two_keys_are_not_of_one_application(self) -> None:
        found = self.read(
            [workload("a", "web", (PAY, STOCK)), workload("b", "web", (PAY, STOCK))],
            Trace("web", "x"),
        )
        self.assertEqual(found["a"][STATUS_FIELD], self.not_read(datadog.REASON_SEVERAL))

    def test_a_workload_that_is_not_tied_may_still_share_the_name(self) -> None:
        """What it states is enough to know that the calls may be its own."""
        web, prod, none = frozenset({"web"}), frozenset({"prod"}), frozenset[str]()
        for said, shares in (
            (Statement("", "", datadog.REASON_DISAGREE, web | {"b"}, prod), True),
            (Statement("", "", datadog.REASON_DISAGREE, web, prod | {"test"}), True),
            (Statement("", "", datadog.REASON_ONE_CONTAINER, web, prod), True),
            (Statement("", "", datadog.REASON_ELSEWHERE, web, none), True),
            (Statement("web", "", "", web, none), True),
            (Statement("", "", datadog.REASON_DISAGREE, web, frozenset({"a", "b"})), False),
            (Statement("", "", datadog.REASON_NO_SERVICE, none, prod), False),
        ):
            for keys in ((STOCK,), (PAY,)):
                with self.subTest(said=said, keys=keys):
                    other = Workload("b", "shop", keys, said)
                    found = self.read(
                        [workload("a", "web"), other, workload("c", "cart")],
                        Trace("web", "cart"),
                        Trace("cart", "web"),
                    )
                    self.assertEqual(
                        found["b"][STATUS_FIELD],
                        self.not_read(said.reason or datadog.REASON_NO_ENVIRONMENT),
                    )
                    if shares and keys == (STOCK,):
                        self.assertEqual(
                            found["a"][STATUS_FIELD], self.not_read(datadog.REASON_SEVERAL)
                        )
                        self.assertEqual(connections(found["c"]), [{"destination_name": "web"}])
                        continue
                    called = "the service called is stated by 2 workloads"
                    calling = "the service that called is stated by 2 workloads"
                    self.assertEqual(
                        connections(found["a"]),
                        [{"destination_record_id": "c", **({"note": calling} if shares else {})}],
                    )
                    self.assertEqual(
                        connections(found["c"]),
                        [{"destination_record_id": "a", **({"note": called} if shares else {})}],
                    )

    def test_the_environment_of_the_cluster_says_where_an_untied_one_may_be(self) -> None:
        """One that takes its environment from elsewhere may be in any of them,
        and one that states none is in that of its cluster."""
        web = frozenset({"web"})
        for reason, state in (
            (datadog.REASON_ELSEWHERE, self.not_read(datadog.REASON_SEVERAL)),
            (datadog.REASON_DISAGREE, "Reported"),
        ):
            with self.subTest(reason=reason):
                other = Workload("b", "bank", (STOCK,), Statement("", "", reason, web))
                found = self.read(
                    [workload("a", "web"), other],
                    Trace("web", "x"),
                    clusters={"shop": "", "bank": "test"},
                )
                self.assertEqual(found["a"][STATUS_FIELD], state)

    def test_a_name_of_one_workload_needs_no_application(self) -> None:
        found = self.read([workload("a", "web", ())], Trace("web", "x"))
        self.assertEqual(found["a"][STATUS_FIELD], "Reported")

    def test_one_name_in_two_environments_is_two_services(self) -> None:
        found = self.read(
            [
                workload("live", "web"),
                workload("test", "web", (STOCK,), environment="test"),
                workload("db", "stock"),
            ],
            Trace("web", "stock"),
            Trace("web", "stock", environment="test"),
        )
        self.assertEqual(
            connections(found["live"]), [{"destination_record_id": "db", "note": MAYBE_A_STORE}]
        )
        self.assertEqual(connections(found["test"]), [{"destination_name": "stock"}])

    def test_an_end_that_is_no_host_or_service_name_is_kept_without_one(self) -> None:
        found = self.read(
            [workload("web", "web")],
            Trace("web", "blocked-ip-address"),
            Trace("web", "10.1.2.3"),
            Trace("web", "GET /orders?id=7"),
            Trace("web", "partner.example.com"),
            Trace("web", "localhost"),
        )
        # The three that name nothing are one end nobody can name.
        self.assertEqual(
            connections(found["web"]), [{}, {"destination_name": "partner.example.com"}]
        )

    def test_equal_answers_give_equal_records_whatever_their_order(self) -> None:
        workloads = [workload("web", "web"), workload("db", "stock"), workload("m", "mail")]
        traces = [Trace("web", "stock"), Trace("web", "mail"), Trace("web", "z"), Trace("mail")]
        forward = self.read(workloads, *traces)
        self.assertEqual(self.read(workloads[::-1], *traces[::-1]), forward)


class TestStates(ReaderCase):
    def test_a_service_datadog_does_not_list_is_not_reported(self) -> None:
        found = self.read([workload("web", "web")], Trace("cart", "stock"))
        self.assertEqual(found["web"], {STATUS_FIELD: "Not reported", WINDOW_FIELD: 1})

    def test_one_seen_only_as_called_was_not_looked_at_whole(self) -> None:
        found = self.read([workload("db", "stock")], Trace("web", "stock"))
        self.assertEqual(
            found["db"],
            {STATUS_FIELD: f"Partly read: {datadog.REASON_CALLED_ALONE}", WINDOW_FIELD: 1},
        )

    def test_the_window_is_the_days_the_service_was_listed_in(self) -> None:
        for first, days in ((0.5, 1), (2.5, 3), (6.5, 7), (8.0, 1)):
            with self.subTest(first=first):
                found = self.read(
                    [workload("web", "web")],
                    Trace("web", "x"),
                    Trace("web", "y", days_ago=first),
                    hours=7 * 24,
                )
                self.assertEqual(found["web"][WINDOW_FIELD], days)
                self.assertEqual(found["web"][STATUS_FIELD], "Reported")
                self.assertEqual(len(connections(found["web"])), 1 if first == 8.0 else 2)
                for held in connections(found["web"]):
                    self.assertNotIn("window_days", held)

    def test_a_service_listed_on_one_day_with_calls_and_on_another_without_is_reported(
        self,
    ) -> None:
        found = self.read(
            [workload("web", "web")], Trace("web"), Trace("web", "x", days_ago=1.5), hours=48
        )
        self.assertEqual(found["web"][STATUS_FIELD], "Reported")

    def test_more_destinations_than_a_record_holds_say_which_are_kept(self) -> None:
        found = self.read(
            [workload("web", "web")], *(Trace("web", f"s{place:03}") for place in range(201))
        )
        held = connections(found["web"])
        self.assertEqual((len(held), held[-1]["destination_name"]), (200, "s199"))
        self.assertEqual(found["web"][STATUS_FIELD], f"Partly read: {datadog.REASON_CUT}")

    def test_a_cut_keeps_the_destinations_that_have_a_record(self) -> None:
        many = [Trace("web", f"s{place:03}") for place in range(200)]
        found = self.read(
            [workload("web", "web"), workload("db", "zeta")], *many, Trace("web", "zeta")
        )
        held = connections(found["web"])
        self.assertEqual((len(held), held[0]["destination_record_id"]), (200, "db"))
        self.assertEqual(held[-1]["destination_name"], "s198")

    def test_the_environment_of_a_cluster_is_that_of_a_workload_that_states_none(self) -> None:
        held = [workload("web", "web", environment=""), workload("own", "cart", environment="test")]
        found = self.read(
            held,
            Trace("web", "x"),
            Trace("cart", "y", environment="test"),
            clusters={"shop": "prod"},
        )
        self.assertEqual(connections(found["web"]), [{"destination_name": "x"}])
        self.assertEqual(connections(found["own"]), [{"destination_name": "y"}])
        found = self.read(held, Trace("web", "x"))
        self.assertEqual(found["web"][STATUS_FIELD], self.not_read(datadog.REASON_NO_ENVIRONMENT))
        self.assertEqual([asked.environment for asked in self.fake.asked], ["test"])

    def test_a_cluster_no_organisation_is_named_for_says_so(self) -> None:
        found = self.read([workload("web", "web", cluster="bank")], hours=48)
        self.assertEqual(
            found["web"],
            {STATUS_FIELD: self.not_read(datadog.REASON_NO_ORGANISATION), WINDOW_FIELD: 2},
        )
        self.assertEqual(self.fake.asked, [])

    def test_ten_environments_are_asked_for_and_those_most_stated_first(self) -> None:
        held = [workload(f"r{place}", "web", environment=f"e{place:02}") for place in range(12)]
        held.append(workload("more", "cart", environment="e11"))
        found = self.read(held)
        self.assertEqual(
            [asked.environment for asked in self.fake.asked],
            ["e11", *(f"e{place:02}" for place in range(9))],
        )
        for record in ("r9", "r10"):
            self.assertEqual(
                found[record][STATUS_FIELD], self.not_read(datadog.REASON_ENVIRONMENTS)
            )
        self.assertEqual(found["r8"][STATUS_FIELD], "Not reported")

    def test_an_environment_of_names_that_tie_nothing_is_not_asked_for(self) -> None:
        found = self.read(
            [
                workload("web", "web"),
                workload("a", "both", (PAY,), environment="test"),
                workload("b", "both", (STOCK,), environment="test"),
            ]
        )
        self.assertEqual([asked.environment for asked in self.fake.asked], ["prod"])
        self.assertEqual(found["a"][STATUS_FIELD], self.not_read(datadog.REASON_SEVERAL))


class TestAsking(ReaderCase):
    WEB = (workload("web", "web"),)

    def test_each_day_is_asked_apart_with_the_token_and_no_redirect(self) -> None:
        self.read(self.WEB, hours=72)
        self.assertEqual(
            [(asked.start, asked.end) for asked in self.fake.asked],
            [(NOW - (day + 1) * DAY, NOW - day * DAY) for day in range(3)],
        )
        for asked in self.fake.asked:
            self.assertEqual(asked.url, "https://api.datadoghq.eu/api/v1/service_dependencies")
            self.assertEqual(
                asked.headers, {"Authorization": f"Bearer {TOKEN}", "Accept": "application/json"}
            )
            self.assertEqual(asked.timeout, (10, 30))
            self.assertIs(asked.allow_redirects, False)

    def test_every_environment_has_its_newest_day_before_any_has_its_second(self) -> None:
        self.read([*self.WEB, workload("t", "web", environment="test")], hours=48)
        self.assertEqual(
            [(asked.environment, asked.end) for asked in self.fake.asked],
            [("prod", NOW), ("test", NOW), ("prod", NOW - DAY), ("test", NOW - DAY)],
        )

    def test_nothing_is_asked_where_no_workload_can_be_tied(self) -> None:
        found = self.read([workload("web", reason=datadog.REASON_DISAGREE)])
        self.assertEqual(found["web"][STATUS_FIELD], self.not_read(datadog.REASON_DISAGREE))
        self.assertEqual(self.fake.asked, [])
        self.assertEqual(self.read([]), {})

    def refused(self, *answers: Any, hours: int = 24) -> str:
        """The state of a workload where Datadog gives ``answers``."""
        fake = Datadog([Trace("web", "x")])
        fake.answers = list(answers)
        with self.assertLogs(datadog.__name__, "WARNING") as logged:
            found = self.read(self.WEB, fake=fake, hours=hours)
        self.assertNotIn(TOKEN, "\n".join(logged.output))
        self.assertNotIn("text of an answer", "\n".join(logged.output))
        self.assertNotIn(CONNECTIONS_FIELD, found["web"])
        self.assertNotIn("text of an answer", str(found))
        state: str = found["web"][STATUS_FIELD]
        return state

    def test_each_failure_is_its_reason_and_never_an_absence(self) -> None:
        said = {"errors": ["text of an answer"]}
        for answer, reason, asked in (
            (FakeResponse(401, said), datadog.REASON_DENIED, 1),
            (FakeResponse(403, said), datadog.REASON_DENIED, 1),
            (FakeResponse(400, said), datadog.REASON_REFUSED, 1),
            (FakeResponse(404, said), datadog.REASON_NO_ANSWER, 1),
            (FakeResponse(302, said), datadog.REASON_NO_ANSWER, 1),
            (FakeResponse(503, said), datadog.REASON_NO_ANSWER, 2),
            (requests.ConnectionError("text of an answer"), datadog.REASON_NO_ANSWER, 2),
            (requests.Timeout("text of an answer"), datadog.REASON_NO_ANSWER, 2),
            (requests.exceptions.SSLError("text of an answer"), datadog.REASON_NO_ANSWER, 1),
            (ResponseTooLarge("text of an answer"), datadog.REASON_LARGE, 1),
            (FakeResponse(200, ValueError("text of an answer")), datadog.REASON_SHAPE, 1),
            (FakeResponse(200, RecursionError("text of an answer")), datadog.REASON_SHAPE, 1),
            (FakeResponse(200, ["web"]), datadog.REASON_SHAPE, 1),
            (FakeResponse(200, {"web": ["x"]}), datadog.REASON_SHAPE, 1),
            (FakeResponse(200, {"web": {}}), datadog.REASON_SHAPE, 1),
            (FakeResponse(200, {"web": {"calls": "x"}}), datadog.REASON_SHAPE, 1),
            (FakeResponse(200, {"web": {"calls": ["x", 7]}}), datadog.REASON_SHAPE, 1),
        ):
            with self.subTest(answer=repr(answer)[:60], reason=reason):
                self.assertEqual(self.refused(answer), self.not_read(reason))
                self.assertEqual(len(self.fake.asked), asked)

    def test_a_day_that_failed_beside_one_that_answered_leaves_a_part(self) -> None:
        fake = Datadog([Trace("web", "x", days_ago=1.5), Trace("cart", "x")])
        fake.answers = [FakeResponse(400, {}), {"web": {"calls": ["x"]}}]
        found = self.read([*self.WEB, workload("gone", "gone")], fake=fake, hours=48)
        self.assertEqual(found["web"][STATUS_FIELD], f"Partly read: {datadog.REASON_REFUSED}")
        self.assertEqual(connections(found["web"]), [{"destination_name": "x"}])
        # Not in the day that answered: it may be in the one that did not.
        self.assertEqual(found["gone"][STATUS_FIELD], self.not_read(datadog.REASON_REFUSED))

    def test_a_refused_token_ends_the_asking_and_a_refused_day_does_not(self) -> None:
        self.assertEqual(
            self.refused(FakeResponse(403, {}), hours=240), self.not_read(datadog.REASON_DENIED)
        )
        self.assertEqual(len(self.fake.asked), 1)
        fake = Datadog([Trace("web", "x")])
        fake.answers = [FakeResponse(400, {}), FakeResponse(400, {}), {"web": {"calls": []}}]
        self.read(self.WEB, fake=fake, hours=96)
        self.assertEqual(len(fake.asked), 4)

    def test_three_questions_in_a_row_without_an_answer_end_the_asking(self) -> None:
        self.refused(FakeResponse(404, {}), hours=240)
        self.assertEqual(len(self.fake.asked), 3)
        fake = Datadog()
        gone = FakeResponse(404, {})
        fake.answers = [gone, gone, {}, gone, gone, {}]
        self.read(self.WEB, fake=fake, hours=24 * 8)
        self.assertEqual(len(fake.asked), 8)

    def test_a_used_up_rate_is_waited_out_once_and_no_longer_than_a_minute(self) -> None:
        fake = Datadog([Trace("web", "x")])
        fake.answers = [limited("45"), {"web": {"calls": ["x"]}}]
        found = self.read(self.WEB, fake=fake)
        self.assertEqual(found["web"][STATUS_FIELD], "Reported")
        self.assertEqual(self.clock.now, 1045.0)
        fake.answers = [limited("0"), {"web": {"calls": ["x"]}}]
        self.assertEqual(self.read(self.WEB, fake=fake)["web"][STATUS_FIELD], "Reported")
        self.assertEqual(self.clock.now, 1001.0)
        for answers, waited, asked in (
            ([limited("45")], 45, 2),
            ([limited("60")], 60, 2),
            ([limited("61")], 0, 1),
            ([limited(None)], 0, 1),
            ([limited("soon")], 0, 1),
        ):
            with self.subTest(answers=len(answers), asked=asked):
                self.assertEqual(
                    self.refused(*answers, hours=240), self.not_read(datadog.REASON_RATE)
                )
                self.assertEqual(self.clock.now, 1000.0 + waited)
                self.assertEqual(len(self.fake.asked), asked)

    def test_no_question_is_asked_that_could_outlast_the_time(self) -> None:
        fake = Datadog([Trace("web", "x")])
        clock = Clock()

        def slow(asked: Any) -> Any:
            clock.sleep(100)
            return {"web": {"calls": ["x"]}}

        fake.answer = slow
        reader = reader_of((organisation(), fake), hours=30 * 24, clock=clock)
        with self.assertLogs(datadog.__name__, "WARNING"):
            found = reader.fields(self.WEB)
        self.assertEqual(datadog.QUESTION_SECONDS, 110)
        self.assertEqual(len(fake.asked), 8)
        self.assertLessEqual(clock.now, 1000 + 900)
        self.assertEqual(found["web"][STATUS_FIELD], f"Partly read: {datadog.REASON_NO_TIME}")
        self.assertEqual(found["web"][WINDOW_FIELD], 8)

    def test_a_rate_that_frees_too_late_for_the_time_left_is_not_waited_for(self) -> None:
        fake, clock = Datadog(), Clock()

        def late(asked: Any) -> Any:
            clock.sleep(760)
            return limited("50")

        fake.answer = late
        with self.assertLogs(datadog.__name__, "WARNING"):
            found = reader_of((organisation(), fake), clock=clock).fields(self.WEB)
        self.assertEqual(found["web"][STATUS_FIELD], self.not_read(datadog.REASON_RATE))
        self.assertEqual(clock.now, 1760.0)

    def test_a_question_and_a_wait_that_just_fit_the_time_are_made(self) -> None:
        question = datadog.QUESTION_SECONDS
        self.assertEqual(question, 110)
        for used, first, reported in (
            (900 - question, {"web": {"calls": ["x"]}}, True),
            (900 - question + 1, {"web": {"calls": ["x"]}}, False),
            (900 - question - 50, limited("50"), True),
            (900 - question - 49, limited("50"), False),
        ):
            with self.subTest(used=used):
                clock, fake = Clock(), Datadog()
                fake.answers = [first, {"web": {"calls": ["x"]}}]
                budget = ReadingTime(clock)
                clock.sleep(used)
                client = datadog.ServiceDependencies(organisation(), fake.session, clock.sleep)
                if reported:
                    self.assertEqual(client.of_a_day("prod", NOW, budget), {"web": {"x"}})
                else:
                    with self.assertRaises(datadog._Unanswered) as raised:
                        client.of_a_day("prod", NOW, budget)
                    self.assertTrue(raised.exception.last)

    def test_a_server_that_fails_once_is_asked_again(self) -> None:
        for status in (500, 502, 503, 504):
            with self.subTest(status=status):
                fake = Datadog()
                fake.answers = [FakeResponse(status, {}), {"web": {"calls": ["x"]}}]
                found = self.read(self.WEB, fake=fake)
                self.assertEqual(found["web"][STATUS_FIELD], "Reported")
                self.assertEqual(len(fake.asked), 2)

    def test_a_reason_is_logged_once_for_an_organisation(self) -> None:
        fake = Datadog()
        fake.answers = [FakeResponse(400, {})]
        with self.assertLogs(datadog.__name__, "WARNING") as logged:
            self.read([*self.WEB, workload("t", "t", environment="test")], fake=fake, hours=48)
        self.assertEqual(len(logged.output), 1)
        self.assertIn("main", logged.output[0])


class TestSeveralOrganisations(unittest.TestCase):
    def test_each_workload_has_the_calls_its_own_organisation_saw(self) -> None:
        first, second = Datadog([Trace("web", "stock")]), Datadog([Trace("web", "mail")], "other")
        reader = reader_of(
            (organisation("one", {"shop": ""}), first),
            (organisation("two", {"bank": ""}, "ap1.datadoghq.com", "other"), second),
        )
        found = reader.fields(
            [
                workload("a", "web"),
                workload("b", "web", (STOCK,), cluster="bank"),
                workload("db", "stock", (STOCK,), cluster="bank"),
            ]
        )
        self.assertEqual(connections(found["a"]), [{"destination_name": "stock"}])
        self.assertEqual(connections(found["b"]), [{"destination_name": "mail"}])
        self.assertEqual(second.asked[0].url.split("/")[2], "api.ap1.datadoghq.com")
        self.assertEqual(second.asked[0].headers["Authorization"], "Bearer other")

    def test_one_that_refuses_leaves_the_other_whole(self) -> None:
        first, second = Datadog(token="changed"), Datadog([Trace("web", "x")])
        reader = reader_of(
            (organisation("one", {"shop": ""}), first), (organisation("two", {"bank": ""}), second)
        )
        with self.assertLogs(datadog.__name__, "WARNING"):
            found = reader.fields([workload("a", "web"), workload("b", "web", cluster="bank")])
        self.assertEqual(found["a"][STATUS_FIELD], f"Not read: {datadog.REASON_DENIED}")
        self.assertEqual(found["b"][STATUS_FIELD], "Reported")

    def test_one_that_is_slow_leaves_the_other_its_share_of_the_time(self) -> None:
        slow, clock = Datadog(), Clock()

        def answer(asked: Any) -> Any:
            clock.sleep(100)
            return {}

        slow.answer = answer
        quick = Datadog([Trace("web", "x")])
        reader = reader_of(
            (organisation("one", {"shop": ""}), slow),
            (organisation("two", {"bank": ""}), quick),
            hours=30 * 24,
            clock=clock,
        )
        with self.assertLogs(datadog.__name__, "WARNING"):
            found = reader.fields([workload("a", "web"), workload("b", "web", cluster="bank")])
        # Of the 450 seconds that are its half: a question has to fit in the rest.
        self.assertEqual(len(slow.asked), 4)
        self.assertEqual(found["b"][STATUS_FIELD], "Reported")
        self.assertEqual(len(quick.asked), 30)

    def test_the_last_one_has_all_the_time_that_is_left(self) -> None:
        slow, clock = Datadog(), Clock()

        def answer(asked: Any) -> Any:
            clock.sleep(100)
            return {}

        slow.answer = answer
        reader = reader_of(
            (organisation("one", {"shop": ""}), Datadog()),
            (organisation("two", {"bank": ""}), slow),
            hours=30 * 24,
            clock=clock,
        )
        with self.assertLogs(datadog.__name__, "WARNING"):
            reader.fields([workload("a", "web"), workload("b", "web", cluster="bank")])
        self.assertEqual(len(slow.asked), 8)

    def test_a_reader_that_is_created_repeats_nothing_by_itself_and_closes_each_session(
        self,
    ) -> None:
        sessions = [MagicMock(spec=requests.Session), MagicMock(spec=requests.Session)]
        with patch.object(datadog, "create_session_with_retries", side_effect=sessions) as created:
            reader = DatadogConnectionReader.create([organisation("a"), organisation("b")], 24)
        self.assertEqual(
            [call.kwargs for call in created.call_args_list],
            [{"retries": 0, "max_response_bytes": 8 * 1024 * 1024}] * 2,
        )
        reader.close()
        for session in sessions:
            session.close.assert_called_once()


def labelled(
    name: str, service: str, environment: str = "prod", key: str = PAY, **more: Any
) -> Dict[str, Any]:
    """A deployment that states its service as Datadog's guide has it."""
    labels = {SERVICE_LABEL: service, ENV_LABEL: environment}
    return deployment(name, labels={**labels, "dog-tag": key}, pod_labels=labels, **more)


def node(provider: str, **labels: str) -> Dict[str, Any]:
    return {"metadata": {"name": "n", "labels": labels}, "spec": {"providerID": provider}}


ON = {FF_CONNECTOR_KUBERNETES: True, FF_FEATURE_DATADOG_OBSERVED_CONNECTIONS: True}


def setting(*clusters: str) -> str:
    return json.dumps(
        [
            {
                "name": "main",
                "site": "datadoghq.eu",
                "token": TOKEN,
                "clusters": [{"name": name} for name in clusters or ("shop",)],
            }
        ]
    )


class TestTheKubernetesSource(unittest.TestCase):
    def setUp(self) -> None:
        self.cluster = FakeCluster()
        self.cluster.serve(NAMESPACES, items(namespace("shop")))
        self.datadog = Datadog([Trace("web", "stock"), Trace("stock", "web")])

    def nodes(
        self, *entries: Dict[str, Any], calls: bool = True, flags: Optional[FakeFlags] = None
    ) -> Dict[str, ResourceNode]:
        clusters = parse_clusters(listed(*entries))
        names = {cluster.name: "" for cluster in clusters}
        reader = reader_of((organisation(clusters=names), self.datadog)) if calls else None
        source = KubernetesConnector(self.cluster.session, clusters, flags=flags, calls=reader)
        self.addCleanup(source.close)
        return by_id(source.fetch_resource_tree())

    def test_every_kind_of_workload_is_read_and_nothing_else_is_stamped(self) -> None:
        def of(name: str) -> Dict[str, Any]:
            return labelled(name, name)

        job = labelled("job", "job")
        job["spec"] = {"schedule": "0 * * * *", "jobTemplate": {"spec": job["spec"]}}
        self.cluster.serve(DEPLOYMENTS, items(of("web")))
        self.cluster.serve(STATEFUL_SETS, items(of("stock")))
        self.cluster.serve(DAEMON_SETS, items(of("agent")))
        self.cluster.serve(CRON_JOBS, items(job))
        found = self.nodes()
        stamped = {key: held for key, held in found.items() if STATUS_FIELD in held.extra_fields}
        self.assertEqual(
            sorted(stamped),
            [
                f"{ROOT}-cronjob-shop/job",
                f"{ROOT}-daemonset-shop/agent",
                f"{ROOT}-deployment-shop/web",
                f"{ROOT}-statefulset-shop/stock",
            ],
        )
        self.assertEqual(
            stamped[f"{ROOT}-deployment-shop/web"].extra_fields[CONNECTIONS_FIELD],
            [{"destination_record_id": f"{ROOT}-statefulset-shop/stock"}],
        )

    def test_the_pod_template_of_a_job_and_the_variables_of_a_container_are_read(self) -> None:
        plain = deployment("web")
        plain["spec"]["template"]["spec"]["containers"] = [
            container(DD_SERVICE="web", DD_ENV="prod")
        ]
        job = {
            "metadata": meta("job", "shop"),
            "spec": {
                "jobTemplate": {
                    "spec": {
                        "template": {
                            "metadata": {"labels": {SERVICE_LABEL: "stock", ENV_LABEL: "prod"}}
                        }
                    }
                }
            },
        }
        self.cluster.serve(DEPLOYMENTS, items(plain))
        self.cluster.serve(CRON_JOBS, items(job))
        found = self.nodes()
        self.assertEqual(
            found[f"{ROOT}-deployment-shop/web"].extra_fields[CONNECTIONS_FIELD],
            [{"destination_record_id": f"{ROOT}-cronjob-shop/job"}],
        )

    def test_the_application_is_the_workloads_own_or_its_namespaces(self) -> None:
        self.cluster.serve(NAMESPACES, items(namespace("shop", labels={"dog-tag": PAY})))
        inherits = labelled("green", "web")
        del inherits["metadata"]["labels"]["dog-tag"]
        for other, state in ((PAY, "Reported"), (STOCK, f"Not read: {datadog.REASON_SEVERAL}")):
            with self.subTest(other=other):
                self.cluster.serve(DEPLOYMENTS, items(inherits, labelled("blue", "web", key=other)))
                found = self.nodes()
                for name in ("green", "blue"):
                    held = found[f"{ROOT}-deployment-shop/{name}"].extra_fields
                    self.assertEqual(held[STATUS_FIELD], state)

    def test_a_workload_of_several_applications_shares_its_service_with_none(self) -> None:
        both = f"{PAY},{STOCK}"
        self.cluster.serve(
            DEPLOYMENTS, items(labelled("a", "web", key=both), labelled("b", "web", key=both))
        )
        for name in ("a", "b"):
            held = self.nodes()[f"{ROOT}-deployment-shop/{name}"].extra_fields
            self.assertEqual(held[STATUS_FIELD], f"Not read: {datadog.REASON_SEVERAL}")

    def test_a_variable_from_elsewhere_is_not_given_the_environment_of_the_cluster(self) -> None:
        taken = deployment("web", labels={SERVICE_LABEL: "web"})
        reference = {"configMapKeyRef": {"name": "s", "key": "stage"}}
        taken["spec"]["template"]["spec"]["containers"] = [
            {"name": "c", "env": [{"name": "DD_ENV", "valueFrom": reference}]}
        ]
        self.cluster.serve(DEPLOYMENTS, items(taken))
        reader = reader_of((organisation(clusters={"shop": "prod"}), self.datadog))
        source = KubernetesConnector(self.cluster.session, parse_clusters(listed()), calls=reader)
        self.addCleanup(source.close)
        held = by_id(source.fetch_resource_tree())[f"{ROOT}-deployment-shop/web"].extra_fields
        self.assertEqual(held[STATUS_FIELD], f"Not read: {datadog.REASON_ELSEWHERE}")

    def test_without_the_reader_no_record_differs(self) -> None:
        self.cluster.serve(DEPLOYMENTS, items(labelled("web", "web")))
        without = self.nodes(calls=False)
        self.assertEqual(self.datadog.asked, [])
        read = self.nodes()
        self.assertEqual(len(self.datadog.asked), 1)
        self.assertEqual(list(read), list(without))
        for key, held in read.items():
            fields = {
                name: value
                for name, value in held.extra_fields.items()
                if name not in (STATUS_FIELD, WINDOW_FIELD, CONNECTIONS_FIELD)
            }
            self.assertEqual(fields, without[key].extra_fields)

    def test_a_second_read_holds_nothing_of_the_first(self) -> None:
        reader = MagicMock(spec=DatadogConnectionReader)
        reader.fields.return_value = {}
        source = KubernetesConnector(self.cluster.session, parse_clusters(listed()), calls=reader)
        self.addCleanup(source.close)
        self.cluster.serve(DEPLOYMENTS, items(labelled("web", "web")))
        source.fetch_resource_tree()
        self.cluster.serve(DEPLOYMENTS, items(labelled("cart", "cart")))
        source.fetch_resource_tree()
        (held,) = reader.fields.call_args.args[0]
        self.assertEqual(held.record_id, f"{ROOT}-deployment-shop/cart")

    def test_a_cluster_that_fails_fails_the_source_before_datadog_is_asked(self) -> None:
        self.cluster.serve(DEPLOYMENTS, items(labelled("web", "web")))
        self.cluster.serve(NODES, FakeResponse(503, {}), server=OTHER_SERVER)
        with self.assertRaises(APIError), self.assertLogs(level="ERROR"):
            self.nodes(entry(), entry(name="zeta", server=OTHER_SERVER))
        self.assertEqual(self.datadog.asked, [])

    def test_the_clusters_of_every_cloud_are_read_alike(self) -> None:
        for name, version, listed_node in (
            ("AKS", "v1.33.2", node("azure:///x", **{"kubernetes.azure.com/cluster": "c"})),
            ("EKS", "v1.33.2-eks-1a2b3c", node("aws:///eu-west-1a/i-0abc")),
            ("GKE", "v1.33.2-gke.100", node("gce://project/zone/node")),
            (
                "OKE",
                "v1.33.2",
                node("ocid1.instance.oc1.iad.a", **{"oci.oraclecloud.com/fault-domain": "f"}),
            ),
            (openshift.DISTRIBUTION_OPENSHIFT, "v1.30.7", node("")),
            ("K3s", "v1.33.2+k3s1", node("k3s://n")),
            ("Kubernetes", "v1.33.2", node("")),
        ):
            with self.subTest(flavour=name):
                self.setUp()
                self.cluster.serve(VERSION, {"gitVersion": version})
                self.cluster.serve(NODES, items(listed_node))
                own = name == openshift.DISTRIBUTION_OPENSHIFT
                served = ("apps", openshift.CONFIG_GROUP) if own else ("apps",)
                self.cluster.serve(openshift.API_GROUPS, groups(*served))
                if own:
                    self.cluster.serve(openshift.CLUSTER_VERSIONS, items(cluster_version()))
                self.cluster.serve(
                    DEPLOYMENTS, items(labelled("web", "web"), labelled("db", "stock"))
                )
                found = self.nodes(flags=FakeFlags(**{FF_FEATURE_KUBERNETES_OPENSHIFT: True}))
                self.assertEqual(found[ROOT].extra_fields["distribution"], name)
                held = found[f"{ROOT}-deployment-shop/web"].extra_fields
                self.assertEqual(held[STATUS_FIELD], "Reported")
                self.assertEqual(
                    held[CONNECTIONS_FIELD],
                    [{"destination_record_id": f"{ROOT}-deployment-shop/db"}],
                )


class TestCreation(unittest.TestCase):
    def create(self, flags: Dict[str, bool], held: Optional[str]) -> KubernetesConnector:
        settings = EngineSettings(
            kubernetes_clusters=listed(),
            kubernetes_ardoq_workspace_id="ws",
            datadog_organisations=held,
            cloud_connections_window_hours=48,
        )
        created = KubernetesConnector.create(
            FakeFlags(**flags), session=MagicMock(), settings=settings
        )
        assert isinstance(created, KubernetesConnector)
        self.addCleanup(created.close)
        return created

    def test_datadog_is_asked_only_with_its_own_flag_and_its_setting(self) -> None:
        with patch.object(DatadogConnectionReader, "create") as made:
            self.create({FF_CONNECTOR_KUBERNETES: True}, setting())
            self.create(
                {FF_CONNECTOR_KUBERNETES: True, FF_FEATURE_CLOUD_OBSERVED_CONNECTIONS: True},
                "never parsed",
            )
            with self.assertLogs(kubernetes.__name__, "WARNING") as logged:
                self.create(ON, None)
            made.assert_not_called()
            self.assertIn("DATADOG_ORGANISATIONS", logged.output[0])
            self.create(ON, setting())
        (organisations, hours) = made.call_args.args
        self.assertEqual([one.name for one in organisations], ["main"])
        self.assertEqual(hours, 48)

    def test_a_setting_that_is_refused_stops_the_run(self) -> None:
        for held in ("not json", setting("elsewhere")):
            with self.assertRaises(ConfigurationError):
                self.create(ON, held)

    def test_the_setting_is_not_in_the_settings_text(self) -> None:
        self.assertNotIn(TOKEN, repr(EngineSettings(datadog_organisations=setting())))

    def test_what_was_opened_is_closed_with_the_source_and_where_it_cannot_be_made(self) -> None:
        reader = MagicMock(spec=DatadogConnectionReader)
        with patch.object(DatadogConnectionReader, "create", return_value=reader):
            self.create(ON, setting()).close()
            reader.close.assert_called_once()
            reader.close.reset_mock()
            manager = MagicMock()
            with (
                patch.object(ClusterManager, "create", return_value=manager),
                patch.object(kubernetes, "_write_ca", side_effect=OSError("disk full")),
                patch.object(kubernetes, "_manager_wanted", return_value=True),
                self.assertRaises(OSError),
            ):
                self.create({**ON, FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER: True}, setting())
        reader.close.assert_called_once()
        manager.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
