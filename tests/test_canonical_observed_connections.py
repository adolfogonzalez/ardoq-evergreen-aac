"""The connections of cloud workloads in the views of data flows (ADR 0080).

The records are nodes as the AWS and Azure sources stage them
(``_cloud_flow_records``), loaded by the real tasks into DuckDB and read back
through the views' own SQL: the grade and the tie of each connection, the
applications it is between, what it is compared with and what the coverage says
of a workload whose logs were read, in part or not at all.
"""

import dataclasses
import unittest
from pathlib import Path
from typing import Any, ClassVar, Dict, List, Optional, Sequence

import _cloud_flow_records as cloud
import _flow_records as records
from _datadog import Datadog, Trace, organisation, reader_of
from test_canonical_data_flow_views import FlowScenario, Row, ends, one
from test_canonical_resolution_scenarios import SCHEMAS

from ardoq_sync.canonical import data_flow_views as views
from ardoq_sync.canonical.cleanse_tables import clean_table
from ardoq_sync.canonical.layout import SOURCE_TABLE_TOKENS
from ardoq_sync.connectors.datadog_connections import (
    REASON_NO_ENVIRONMENT,
    REASON_NO_SERVICE,
    Statement,
    Workload,
)
from ardoq_sync.data_flows import observed
from ardoq_sync.data_flows import rules as flow_rules
from ardoq_sync.data_flows.observed import Destination, ObservedReading
from ardoq_sync.data_flows.rules import (
    NOT_REPORTED,
    OBSERVED_CONNECTION,
    STATE_PARTLY_READ,
    STATE_REPORTED,
)
from ardoq_sync.models import ResourceNode


class TestTheEstate(unittest.TestCase):
    """Two applications whose workloads two clouds' logs show."""

    scenario: ClassVar[FlowScenario]
    flows: ClassVar[List[Row]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = FlowScenario().load(
            {**cloud.estate(), "ServiceNow": [*cloud.cmdb(), *records.cmdb()]}
        )
        cls.flows = [
            row for row in cls.scenario.flows() if row["evidence_grade"] == OBSERVED_CONNECTION
        ]

    def test_each_connection_of_each_cloud_is_one_observed_row(self) -> None:
        self.assertEqual(len(self.flows), 7)
        self.assertEqual({row["basis"] for row in self.flows}, {flow_rules.BASIS_OBSERVED})
        # Who called is known; which way data went is not.
        self.assertEqual({row["data_direction"] for row in self.flows}, {NOT_REPORTED})
        self.assertEqual(
            sorted(row["contributing_sources"][0] for row in self.flows),
            ["AWS"] * 4 + ["Azure"] * 3,
        )

    def test_a_record_a_log_names_is_lifted_to_its_application(self) -> None:
        row = one(self.flows, destination_address=cloud.STOCK_ADDRESS)
        self.assertEqual(ends(row), ("checkout-01", "stock-01"))
        self.assertEqual(row["to_identified_by"], views.BY_RECORD)
        self.assertEqual(row["from_application_enterprise_entity_id"], "Checkout")
        self.assertEqual(row["to_application_enterprise_entity_id"], "Stock")
        self.assertEqual(row["destination_ports"], "5432")
        self.assertEqual(row["observed_protocols"], "TCP")
        self.assertEqual(row["observations"], 9)
        self.assertEqual(row["observed_window_days"], 2)
        row = one(self.flows, destination_name=cloud.STOCK_HOST)
        self.assertEqual(ends(row), ("checkout-web", "stock-api"))
        self.assertEqual(row["to_identified_by"], views.BY_RECORD)
        self.assertEqual(row["observed_window_days"], 1)
        self.assertIsNone(row["destination_address"])

    def test_an_address_is_the_one_cmdb_record_that_holds_it_or_nothing(self) -> None:
        held = [row for row in self.flows if row["destination_address"] == records.GATEWAY_ADDRESS]
        row = one(held, from_enterprise_entity_id="checkout-01")
        self.assertEqual(ends(row), ("checkout-01", "edge-gateway"))
        self.assertEqual(row["to_identified_by"], views.BY_ADDRESS)
        # The reader of the other knows a holder of the address in its own
        # cloud, and could not settle that it was the one called.
        row = one(held, from_enterprise_entity_id="stock-01")
        self.assertEqual(ends(row), ("stock-01", None))
        self.assertEqual(row["to_identified_by"], views.UNIDENTIFIED)
        # Its own log holds a day, and another's shows the call two days ago.
        self.assertEqual(row["observed_window_days"], 2)
        row = one(self.flows, destination_address=cloud.PARTNER_ADDRESS)
        self.assertEqual(ends(row), ("checkout-01", None))
        self.assertEqual(row["to_identified_by"], views.UNIDENTIFIED)

    def test_a_host_and_a_kind_are_kept_and_tied_to_nothing(self) -> None:
        row = one(self.flows, destination_name=cloud.PARTNER_HOST)
        self.assertEqual(ends(row), ("checkout-web", None))
        self.assertEqual(row["to_identified_by"], views.UNIDENTIFIED_TARGET)
        row = one(self.flows, observed_protocols="Azure Service Bus")
        self.assertEqual(ends(row), ("checkout-web", None))
        self.assertEqual(row["to_identified_by"], views.UNIDENTIFIED_TARGET)
        self.assertIsNone(row["destination_ports"])

    def test_the_pair_counts_both_clouds_and_the_longest_window(self) -> None:
        pair = self.scenario.pairs()["Checkout", "Stock"]
        self.assertEqual(pair["comparison"], views.OBSERVED_ONLY)
        self.assertEqual(pair["observed_connections"], 2)
        self.assertEqual(pair["contributing_sources"], ["AWS", "Azure"])
        self.assertEqual(pair["observed_window_days"], 2)

    def test_the_coverage_says_what_was_read_and_the_shortest_window(self) -> None:
        coverage = self.scenario.coverage()
        checkout, stock = coverage["Checkout"], coverage["Stock"]
        # An instance of a region no log group is named for was not read.
        self.assertEqual(checkout["observation_status"], views.PARTLY_REPORTED)
        self.assertEqual((checkout["machines"], checkout["machines_reported"]), (3, 2))
        self.assertEqual(stock["observation_status"], STATE_REPORTED)
        self.assertEqual((stock["machines"], stock["machines_reported"]), (2, 2))
        self.assertEqual(stock["hosts_not_observed"], 0)
        # An address and a host, each called once by nothing that is known.
        self.assertEqual(checkout["unidentified_addresses"], 2)
        self.assertEqual(stock["unidentified_addresses"], 1)
        for row in (checkout, stock):
            self.assertEqual(row["observed_window_days"], 1)


class TestATie(unittest.TestCase):
    def test_a_record_id_is_one_of_its_own_source(self) -> None:
        """Two sources may give one ID to two records; each log means its own."""
        reading = ObservedReading(24)
        reading.shown("same-caller", 24)
        reading.called("same-caller", Destination("same-called", cloud.STOCK_ADDRESS), 5432)
        fields = reading.fields_of("same-caller")
        scenario = FlowScenario().load(
            {
                "ServiceNow": [*cloud.cmdb()],
                "AWS": [
                    cloud.instance("same-caller", "instance-a", cloud.CHECKOUT, fields),
                    cloud.instance("same-called", "instance-b", cloud.STOCK, {}),
                ],
                "Azure": [
                    cloud.component("same-caller", "component-a", cloud.STOCK, {}),
                    cloud.component("same-called", "component-b", cloud.CHECKOUT, {}),
                ],
            }
        )
        row = one(scenario.flows(), evidence_grade=OBSERVED_CONNECTION)
        self.assertEqual(ends(row), ("instance-a", "instance-b"))
        # Nor does one say of the other that its log was read.
        coverage = scenario.coverage()
        self.assertEqual([coverage[name]["machines"] for name in ("Checkout", "Stock")], [1, 0])

    def test_a_record_the_model_does_not_hold_is_no_end(self) -> None:
        reading = ObservedReading(24)
        reading.called(
            cloud.CHECKOUT_INSTANCE, Destination("aws-i-gone", records.GATEWAY_ADDRESS), 443
        )
        reading.called(cloud.CHECKOUT_INSTANCE, Destination("aws-i-gone", name="gone.example"), 80)
        node = cloud.instance(
            cloud.CHECKOUT_INSTANCE,
            "checkout-01",
            cloud.CHECKOUT,
            reading.fields_of(cloud.CHECKOUT_INSTANCE),
        )
        scenario = FlowScenario().load(
            {"ServiceNow": [*cloud.cmdb(), *records.cmdb()], "AWS": [node]}
        )
        # The source named another record than the one the CMDB holds the address of.
        row = one(scenario.flows(), destination_address=records.GATEWAY_ADDRESS)
        self.assertEqual(ends(row), ("checkout-01", None))
        self.assertEqual(row["to_identified_by"], views.UNIDENTIFIED)
        row = one(scenario.flows(), destination_name="gone.example")
        self.assertEqual(ends(row), ("checkout-01", None))
        self.assertEqual(row["to_identified_by"], views.UNIDENTIFIED_TARGET)


class TestTheNewestReading(unittest.TestCase):
    def test_only_the_records_of_the_newest_batch_say_what_was_seen(self) -> None:
        def seen(record: str, address: str, days: int) -> ResourceNode:
            reading = ObservedReading(days * 24)
            reading.shown(record, days * 24)
            reading.called(record, Destination(address=address), 443)
            return cloud.instance(
                record, f"name of {record}", cloud.CHECKOUT, reading.fields_of(record)
            )

        scenario = FlowScenario().load(
            {
                "ServiceNow": [*cloud.cmdb()],
                "AWS": [seen("aws-i-kept", "10.1.1.1", 1), seen("aws-i-gone", "10.3.3.3", 1)],
            }
        )
        scenario.load(
            {"ServiceNow": [*cloud.cmdb()], "AWS": [seen("aws-i-kept", "10.2.2.2", 3)]}, run=1
        )
        row = one(scenario.flows(), evidence_grade=OBSERVED_CONNECTION)
        self.assertEqual(row["destination_address"], "10.2.2.2")
        coverage = scenario.coverage()["Checkout"]
        self.assertEqual((coverage["machines"], coverage["observed_window_days"]), (1, 3))

    def test_a_source_that_no_longer_holds_a_machine_says_nothing_of_it(self) -> None:
        def twin(source: str, record: str, days: int) -> ResourceNode:
            reading = ObservedReading(days * 24)
            reading.shown(record, days * 24)
            fields = reading.fields_of(record)
            node = cloud.instance(record, "twin", cloud.CHECKOUT, fields)
            return dataclasses.replace(node, source=source)

        # One machine two sources report, one entity by its name and type.
        kept = twin("Azure", "azure-twin", 3)
        other = cloud.instance("aws-i-other", "other", cloud.STOCK, {})
        scenario = FlowScenario()
        for run, window in ((0, 1), (1, 3)):
            listed = [other] if run else [other, twin("AWS", "aws-i-twin", 1)]
            scenario.load({"ServiceNow": [*cloud.cmdb()], "Azure": [kept], "AWS": listed}, run=run)
            row = scenario.coverage()["Checkout"]
            self.assertEqual((row["machines"], row["observed_window_days"]), (1, window))


class TestWhatIsComparedAndCovered(unittest.TestCase):
    def loaded(self, nodes: Sequence[ResourceNode], recorded: Optional[str] = None) -> FlowScenario:
        relationships = [["servicenow-stock", recorded]] if recorded else []
        return FlowScenario().load(
            {
                "ServiceNow": [
                    records.application(
                        "checkout", cloud.CHECKOUT, "Checkout", cmdb_relationships=relationships
                    ),
                    records.application("stock", cloud.STOCK, "Stock"),
                ],
                "AWS": list(nodes),
            }
        )

    def checkout(self, *states: Dict[str, Any]) -> Row:
        nodes = [
            cloud.instance(f"aws-i-{number}", f"checkout-{number}", cloud.CHECKOUT, fields)
            for number, fields in enumerate(states)
        ]
        return self.loaded(nodes).coverage()["Checkout"]

    def test_a_recorded_flow_and_a_seen_connection_are_said_to_agree(self) -> None:
        for recorded, comparison in (
            ("RECEIVES_DATA_FROM", views.RECORDED_AND_OBSERVED),
            (None, views.OBSERVED_ONLY),
        ):
            with self.subTest(recorded=recorded):
                pair = self.loaded(cloud.instances(), recorded).pairs()["Checkout", "Stock"]
                self.assertEqual(pair["comparison"], comparison)

    def test_each_state_a_reading_gives_is_a_state_of_the_coverage(self) -> None:
        reading = ObservedReading(24)
        reading.shown("seen", 24)
        reported, unseen = reading.fields_of("seen"), reading.fields_of("unseen")
        reading.missing("a log group was not found")
        partly, unread = reading.fields_of("seen"), reading.fields_of("unseen")
        self.assertTrue(partly[observed.STATUS_FIELD].startswith(f"{STATE_PARTLY_READ}: "))
        silent: Dict[str, Any] = {}
        for states, status, counts, window in (
            ((reported,), STATE_REPORTED, (1, 1), 1),
            ((unseen,), NOT_REPORTED, (1, 0), None),
            ((unread,), views.NOT_READ, (1, 0), None),
            # Read in part is never read whole, and never not at all.
            ((partly,), views.PARTLY_REPORTED, (1, 0), 1),
            ((reported, partly), views.PARTLY_REPORTED, (2, 1), 1),
            ((reported, unread), views.PARTLY_REPORTED, (2, 1), 1),
            ((unseen, unread), NOT_REPORTED, (2, 0), None),
            # With the switch off a record says nothing: it was not looked at.
            ((silent,), views.NOT_READ, (0, 0), None),
        ):
            with self.subTest(states=states):
                row = self.checkout(*states)
                self.assertEqual(row["observation_status"], status)
                self.assertEqual((row["machines"], row["machines_reported"]), counts)
                self.assertEqual(row["observed_window_days"], window)

    def test_what_is_shipped_reads_the_shared_fields_of_every_cloud(self) -> None:
        read = {
            source.source
            for source in flow_rules.load_rules().observing_sources
            if source.state_field == observed.STATUS_FIELD
        }
        self.assertEqual(read, {"AWS", "Azure", "GCP", "OCI", "Kubernetes"})


class TestTheTracesOfWorkloads(unittest.TestCase):
    """What the reader of Datadog writes on Kubernetes workloads (ADR 0089)."""

    def loaded(self, checkout: Sequence[str], stock: Sequence[str]) -> FlowScenario:
        """Workloads of each application, all of one service of its own, where
        the service of Checkout called that of Stock; ServiceNow records it."""
        held = [
            Workload(name, "shop", (key,), Statement(service, "prod"))
            for names, key, service in (
                (checkout, cloud.CHECKOUT, "checkout"),
                (stock, cloud.STOCK, "stock"),
            )
            for name in names
        ]
        traces = [Trace("checkout", "stock"), Trace("stock", "stock")]
        fields = reader_of((organisation(), Datadog(traces))).fields(held)
        return FlowScenario().load(
            {
                "ServiceNow": [
                    records.application(
                        "checkout",
                        cloud.CHECKOUT,
                        "Checkout",
                        cmdb_relationships=[["servicenow-stock", "RECEIVES_DATA_FROM"]],
                    ),
                    records.application("stock", cloud.STOCK, "Stock"),
                ],
                "Kubernetes": [
                    ResourceNode(
                        id=workload.record_id,
                        name=workload.record_id,
                        depth=2,
                        source="Kubernetes",
                        resource_type="KubernetesDeployment",
                        extra_fields={
                            "dog_tag_apm": workload.applications[0],
                            **fields[workload.record_id],
                        },
                    )
                    for workload in held
                ],
            }
        )

    def test_a_call_is_one_row_between_the_two_applications_and_agrees_with_the_cmdb(self) -> None:
        scenario = self.loaded(["web"], ["db"])
        row = one(scenario.flows(), evidence_grade=OBSERVED_CONNECTION)
        self.assertEqual(ends(row), ("web", "db"))
        self.assertEqual(row["from_application_enterprise_entity_id"], "Checkout")
        self.assertEqual(row["to_application_enterprise_entity_id"], "Stock")
        for column in ("observations", "observation_note", "destination_ports"):
            self.assertIsNone(row[column], column)
        self.assertEqual(row["observed_window_days"], 1)
        pair = scenario.pairs()["Checkout", "Stock"]
        self.assertEqual(pair["comparison"], views.RECORDED_AND_OBSERVED)
        self.assertEqual(pair["observed_connections"], 1)
        coverage = scenario.coverage()["Checkout"]
        self.assertEqual(coverage["observation_status"], STATE_REPORTED)

    def test_a_shared_name_says_so_on_each_connection_and_names_the_right_application(self) -> None:
        scenario = self.loaded(["web"], ["db-blue", "db-green"])
        rows = [row for row in scenario.flows() if row["evidence_grade"] == OBSERVED_CONNECTION]
        self.assertEqual(sorted(ends(row)[1] or "" for row in rows), ["db-blue", "db-green"])
        for row in rows:
            self.assertEqual(row["to_application_enterprise_entity_id"], "Stock")
            self.assertEqual(row["observation_note"], "the service called is stated by 2 workloads")

    def test_the_runbook_s_query_lists_the_workloads_whose_labels_are_missing(self) -> None:
        text = (Path(__file__).resolve().parents[1] / "docs/ardoq_sync_runbooks.md").read_text(
            encoding="utf-8"
        )
        _, _, runbook = text.partition("## Runbook 41:")
        query = runbook.split("```sql\n", 1)[1].split("```", 1)[0].strip().rstrip(";")
        table = clean_table("arch", SCHEMAS, SOURCE_TABLE_TOKENS["Kubernetes"])
        self.assertIn("kubernetes_clean", table)
        held = [
            Workload("web", "shop", (cloud.CHECKOUT,), Statement("checkout", "prod")),
            Workload("cron", "shop", (cloud.CHECKOUT,), Statement(reason=REASON_NO_SERVICE)),
            Workload("db", "shop", (), Statement("stock")),
            Workload("far", "elsewhere", (cloud.STOCK,), Statement(reason=REASON_NO_SERVICE)),
        ]
        fields = reader_of((organisation(), Datadog([Trace("checkout")]))).fields(held)
        scenario = FlowScenario()
        for run, workloads in enumerate((held, held[:3])):
            nodes = [
                ResourceNode(
                    id=workload.record_id,
                    name=workload.record_id,
                    depth=2,
                    source="Kubernetes",
                    resource_type="KubernetesDeployment",
                    extra_fields={
                        "dog_tag_apm": next(iter(workload.applications), None),
                        **fields[workload.record_id],
                    },
                )
                for workload in workloads
            ]
            scenario.load({"Kubernetes": nodes}, run=run)
        self.assertEqual(
            scenario.warehouse.execute(query.replace("kubernetes_clean", table), {}),
            [
                [cloud.CHECKOUT, "cron", f"Not read: {REASON_NO_SERVICE}"],
                ["No dog-tag", "db", f"Not read: {REASON_NO_ENVIRONMENT}"],
            ],
        )


if __name__ == "__main__":
    unittest.main()
