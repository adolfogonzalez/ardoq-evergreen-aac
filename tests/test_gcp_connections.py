"""What VPC Flow Logs show of Compute Engine instances (ADR 0087).

The query decides most of the port rule itself, so its text is held here word
for word, and the totals are worked out by the same rule from raw records.
"""

import unittest
from dataclasses import replace
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple, Union
from unittest.mock import patch

import requests
import sqlglot
from _connection_logs import Clock, said
from _flow_log_clouds import (
    PROJECT,
    BigQuery,
    GoogleCredential,
    VpcFlow,
    bigquery_answer,
    bigquery_refusal,
    vpc_totals,
)

from ardoq_sync.connectors import gcp_connections
from ardoq_sync.connectors.gcp_connections import (
    FLOWS_QUERY,
    GcpConnectionReader,
    HeldAddresses,
    instance_path,
    interfaces_of,
)
from ardoq_sync.data_flows import observed
from ardoq_sync.data_flows.log_names import Dataset
from ardoq_sync.data_flows.observed import CONNECTIONS_FIELD, STATUS_FIELD, WINDOW_FIELD
from ardoq_sync.utils import bigquery
from ardoq_sync.utils.bigquery import BigQueryClient
from ardoq_sync.utils.security import RETRY_AFTER_MAX_SECONDS

LOGS = "flows"
WEB, DATA = f"{PROJECT}/us-central1-a/web", f"{PROJECT}/us-central1-a/data"
FAR = "other-project/us-central1-a/far"
INSTANCES = {WEB: "gcp-web", DATA: "gcp-data"}
WEB_IP, DATA_IP = "10.0.0.5", "10.0.0.9"
INTERFACES = {WEB: [[WEB_IP]], DATA: [[DATA_IP]]}
PARTNER, PERSON = "203.0.113.7", "198.51.100.7"


def call(port: int = 5432, by: int = 41000) -> VpcFlow:
    return VpcFlow(WEB, DATA, WEB_IP, DATA_IP, by, port)


def outside(port: int = 443, address: str = PARTNER) -> VpcFlow:
    return VpcFlow(WEB, None, WEB_IP, address, 41001, port)


Held = Union[Sequence[VpcFlow], Dict[str, Any], Exception]


class ReaderCase(unittest.TestCase):
    def read(
        self,
        datasets: Mapping[str, Held],
        hours: int = 24,
        interfaces: Optional[Mapping[str, Sequence[Sequence[str]]]] = None,
        instances: Optional[Mapping[str, str]] = None,
    ) -> Dict[str, Dict[str, Any]]:
        answers = {
            name: held
            if isinstance(held, (dict, Exception))
            else bigquery_answer(vpc_totals(*held))
            for name, held in datasets.items()
        }
        self.session, self.clock = BigQuery(answers), Clock()
        reader = GcpConnectionReader(
            BigQueryClient(PROJECT, GoogleCredential(), self.session),
            [Dataset(PROJECT, name) for name in datasets],
            hours,
            clock=self.clock,
        )
        with patch.object(bigquery, "google_transport"):
            return reader.fields(
                INSTANCES if instances is None else instances,
                {**INTERFACES, **(interfaces or {})},
            )

    def seen(self, *flows: VpcFlow) -> Dict[str, Dict[str, Any]]:
        return self.read({LOGS: flows})

    def assert_state(self, fields: Mapping[str, Any], *reasons: str) -> None:
        wanted = f"Partly read: {'; '.join(reasons)}" if reasons else "Reported"
        self.assertEqual(fields[STATUS_FIELD], wanted)


class TestWhatIsShown(ReaderCase):
    def test_a_call_logged_at_both_ends_is_one_connection_of_the_caller(self) -> None:
        there = call()
        fields = self.seen(there, there.reply, there.far, there.reply.far)
        self.assertEqual(
            fields["gcp-web"],
            {
                STATUS_FIELD: "Reported",
                WINDOW_FIELD: 1,
                CONNECTIONS_FIELD: [
                    {
                        "destination_record_id": "gcp-data",
                        "destination_address": DATA_IP,
                        "destination_ports": "5432",
                        "observed_protocols": "TCP",
                        "observations": 1,
                    }
                ],
            },
        )
        self.assertEqual(fields["gcp-data"], {STATUS_FIELD: "Reported", WINDOW_FIELD: 1})

    def test_a_caller_seen_at_the_other_end_alone_is_not_shown(self) -> None:
        fields = self.seen(call().far)
        self.assert_state(fields["gcp-data"])
        self.assert_state(fields["gcp-web"], observed.REASON_OTHER_SIDE)
        self.assertNotIn(CONNECTIONS_FIELD, fields["gcp-web"])

    def test_an_instance_no_log_holds_is_not_reported(self) -> None:
        self.assertEqual(self.seen(outside())["gcp-data"][STATUS_FIELD], "Not reported")

    def test_an_instance_the_estate_does_not_hold_is_marked_and_not_tied(self) -> None:
        far = replace(call(), target=FAR, target_ip="10.8.0.9")
        (connection,) = self.seen(far)["gcp-web"][CONNECTIONS_FIELD]
        self.assertEqual(connection["destination_address_unsettled"], "true")
        self.assertNotIn("destination_record_id", connection)
        # What it logged itself says nothing of those it called.
        fields = self.seen(replace(far, source=FAR, target=DATA))
        self.assertEqual(fields["gcp-data"][STATUS_FIELD], "Not reported")

    def test_an_address_of_no_instance_is_left_to_be_looked_up(self) -> None:
        (connection,) = self.seen(outside())["gcp-web"][CONNECTIONS_FIELD]
        self.assertEqual(connection["destination_address"], PARTNER)
        self.assertNotIn("destination_address_unsettled", connection)

    def test_an_address_an_instance_holds_is_marked_where_the_log_names_none(self) -> None:
        # A peered network and a balancer leave the instance out of the record.
        held = {DATA: [[DATA_IP, "10.4.0.0/24", "no address"]]}
        for address, marked in (
            (DATA_IP, True),
            ("10.4.0.77", True),
            ("10.4.1.77", False),
            ("10.0.0.10", False),
        ):
            with self.subTest(address=address):
                flow = replace(call(), target=None, target_ip=address)
                fields = self.read({LOGS: [flow]}, interfaces=held)
                (connection,) = fields["gcp-web"][CONNECTIONS_FIELD]
                self.assertEqual("destination_address_unsettled" in connection, marked)
                self.assertNotIn("destination_record_id", connection)

    def test_the_answers_of_a_service_are_no_calls_whatever_its_address(self) -> None:
        for service in (WEB_IP, "240.0.0.5", "2600:1900::5"):
            answers = [
                VpcFlow(WEB, None, service, f"10.0.1.{host}", 50051, 20000 + host)
                for host in range(6)
            ]
            with self.subTest(service=service):
                fields = self.seen(*answers)["gcp-web"]
                self.assert_state(fields, gcp_connections.REASON_UNDECIDED)
                self.assertNotIn(CONNECTIONS_FIELD, fields)

    def test_the_names_tie_whatever_their_case(self) -> None:
        upper = replace(call(), source=WEB.upper(), target=DATA.upper())
        (connection,) = self.seen(upper)["gcp-web"][CONNECTIONS_FIELD]
        self.assertEqual(connection["destination_record_id"], "gcp-data")

    def test_a_flow_that_does_not_say_who_called_is_no_connection_and_is_said(self) -> None:
        for name, flow in (
            ("a service above the ports callers use", call(port=50051)),
            ("a caller below them", call(port=8443, by=2048)),
            ("a public address on a port a caller may use", outside(port=1024)),
            ("a reply without its call", call().reply),
        ):
            with self.subTest(name):
                fields = self.seen(replace(flow, side="SRC" if flow.source == WEB else "DEST"))
                self.assert_state(fields["gcp-web"], gcp_connections.REASON_UNDECIDED)
                self.assertNotIn(CONNECTIONS_FIELD, fields["gcp-web"])
                self.assertNotIn(PARTNER, said(self.session.answers))

    def test_a_person_s_address_reaches_no_total(self) -> None:
        inbound = VpcFlow(None, DATA, PERSON, DATA_IP, 50000, 443, side="DEST")
        high = replace(inbound, source_port=2048, target_port=50051)
        told = (inbound, inbound.reply, high, high.reply)
        self.assertNotIn(PERSON, said(vpc_totals(*told)))
        self.assert_state(self.seen(*told)["gcp-data"], gcp_connections.REASON_UNDECIDED)

    def test_dropped_traffic_shows_no_connection(self) -> None:
        for quiet in (
            replace(call(), disposition="DROPPED"),
            replace(call(), protocol=1),
            replace(call(), protocol=None),
        ):
            with self.subTest(quiet=quiet):
                fields = self.seen(quiet)
                self.assert_state(fields["gcp-web"], gcp_connections.REASON_NO_ACCEPTED)
                self.assertNotIn(CONNECTIONS_FIELD, fields["gcp-web"])

    def test_a_record_without_its_instance_is_said_of_every_one(self) -> None:
        bare = replace(call(), source=None, target=None)
        fields = self.seen(call(), bare)
        self.assert_state(fields["gcp-web"], gcp_connections.REASON_UNNAMED)
        self.assertEqual(len(fields["gcp-web"][CONNECTIONS_FIELD]), 1)
        alone = self.seen(bare)["gcp-web"][STATUS_FIELD]
        self.assertEqual(alone, f"Not read: {gcp_connections.REASON_UNNAMED}")
        # A serverless caller has no instance to name.
        self.assert_state(self.seen(call(), replace(bare, serverless=True))["gcp-web"])

    def test_an_instance_of_several_interfaces_is_shown_in_part(self) -> None:
        for held in ([[WEB_IP], ["10.9.0.5"]], []):
            fields = self.read({LOGS: [call()]}, interfaces={WEB: held, DATA: held})
            self.assert_state(fields["gcp-web"], gcp_connections.REASON_SEVERAL)
            self.assertEqual(len(fields["gcp-web"][CONNECTIONS_FIELD]), 1)
            # No log holds this one, so nothing of it was read.
            alone = self.read({LOGS: [outside()]}, interfaces={DATA: held})["gcp-data"]
            self.assertEqual(alone, {STATUS_FIELD: "Not reported", WINDOW_FIELD: 1})
            refused = self.read({LOGS: bigquery_refusal(404)}, interfaces={DATA: held})
            self.assertEqual(
                refused["gcp-data"],
                {STATUS_FIELD: "Not read: a dataset was not found", WINDOW_FIELD: 1},
            )

    def test_the_window_is_what_the_log_holds_of_the_instance(self) -> None:
        young = self.read({LOGS: [replace(call(), age=3.0)]}, hours=48)["gcp-web"]
        self.assert_state(young, observed.REASON_SHORT)
        old = self.read({LOGS: [replace(call(), age=47.5)]}, hours=48)["gcp-web"]
        self.assertEqual((old[STATUS_FIELD], old[WINDOW_FIELD]), ("Reported", 2))

    def test_a_connection_two_datasets_hold_is_one(self) -> None:
        fields = self.read({LOGS: [call()], "copy": [call(), call(by=41001)]})
        (connection,) = fields["gcp-web"][CONNECTIONS_FIELD]
        self.assertEqual(connection["observations"], 2)


class TestWhatWasNotRead(ReaderCase):
    def test_a_failure_is_not_read_with_its_reason_and_never_none_found(self) -> None:
        for failure, reason in (
            (bigquery_refusal(400), "a dataset holds no flow log or refused the query"),
            (bigquery_refusal(401), gcp_connections.REASON_DENIED),
            (bigquery_refusal(403, "accessDenied"), gcp_connections.REASON_DENIED),
            (bigquery_refusal(403, "quotaExceeded"), gcp_connections.REASON_REFUSED),
            (bigquery_refusal(404), "a dataset was not found"),
            (
                bigquery_refusal(400, "bytesBilledLimitExceeded"),
                gcp_connections.REASON_TOO_MUCH,
            ),
            (bigquery_refusal(500), gcp_connections.REASON_NO_ANSWER),
            (requests.ConnectionError("SECRET"), gcp_connections.REASON_NO_ANSWER),
            ({"jobComplete": False}, gcp_connections.REASON_TOO_LONG),
            ((), gcp_connections.REASON_NOTHING),
        ):
            with self.subTest(reason=reason):
                with self.assertLogs("ardoq_sync", "INFO") as logs:
                    fields = self.read({LOGS: failure})
                self.assertEqual(
                    fields["gcp-web"], {STATUS_FIELD: f"Not read: {reason}", WINDOW_FIELD: 1}
                )
                self.assertNotIn("SECRET", "".join(logs.output))

    def test_a_sign_in_that_fails_is_said(self) -> None:
        reader = GcpConnectionReader(
            BigQueryClient(PROJECT, None, BigQuery({})), [Dataset(PROJECT, LOGS)], 24
        )
        state = reader.fields(INSTANCES, INTERFACES)["gcp-web"][STATUS_FIELD]
        self.assertEqual(state, f"Not read: {gcp_connections.REASON_SIGN_IN}")

    def test_one_dataset_that_fails_does_not_lose_the_other(self) -> None:
        fields = self.read({"gone": bigquery_refusal(404), LOGS: [call()]})
        self.assert_state(fields["gcp-web"], "a dataset was not found")
        self.assertEqual(len(fields["gcp-web"][CONNECTIONS_FIELD]), 1)

    def test_more_pairs_than_the_bound_are_cut_and_said(self) -> None:
        (row,), last = vpc_totals(call()), vpc_totals(outside())
        whole = self.read({LOGS: bigquery_answer([*[row] * (observed.MAX_PAIRS - 1), *last])})[
            "gcp-web"
        ]
        self.assert_state(whole)
        self.assertIn(PARTNER, said(whole))
        cut = self.read({LOGS: bigquery_answer([*[row] * observed.MAX_PAIRS, *last])})["gcp-web"]
        self.assert_state(cut, observed.REASON_PAIRS_CUT)
        self.assertNotIn(PARTNER, said(cut))
        paged = self.read({LOGS: bigquery_answer([row], pageToken="more")})["gcp-web"]
        self.assert_state(paged, observed.REASON_PAIRS_CUT)

    def test_nothing_is_asked_for_no_instance(self) -> None:
        self.assertEqual(self.read({LOGS: [call()]}, instances={}), {})
        self.assertEqual(self.session.bodies, [])


class TestTheTimeItMayTake(ReaderCase):
    def test_a_query_and_its_repeat_end_inside_what_is_left(self) -> None:
        self.assertEqual(gcp_connections.wait_of(observed.READING_SECONDS), 120)
        for left in (120.0, 200.0, 300.0, 400.0):
            wait = gcp_connections.wait_of(left)
            each = wait + bigquery.CONNECT_TIMEOUT + bigquery.ANSWER_SECONDS
            with self.subTest(left=left):
                self.assertLessEqual(2 * each + RETRY_AFTER_MAX_SECONDS, left)

    def test_a_dataset_there_is_no_time_for_is_said_and_not_asked(self) -> None:
        with patch.object(observed.ReadingTime, "left", return_value=60.0):
            fields = self.read({LOGS: [call()]})
        self.assertEqual(fields["gcp-web"][STATUS_FIELD], f"Not read: {observed.REASON_NO_TIME}")
        self.assertEqual(self.session.bodies, [])
        # The least time there is enough of.
        least = 2 * (1 + bigquery.CONNECT_TIMEOUT + bigquery.ANSWER_SECONDS)
        with patch.object(
            observed.ReadingTime, "left", return_value=least + RETRY_AFTER_MAX_SECONDS
        ):
            self.read({LOGS: [call()]})
        self.assertEqual([body["timeoutMs"] for body in self.session.bodies], [1000])


class TestTheRequests(ReaderCase):
    def test_a_dataset_and_a_window_are_fields_and_the_query_is_fixed(self) -> None:
        self.read({LOGS: ()}, hours=48)
        (body,) = self.session.bodies
        self.assertEqual(body["query"], FLOWS_QUERY)
        self.assertEqual(body["defaultDataset"], {"projectId": PROJECT, "datasetId": LOGS})
        self.assertEqual(body["queryParameters"][0]["parameterValue"], {"value": "48"})
        self.assertEqual(body["maxResults"], observed.MAX_PAIRS + 1)
        self.assertNotIn(LOGS + "`", body["query"])

    def test_the_query_states_the_rule_the_tests_apply(self) -> None:
        for part in (
            "WHEN (src_port >= 32768 AND dest_port < 32768)\n"
            '        OR (src_port >= 1024 AND dest_port < 512)\n        THEN "call"',
            "WHEN (src_port < 32768 AND dest_port >= 32768)\n"
            '        OR (src_port < 512 AND dest_port >= 1024)\n        THEN "reply"',
            'IF(ports_say = "call" AND dest_port >= 1024\n        AND dest IS NULL AND NOT ',
            'disposition = "DROPPED" OR IFNULL(protocol, 0) NOT IN (6, 17) THEN "aside"',
            "BETWEEN 167772160 AND 184549375",
            "BETWEEN 2886729728 AND 2887778303",
            "BETWEEN 3232235520 AND 3232301055",
            "BETWEEN 1681915904 AND 1686110207",
            "INTERVAL @hours HOUR",
            "LIMIT 5001",
        ):
            with self.subTest(part=part):
                self.assertIn(part, FLOWS_QUERY)
        self.assertEqual(FLOWS_QUERY.count("@"), 1)
        self.assertEqual(len(sqlglot.parse(FLOWS_QUERY, read="bigquery")), 1)

    def test_a_reader_is_made_with_a_session_that_repeats_a_query_once(self) -> None:
        with patch.object(gcp_connections, "create_session_with_retries") as made:
            reader = GcpConnectionReader.create(PROJECT, None, [Dataset(PROJECT, LOGS)], 24)
        self.assertEqual(made.call_args.kwargs["retries"], gcp_connections.QUERY_RETRIES)
        reader.close()
        made.return_value.close.assert_called_once_with()


class TestTheNamesOfAnInstance(unittest.TestCase):
    def test_a_path_is_read_from_the_full_name_of_an_instance_alone(self) -> None:
        name = f"//compute.googleapis.com/projects/{PROJECT}/zones/us-central1-a/instances/"
        self.assertEqual(instance_path(f"{name}Web"), WEB)
        wrong: Tuple[object, ...] = (
            None,
            "",
            f"{name}web/x",
            name.replace("zones", "regions") + "web",
            name.replace("instances", "disks") + "web",
        )
        for value in wrong:
            with self.subTest(value=value):
                self.assertEqual(instance_path(value), "")

    def test_the_interfaces_and_their_addresses_are_read_from_the_document(self) -> None:
        document: Dict[str, Any] = {
            "networkInterfaces": [
                {
                    "networkIP": WEB_IP,
                    "ipv6Address": "2600:1900::5",
                    "aliasIpRanges": [{"ipCidrRange": "10.4.0.0/24"}, {}, "x"],
                    "accessConfigs": [{"natIP": PARTNER}],
                },
                {"networkIP": 1, "aliasIpRanges": None},
                "x",
            ]
        }
        self.assertEqual(interfaces_of(document), [[WEB_IP, "2600:1900::5", "10.4.0.0/24"], [], []])
        for empty in ({}, {"networkInterfaces": None}, {"networkInterfaces": "x"}):
            self.assertEqual(interfaces_of(empty), [])

    def test_a_held_address_is_found_in_its_own_version_alone(self) -> None:
        held = HeldAddresses(["10.4.0.0/24", "2600:1900::/64", WEB_IP])
        for address, found in (
            ("10.4.0.255", True),
            ("2600:1900::9", True),
            (WEB_IP, True),
            ("2600:1901::9", False),
            ("::a04:9", False),
            ("", False),
        ):
            with self.subTest(address=address):
                self.assertIs(held.hold(address), found)


if __name__ == "__main__":
    unittest.main()
