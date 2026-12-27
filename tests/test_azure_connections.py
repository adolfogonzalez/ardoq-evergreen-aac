"""What Azure workloads were seen to call, from Log Analytics (ADR 0080).

The reader is run on recorded shapes of the two queries' answers: what ties a
target to a record, what is left at a host name or an address, and what each
refusal, cut and silence says. The query texts are held for what they select.
"""

import re
import unittest
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, cast
from unittest.mock import patch

import requests
from _connection_logs import (
    ANSWERED,
    CALLS,
    FLOWS,
    TELEMETRY,
    TRAFFIC,
    Answer,
    Clock,
    Credential,
    Workspaces,
    component,
    in_flow_log,
    machine_id,
    refused,
    said,
    table,
)

from ardoq_sync.connectors import azure_connections
from ardoq_sync.connectors.azure_connections import (
    ANSWERED_QUERY,
    CALLS_QUERY,
    COMPONENT_TYPE,
    MACHINE_TYPE,
    TARGET_PATTERN,
    TRAFFIC_QUERY,
    AzureConnectionReader,
)
from ardoq_sync.data_flows import observed
from ardoq_sync.data_flows.observed import CONNECTIONS_FIELD, STATUS_FIELD, WINDOW_FIELD
from ardoq_sync.utils.log_analytics import SECONDS_BESIDE_THE_WAIT, LogAnalyticsClient
from ardoq_sync.utils.security import RETRY_AFTER_MAX_SECONDS

SHOP, ORDERS = component("shop").lower(), component("orders").lower()
WEB, DATA = machine_id("vm-web").lower(), machine_id("vm-data").lower()
GATEWAY = WEB.replace("microsoft.compute/virtualmachines/vm-web", "microsoft.network/") + (
    "applicationgateways/front"
)
BALANCER = GATEWAY.replace("applicationgateways/front", "loadbalancers/inner")
TYPES = {
    SHOP: COMPONENT_TYPE,
    ORDERS: COMPONENT_TYPE,
    WEB: MACHINE_TYPE,
    DATA: MACHINE_TYPE,
    GATEWAY: "microsoft.network/applicationgateways",
    BALANCER: "microsoft.network/loadbalancers",
}
RECORDS = {resource: f"azure-{resource.rsplit('/', 1)[1]}" for resource in TYPES}
R_SHOP, R_ORDERS, R_WEB, R_DATA = (RECORDS[r] for r in (SHOP, ORDERS, WEB, DATA))


PATTERN = (
    r"^(?:[A-Za-z][A-Za-z0-9+.-]*://)?(?:tcp:)?(?:[^/@\s|]*@)?"
    r"(?:\[([0-9A-Fa-f:.]+)\]|([A-Za-z0-9._-]+))"
    r"(?:[:,]([0-9]{1,5}))?(?:[/\\|?#]|\s*\||\s*$)"
)
# The queries as they are sent: a change of a word is a change of what is read.
CALLS_OF_SERVERS = rf"""AppDependencies
| where isnotempty(_ResourceId) and ClientType !~ "Browser"
| where DependencyType !startswith "InProc"
| extend TargetHost = tolower(strcat(extract(@"{PATTERN}", 1, Target),
                                     extract(@"{PATTERN}", 2, Target))),
         TargetPort = extract(@"{PATTERN}", 3, Target)"""
CALLS_TEXT = f"""{CALLS_OF_SERVERS}
| summarize Observations = count(), Earliest = min(TimeGenerated)
    by Caller = tolower(_ResourceId), TargetHost, TargetPort, DependencyType
| extend HeldHours = toint((now() - Earliest) / 1h)
| project-away Earliest
| top 5001 by Observations desc"""
ANSWERED_TEXT = f"""{CALLS_OF_SERVERS}
| project Caller = tolower(_ResourceId), TargetHost, TargetPort, DependencyType,
          OperationId, CallId = Id
| join kind=inner (
    AppRequests
    | where isnotempty(ParentId) and isnotempty(_ResourceId)
    | project OperationId, ParentId, Callee = tolower(_ResourceId)
  ) on OperationId, $left.CallId == $right.ParentId
| summarize Observations = count()
    by Caller, Callee, TargetHost, TargetPort, DependencyType
| top 5001 by Observations desc"""
TRAFFIC_TEXT = """NTANetAnalytics
| where SubType =~ "FlowLog" and FlowType !~ "P2S"
| where FlowStatus in~ ("A", "Allowed")
| where isnotempty(SrcVm) or isnotempty(DestVm)
| mv-expand PublicEnd = iff(isempty(DestIp), split(DestPublicIps, " "), dynamic([""]))
    to typeof(string)
| extend DestAddress = iff(isempty(DestIp), tostring(split(PublicEnd, "|")[0]), DestIp)
| extend Caller = iff(isempty(SrcVm), "", tolower(strcat(SrcSubscription, "/", SrcVm))),
         Callee = iff(isempty(DestVm), "", tolower(strcat(DestSubscription, "/", DestVm))),
         Side = iff(column_ifexists("IsFlowCapturedAtUdrHop", false), "", FlowDirection)
| summarize Observations = count(), Earliest = min(TimeGenerated)
    by Caller, Callee, Side, Balancer = tolower(DestLoadBalancer),
       Gateway = tolower(DestApplicationGateway), DestAddress, DestPort, L4Protocol
| extend HeldHours = toint((now() - Earliest) / 1h)
| project-away Earliest
| top 5001 by Observations desc"""


# The columns the query may name, as a real table was seen to spell them.
TRAFFIC_COLUMNS = frozenset(
    "TimeGenerated SubType FlowType FlowStatus FlowDirection IsFlowCapturedAtUdrHop DestIp "
    "DestPort L4Protocol SrcSubscription DestSubscription SrcVm DestVm DestApplicationGateway "
    "DestLoadBalancer DestPublicIps".split()
)


def moved(called: str = "", address: str = "", port: Any = 1433, **more: Any) -> Tuple[Any, ...]:
    """One total of the traffic query, from the web machine."""
    return (
        more.get("caller", in_flow_log("vm-web")),
        called,
        more.get("side", "Outbound"),
        more.get("balancer", ""),
        more.get("gateway", ""),
        address,
        port,
        more.get("transport", "TCP"),
        more.get("seen", 3),
        more.get("held", 23),
    )


class ReaderCase(unittest.TestCase):
    def read(
        self,
        answers: Mapping[Tuple[str, str], Answer],
        telemetry: Sequence[str] = (TELEMETRY,),
        traffic: Sequence[str] = (TRAFFIC,),
        types: Optional[Mapping[str, str]] = None,
        clock: Optional[Clock] = None,
        hours: int = 24,
    ) -> Dict[str, Dict[str, Any]]:
        self.session = Workspaces(answers)
        clients = {
            workspace: LogAnalyticsClient(workspace, Credential(), self.session)
            for workspace in (*telemetry, *traffic)
        }
        reader = AzureConnectionReader(
            [clients[w] for w in telemetry],
            [clients[w] for w in traffic],
            hours,
            clock=clock or Clock(),
        )
        return reader.fields(TYPES if types is None else types, RECORDS)

    def connections(self, fields: Mapping[str, Any]) -> List[Dict[str, Any]]:
        return cast(List[Dict[str, Any]], fields.get(CONNECTIONS_FIELD, []))


class TestTelemetry(ReaderCase):
    def telemetry(
        self,
        calls: Sequence[Sequence[Any]],
        answered: Sequence[Sequence[Any]] = (),
        held: object = 23,
    ) -> Dict[str, Dict[str, Any]]:
        return self.read(
            {
                (TELEMETRY, CALLS): table(CALLS, [(*call, held) for call in calls]),
                (TELEMETRY, ANSWERED): table(ANSWERED, answered),
            },
            traffic=(),
        )

    def test_a_target_nothing_answered_for_stays_a_host(self) -> None:
        fields = self.telemetry([(SHOP, "sql-pay.database.windows.net", "1433", "SQL", 12)])
        self.assertEqual(
            fields[R_SHOP],
            {
                STATUS_FIELD: "Reported",
                WINDOW_FIELD: 1,
                CONNECTIONS_FIELD: [
                    {
                        "destination_name": "sql-pay.database.windows.net",
                        "destination_ports": "1433",
                        "observed_protocols": "SQL",
                        "observations": 12,
                    }
                ],
            },
        )

    def test_the_component_whose_request_names_the_call_is_the_target(self) -> None:
        row = ("orders.example.com", "443", "HTTP", 5)
        fields = self.telemetry([(SHOP, *row)], [(SHOP, ORDERS, *row)])
        (connection,) = self.connections(fields[R_SHOP])
        self.assertEqual(connection["destination_record_id"], R_ORDERS)
        self.assertEqual(connection["destination_name"], "orders.example.com")
        self.assertNotIn("destination_address_unsettled", connection)
        # That it answers says nothing of what it calls.
        self.assertEqual(
            fields[R_ORDERS][STATUS_FIELD], f"Partly read: {observed.REASON_OTHER_SIDE}"
        )
        self.assertEqual(fields[R_SHOP][STATUS_FIELD], "Reported")

    def test_a_component_that_answered_on_one_port_did_not_on_another(self) -> None:
        calls = [(SHOP, "orders.example.com", port, "HTTP", 5) for port in ("443", "8443")]
        fields = self.telemetry(calls, [(SHOP, ORDERS, "orders.example.com", "443", "HTTP", 5)])
        held = {
            connection["destination_ports"]: connection.get("destination_record_id")
            for connection in self.connections(fields[R_SHOP])
        }
        self.assertEqual(held, {"443": R_ORDERS, "8443": None})

    def test_a_log_that_holds_less_than_a_day_is_said(self) -> None:
        for held in (5, None):
            fields = self.telemetry([(SHOP, "h", "", "HTTP", 5)], held=held)
            self.assertEqual(fields[R_SHOP][STATUS_FIELD], f"Partly read: {observed.REASON_SHORT}")

    def test_each_component_s_log_goes_back_as_far_as_its_own_rows(self) -> None:
        calls = [(SHOP, "h", "", "HTTP", 5, 1), (SHOP, "i", "", "HTTP", 5, 2)]
        calls.append((ORDERS, "h", "", "HTTP", 5, 700))
        fields = self.read({(TELEMETRY, CALLS): table(CALLS, calls)}, traffic=())
        self.assertEqual(fields[R_SHOP][STATUS_FIELD], f"Partly read: {observed.REASON_SHORT}")
        self.assertEqual(fields[R_ORDERS][STATUS_FIELD], "Reported")

    def test_a_call_says_how_far_back_it_was_seen_in_the_longer_of_two_logs(self) -> None:
        row, other = ("orders.example.com", "443", "HTTP", 5), ("h", "", "HTTP", 5)
        long = {
            (TELEMETRY, CALLS): table(CALLS, [(SHOP, *row, 600), (SHOP, *other, 400)]),
            (TELEMETRY, ANSWERED): table(ANSWERED, [(SHOP, ORDERS, *row)]),
        }
        short = {
            (TRAFFIC, CALLS): table(CALLS, [(SHOP, "i", "", "HTTP", 5, 23)]),
            # Its call was cut, so how long ago it was is not known.
            (TRAFFIC, ANSWERED): table(ANSWERED, [(SHOP, ORDERS, "cut.example.com", "", "SQL", 1)]),
        }
        fields = self.read({**long, **short}, (TELEMETRY, TRAFFIC), (), hours=720)[R_SHOP]
        self.assertEqual(fields[WINDOW_FIELD], 1)
        windows = {
            connection["destination_name"]: connection.get("window_days")
            for connection in self.connections(fields)
        }
        self.assertEqual(
            windows, {"orders.example.com": 26, "h": 17, "i": None, "cut.example.com": 30}
        )

    def test_one_kind_in_two_writings_adds_its_calls_and_keeps_the_older_time(self) -> None:
        host = ("orders.example.com", "443")
        written = [(SHOP, *host, "HTTP", 5, 126), (SHOP, *host, "Http", 2, 3)]
        answered = [(SHOP, ORDERS, *host, "HTTP", 4), (SHOP, ORDERS, *host, "Http", 2)]
        second = {(TRAFFIC, CALLS): table(CALLS, [(SHOP, *host, "HTTP", 6, 23)])}
        for name, rows, matched, more, count in (
            ("as asked", written, [], {}, 7),
            ("the younger first", written[::-1], [], {}, 7),
            ("answered by a component", written, answered, {}, 6),
            ("answered, the younger first", written[::-1], answered[::-1], {}, 6),
            # Two workspaces may hold the same calls: the larger count is kept.
            ("in two workspaces", written, [], second, 7),
        ):
            with self.subTest(name):
                first = {
                    (TELEMETRY, CALLS): table(CALLS, rows),
                    (TELEMETRY, ANSWERED): table(ANSWERED, matched),
                }
                workspaces = (TELEMETRY, TRAFFIC) if more else (TELEMETRY,)
                fields = self.read({**first, **more}, workspaces, (), hours=240)[R_SHOP]
                (connection,) = self.connections(fields)
                self.assertEqual(connection["observations"], count)
                self.assertEqual(connection["window_days"], 6)
                self.assertEqual(fields[WINDOW_FIELD], 1 if more else 5)

    def test_a_component_outside_the_estate_answers_for_nothing(self) -> None:
        row = ("orders.example.com", "443", "HTTP", 5)
        answered = (SHOP, component("elsewhere").lower(), *row[:3], 2)
        fields = self.telemetry([(SHOP, *row)], [answered])
        (connection,) = self.connections(fields[R_SHOP])
        self.assertNotIn("destination_record_id", connection)
        # The calls are counted, not the few of them a request was kept for.
        self.assertEqual(connection["observations"], 5)
        self.assertNotIn("elsewhere", said(fields))

    def test_a_component_that_answers_itself_called_nothing(self) -> None:
        row = ("shop.example.com", "443", "HTTP", 5)
        fields = self.telemetry([(SHOP, *row)], [(SHOP, SHOP, *row)])
        self.assertEqual(fields[R_SHOP], {STATUS_FIELD: "Reported", WINDOW_FIELD: 1})

    def test_a_target_like_the_name_of_a_record_ties_to_nothing(self) -> None:
        fields = self.telemetry([(SHOP, "orders", "", "HTTP", 5), (SHOP, "vm-data", "", "SQL", 5)])
        for connection in self.connections(fields[R_SHOP]):
            self.assertNotIn("destination_record_id", connection)

    def test_an_address_called_is_kept_in_one_writing(self) -> None:
        fields = self.telemetry([(SHOP, "2001:DB8::0:1", "", "HTTP", 5)])
        (connection,) = self.connections(fields[R_SHOP])
        self.assertEqual(connection["destination_address"], "2001:db8::1")
        self.assertNotIn("destination_name", connection)

    def test_the_metadata_address_of_the_machine_itself_is_no_connection(self) -> None:
        calls = [(SHOP, "169.254.169.254", "", "HTTP", 5), (SHOP, "h", "", "HTTP", 5)]
        self.assertEqual(len(self.connections(self.telemetry(calls)[R_SHOP])), 1)

    def test_a_target_without_a_host_is_known_by_its_kind_alone(self) -> None:
        fields = self.telemetry([(SHOP, "", "", "Azure Service Bus", 5)])
        self.assertEqual(
            self.connections(fields[R_SHOP]),
            [{"observed_protocols": "Azure Service Bus", "observations": 5}],
        )

    def test_a_kind_an_application_made_up_is_not_repeated(self) -> None:
        fields = self.telemetry([(SHOP, "h", "", "Payroll of J. Doe", 5)])
        self.assertNotIn("Doe", said(fields))
        self.assertEqual(self.connections(fields[R_SHOP])[0]["observed_protocols"], "Other")

    def test_only_what_the_logs_show_is_reported(self) -> None:
        fields = self.telemetry([(SHOP, "h", "", "HTTP", 5)])
        self.assertEqual(fields[R_ORDERS][STATUS_FIELD], "Not reported")
        # No workspace of traffic is named: a machine says nothing at all.
        self.assertNotIn(R_WEB, fields)

    def test_without_the_requests_the_hosts_are_kept_and_the_part_is_said(self) -> None:
        fields = self.read(
            {
                (TELEMETRY, CALLS): table(CALLS, [(SHOP, "h", "443", "HTTP", 5, 23)]),
                (TELEMETRY, ANSWERED): refused(403),
            },
            traffic=(),
        )
        self.assertEqual(
            fields[R_SHOP][STATUS_FIELD],
            "Partly read: permission to read AppDependencies with AppRequests is refused",
        )
        self.assertEqual(len(self.connections(fields[R_SHOP])), 1)


class TestTraffic(ReaderCase):
    def traffic(self, *rows: Sequence[Any]) -> Dict[str, Dict[str, Any]]:
        return self.read({(TRAFFIC, FLOWS): table(FLOWS, rows)}, telemetry=())

    def test_a_machine_named_by_the_log_is_the_target(self) -> None:
        fields = self.traffic(moved(in_flow_log("vm-data"), "10.0.0.9"))
        self.assertEqual(
            self.connections(fields[R_WEB]),
            [
                {
                    "destination_record_id": R_DATA,
                    "destination_address": "10.0.0.9",
                    "destination_ports": "1433",
                    "observed_protocols": "TCP",
                    "observations": 3,
                }
            ],
        )
        self.assertEqual(fields[R_WEB][STATUS_FIELD], "Reported")
        self.assertEqual(fields[R_DATA][STATUS_FIELD], f"Partly read: {observed.REASON_OTHER_SIDE}")
        self.assertNotIn(R_SHOP, fields)

    def test_the_side_a_flow_was_logged_at_is_the_end_that_is_shown(self) -> None:
        alone = f"Partly read: {observed.REASON_OTHER_SIDE}"
        for sides, web, data in (
            (("O",), "Reported", alone),
            (("Outbound",), "Reported", alone),
            (("I",), alone, "Reported"),
            (("Inbound",), alone, "Reported"),
            (("O", "I"), "Reported", "Reported"),
            # At a firewall between them, or said in a word nobody knows.
            (("",), alone, alone),
            (("Sideways",), alone, alone),
        ):
            with self.subTest(sides=sides):
                fields = self.traffic(
                    *(moved(in_flow_log("vm-data"), "10.0.0.9", side=side) for side in sides)
                )
                self.assertEqual(
                    (fields[R_WEB][STATUS_FIELD], fields[R_DATA][STATUS_FIELD]), (web, data)
                )
                (connection,) = self.connections(fields[R_WEB])
                self.assertEqual(connection["observations"], 3)

    def test_rows_as_a_real_table_answered_them(self) -> None:
        """Read on 2026-12-27, from a flow log younger than an hour. One
        connection logged at both ends is one, and its counts are not added."""
        there = in_flow_log("vm-data")
        fields = self.traffic(
            *(
                moved(there, "10.80.0.5", 8080, side=s, seen=1, held=0)
                for s in ("Outbound", "Inbound")
            ),
            *(moved("", at, 443, seen=1, held=0) for at in ("104.20.23.154", "172.66.147.243")),
        )
        short = {STATUS_FIELD: f"Partly read: {observed.REASON_SHORT}", WINDOW_FIELD: 1}
        self.assertEqual(fields[R_DATA], short)
        held = self.connections(fields[R_WEB])
        self.assertEqual({key: fields[R_WEB][key] for key in short}, short)
        self.assertEqual(
            {(c["destination_address"], c["destination_ports"], c["observations"]) for c in held},
            {("10.80.0.5", "8080", 1), ("104.20.23.154", "443", 1), ("172.66.147.243", "443", 1)},
        )

    def test_the_window_is_as_long_as_the_oldest_total(self) -> None:
        other = moved("", "10.0.0.7", held=700, caller=in_flow_log("vm-data"))
        rows = [moved("", "10.0.0.7", held=3), moved("", "10.0.0.8", held=22), other]
        self.assertEqual(self.traffic(*rows)[R_WEB][STATUS_FIELD], "Reported")
        # The log of one machine says nothing of how long another's is.
        fields = self.traffic(rows[0], other)
        self.assertEqual(fields[R_WEB][STATUS_FIELD], f"Partly read: {observed.REASON_SHORT}")
        self.assertEqual(fields[R_DATA][STATUS_FIELD], "Reported")

    def test_a_call_the_other_end_logged_long_ago_says_so(self) -> None:
        inbound = moved(in_flow_log("vm-data"), "10.0.0.9", 443, side="Inbound", held=600)
        own = moved("", "10.0.0.7", held=23)
        for rows, state in (
            ((inbound,), f"Partly read: {observed.REASON_OTHER_SIDE}"),
            ((inbound, own), "Reported"),
        ):
            with self.subTest(state=state):
                answers = {(TRAFFIC, FLOWS): table(FLOWS, rows)}
                fields = self.read(answers, telemetry=(), hours=720)[R_WEB]
                self.assertEqual((fields[STATUS_FIELD], fields[WINDOW_FIELD]), (state, 1))
                windows = {
                    connection["destination_address"]: connection.get("window_days")
                    for connection in self.connections(fields)
                }
                self.assertEqual(windows.pop("10.0.0.9"), 26)
                self.assertEqual(set(windows.values()), {None} if len(rows) > 1 else set())

    def test_an_address_no_machine_is_named_for_stays_an_address(self) -> None:
        fields = self.traffic(moved("", "203.0.113.7", 443, transport="U"))
        (connection,) = self.connections(fields[R_WEB])
        self.assertEqual(
            connection,
            {
                "destination_address": "203.0.113.7",
                "destination_ports": "443",
                "observed_protocols": "UDP",
                "observations": 3,
            },
        )

    def test_a_machine_of_the_same_name_elsewhere_is_no_record(self) -> None:
        other = in_flow_log("vm-data").replace("rg-pay", "rg-other")
        for named in ({"called": other}, {"gateway": other}, {"balancer": other}):
            fields = self.traffic(moved(address="10.9.0.9", **named))
            (connection,) = self.connections(fields[R_WEB])
            self.assertNotIn("destination_record_id", connection)
            # The log names what holds the address: no record found by it is that.
            self.assertEqual(connection["destination_address_unsettled"], "true")

    def test_a_gateway_or_a_balancer_is_the_end_when_no_machine_is(self) -> None:
        fields = self.traffic(
            moved("", "10.0.1.1", 443, gateway=in_flow_log("front")),
            moved("", "10.0.1.2", 80, balancer=in_flow_log("inner")),
            moved(
                in_flow_log("vm-data"),
                "10.0.0.9",
                balancer=in_flow_log("inner"),
                gateway=in_flow_log("front"),
            ),
        )
        called = {
            connection["destination_address"]: connection["destination_record_id"]
            for connection in self.connections(fields[R_WEB])
        }
        self.assertEqual(
            called,
            {
                "10.0.1.1": RECORDS[GATEWAY],
                "10.0.1.2": RECORDS[BALANCER],
                "10.0.0.9": R_DATA,
            },
        )

    def test_a_caller_that_is_no_machine_gives_no_row(self) -> None:
        fields = self.traffic(moved(in_flow_log("vm-data"), "10.0.0.9", caller="", side="I"))
        self.assertNotIn(CONNECTIONS_FIELD, fields[R_DATA])
        self.assertEqual(fields[R_DATA][STATUS_FIELD], "Reported")

    def test_a_row_without_its_texts_says_nothing(self) -> None:
        fields = self.traffic((None,) * 10, moved("", "10.0.0.7"))
        self.assertEqual(fields[R_WEB][STATUS_FIELD], "Reported")
        self.assertEqual(len(self.connections(fields[R_WEB])), 1)

    def test_a_name_of_another_form_is_no_resource(self) -> None:
        for path in ("", "vm-web", "a/b", "a//b", "a/b/c/d"):
            self.assertEqual(azure_connections.resource_id(path, MACHINE_TYPE), "")
        self.assertEqual(azure_connections.resource_id(in_flow_log("vm-web"), MACHINE_TYPE), WEB)


class TestWhatWasNotRead(ReaderCase):
    def status(self, answer: Answer) -> str:
        with self.assertLogs(azure_connections.__name__, "INFO") as logs:
            fields = self.read({(TRAFFIC, FLOWS): answer}, telemetry=())
        self.assertNotIn("SECRET", said(fields) + "".join(logs.output))
        self.assertNotIn(CONNECTIONS_FIELD, fields[R_WEB])
        return str(fields[R_WEB][STATUS_FIELD])

    def test_a_failure_is_not_read_with_its_reason_and_never_none_found(self) -> None:
        failures: Sequence[Tuple[Answer, str]] = (
            (refused(400), "a workspace holds no NTANetAnalytics table or refused the query"),
            (refused(401), "permission to read NTANetAnalytics is refused"),
            (refused(403), "permission to read NTANetAnalytics is refused"),
            (refused(404), "a workspace was not found"),
            (refused(504), "no answer came for NTANetAnalytics in the time a query has"),
            (requests.ConnectTimeout("SECRET"), "no answer came for NTANetAnalytics in the time"),
            (refused(204), "a workspace gave an empty answer for NTANetAnalytics"),
            (refused(500), "a workspace gave no answer for NTANetAnalytics"),
            ({"tables": []}, "a workspace gave no answer for NTANetAnalytics"),
        )
        for failure, reason in failures:
            with self.subTest(reason=reason):
                self.assertTrue(self.status(failure).startswith(f"Not read: {reason}"))

    def test_an_identity_that_cannot_sign_in_is_not_read(self) -> None:
        credential = Credential()
        client = LogAnalyticsClient(TRAFFIC, credential, Workspaces())
        with patch.object(credential, "get_token", side_effect=RuntimeError("no identity")):
            fields = AzureConnectionReader([], [client], 24, clock=Clock()).fields(TYPES, RECORDS)
        self.assertEqual(
            fields[R_WEB][STATUS_FIELD],
            "Not read: the platform could not sign in to Log Analytics",
        )

    def test_a_table_without_a_row_is_not_read(self) -> None:
        self.assertEqual(
            self.status(table(FLOWS, [])),
            "Not read: a workspace holds no allowed flow of a machine in NTANetAnalytics",
        )
        fields = self.read({}, traffic=())
        self.assertEqual(
            fields[R_SHOP][STATUS_FIELD],
            "Not read: a workspace holds no call of a server in AppDependencies",
        )
        # Nothing called: the requests are not asked for.
        self.assertEqual(self.session.asked, [(TELEMETRY, CALLS)])

    def test_a_part_the_service_answers_is_said_to_be_one(self) -> None:
        fields = self.read(
            {(TRAFFIC, FLOWS): table(FLOWS, [moved("", "10.0.0.7")], partial=True)}, telemetry=()
        )
        reason = "a workspace answered with a part of NTANetAnalytics"
        self.assertEqual(fields[R_WEB][STATUS_FIELD], f"Partly read: {reason}")
        self.assertEqual(fields[R_DATA][STATUS_FIELD], f"Not read: {reason}")

    def test_more_pairs_than_the_bound_are_cut_and_said(self) -> None:
        def answered(count: int) -> Dict[str, Any]:
            rows = [moved("", "10.0.0.7") for _ in range(count - 1)]
            fields = self.read(
                {(TRAFFIC, FLOWS): table(FLOWS, [*rows, moved("", "10.0.0.8")])}, telemetry=()
            )
            return fields[R_WEB]

        whole = answered(observed.MAX_PAIRS)
        self.assertEqual(whole[STATUS_FIELD], "Reported")
        self.assertIn("10.0.0.8", said(whole))
        cut = answered(observed.MAX_PAIRS + 1)
        self.assertEqual(cut[STATUS_FIELD], f"Partly read: {observed.REASON_PAIRS_CUT}")
        self.assertNotIn("10.0.0.8", said(cut))

    def test_one_workspace_that_fails_does_not_lose_the_other(self) -> None:
        fields = self.read(
            {
                (TRAFFIC, FLOWS): table(FLOWS, [moved("", "10.0.0.7")]),
                (TELEMETRY, FLOWS): refused(404),
            },
            telemetry=(),
            traffic=(TELEMETRY, TRAFFIC),
        )
        self.assertEqual(fields[R_WEB][STATUS_FIELD], "Partly read: a workspace was not found")
        self.assertEqual(len(self.connections(fields[R_WEB])), 1)

    def test_all_of_it_ends_inside_the_bound_with_the_slowest_answers(self) -> None:
        clock, slow = Clock(), Workspaces()
        clients = [LogAnalyticsClient(TRAFFIC, Credential(), slow) for _ in range(9)]
        waits: List[int] = []

        def late(*asked: Any, **more: Any) -> Any:
            # Each attempt takes its two timeouts whole, and the wait between.
            waits.append(int(more["headers"]["Prefer"].removeprefix("wait=")))
            clock.sleep((azure_connections.QUERY_RETRIES + 1) * sum(more["timeout"]))
            clock.sleep(RETRY_AFTER_MAX_SECONDS)
            raise requests.ReadTimeout("x")

        with patch.object(slow, "post", late):
            fields = AzureConnectionReader([], clients, 24, clock=clock).fields(TYPES, RECORDS)
        self.assertLessEqual(clock.now - 1000.0, observed.READING_SECONDS)
        self.assertEqual(waits[0], azure_connections.QUERY_SECONDS)
        self.assertGreater(len(waits), 1)
        self.assertGreaterEqual(min(waits), 1)
        self.assertIn(observed.REASON_NO_TIME, fields[R_WEB][STATUS_FIELD])

    def test_a_query_starts_only_where_it_can_end_in_time(self) -> None:
        for left, asked in ((172, 1), (171, 0)):
            with (
                self.subTest(left=left),
                patch.object(observed.ReadingTime, "left", return_value=float(left)),
            ):
                self.read({}, traffic=())
                self.assertEqual(len(self.session.asked), asked)
        for left in range(172, 900):
            wait = azure_connections.wait_of(left)
            each = wait + SECONDS_BESIDE_THE_WAIT
            self.assertLessEqual(2 * each + RETRY_AFTER_MAX_SECONDS, left)

    def test_a_telemetry_failure_is_its_reason_alone(self) -> None:
        fields = self.read({(TELEMETRY, CALLS): refused(403)}, traffic=())
        self.assertEqual(
            fields[R_SHOP][STATUS_FIELD], "Not read: permission to read AppDependencies is refused"
        )

    def test_nothing_is_asked_where_the_estate_has_nothing_to_say_it_of(self) -> None:
        self.assertEqual(self.read({}, types={GATEWAY: TYPES[GATEWAY]}), {})
        self.assertEqual(self.session.asked, [])


class TestTheQueries(unittest.TestCase):
    ALL = (CALLS_QUERY, ANSWERED_QUERY, TRAFFIC_QUERY)

    def test_no_query_names_a_column_that_holds_text_or_a_person(self) -> None:
        # The command of a call, its properties and address, who made it and
        # from where: named by no query, not even to be dropped.
        for column in (
            "Data",
            "Properties",
            "Name",
            "Url",
            "UserId",
            "UserAccountId",
            "UserAuthenticatedId",
            "SessionId",
            "ClientIP",
            "ClientCity",
            "SrcIp",
            "SrcPublicIps",
            "ConnectionName",
            "AppRoleInstance",
        ):
            for query in self.ALL:
                with self.subTest(column=column):
                    self.assertIsNone(re.search(rf"\b{column}\b", query))

    def test_the_traffic_query_names_columns_the_table_has(self) -> None:
        """KQL tells upper from lower case, and one unknown name fails the whole
        query. The names are those of a real table, read on 2026-12-27; the
        documentation writes one of them another way."""
        made = {"Observations", "Earliest", "HeldHours", "PublicEnd", "DestAddress"}
        made |= {"Caller", "Callee", "Side", "Balancer", "Gateway", "FlowLog", "P2S"}
        made |= {"A", "Allowed", "NTANetAnalytics"}
        names = set(re.findall(r"\b[A-Z][A-Za-z0-9]*\b", TRAFFIC_QUERY)) - made
        self.assertEqual(names - TRAFFIC_COLUMNS, set())
        self.assertIn("IsFlowCapturedAtUdrHop", names)

    def test_each_query_is_sent_as_it_is_written_here(self) -> None:
        self.assertEqual(CALLS_QUERY, CALLS_TEXT)
        self.assertEqual(ANSWERED_QUERY, ANSWERED_TEXT)
        self.assertEqual(TRAFFIC_QUERY, TRAFFIC_TEXT)

    def test_a_setting_reaches_the_address_and_the_window_alone(self) -> None:
        session = Workspaces()
        client = LogAnalyticsClient(TRAFFIC, Credential(), session)
        AzureConnectionReader([client], [client], 72, clock=Clock()).fields(TYPES, RECORDS)
        self.assertEqual({body["timespan"] for body in session.bodies}, {"PT72H"})
        self.assertLessEqual({body["query"] for body in session.bodies}, set(self.ALL))

    def test_a_target_is_cut_to_its_host_and_port(self) -> None:
        for target, address, name, port in (
            ("sql-pay.database.windows.net | payments", "", "sql-pay.database.windows.net", ""),
            ("tcp:sql-pay.database.windows.net,1433", "", "sql-pay.database.windows.net", "1433"),
            ("https://user:pw@api.example.com:8443/v1?key=1", "", "api.example.com", "8443"),
            ("api.example.com/v1/people/7", "", "api.example.com", ""),
            ("[2001:db8::1]:443", "2001:db8::1", "", "443"),
            ("10.0.0.9:6379", "", "10.0.0.9", "6379"),
            ("server\\instance", "", "server", ""),
        ):
            with self.subTest(target=target):
                found = re.search(TARGET_PATTERN, target)
                assert found is not None
                self.assertEqual(
                    (found[1] or "", found[2] or "", found[3] or ""), (address, name, port)
                )
        for target in ("SELECT * FROM people", "j.doe@example.com wrote", "", "a b", "{id}"):
            with self.subTest(target=target):
                self.assertIsNone(re.search(TARGET_PATTERN, target))


class TestTheReaderItself(unittest.TestCase):
    def test_it_asks_each_workspace_once_and_leaves_the_credential(self) -> None:
        credential = Credential()
        session = Workspaces()
        with patch.object(azure_connections, "create_session_with_retries", return_value=session):
            reader = AzureConnectionReader.create(credential, [TELEMETRY], [TELEMETRY, TRAFFIC], 24)
        reader.close()
        self.assertEqual((credential.closed, session.closed), (0, 1))
        AzureConnectionReader([], [], 24).close()


if __name__ == "__main__":
    unittest.main()
