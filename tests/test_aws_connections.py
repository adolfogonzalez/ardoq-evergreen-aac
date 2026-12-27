"""What EC2 instances were seen to call, from VPC flow logs (ADR 0080).

The reader is run on the totals of raw flow log records, made by the rule the
query states, and on recorded shapes of what EC2 answers: which end is the one
called and when that is not known, what an address is tied to and what it is
not, whose traffic is logged, and what each refusal, cut and silence says. The
query is held word for word, and the reader's policy for what it allows.
"""

import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, FrozenSet, Iterator, List, Mapping, Optional, Sequence, Tuple, Union
from unittest.mock import patch

from _connection_logs import Clock, Ec2, Flow, Insights, SdkError, interface, said, totals

from ardoq_sync.connectors import aws_connections
from ardoq_sync.connectors.aws_connections import (
    FLOWS_QUERY,
    REQUIRED_ACTIONS,
    FlowLogReader,
)
from ardoq_sync.data_flows import observed
from ardoq_sync.data_flows.observed import CONNECTIONS_FIELD, STATUS_FIELD, WINDOW_FIELD

GROUP = "/vpc/flow-logs"
NOW = 1_800_000_000
INSTANCES = {"i-web": "aws-web", "i-data": "aws-data", "i-far": "aws-far"}
WEB, DATA, FAR = "10.0.0.5", "10.0.0.9", "10.8.0.9"
SPARE, BALANCER, GATEWAY = "10.0.0.6", "10.0.0.20", "10.0.0.220"
PARTNER, PERSON = "203.0.113.7", "198.51.100.7"
WEB_V6, FAR_V6 = "2600:1f18::5", "2600:1f18::99"
DURING = datetime.fromtimestamp(NOW, timezone.utc) - timedelta(hours=2)
INTERFACES = [
    interface("eni-web", "vpc-1", [WEB, SPARE], "i-web", ipv6=[WEB_V6]),
    interface("eni-data", "vpc-1", [DATA], "i-data"),
    interface("eni-lb", "vpc-1", [BALANCER]),
    interface("eni-nat", "vpc-1", [GATEWAY]),
    interface("eni-far", "vpc-2", [FAR], "i-far"),
]
# The query as it is sent: a change of a word of it is a change of what is read.
QUERY = """filter ispresent(interfaceId) and ispresent(logStatus)
| fields case(
    logStatus = "SKIPDATA", "skipped",
    logStatus = "NODATA", "idle",
    action != "ACCEPT" or protocol not in [6, 17], "aside",
    ((srcPort >= 32768 and dstPort < 32768)
        or (srcPort >= 1024 and dstPort < 512))
      and (dstPort < 1024 or isPrivateIP(dstAddr)
        or isIpv4InSubnet(dstAddr, "100.64.0.0/10")), "call",
    (srcPort < 32768 and dstPort >= 32768)
      or (srcPort < 512 and dstPort >= 1024), "reply",
    "undecided") as kind,
  floor((now() * 1000 - toMillis(@timestamp)) / 3600000) as age
| fields case(
    kind != "call", "-",
    isPrivateIP(srcAddr) or isIpv4InSubnet(srcAddr, "100.64.0.0/10"), srcAddr,
    isValidIpV6(srcAddr), "ipv6",
    "outside") as caller,
  if(kind = "call", dstAddr, "-") as called,
  case(kind = "call", dstPort, kind = "reply", srcPort, 0) as servicePort,
  if(kind in ["call", "reply"], protocol, 0) as transport,
  if(kind = "call", srcPort, 0) as callerPort
| stats count(*) as observations, min(callerPort) as lowest, max(callerPort) as highest,
    max(age) as hours by interfaceId, kind, caller, called, servicePort, transport
| sort observations desc
| limit 5001"""


def called(
    name: str = "eni-web", source: str = WEB, target: str = DATA, port: int = 5432, by: int = 41000
) -> Flow:
    """A connection, opened from a port no service has unless ``by`` says so."""
    return Flow(name, source, target, by, port)


class ReaderCase(unittest.TestCase):
    def read(
        self,
        groups: Mapping[str, Union[Sequence[Mapping[str, str]], str, Exception]],
        pages: Sequence[Union[List[Dict[str, Any]], Exception]] = (INTERFACES,),
        hours: int = 24,
        poll: Optional[Exception] = None,
    ) -> Dict[str, Dict[str, Any]]:
        self.logs, self.ec2, self.clock = Insights(groups, poll=poll), Ec2(*pages), Clock()
        reader = FlowLogReader(
            self.logs,
            self.ec2,
            list(groups),
            hours,
            now=lambda: NOW + 0.9,
            clock=self.clock,
            sleep=self.clock.sleep,
        )
        return reader.fields(INSTANCES)

    def seen(self, *flows: Flow, more: Sequence[Dict[str, Any]] = ()) -> Dict[str, Dict[str, Any]]:
        return self.read({GROUP: totals(*flows)}, ([*INTERFACES, *more],))

    def assert_state(self, fields: Mapping[str, Any], *reasons: str) -> None:
        wanted = f"Partly read: {'; '.join(reasons)}" if reasons else "Reported"
        self.assertEqual(fields[STATUS_FIELD], wanted)


class TestWhichEndCalled(ReaderCase):
    def test_a_call_and_its_reply_are_one_connection_of_the_caller(self) -> None:
        call = called()
        there = called("eni-data")
        fields = self.seen(call, call.reply, there, there.reply)
        self.assertEqual(
            fields["aws-web"],
            {
                STATUS_FIELD: "Reported",
                WINDOW_FIELD: 1,
                CONNECTIONS_FIELD: [
                    {
                        "destination_record_id": "aws-data",
                        "destination_address": DATA,
                        "destination_ports": "5432",
                        "observed_protocols": "TCP",
                        "observations": 1,
                    }
                ],
            },
        )
        self.assertEqual(fields["aws-data"], {STATUS_FIELD: "Reported", WINDOW_FIELD: 1})
        self.assertEqual(fields["aws-far"][STATUS_FIELD], "Not reported")

    def test_a_flow_that_does_not_say_who_called_is_no_connection_and_is_said(self) -> None:
        for name, flow in (
            ("a service above the ports callers use", called(port=50051)),
            ("a caller below them, from a reserved port", called(port=2049, by=873)),
            ("a caller below them", called(port=8443, by=2048)),
            ("two equal ports", called(port=40000, by=40000)),
            ("the first port of a caller", called(port=32768)),
            ("the last port of a service", called(by=32767)),
            ("a public address on a port a caller may use", called(target=PARTNER, port=1024)),
            ("the first port an old caller may use", called(port=512, by=1024)),
            ("the last port of an old caller", called(port=511, by=1023)),
        ):
            for told in ((flow,), (flow.reply,), (flow, flow.reply)):
                with self.subTest(name, told=told):
                    fields = self.seen(*told)
                    self.assert_state(fields["aws-web"], aws_connections.REASON_UNDECIDED)
                    self.assertNotIn(CONNECTIONS_FIELD, fields["aws-web"])
                    self.assertNotIn(PARTNER, said(self.logs.groups[GROUP]))

    def test_the_bounds_of_the_ports_belong_to_a_call(self) -> None:
        for flow in (
            called(by=32768),
            called(port=32767),
            called(target=PARTNER, port=1023),
            called(target=PARTNER, port=511, by=1024),
        ):
            with self.subTest(flow=flow):
                fields = self.seen(flow, flow.reply)
                self.assert_state(fields["aws-web"])
                self.assertEqual(len(fields["aws-web"][CONNECTIONS_FIELD]), 1)

    def test_a_person_s_address_reaches_no_total(self) -> None:
        # The server sees its caller on a low port, and answers it there.
        inbound = Flow("eni-data", PERSON, DATA, 2048, 8443)
        # A service above the ports callers use answers one the same way.
        high = Flow("eni-data", PERSON, DATA, 2048, 50051)
        plain = Flow("eni-data", PERSON, DATA, 50000, 443)
        told = totals(inbound, inbound.reply, high, high.reply, plain, plain.reply)
        self.assertNotIn(PERSON, said(told))
        fields = self.read({GROUP: told})
        self.assert_state(fields["aws-data"], aws_connections.REASON_UNDECIDED)
        self.assertNotIn(CONNECTIONS_FIELD, fields["aws-data"])

    def test_the_answers_of_a_service_above_the_callers_ports_are_no_calls(self) -> None:
        # A load balancer checks a task on port 49153 from many low ports.
        checks = [called("eni-data", BALANCER, DATA, 49153, by) for by in (2001, 20345)]
        fields = self.seen(
            *checks, *(check.reply for check in checks), called("eni-data", DATA, WEB, 443)
        )
        self.assert_state(fields["aws-data"], aws_connections.REASON_UNDECIDED)
        (connection,) = fields["aws-data"][CONNECTIONS_FIELD]
        self.assertEqual(connection["destination_address"], WEB)

    def test_a_service_s_answers_are_undecided_without_what_they_answer(self) -> None:
        answers = [called("eni-data", DATA, BALANCER, port, 49153) for port in (2001, 20345)]
        fields = self.seen(*answers)
        self.assert_state(fields["aws-data"], aws_connections.REASON_UNDECIDED)
        self.assertNotIn(CONNECTIONS_FIELD, fields["aws-data"])

    def test_a_port_among_many_towards_two_services_is_no_service_s(self) -> None:
        ranging = [called(port=port, by=by) for port in (443, 5432) for by in (33000, 60000)]
        alone = [called(port=22, by=33000), called(port=23, by=60000)]
        fields = self.seen(*ranging, *alone)
        self.assert_state(fields["aws-web"])
        (connection,) = fields["aws-web"][CONNECTIONS_FIELD]
        self.assertEqual(connection["destination_ports"], "22, 23, 443, 5432")

    def test_a_port_is_a_service_s_where_both_ends_of_the_range_are(self) -> None:
        fixed = [called(port=port, by=33000) for port in (22, 23)]
        both = [called(port=443, by=33000), called(port=443, by=60000)]
        web = self.seen(*fixed, *both)["aws-web"]
        self.assert_state(web, aws_connections.REASON_UNDECIDED)
        (connection,) = web[CONNECTIONS_FIELD]
        self.assertEqual(connection["destination_ports"], "443")

    def test_two_services_behind_one_balancer_called_none_of_its_ports(self) -> None:
        def answers(ports: int) -> List[Flow]:
            return [
                called("eni-data", DATA, BALANCER, 1024 + 4 * at, by)
                for at in range(ports)
                for by in (49153, 49154)
            ]

        most = 20
        self.assertEqual(aws_connections.MAX_PORTS_OF_A_PAIR, most)
        own = called("eni-data", DATA, WEB, 443)
        data = self.seen(own, *answers(most + 1))["aws-data"]
        self.assert_state(data, aws_connections.REASON_UNDECIDED)
        self.assertEqual([c["destination_address"] for c in data[CONNECTIONS_FIELD]], [WEB])
        # An application may call as many services of one address as the bound.
        few = self.seen(*answers(most))["aws-data"]
        self.assert_state(few)
        self.assertEqual(len(few[CONNECTIONS_FIELD]), 1)
        # The ports are of the pair: many addresses, one port each, are no answer.
        wide = [called(target=f"10.0.7.{at}", port=2000 + at) for at in range(1, most + 2)]
        wide += [called(target=DATA, port=443, by=41001)]
        ranging = [replace(flow, source_port=50000 + at) for at, flow in enumerate(wide)]
        self.assert_state(self.seen(*ranging)["aws-web"])

    def test_many_callers_from_outside_are_no_pair(self) -> None:
        many = [called("eni-data", PERSON, DATA, port, 50000 + port) for port in range(8000, 8030)]
        self.assert_state(self.seen(*many)["aws-data"])

    def test_the_state_each_usual_mix_of_traffic_gives(self) -> None:
        """The table of ADR 0080, for the instance that is called."""

        def served(port: int, *callers: Tuple[str, int]) -> List[Flow]:
            calls = [called("eni-data", source, DATA, port, by) for source, by in callers]
            return [*calls, *(call.reply for call in calls)]

        low, high = (BALANCER, 2001), (BALANCER, 40001)
        database = called("eni-data", DATA, WEB, 5432)
        own = [database, database.reply]
        time = Flow("eni-data", DATA, WEB, 123, 123, protocol=17)
        undecided = (aws_connections.REASON_UNDECIDED,)
        for name, flows, reasons, connections in (
            ("a balancer in front of 443", [*served(443, low, high), *own], (), 1),
            ("a balancer in front of 8080", [*served(8080, low, high), *own], undecided, 1),
            ("SSH from the internet", served(22, (PERSON, 1024), (PERSON, 50000)), (), 0),
            ("a database a function calls", served(5432, low, high), undecided, 0),
            ("a public service on 27017", served(27017, (PERSON, 2048)), undecided, 0),
            ("a time service of both ends", [time, time.reply], undecided, 0),
            ("a database Linux instances call", served(5432, (WEB, 41000), (WEB, 60999)), (), 0),
        ):
            with self.subTest(name):
                data = self.seen(*flows)["aws-data"]
                self.assert_state(data, *reasons)
                self.assertEqual(len(data.get(CONNECTIONS_FIELD, [])), connections)
                self.assertNotIn(PERSON, said(data))

    def test_a_trap_sent_from_a_polled_port_is_left_out(self) -> None:
        poll = Flow("eni-web", WEB, DATA, 40000, 161, protocol=17)
        trap = Flow("eni-data", DATA, WEB, 161, 10162, protocol=17)
        for polls, reasons, connections in (
            ((), (aws_connections.REASON_UNDECIDED,), 0),
            ((poll, poll.reply), (), 1),
        ):
            with self.subTest(polled=bool(polls)):
                flows = (trap, *polls)
                both = [
                    replace(flow, interface=end)
                    for flow in flows
                    for end in ("eni-web", "eni-data")
                ]
                fields = self.seen(*both)
                for record, held in (("aws-web", connections), ("aws-data", 0)):
                    self.assert_state(fields[record], *reasons)
                    self.assertEqual(len(fields[record].get(CONNECTIONS_FIELD, [])), held)

    def test_a_caller_s_port_used_again_is_no_service(self) -> None:
        # Many calls: the ports range, whatever two services have in common.
        ranging = [called(port=port, by=by) for port in (443, 5432) for by in (33000, 60000)]
        # One port towards one service, at two addresses.
        same = [called(target=target, port=80, by=45000) for target in (DATA, BALANCER)]
        fields = self.seen(*ranging, *same)
        self.assert_state(fields["aws-web"])
        self.assertEqual(len(fields["aws-web"][CONNECTIONS_FIELD]), 2)
        # The two transports have ports of their own.
        other = Flow("eni-web", WEB, DATA, 45000, 53, protocol=17)
        self.assert_state(self.seen(*same, other)["aws-web"])

    def test_the_callers_from_outside_are_many_and_no_service(self) -> None:
        # One port, by who knows how many people, towards two services.
        both = [called("eni-data", PERSON, DATA, port, 50000) for port in (80, 443)]
        self.assert_state(self.seen(*both)["aws-data"])

    def test_a_reply_is_explained_by_a_call_to_its_port_alone(self) -> None:
        call = called(port=443)
        for stray in (
            called(port=5432).reply,
            Flow("eni-web", DATA, WEB, 443, 41000, protocol=17),
        ):
            with self.subTest(stray=stray):
                fields = self.seen(call, call.reply, stray)
                self.assert_state(fields["aws-web"], aws_connections.REASON_UNDECIDED)

    def test_a_number_is_read_however_the_service_writes_it(self) -> None:
        call = called(port=443)
        (row, answer) = totals(call, call.reply)
        self.assertEqual((row["servicePort"], answer["servicePort"]), ("443.0", "443.0"))
        answer["servicePort"] = "4.43E2"
        fields = self.read({GROUP: [{**row, "observations": "1.2E4"}, answer]})
        self.assert_state(fields["aws-web"])
        (connection,) = fields["aws-web"][CONNECTIONS_FIELD]
        self.assertEqual(connection["destination_ports"], "443")
        self.assertEqual(connection["observations"], 12000)
        odd = self.read({GROUP: [{**row, "servicePort": "443.5"}]})["aws-web"]
        self.assertNotIn("destination_ports", odd[CONNECTIONS_FIELD][0])

    def test_a_total_of_no_shape_the_service_gives_is_no_connection(self) -> None:
        (row,) = totals(called(port=443))
        for wrong in ({"called": "x"}, {"called": ""}, {"interfaceId": ""}, {"kind": "?"}):
            with self.subTest(wrong=wrong):
                fields = self.read({GROUP: [{**row, **wrong}]})
                self.assertNotIn(CONNECTIONS_FIELD, fields["aws-web"])
        fields = self.read({GROUP: [{**row, "observations": "x", "servicePort": "x"}]})
        (connection,) = fields["aws-web"][CONNECTIONS_FIELD]
        self.assertEqual(connection["observations"], 1)
        self.assertNotIn("destination_ports", connection)
        # Parts of an answer that are none are left out, and the rest is read.
        held = [None, [None, {"field": "kind"}, {"value": "call"}, {"field": 1, "value": "1"}]]
        self.assertEqual(aws_connections._rows(held), [{}, {}])
        self.assertEqual(aws_connections._rows(None), [])

    def test_an_answer_that_is_none_is_a_query_that_did_not_finish(self) -> None:
        for call, reason in (
            ("start_query", aws_connections.REASON_NO_ANSWER),
            ("get_query_results", aws_connections.REASON_FAILED),
        ):
            logs = Insights({GROUP: totals(called())})
            clock = Clock()
            reader = FlowLogReader(
                logs, Ec2(INTERFACES), [GROUP], 24, clock=clock, sleep=clock.sleep
            )
            with self.subTest(call), patch.object(logs, call, return_value=None):
                state = reader.fields(INSTANCES)["aws-web"][STATUS_FIELD]
                self.assertEqual(state, f"Not read: {reason}")

    def test_a_page_of_interfaces_that_is_none_is_left_out(self) -> None:
        logs, ec2 = Insights({GROUP: totals(called())}), Ec2()
        pages = [None, {}, {"NetworkInterfaces": [None, *INTERFACES]}]
        with patch.object(ec2, "paginate", return_value=pages):
            fields = FlowLogReader(logs, ec2, [GROUP], 24, sleep=lambda _: None).fields(INSTANCES)
        self.assert_state(fields["aws-web"])


class TestWhoseTrafficIsLogged(ReaderCase):
    def test_being_called_shows_nothing_of_what_a_workload_calls(self) -> None:
        fields = self.seen(called())
        self.assert_state(fields["aws-web"])
        self.assert_state(fields["aws-data"], observed.REASON_OTHER_SIDE)

    def test_a_caller_seen_at_the_other_end_alone_is_not_shown(self) -> None:
        fields = self.seen(called("eni-data", WEB, DATA))
        self.assert_state(fields["aws-data"])
        self.assert_state(fields["aws-web"], observed.REASON_OTHER_SIDE)
        self.assertNotIn(CONNECTIONS_FIELD, fields["aws-web"])

    def test_a_call_through_a_gateway_is_one_and_ends_where_it_was_made_to(self) -> None:
        # Both interfaces log the call: the gateway's as one to the gateway.
        fields = self.seen(
            called(target=PARTNER, port=443),
            called("eni-nat", WEB, GATEWAY, 443),
            called("eni-nat", GATEWAY, PARTNER, 443),
        )
        self.assert_state(fields["aws-web"])
        (connection,) = fields["aws-web"][CONNECTIONS_FIELD]
        self.assertEqual(connection["destination_address"], PARTNER)

    def test_a_log_without_accepted_traffic_shows_nothing_of_an_instance(self) -> None:
        # A flow log may record refused traffic and nothing else.
        for quiet in (
            Flow("eni-web", status="NODATA"),
            Flow("eni-web", PERSON, WEB, 41000, 22, action="REJECT"),
            Flow("eni-web", WEB, DATA, protocol=1),
        ):
            with self.subTest(quiet=quiet):
                fields = self.read({GROUP: totals(quiet)}, hours=240)
                self.assert_state(fields["aws-web"], aws_connections.REASON_NO_ACCEPTED)
                self.assertEqual(fields["aws-web"][WINDOW_FIELD], 1)
                self.assertEqual(fields["aws-data"][STATUS_FIELD], "Not reported")
        self.assert_state(
            self.seen(quiet, Flow("eni-web", status="SKIPDATA"))["aws-web"],
            aws_connections.REASON_NO_ACCEPTED,
            aws_connections.REASON_SKIPPED,
        )

    def test_any_accepted_traffic_shows_an_instance(self) -> None:
        inbound = called(source=DATA, target=WEB, port=80)
        for flow, reasons in (
            (inbound, ()),
            (inbound.reply, (aws_connections.REASON_UNDECIDED,)),
            (called(port=50051), (aws_connections.REASON_UNDECIDED,)),
        ):
            with self.subTest(flow=flow):
                self.assert_state(self.seen(flow)["aws-web"], *reasons)

    def test_a_group_of_refused_traffic_beside_one_of_accepted_hides_nothing(self) -> None:
        refused = Flow("eni-web", PERSON, WEB, 41000, 22, action="REJECT")
        for groups in (
            {"refused": totals(refused), GROUP: totals(called(), called().reply)},
            {"replies": totals(called().reply), GROUP: totals(called())},
        ):
            fields = self.read(groups)
            self.assert_state(fields["aws-web"])
            self.assertEqual(len(fields["aws-web"][CONNECTIONS_FIELD]), 1)

    def test_records_the_flow_log_skipped_are_said(self) -> None:
        fields = self.seen(called(), Flow("eni-web", status="SKIPDATA"))
        self.assert_state(fields["aws-web"], aws_connections.REASON_SKIPPED)
        self.assertEqual(len(fields["aws-web"][CONNECTIONS_FIELD]), 1)

    def test_an_instance_with_an_interface_that_is_not_logged_is_shown_in_part(self) -> None:
        second = interface("eni-web-2", "vpc-1", ["10.0.0.7"], "i-web", device=1)
        fields = self.seen(called(), more=[second])
        self.assert_state(fields["aws-web"], aws_connections.REASON_NOT_LOGGED)
        both = self.seen(called(), called("eni-web-2", "10.0.0.7"), more=[second])
        self.assert_state(both["aws-web"])
        idle = self.seen(called(), Flow("eni-web-2", status="NODATA"), more=[second])
        self.assert_state(idle["aws-web"], aws_connections.REASON_NO_ACCEPTED)
        self.assertEqual(len(idle["aws-web"][CONNECTIONS_FIELD]), 1)
        # A log that was not read may hold it: only that is known.
        unread = self.read(
            {GROUP: totals(called()), "gone": SdkError("ResourceNotFoundException")},
            ([*INTERFACES, second],),
        )
        self.assert_state(unread["aws-web"], "a log group was not found")
        # One no interface of which is logged is not shown at all.
        other = self.seen(called("eni-far", FAR, WEB), more=[second])
        self.assertEqual(other["aws-web"][STATUS_FIELD], "Not reported")

    def test_a_call_from_an_address_the_totals_do_not_give_is_said(self) -> None:
        for source, target, reason in (
            (WEB_V6, FAR_V6, aws_connections.REASON_IPV6),
            ("198.18.0.4", DATA, aws_connections.REASON_PUBLIC_RANGE),
            ("10.9.9.9", DATA, aws_connections.REASON_OTHER_ADDRESS),
            ("10.9.9.9", "10.9.9.8", aws_connections.REASON_OTHER_ADDRESS),
        ):
            with self.subTest(source=source):
                fields = self.seen(called(source=source, target=target, port=443))
                self.assert_state(fields["aws-web"], reason)
                self.assertNotIn(CONNECTIONS_FIELD, fields["aws-web"])

    def test_a_call_from_outside_to_an_instance_hides_nothing(self) -> None:
        for source, target in ((PERSON, WEB), (FAR_V6, WEB_V6), ("10.9.9.9", SPARE)):
            with self.subTest(source=source):
                fields = self.seen(called(source=source, target=target, port=443))
                self.assertEqual(fields["aws-web"], {STATUS_FIELD: "Reported", WINDOW_FIELD: 1})

    def test_the_window_is_what_the_log_holds_of_the_instance(self) -> None:
        def held(*ages: float) -> Dict[str, Any]:
            seen = [replace(called(by=41000 + at), age=age) for at, age in enumerate(ages)]
            # What else the log holds does not say since when it holds this.
            older = Flow("eni-web", WEB, DATA, action="REJECT", age=239.5)
            quiet = Flow("eni-web", status="NODATA", age=239.5)
            return self.read({GROUP: totals(older, quiet, *seen)}, hours=240)["aws-web"]

        self.assertEqual(held(0.1, 239.2)[WINDOW_FIELD], 10)
        self.assertEqual(held(0.1, 100.0)[WINDOW_FIELD], 4)
        self.assertEqual(held(22.0)[STATUS_FIELD], "Reported")
        self.assert_state(held(0.1, 21.9), observed.REASON_SHORT)
        self.assertEqual(held(3.0)[WINDOW_FIELD], 1)

    def test_the_oldest_of_several_totals_says_since_when_the_log_holds_it(self) -> None:
        old = totals(replace(called(), age=239.2))
        new = totals(replace(called(port=443), age=0.1))
        for groups in ({GROUP: [*old, *new]}, {GROUP: new, "older": old}):
            fields = self.read(groups, hours=240)["aws-web"]
            self.assertEqual(fields[WINDOW_FIELD], 10)

    def test_a_call_of_the_longer_logged_interface_says_how_far_back_it_was(self) -> None:
        second = interface("eni-web-2", "vpc-1", ["10.0.0.7"], "i-web", device=1)
        old = replace(called(), age=100.0)
        new = replace(called("eni-web-2", "10.0.0.7", port=443), age=23.0)
        fields = self.read({GROUP: totals(old, new)}, ([*INTERFACES, second],), hours=240)
        web = fields["aws-web"]
        self.assertEqual((web[STATUS_FIELD], web[WINDOW_FIELD]), ("Reported", 1))
        (connection,) = web[CONNECTIONS_FIELD]
        self.assertEqual(connection["window_days"], 5)

    def test_a_group_that_failed_does_not_hide_that_no_traffic_was_accepted(self) -> None:
        refused = totals(Flow("eni-web", PERSON, WEB, 41000, 22, action="REJECT"))
        fields = self.read({"closed": SdkError("AccessDeniedException"), GROUP: refused})
        self.assert_state(
            fields["aws-web"],
            aws_connections.REASON_NO_ACCEPTED,
            "permission to query a log group is refused",
        )


class TestTheTie(ReaderCase):
    def connection(self, *flows: Flow, more: Sequence[Dict[str, Any]] = ()) -> Dict[str, Any]:
        (connection,) = self.seen(*flows, more=more)["aws-web"][CONNECTIONS_FIELD]
        return dict(connection)

    def test_a_connection_two_groups_hold_is_one(self) -> None:
        rows = totals(called(), called(by=41001))
        (connection,) = self.read({GROUP: rows, "copy": rows})["aws-web"][CONNECTIONS_FIELD]
        self.assertEqual(connection["observations"], 2)

    def test_an_address_the_region_holds_and_cannot_tie_is_marked(self) -> None:
        moved = interface("eni-new", "vpc-1", ["10.0.0.30"], "i-far", since=DURING)
        second = interface("eni-two", "vpc-1", ["10.0.0.32", "10.0.0.31"], "i-far")
        for name, target, more in (
            ("another network's instance", FAR, []),
            ("a load balancer", BALANCER, []),
            ("attached within the window", "10.0.0.30", [moved]),
            ("a secondary address", "10.0.0.31", [second]),
        ):
            with self.subTest(name):
                connection = self.connection(called(target=target), more=more)
                self.assertEqual(connection["destination_address_unsettled"], "true")
                self.assertNotIn("destination_record_id", connection)

    def test_an_address_of_nothing_in_the_region_is_left_to_be_looked_up(self) -> None:
        connection = self.connection(called(target="10.200.0.1"))
        self.assertEqual(connection["destination_address"], "10.200.0.1")
        self.assertNotIn("destination_address_unsettled", connection)
        self.assertNotIn("destination_address_unsettled", self.connection(called()))

    def test_an_interface_attached_before_the_window_ties_and_one_after_does_not(self) -> None:
        start = datetime.fromtimestamp(NOW, timezone.utc) - timedelta(hours=24)
        for since, tied in ((start, True), (start + timedelta(seconds=1), False)):
            with self.subTest(tied=tied):
                late = interface("eni-late", "vpc-1", ["10.0.0.30"], "i-far", since=since)
                connection = self.connection(called(target="10.0.0.30"), more=[late])
                self.assertEqual("destination_record_id" in connection, tied)

    def test_what_a_moved_interface_logged_is_not_its_new_instance_s(self) -> None:
        call = called("eni-moved", "10.0.0.30", DATA)
        for device, own in ((1, False), (0, True)):
            # The first interface of an instance started within the window is its own.
            moved = interface("eni-moved", "vpc-1", ["10.0.0.30"], "i-far", DURING, device)
            with self.subTest(device=device):
                far = self.read({GROUP: totals(call)}, ([*INTERFACES[:4], moved],))["aws-far"]
                self.assertEqual(CONNECTIONS_FIELD in far, own)
                self.assert_state(far, *([] if own else [aws_connections.REASON_ATTACHED]))

    def test_an_instance_that_calls_itself_called_nothing(self) -> None:
        for target in (WEB, SPARE):
            fields = self.seen(called(target=target))
            self.assertEqual(fields["aws-web"], {STATUS_FIELD: "Reported", WINDOW_FIELD: 1})

    def test_an_interface_the_region_does_not_list_says_nothing(self) -> None:
        fields = self.seen(called("eni-gone"), called("-"))
        self.assertEqual(fields["aws-web"][STATUS_FIELD], "Not reported")


class TestWhatWasNotRead(ReaderCase):
    def test_a_failure_is_not_read_with_its_reason_and_never_none_found(self) -> None:
        for failure, reason in (
            (SdkError("ResourceNotFoundException"), "a log group was not found"),
            (SdkError("AccessDeniedException"), "permission to query a log group is refused"),
            (SdkError("MalformedQueryException"), "a log group refused the query"),
            (SdkError("LimitExceededException"), "CloudWatch Logs allows no more queries now"),
            (SdkError("ThrottlingException"), "CloudWatch Logs allows no more queries now"),
            (SdkError("Unheard"), aws_connections.REASON_NO_ANSWER),
            (OSError("SECRET"), aws_connections.REASON_NO_ANSWER),
            (SdkError(""), aws_connections.REASON_NO_ANSWER),
            ("Failed", aws_connections.REASON_FAILED),
            ("Cancelled", aws_connections.REASON_FAILED),
            ("Timeout", aws_connections.REASON_FAILED),
            ("Unknown", aws_connections.REASON_FAILED),
            ((), aws_connections.REASON_NOTHING),
        ):
            with self.subTest(failure=failure):
                fields = self.read({GROUP: failure})
                self.assertEqual(
                    fields["aws-web"], {STATUS_FIELD: f"Not read: {reason}", WINDOW_FIELD: 1}
                )

    def test_a_refusal_s_text_is_in_no_field_and_no_log(self) -> None:
        with self.assertLogs(aws_connections.__name__, "INFO") as logs:
            fields = self.read({GROUP: SdkError("AccessDeniedException")})
        self.assertNotIn("SECRET", said(fields) + "".join(logs.output))
        self.assertIn("AccessDeniedException", "".join(logs.output))

    def test_without_the_interfaces_nothing_is_tied_or_asked(self) -> None:
        for pages in ((SdkError("UnauthorizedOperation"),), (INTERFACES, SdkError("Throttling"))):
            fields = self.read({GROUP: totals(called())}, pages)
            self.assertEqual(
                fields["aws-web"][STATUS_FIELD], f"Not read: {aws_connections.REASON_INTERFACES}"
            )
            self.assertEqual(self.logs.started, [])

    def test_more_interfaces_than_are_read_tie_nothing(self) -> None:
        pages: List[List[Dict[str, Any]]] = [INTERFACES]
        pages.extend([] for _ in range(aws_connections.MAX_INTERFACE_PAGES - 1))
        rows = totals(called())
        self.assertEqual(self.read({GROUP: rows}, pages)["aws-web"][STATUS_FIELD], "Reported")
        self.assertEqual(
            self.read({GROUP: rows}, [*pages, []])["aws-web"][STATUS_FIELD],
            f"Not read: {aws_connections.REASON_INTERFACES_CUT}",
        )

    def test_one_group_that_fails_does_not_lose_the_other(self) -> None:
        fields = self.read({"gone": SdkError("ResourceNotFoundException"), GROUP: totals(called())})
        self.assert_state(fields["aws-web"], "a log group was not found")
        self.assertEqual(fields["aws-far"][STATUS_FIELD], "Not read: a log group was not found")
        self.assertEqual(len(fields["aws-web"][CONNECTIONS_FIELD]), 1)

    def test_more_pairs_than_the_bound_are_cut_and_said(self) -> None:
        (row,), last = totals(called()), totals(called(target=PARTNER, port=443, by=41001))
        whole = self.read({GROUP: [*[row] * (observed.MAX_PAIRS - 1), *last]})["aws-web"]
        self.assert_state(whole)
        self.assertIn(PARTNER, said(whole))
        cut = self.read({GROUP: [*[row] * observed.MAX_PAIRS, *last]})["aws-web"]
        self.assert_state(cut, observed.REASON_PAIRS_CUT)
        self.assertNotIn(PARTNER, said(cut))
        # What was cut may be the accepted traffic: that there is none is not said.
        (idle,) = totals(Flow("eni-web", status="NODATA"))
        for_others = self.read({GROUP: [idle, *[{**row, "interfaceId": "x"}] * observed.MAX_PAIRS]})
        self.assert_state(for_others["aws-web"], observed.REASON_SHORT, observed.REASON_PAIRS_CUT)

    def test_a_query_that_takes_too_long_is_ended_and_said(self) -> None:
        fields = self.read({GROUP: "Running"})
        self.assertEqual(
            fields["aws-web"][STATUS_FIELD], f"Not read: {aws_connections.REASON_TOO_LONG}"
        )
        self.assertEqual(self.logs.stopped, [GROUP])
        self.assertEqual(self.clock.now, 1000.0 + aws_connections.QUERY_SECONDS)

    def test_a_query_nobody_can_ask_for_is_ended(self) -> None:
        fields = self.read({GROUP: totals(called())}, poll=SdkError("ThrottlingException"))
        self.assertEqual(self.logs.stopped, [GROUP])
        self.assertEqual(
            fields["aws-web"][STATUS_FIELD], "Not read: CloudWatch Logs allows no more queries now"
        )

    def test_a_query_that_cannot_be_ended_costs_the_reading_nothing(self) -> None:
        logs = Insights({GROUP: "Scheduled"})
        clock = Clock()
        reader = FlowLogReader(logs, Ec2(INTERFACES), [GROUP], 24, clock=clock, sleep=clock.sleep)
        with (
            patch.object(logs, "stop_query", side_effect=SdkError("AccessDeniedException")),
            self.assertLogs(aws_connections.__name__, "WARNING") as said_so,
        ):
            fields = reader.fields(INSTANCES)
        self.assertIn("could not be stopped", "".join(said_so.output))
        self.assertEqual(
            fields["aws-web"][STATUS_FIELD], f"Not read: {aws_connections.REASON_TOO_LONG}"
        )

    def test_nothing_is_asked_for_no_instance(self) -> None:
        logs, ec2 = Insights({GROUP: ()}), Ec2(INTERFACES)
        self.assertEqual(FlowLogReader(logs, ec2, [GROUP], 24).fields({}), {})
        self.assertEqual((logs.started, ec2.asked), ([], []))


class TestTheTimeItMayTake(ReaderCase):
    def test_all_of_it_ends_inside_the_bound_with_the_slowest_calls(self) -> None:
        clock, logs = Clock(), Insights({f"group-{number}": "Running" for number in range(9)})
        ec2 = Ec2(INTERFACES)

        def slow(call: Any) -> Any:
            def answered(*asked: Any, **more: Any) -> Any:
                clock.sleep(aws_connections.CALL_SECONDS)
                return call(*asked, **more)

            return answered

        with (
            patch.object(logs, "start_query", slow(logs.start_query)),
            patch.object(logs, "get_query_results", slow(logs.get_query_results)),
            patch.object(logs, "stop_query", slow(logs.stop_query)),
            patch.object(ec2, "get_paginator", slow(ec2.get_paginator)),
        ):
            reader = FlowLogReader(logs, ec2, list(logs.groups), 24, clock=clock, sleep=clock.sleep)
            fields = reader.fields(INSTANCES)
        self.assertLessEqual(clock.now - 1000.0, observed.READING_SECONDS)
        self.assertGreater(len(logs.started), 1)
        self.assertEqual(len(logs.stopped), len(logs.started))
        self.assertIn(observed.REASON_NO_TIME, fields["aws-web"][STATUS_FIELD])

    def test_a_query_is_asked_for_as_soon_as_it_can_have_ended(self) -> None:
        self.read({GROUP: totals(called())})
        self.assertEqual(self.clock.now, 1000.0 + aws_connections.POLL_SECONDS)

    def test_a_query_starts_only_where_it_can_end_in_time(self) -> None:
        for left, asked in ((151.0, 1), (150.5, 0)):
            with (
                self.subTest(left=left),
                patch.object(observed.ReadingTime, "left", return_value=left),
            ):
                self.read({GROUP: ()})
                self.assertEqual(len(self.logs.started), asked)

    def test_the_interfaces_are_not_listed_past_the_bound(self) -> None:
        with patch.object(
            observed.ReadingTime, "left", return_value=aws_connections.CALL_SECONDS - 1.0
        ):
            fields = self.read({GROUP: totals(called())})
        self.assertEqual(fields["aws-web"][STATUS_FIELD], f"Not read: {observed.REASON_NO_TIME}")

    def test_a_region_of_many_interfaces_is_listed_until_the_bound_alone(self) -> None:
        clock, listed = Clock(), 0

        class Slow(Ec2):
            def paginate(self, **asked: Any) -> Iterator[Dict[str, Any]]:
                nonlocal listed
                for page in super().paginate(**asked):
                    clock.sleep(aws_connections.CALL_SECONDS)
                    listed += 1
                    yield page

        logs = Insights({GROUP: totals(called())})
        reader = FlowLogReader(
            logs, Slow(*[INTERFACES] * 60), [GROUP], 24, clock=clock, sleep=clock.sleep
        )
        state = reader.fields(INSTANCES)["aws-web"][STATUS_FIELD]
        self.assertEqual(state, f"Not read: {observed.REASON_NO_TIME}")
        self.assertLess(listed, 60)
        self.assertLessEqual(clock.now - 1000.0, observed.READING_SECONDS)

    def test_the_longest_call_is_what_the_client_s_settings_allow(self) -> None:
        settings = aws_connections.CLIENT_SETTINGS
        attempts = settings["retries"]["total_max_attempts"]
        waits = sum(2**number for number in range(attempts - 1))
        longest = attempts * (settings["connect_timeout"] + settings["read_timeout"]) + waits
        self.assertLessEqual(longest, aws_connections.CALL_SECONDS)


class TestTheRequests(ReaderCase):
    def test_a_group_and_a_window_are_parameters_and_the_query_is_fixed(self) -> None:
        self.read({GROUP: ()}, hours=48)
        self.assertEqual(
            self.logs.started,
            [
                {
                    "logGroupNames": [GROUP],
                    "startTime": NOW - 48 * 3600,
                    "endTime": NOW,
                    "queryString": QUERY,
                }
            ],
        )

    def test_the_query_is_the_one_whose_rule_the_tests_apply(self) -> None:
        self.assertEqual(FLOWS_QUERY, QUERY)

    def test_the_totals_the_tests_work_out_are_those_the_service_gave(self) -> None:
        """Twenty-two made-up records CloudWatch Logs Insights was asked for with
        this query on 2026-12-27, and the thirteen totals it answered."""

        def logged(name: str, *ends: Tuple[str, str, int, int]) -> List[Flow]:
            return [Flow(name, *end) for end in ends]

        web = logged(
            "eni-web",
            (BALANCER, WEB, 2001, 443),
            (WEB, BALANCER, 443, 2001),
            (BALANCER, WEB, 40001, 443),
            (WEB, DATA, 41000, 5432),
            (DATA, WEB, 5432, 41000),
            (PERSON, WEB, 1024, 22),
            (WEB, PERSON, 22, 1024),
            (PERSON, WEB, 1023, 22),
            (WEB, PARTNER, 1024, 511),
            (WEB, PARTNER, 1025, 512),
            (WEB, DATA, 873, 2049),
            (DATA, WEB, 2049, 873),
            (BALANCER, WEB, 2001, 8080),
            (BALANCER, WEB, 40002, 8080),
            (WEB, BALANCER, 8080, 40002),
        )
        web.append(Flow("eni-web", WEB, PARTNER, 123, 123, protocol=17))
        data = logged(
            "eni-data",
            (SPARE, DATA, 2002, 5432),
            (DATA, SPARE, 5432, 2002),
            (WEB, DATA, 41000, 5432),
            (PERSON, DATA, 2048, 27017),
            (DATA, PERSON, 27017, 2048),
        )
        refused = Flow("eni-far", PERSON, DATA, 41000, 22, action="REJECT")
        self.assertEqual(len([*web, *data, refused]), 22)
        columns = ("interfaceId", "kind", "caller", "called", "servicePort", "transport")
        counted = (*columns, "observations", "lowest", "highest")
        answered = {
            tuple(total[column] for column in counted) for total in totals(*web, *data, refused)
        }
        none = ("-", "-", "0", "0")
        self.assertEqual(
            answered,
            {
                ("eni-web", "undecided", *none, "6", "0", "0"),
                ("eni-web", "call", BALANCER, WEB, "443.0", "6", "2", "2001", "40001"),
                ("eni-web", "reply", "-", "-", "443.0", "6", "1", "0", "0"),
                ("eni-web", "call", WEB, DATA, "5432.0", "6", "1", "41000", "41000"),
                ("eni-web", "reply", "-", "-", "5432.0", "6", "1", "0", "0"),
                ("eni-web", "call", "outside", WEB, "22.0", "6", "1", "1024", "1024"),
                ("eni-web", "reply", "-", "-", "22.0", "6", "1", "0", "0"),
                ("eni-web", "call", WEB, PARTNER, "511.0", "6", "1", "1024", "1024"),
                ("eni-web", "call", BALANCER, WEB, "8080.0", "6", "1", "40002", "40002"),
                ("eni-web", "reply", "-", "-", "8080.0", "6", "1", "0", "0"),
                ("eni-data", "undecided", *none, "4", "0", "0"),
                ("eni-data", "call", WEB, DATA, "5432.0", "6", "1", "41000", "41000"),
                ("eni-far", "aside", *none, "1", "0", "0"),
            },
        )

    def test_the_actions_named_are_the_ones_called(self) -> None:
        self.read({GROUP: "Running"})
        self.assertEqual([name for name, _ in self.ec2.asked], ["describe_network_interfaces"])
        self.assertEqual(
            REQUIRED_ACTIONS,
            (
                "logs:StartQuery",
                "logs:GetQueryResults",
                "logs:StopQuery",
                "ec2:DescribeNetworkInterfaces",
            ),
        )

    def test_both_clients_are_closed(self) -> None:
        logs, ec2 = Insights({}), Ec2()
        FlowLogReader(logs, ec2, [], 24).close()
        self.assertEqual((logs.closed, ec2.closed), (1, 1))

    def test_an_entry_of_no_shape_ec2_gives_is_left_out(self) -> None:
        for raw in (None, {}, {"NetworkInterfaceId": "eni-1"}, {"VpcId": "vpc-1"}):
            self.assertIsNone(aws_connections.interface_of(raw, NOW))
        bare = aws_connections.interface_of({"NetworkInterfaceId": "eni-1", "VpcId": "vpc-1"}, NOW)
        nothing: FrozenSet[str] = frozenset()
        odd = {"PrivateIpAddresses": [None, {}, {"PrivateIpAddress": 1}], "Attachment": []}
        self.assertEqual(
            aws_connections.interface_of(
                {"NetworkInterfaceId": "eni-1", "VpcId": "vpc-1", **odd}, NOW
            ),
            bare,
        )
        self.assertEqual(
            bare, ("eni-1", aws_connections.Interface("vpc-1", nothing, nothing, "", False))
        )


if __name__ == "__main__":
    unittest.main()
