"""What VCN flow logs show of Oracle Cloud instances (ADR 0087).

How the interfaces and their addresses tie to the instances is one rule for the
clouds that log an interface, and is held in ``test_aws_connections.py``. This
module holds what is Oracle Cloud's own: the searches, the listings, and what a
failure of each is told as.
"""

import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union
from unittest.mock import patch

from _connection_logs import Clock, said
from _flow_log_clouds import (
    Listings,
    LogSearch,
    ServiceError,
    VcnFlow,
    asked_window,
    attachment,
    ipv6,
    private_ip,
    subnet,
    vcn_totals,
)

from ardoq_sync.connectors import oci_connections
from ardoq_sync.connectors.oci_connections import SEARCHES, OciFlowLogReader
from ardoq_sync.data_flows import interface_logs, observed
from ardoq_sync.data_flows.log_names import OciLog
from ardoq_sync.data_flows.observed import CONNECTIONS_FIELD, STATUS_FIELD, WINDOW_FIELD

NOW = 1_800_000_000.0
LOG = "ocid1.compartment.oc1..c/ocid1.loggroup.oc1.iad.g/ocid1.log.oc1.iad.a"
OTHER = "ocid1.compartment.oc1..c/ocid1.loggroup.oc1.iad.g/ocid1.log.oc1.iad.b"
INSTANCES = {"i-web": "oci-web", "i-data": "oci-data"}
PLACES = {"instance": ["machines", "machines"], "subnet": ["network"]}
WEB, DATA, BALANCER = "10.0.0.5", "10.0.0.9", "10.0.0.20"
PARTNER, PERSON = "203.0.113.7", "198.51.100.7"
Listed = Mapping[Tuple[str, str], Union[Sequence[Any], Exception]]
ESTATE: Listed = {
    ("attachments", "machines"): [
        attachment("vnic-web", "i-web"),
        attachment("vnic-data", "i-data"),
    ],
    ("subnets", "network"): [subnet("sub", "vcn")],
    ("addresses", "sub"): [
        private_ip(WEB, "vnic-web"),
        private_ip(DATA, "vnic-data"),
        private_ip(BALANCER, None),
    ],
}


def call(target: str = DATA, port: int = 5432, by: int = 41000) -> VcnFlow:
    return VcnFlow("vnic-web", WEB, target, by, port)


def _with_more(made: Any) -> Any:
    def init(search: LogSearch, *args: Any) -> None:
        made(search, *args)
        search.next_page = "more"

    return init


class ReaderCase(unittest.TestCase):
    def read(
        self,
        logs: Mapping[str, Union[Sequence[VcnFlow], Exception]],
        listed: Optional[Listed] = None,
        hours: int = 24,
        page: int = 500,
    ) -> Dict[str, Dict[str, Any]]:
        self.search = LogSearch(logs, NOW)
        self.api = Listings({**ESTATE, **(listed or {})}, page)
        self.clock = Clock()
        reader = OciFlowLogReader(
            self.search,
            self.api,
            self.api,
            [OciLog(*name.split("/")) for name in logs],
            hours,
            SimpleNamespace,
            now=lambda: NOW,
            clock=self.clock,
        )
        return reader.fields(INSTANCES, PLACES)

    def seen(self, *flows: VcnFlow, listed: Optional[Listed] = None) -> Dict[str, Dict[str, Any]]:
        return self.read({LOG: flows}, listed)

    def assert_state(self, fields: Mapping[str, Any], *reasons: str) -> None:
        wanted = f"Partly read: {'; '.join(reasons)}" if reasons else "Reported"
        self.assertEqual(fields[STATUS_FIELD], wanted)


class TestWhatIsShown(ReaderCase):
    def test_a_call_logged_at_both_ends_is_one_connection_of_the_caller(self) -> None:
        here, there = call(), VcnFlow("vnic-data", WEB, DATA, 41000, 5432)
        fields = self.seen(here, here.reply, there, there.reply)
        self.assertEqual(
            fields["oci-web"],
            {
                STATUS_FIELD: "Reported",
                WINDOW_FIELD: 1,
                CONNECTIONS_FIELD: [
                    {
                        "destination_record_id": "oci-data",
                        "destination_address": DATA,
                        "destination_ports": "5432",
                        "observed_protocols": "TCP",
                        "observations": 1,
                    }
                ],
            },
        )
        self.assertEqual(fields["oci-data"], {STATUS_FIELD: "Reported", WINDOW_FIELD: 1})

    def test_an_address_of_a_service_is_marked_and_one_of_nothing_is_looked_up(self) -> None:
        for target, marked in ((BALANCER, True), ("10.200.0.1", False), (PARTNER, False)):
            with self.subTest(target=target):
                web = self.seen(call(target, 443))["oci-web"]
                (connection,) = web[CONNECTIONS_FIELD]
                self.assertEqual(connection["destination_address"], target)
                self.assertEqual("destination_address_unsettled" in connection, marked)

    def test_a_caller_from_outside_is_counted_without_its_address(self) -> None:
        inbound = VcnFlow("vnic-data", PERSON, DATA, 50000, 443)
        fields = self.seen(inbound, inbound.reply)
        self.assertEqual(fields["oci-data"], {STATUS_FIELD: "Reported", WINDOW_FIELD: 1})
        for place in range(len(SEARCHES)):
            self.assertNotIn(PERSON, said(vcn_totals(place, [inbound, inbound.reply], NOW)))

    def test_what_does_not_say_who_called_is_said(self) -> None:
        for flow in (call(port=50051), call(PARTNER, 1024), call(port=8443, by=2048), call().reply):
            with self.subTest(flow=flow):
                web = self.seen(flow)["oci-web"]
                self.assert_state(web, interface_logs.REASON_UNDECIDED)
                self.assertNotIn(CONNECTIONS_FIELD, web)

    def test_refused_skipped_and_idle_records_are_told_apart(self) -> None:
        refused = VcnFlow("vnic-web", PERSON, WEB, 41000, 22, action="REJECT")
        skipped = VcnFlow("vnic-web", status="SKIPDATA")
        idle = VcnFlow("vnic-web", status="NODATA")
        for flow in (refused, idle):
            self.assert_state(self.seen(flow)["oci-web"], interface_logs.REASON_NO_ACCEPTED)
        self.assert_state(self.seen(call(), skipped)["oci-web"], interface_logs.REASON_SKIPPED)
        self.assert_state(self.seen(call(), refused, idle)["oci-web"])

    def test_calls_over_ipv6_are_said_and_not_shown(self) -> None:
        web = "2001:db8::5"
        listed: Listed = {
            ("subnets", "network"): [subnet("sub", "vcn", ipv6=True)],
            ("ipv6", "sub"): [ipv6(web, "vnic-web")],
        }
        over = VcnFlow("vnic-web", web, "2001:db8::9", 41000, 443)
        fields = self.seen(over, listed=listed)
        self.assert_state(fields["oci-web"], interface_logs.REASON_IPV6)
        self.assertIn(("ipv6", "sub"), self.api.asked)
        self.seen(call())
        self.assertNotIn(("ipv6", "sub"), self.api.asked)

    def test_the_window_is_what_the_log_holds(self) -> None:
        old = VcnFlow("vnic-web", WEB, DATA, 41000, 5432, age=47.5)
        web = self.read({LOG: [old]}, hours=48)["oci-web"]
        self.assertEqual((web[STATUS_FIELD], web[WINDOW_FIELD]), ("Reported", 2))
        young = VcnFlow("vnic-web", WEB, DATA, 41000, 5432, age=2.0)
        self.assert_state(self.seen(young)["oci-web"], observed.REASON_SHORT)

    def test_a_number_is_read_however_the_service_writes_it(self) -> None:
        for given, text in ((443, "443"), (443.0, "443"), ("443", "443")):
            self.assertEqual(oci_connections._text(given), text)
        for refused in (None, True, 443.5):
            self.assertEqual(oci_connections._text(refused), "")
        row = oci_connections._row("call", None, NOW)
        self.assertEqual((row["interfaceId"], row["hours"]), ("", "0"))


class TestTheTie(ReaderCase):
    DURING = datetime.fromtimestamp(NOW, timezone.utc) - timedelta(hours=2)
    FIRST: Listed = {
        ("addresses", "sub"): [
            private_ip(WEB, "vnic-web"),
            private_ip(DATA, "vnic-data"),
            private_ip("10.0.0.10", "vnic-first"),
        ]
    }

    def attached(self, *held: SimpleNamespace) -> Listed:
        return {("attachments", "machines"): list(held)}

    def test_an_interface_attached_within_the_window_ties_nothing(self) -> None:
        # The first interface of an instance is its own, however young it is.
        listed = {
            **self.attached(
                attachment("vnic-web", "i-web"),
                attachment("vnic-first", "i-data"),
                attachment("vnic-data", "i-data", self.DURING),
            ),
            **self.FIRST,
        }
        flows = (call(), VcnFlow("vnic-data", DATA, WEB, 41000, 443))
        fields = self.seen(*flows, listed=listed)
        (connection,) = fields["oci-web"][CONNECTIONS_FIELD]
        self.assertEqual(connection["destination_address_unsettled"], "true")
        self.assertNotIn(CONNECTIONS_FIELD, fields["oci-data"])
        self.assertIn(interface_logs.REASON_ATTACHED, fields["oci-data"][STATUS_FIELD])
        young = self.attached(
            attachment("vnic-web", "i-web"), attachment("vnic-data", "i-data", self.DURING)
        )
        self.assertIn(CONNECTIONS_FIELD, self.seen(*flows, listed=young)["oci-data"])

    def test_an_interface_attached_as_the_window_began_is_the_instance_s(self) -> None:
        began = datetime.fromtimestamp(NOW, timezone.utc) - timedelta(hours=24)
        listed = {
            **self.attached(
                attachment("vnic-web", "i-web"),
                attachment("vnic-first", "i-data"),
                attachment("vnic-data", "i-data", began),
            ),
            **self.FIRST,
        }
        flows = (call(), VcnFlow("vnic-data", DATA, WEB, 41000, 443))
        self.assertIn(CONNECTIONS_FIELD, self.seen(*flows, listed=listed)["oci-data"])

    def test_an_interface_that_is_detached_is_no_instance_s(self) -> None:
        listed = self.attached(
            attachment("vnic-web", "i-web"), attachment("vnic-data", "i-data", state="DETACHED")
        )
        (connection,) = self.seen(call(), listed=listed)["oci-web"][CONNECTIONS_FIELD]
        self.assertEqual(connection["destination_address_unsettled"], "true")

    def test_a_secondary_address_is_marked_and_not_tied(self) -> None:
        listed: Listed = {
            ("addresses", "sub"): [
                private_ip(WEB, "vnic-web"),
                private_ip(DATA, "vnic-data", primary=False),
            ]
        }
        (connection,) = self.seen(call(), listed=listed)["oci-web"][CONNECTIONS_FIELD]
        self.assertEqual(connection["destination_address_unsettled"], "true")

    def test_every_page_of_each_listing_is_read_and_each_place_once(self) -> None:
        fields = self.read({LOG: [call()]}, page=1)
        self.assert_state(fields["oci-web"])
        self.assertEqual(self.api.asked.count(("attachments", "machines")), 2)
        self.assertEqual(self.api.asked.count(("addresses", "sub")), 3)
        self.assertEqual(self.api.asked.count(("subnets", "network")), 1)


class TestWhatWasNotRead(ReaderCase):
    def test_a_failure_is_not_read_with_its_reason_and_never_none_found(self) -> None:
        denied = "permission to search a log is refused"
        for failure, reason in (
            (ServiceError(400), "a log was not found or refused the search"),
            (ServiceError(401), denied),
            (ServiceError(403), denied),
            (ServiceError(404), "a log was not found or may not be read"),
            (ServiceError(429), "the Logging service allows no more searches now"),
            (ServiceError(500), oci_connections.REASON_NO_ANSWER),
            (OSError("SECRET"), oci_connections.REASON_NO_ANSWER),
            ((), oci_connections.REASON_NOTHING),
        ):
            with self.subTest(reason=reason):
                with self.assertLogs("ardoq_sync", "INFO") as logs:
                    fields = self.read({LOG: failure})
                self.assertEqual(
                    fields["oci-web"], {STATUS_FIELD: f"Not read: {reason}", WINDOW_FIELD: 1}
                )
                self.assertNotIn("SECRET", "".join(logs.output))

    def test_an_error_is_logged_by_its_status_and_code_or_else_its_class(self) -> None:
        whole = ServiceError(404, "NotAuthorizedOrNotFound")
        bare: Any = ServiceError(404)
        bare.code = None
        self.assertEqual(oci_connections._code(whole), "404 NotAuthorizedOrNotFound")
        self.assertEqual(oci_connections._code(bare), "ServiceError")

    def test_a_log_that_fails_is_not_searched_again_and_loses_no_other(self) -> None:
        fields = self.read({OTHER: ServiceError(404), LOG: [call()]})
        self.assert_state(fields["oci-web"], "a log was not found or may not be read")
        self.assertEqual(len(fields["oci-web"][CONNECTIONS_FIELD]), 1)
        self.assertEqual(len(self.search.asked), 1 + len(SEARCHES))

    def test_without_the_interfaces_nothing_is_tied_or_searched(self) -> None:
        for place in ESTATE:
            with self.subTest(place=place):
                fields = self.read({LOG: [call()]}, {place: ServiceError(404)})
                self.assertEqual(
                    fields["oci-web"][STATUS_FIELD],
                    f"Not read: {oci_connections.REASON_INTERFACES}",
                )
                self.assertEqual(self.search.asked, [])

    def test_an_interface_whose_subnet_the_reader_does_not_see_ties_nothing(self) -> None:
        # Its records would be dropped, and its address taken for no interface's.
        for unseen in (private_ip(DATA, "vnic-data"), private_ip(WEB, "vnic-web")):
            with self.subTest(seen=unseen.vnic_id):
                fields = self.read({LOG: [call()]}, {("addresses", "sub"): [unseen]})
                for record in INSTANCES.values():
                    self.assertEqual(
                        fields[record],
                        {
                            STATUS_FIELD: f"Not read: {oci_connections.REASON_SUBNET}",
                            WINDOW_FIELD: 1,
                        },
                    )
                self.assertEqual(self.search.asked, [])

    def test_an_answer_that_has_another_page_is_cut_and_said(self) -> None:
        with patch.object(LogSearch, "__init__", _with_more(LogSearch.__init__)):
            self.assert_state(self.seen(call())["oci-web"], observed.REASON_PAIRS_CUT)

    def test_more_interfaces_than_are_read_tie_nothing(self) -> None:
        for bound, state in ((3, "Reported"), (2, None)):
            with (
                self.subTest(bound=bound),
                patch.object(oci_connections, "MAX_LISTED_PAGES", bound),
            ):
                web = self.seen(call())["oci-web"]
                cut = f"Not read: {oci_connections.REASON_INTERFACES_CUT}"
                self.assertEqual(web[STATUS_FIELD], state or cut)

    def test_more_totals_than_the_bound_are_cut_and_said(self) -> None:
        # The service does not say that it left some out.
        flows = [call(f"10.0.7.{at}", 443) for at in range(1, 5)]
        for bound, reasons, shown in (
            (4, (), 4),
            (3, (observed.REASON_PAIRS_CUT,), 3),
        ):
            with self.subTest(bound=bound), patch.object(oci_connections, "MAX_PAIRS", bound):
                web = self.seen(*flows)["oci-web"]
                self.assert_state(web, *reasons)
                self.assertEqual(len(web[CONNECTIONS_FIELD]), shown)
                self.assertEqual(self.search.asked[0][1], bound + 1)

    def test_nothing_is_asked_for_no_instance(self) -> None:
        search, api = LogSearch({}, NOW), Listings({})
        reader = OciFlowLogReader(search, api, api, [], 24, SimpleNamespace)
        self.assertEqual(reader.fields({}, PLACES), {})
        self.assertEqual((search.asked, api.asked), ([], []))
        self.assertEqual(reader.clients, (search, api, api))


class TestTheTimeItMayTake(ReaderCase):
    def test_no_search_starts_that_could_end_past_the_bound(self) -> None:
        clock, search = Clock(), LogSearch({LOG: [call()], OTHER: [call()]}, NOW)
        api = Listings(ESTATE)
        answered = search.search_logs

        def slow(details: Any, limit: int) -> Any:
            clock.sleep(oci_connections.CALL_SECONDS)
            return answered(details, limit)

        logs = [OciLog(*name.split("/")) for name in (LOG, OTHER, LOG)]
        reader = OciFlowLogReader(
            search, api, api, logs, 24, SimpleNamespace, now=lambda: NOW, clock=clock
        )
        with patch.object(search, "search_logs", slow):
            web = reader.fields(INSTANCES, PLACES)["oci-web"]
        self.assertLessEqual(clock.now - 1000.0, observed.READING_SECONDS)
        self.assertGreater(len(search.asked), len(SEARCHES))
        self.assertIn(observed.REASON_NO_TIME, web[STATUS_FIELD])

    def test_the_interfaces_are_not_listed_past_the_bound(self) -> None:
        with patch.object(observed.ReadingTime, "left", return_value=69.0):
            fields = self.seen(call())
        self.assertEqual(fields["oci-web"][STATUS_FIELD], f"Not read: {observed.REASON_NO_TIME}")
        self.assertEqual(self.api.asked, [])
        # The least time there is enough of.
        least = float(oci_connections.CALL_SECONDS)
        with patch.object(observed.ReadingTime, "left", return_value=least):
            self.assert_state(self.seen(call())["oci-web"])


class TestTheRequests(ReaderCase):
    def test_a_log_is_searched_by_name_over_the_window(self) -> None:
        self.read({LOG: [call()]}, hours=48)
        searched: List[str] = [details.search_query for details, _ in self.search.asked]
        self.assertEqual(searched, [f'search "{LOG}" {text}' for _, text in SEARCHES])
        for details, limit in self.search.asked:
            self.assertEqual(asked_window(details), (NOW - 48 * 3600, NOW))
            self.assertEqual(limit, observed.MAX_PAIRS + 1)

    def test_a_window_longer_than_a_search_allows_is_the_longest_it_allows(self) -> None:
        web = self.read({LOG: [VcnFlow("vnic-web", WEB, DATA, 41000, 443, age=335.5)]}, hours=720)
        self.assertEqual(asked_window(self.search.asked[0][0])[0], NOW - 14 * 86400)
        self.assertEqual(web["oci-web"][WINDOW_FIELD], 14)

    def test_the_searches_state_the_rule_the_tests_apply(self) -> None:
        kinds = [kind for kind, _ in SEARCHES]
        self.assertEqual(kinds, ["call", "call", "reply", "undecided", "aside"])
        one, two, reply, undecided, aside = (text for _, text in SEARCHES)
        call_rule = (
            "((data.sourcePort >= 32768 and data.destinationPort < 32768) "
            "or (data.sourcePort >= 1024 and data.destinationPort < 512)) "
            "and (data.destinationPort < 1024 or data.destinationAddress = '10.*'"
        )
        for text in (one, two, undecided):
            self.assertIn(call_rule, text)
        self.assertIn(
            "(data.sourcePort < 32768 and data.destinationPort >= 32768) "
            "or (data.sourcePort < 512 and data.destinationPort >= 1024)",
            reply,
        )
        accepted = (
            "data.status = 'OK' and data.action = 'ACCEPT' "
            "and (data.protocol = 6 or data.protocol = 17)"
        )
        self.assertTrue(aside.startswith(f"| where not ({accepted}) |"))
        for text in (one, two, reply, undecided):
            self.assertTrue(text.startswith(f"| where {accepted} and "))
        # A caller of no private range is never grouped by its address.
        self.assertIn("by oracle.vnicocid, data.sourceAddress, ", one)
        self.assertNotIn("data.sourceAddress", two.split(" | summarize ")[1])
        for text in ("'172.16.*'", "'172.31.*'", "'192.168.*'", "'100.64.*'", "'100.127.*'"):
            self.assertIn(f"data.sourceAddress = {text}", one)
        for text in ("'172.15.*'", "'172.32.*'", "'100.63.*'", "'100.128.*'"):
            self.assertNotIn(text, one)


if __name__ == "__main__":
    unittest.main()
