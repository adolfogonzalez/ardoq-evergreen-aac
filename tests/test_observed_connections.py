"""The one shape the connections of every cloud's logs are kept in (ADR 0080):
what a record is said to have called, what its state says and where a cut is
stated."""

import unittest
from typing import Any, Dict

from ardoq_sync.data_flows import observed
from ardoq_sync.data_flows.observed import (
    CONNECTIONS_FIELD,
    STATUS_FIELD,
    WINDOW_FIELD,
    Destination,
    ObservedReading,
    ReadingTime,
)

WEB, DATA = "vm-web", "vm-data"
DATABASE = Destination(DATA, "10.0.0.9")


def only(fields: Dict[str, Any]) -> Dict[str, Any]:
    (connection,) = fields[CONNECTIONS_FIELD]
    return dict(connection)


class TestAReading(unittest.TestCase):
    def setUp(self) -> None:
        self.reading = ObservedReading(48)
        self.reading.shown(WEB, 47)

    def test_a_connection_is_a_total_of_what_was_seen(self) -> None:
        self.reading.called(WEB, DATABASE, 1433, "TCP", 4)
        self.reading.called(WEB, DATABASE, 80, "TCP", 1)
        self.assertEqual(
            self.reading.fields_of(WEB),
            {
                STATUS_FIELD: "Reported",
                WINDOW_FIELD: 2,
                CONNECTIONS_FIELD: [
                    {
                        "destination_record_id": DATA,
                        "destination_address": "10.0.0.9",
                        "destination_ports": "80, 1433",
                        "observed_protocols": "TCP",
                        "observations": 5,
                    }
                ],
            },
        )

    def test_two_logs_of_one_connection_do_not_make_it_two(self) -> None:
        self.reading.called(WEB, DATABASE, 1433, "TCP", 4)
        self.reading.called(WEB, DATABASE, 1433, "TCP", 3)
        self.assertEqual(only(self.reading.fields_of(WEB))["observations"], 4)

    def test_a_connection_shows_the_own_traffic_of_neither_end(self) -> None:
        reading = ObservedReading(48)
        reading.called(WEB, DATABASE, 1433)
        for record in (WEB, DATA):
            fields = reading.fields_of(record)
            self.assertEqual(fields[STATUS_FIELD], f"Partly read: {observed.REASON_OTHER_SIDE}")
            # Nobody knows how long a log it is not in would go back.
            self.assertEqual(fields[WINDOW_FIELD], 1)
        self.assertEqual(len(reading.fields_of(WEB)[CONNECTIONS_FIELD]), 1)
        self.assertEqual(reading.fields_of("vm-other")[WINDOW_FIELD], 2)
        reading.shown(DATA, 48)
        self.assertEqual(reading.fields_of(DATA), {STATUS_FIELD: "Reported", WINDOW_FIELD: 2})

    def test_the_window_is_the_shorter_of_what_was_asked_and_what_is_held(self) -> None:
        reading = ObservedReading(240)
        for held, days, state in (
            (240, 10, "Reported"),
            (238, 10, "Reported"),
            (237, 9, "Reported"),
            (22, 1, "Reported"),
            (21, 1, f"Partly read: {observed.REASON_SHORT}"),
            (0, 1, f"Partly read: {observed.REASON_SHORT}"),
        ):
            with self.subTest(held=held):
                reading = ObservedReading(240)
                reading.shown(WEB, held)
                # Of two logs the shorter bounds what is known.
                reading.shown(WEB, 240)
                self.assertEqual(reading.fields_of(WEB), {STATUS_FIELD: state, WINDOW_FIELD: days})

    def test_a_connection_known_for_longer_than_its_caller_s_log_says_so(self) -> None:
        for own, back, record, connection in (
            # Known from the other end alone: the caller's own window says a day.
            (None, 600, 1, 26),
            (23, 600, 1, 26),
            (23, 23, 1, None),
            (23, 24, 1, 2),
            (100, 47, 4, None),
            # No log was asked for more than the window.
            (23, 719, 1, 30),
            (23, 720, 1, 30),
            (23, 0, 1, None),
        ):
            with self.subTest(own=own, back=back):
                reading = ObservedReading(720)
                if own is not None:
                    reading.shown(WEB, own)
                reading.called(WEB, DATABASE, 443, "TCP", 1, back)
                reading.called(WEB, DATABASE, 443, "TCP", 1, 1)
                fields = reading.fields_of(WEB)
                self.assertEqual(fields[WINDOW_FIELD], record)
                self.assertEqual(only(fields).get("window_days"), connection)

    def test_a_part_that_could_not_be_used_is_said_of_its_record_first(self) -> None:
        self.reading.limited(WEB, "one reason")
        self.reading.limited(WEB, "one reason")
        self.reading.limited("", "nobody's")
        self.reading.missing("a log group was not found")
        self.assertEqual(
            self.reading.fields_of(WEB)[STATUS_FIELD],
            "Partly read: one reason; a log group was not found",
        )
        self.assertEqual(
            self.reading.fields_of(DATA)[STATUS_FIELD], "Not read: a log group was not found"
        )
        # A log holds something of a record it could not use at all.
        self.reading.limited(DATA, "one reason")
        self.assertTrue(self.reading.fields_of(DATA)[STATUS_FIELD].startswith("Partly read: "))

    def test_a_record_the_logs_do_not_show_is_not_one_that_calls_nothing(self) -> None:
        self.reading.called(WEB, DATABASE, 1433)
        self.assertEqual(self.reading.fields_of("vm-other")[STATUS_FIELD], "Not reported")

    def test_what_is_missing_is_said_of_every_record(self) -> None:
        self.reading.called(WEB, DATABASE, 1433)
        self.reading.missing("a log group was not found")
        self.reading.missing("a log group was not found")
        self.assertEqual(self.reading.gaps, ("a log group was not found",))
        self.assertEqual(
            self.reading.fields_of(WEB)[STATUS_FIELD], "Partly read: a log group was not found"
        )
        self.assertEqual(
            self.reading.fields_of("vm-other")[STATUS_FIELD], "Not read: a log group was not found"
        )

    def test_the_reasons_shown_are_few_and_the_rest_counted(self) -> None:
        for number in range(observed.MAX_REASONS):
            self.reading.missing(f"reason {number}")
        self.assertEqual(
            self.reading.fields_of(DATA)[STATUS_FIELD], "Not read: reason 0; reason 1; reason 2"
        )
        for number in range(observed.MAX_REASONS, observed.MAX_REASONS + 2):
            self.reading.missing(f"reason {number}")
        self.assertEqual(
            self.reading.fields_of(DATA)[STATUS_FIELD],
            "Not read: reason 0; reason 1; reason 2; and 2 more",
        )

    def test_a_call_to_itself_is_none_and_shows_the_record(self) -> None:
        self.reading.called(WEB, Destination(WEB, "10.0.0.4"), 80)
        self.reading.called(WEB, Destination(name="localhost"), 80)
        for address in ("127.0.0.1", "::1", "0.0.0.0", "169.254.169.254", "224.0.0.1"):  # noqa: S104
            self.reading.called(WEB, Destination(address=address), 80)
        fields = self.reading.fields_of(WEB)
        self.assertNotIn(CONNECTIONS_FIELD, fields)
        self.assertEqual(fields[STATUS_FIELD], "Reported")

    def test_a_caller_nobody_knows_gives_no_connection(self) -> None:
        self.reading.called("", DATABASE, 1433)
        self.reading.shown("", 48)
        self.assertEqual(
            self.reading.fields_of(DATA)[STATUS_FIELD], f"Partly read: {observed.REASON_OTHER_SIDE}"
        )
        self.assertEqual(self.reading.fields_of("")[STATUS_FIELD], "Not reported")

    def test_the_destinations_of_a_record_are_bounded_and_the_cut_is_stated(self) -> None:
        for number in range(observed.MAX_DESTINATIONS):
            self.reading.called(WEB, Destination(name=f"host-{number}"), 443, "HTTP", 2)
        self.assertEqual(self.reading.fields_of(WEB)[STATUS_FIELD], "Reported")
        self.reading.called(WEB, Destination(name="a-seldom"), 443, "HTTP", 1)
        fields = self.reading.fields_of(WEB)
        self.assertEqual(len(fields[CONNECTIONS_FIELD]), observed.MAX_DESTINATIONS)
        self.assertEqual(fields[STATUS_FIELD], f"Partly read: {observed.REASON_DESTINATIONS_CUT}")
        names = {connection["destination_name"] for connection in fields[CONNECTIONS_FIELD]}
        self.assertNotIn("a-seldom", names)

    def test_a_record_comes_before_a_name_only_where_no_count_is_stated(self) -> None:
        for count, first in ((0, DATABASE.record_id), (1, "")):
            with self.subTest(count=count):
                reading = observed.ObservedReading(24)
                reading.called(WEB, DATABASE, observations=count)
                reading.called(WEB, Destination(name="a-host"), observations=count)
                held = reading.fields_of(WEB)[CONNECTIONS_FIELD]
                self.assertEqual(held[0].get("destination_record_id", ""), first)

    def test_the_ports_shown_are_bounded(self) -> None:
        for port in range(1, observed.MAX_PORTS_SHOWN + 5):
            self.reading.called(WEB, DATABASE, port)
        ports = only(self.reading.fields_of(WEB))["destination_ports"].split(", ")
        self.assertEqual(ports, [str(port) for port in range(1, observed.MAX_PORTS_SHOWN + 1)])

    def test_an_address_its_reader_could_not_settle_says_so(self) -> None:
        self.reading.called(WEB, Destination(address="10.0.0.9", unsettled=True), 1433)
        self.assertEqual(only(self.reading.fields_of(WEB))["destination_address_unsettled"], "true")

    def test_a_record_no_log_is_named_for_says_why(self) -> None:
        self.assertEqual(
            observed.not_read(24, "no log is named"),
            {STATUS_FIELD: "Not read: no log is named", WINDOW_FIELD: 1},
        )


class TestWhatAnAnswerHolds(unittest.TestCase):
    def test_a_host_is_a_bare_name(self) -> None:
        self.assertEqual(observed.host_name(" DB.Example.com. "), "db.example.com")
        for text in ("a/b", "a?token=1", "user@host", "a b", "a;b", "", "-", "x" * 254, None, 4):
            with self.subTest(text=text):
                self.assertEqual(observed.host_name(text), "")

    def test_an_address_is_told_from_a_name(self) -> None:
        self.assertEqual(
            observed.destination_at("2001:DB8::0:1"), Destination(address="2001:db8::1")
        )
        self.assertEqual(observed.destination_at("db.internal"), Destination(name="db.internal"))
        self.assertEqual(observed.destination_at("select * from t"), Destination())

    def test_a_port_is_a_port_or_nothing(self) -> None:
        self.assertEqual([observed.port_of(value) for value in (1, "65535")], [1, 65535])
        self.assertEqual([observed.port_of(v) for v in (443, "443", " 1 ")], [443, 443, 1])
        for value in ("", "0", 0, 65536, "65536", True, 4.5, "4e2", "\u0664", None):
            with self.subTest(value=value):
                self.assertIsNone(observed.port_of(value))

    def test_a_count_is_at_least_the_row_that_says_it(self) -> None:
        self.assertIs(type(observed.count_of(True)), int)
        self.assertEqual([observed.count_of(v) for v in (7, "7", " 7")], [7, 7, 7])
        for value in ("", None, 0, -3, True, "many", 2.5):
            with self.subTest(value=value):
                self.assertEqual(observed.count_of(value), 1)

    def test_the_hours_a_log_goes_back_are_whole_and_none_where_it_does_not_say(self) -> None:
        self.assertEqual([observed.hours_of(v) for v in (23, "23.0", "2.3E1", 23.9)], [23] * 4)
        for value in (None, "", "-", -3, True, "nan"):
            with self.subTest(value=value):
                self.assertEqual(observed.hours_of(value), 0)

    def test_a_kind_of_call_is_one_of_the_list_or_another(self) -> None:
        self.assertEqual(observed.kind_of_call("sql"), "SQL")
        self.assertEqual(observed.kind_of_call(" HTTP "), "HTTP")
        for value in ("Payroll of J. Doe", "", None):
            with self.subTest(value=value):
                self.assertEqual(observed.kind_of_call(value), observed.PROTOCOL_OTHER)

    def test_the_time_of_a_reading_runs_out(self) -> None:
        now = [10.0]
        time = ReadingTime(lambda: now[0], 5)
        now[0] = 12.0
        self.assertEqual(time.left(), 3.0)


if __name__ == "__main__":
    unittest.main()
