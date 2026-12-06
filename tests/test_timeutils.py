import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, Tuple

from ardoq_sync.utils.timeutils import parse_iso_utc, utc_now


class TestUtcNow(unittest.TestCase):
    def test_is_timezone_aware_utc(self):
        now = utc_now()
        self.assertIsNotNone(now.tzinfo)
        self.assertEqual(now.utcoffset(), timedelta(0))


class TestParseIsoUtc(unittest.TestCase):
    def test_naive_timestamps_are_interpreted_as_utc(self):
        # Legacy state is naive; read as UTC so comparisons with utc_now() work.
        parsed = parse_iso_utc("2024-01-15T10:30:00")
        self.assertEqual(parsed, datetime(2024, 1, 15, 10, 30, tzinfo=timezone.utc))

    def test_aware_timestamps_are_converted_to_utc(self):
        parsed = parse_iso_utc("2024-01-15T12:30:00+02:00")
        self.assertEqual(parsed, datetime(2024, 1, 15, 10, 30, tzinfo=timezone.utc))

    def test_datetime_objects_pass_through(self):
        naive = datetime(2024, 1, 15, 10, 30)
        parsed = parse_iso_utc(naive)
        assert parsed is not None
        self.assertEqual(parsed.tzinfo, timezone.utc)

    def test_unparseable_and_empty_values_return_none(self) -> None:
        invalid: Tuple[Any, ...] = ("", "not-a-date", "2024-13-45", None, 12345, [], {})
        for value in invalid:
            self.assertIsNone(parse_iso_utc(value), value)

    def test_result_is_comparable_with_utc_now(self):
        # Naive/aware comparisons must not raise.
        parsed = parse_iso_utc("2024-01-15T10:30:00")
        assert parsed is not None
        self.assertIsInstance(utc_now() - parsed, timedelta)


if __name__ == "__main__":
    unittest.main()
