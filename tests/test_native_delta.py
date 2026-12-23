"""The Entrio full resync: what a run does with the stored catalogue when there is
no earlier run, or the last one is too old for the alerts to be trusted. A whole
catalogue is compared here, so this is where a bad read could delete the most."""

import logging
import os
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set
from unittest.mock import MagicMock

from ardoq_sync.catalog_identity import GC_STALE_DAYS_LIMIT
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.sync.native_delta import (
    ENTRIO_CATALOG,
    ENTRIO_FULL_RESYNC_AFTER_DAYS,
    EntrioAlertReader,
    EntrioDeltaSource,
)

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
LOGGER = "test.native_delta"


def company(index: int) -> Dict[str, Any]:
    return {"entrioID": f"e-{index}", "name": f"Vendor {index}"}


class FullResyncCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store = DatabricksStore(folder.name, os.path.join(folder.name, "state.json"))
        self.store.save_catalog_stream([company(n) for n in range(10)], ENTRIO_CATALOG)
        self.reader = EntrioAlertReader(self.store, threading.Lock(), logging.getLogger(LOGGER))
        self.connector = MagicMock(spec=EntrioDeltaSource)
        self.processed: Set[str] = {"a-old"}

    def resync(
        self,
        catalog: List[Any],
        stale: Optional[Dict[str, Any]] = None,
        now: datetime = NOW,
        last_run: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        self.connector.fetch_full_catalog.return_value = catalog
        updates, unread = self.reader.read(
            "Entrio", self.connector, now, last_run, self.processed, stale_items=stale
        )
        self.assertEqual(unread, 0)
        self.connector.fetch_alerts.assert_not_called()
        return updates

    def stored(self) -> List[str]:
        return sorted(str(item["entrioID"]) for item in self.store.stream_catalog(ENTRIO_CATALOG))


class TestWhenTheResyncHappens(FullResyncCase):
    def test_a_first_run_and_a_run_after_too_long_read_the_whole_catalogue(self) -> None:
        catalog = [company(n) for n in range(10)]
        self.assertEqual(self.resync(catalog), catalog)
        too_old = (NOW - timedelta(days=ENTRIO_FULL_RESYNC_AFTER_DAYS, seconds=1)).isoformat()
        self.assertEqual(self.resync(catalog, last_run=too_old), catalog)
        self.assertEqual(self.connector.fetch_full_catalog.call_count, 2)

    def test_a_recent_run_reads_alerts_instead(self) -> None:
        self.connector.fetch_alerts.return_value = []
        recent = (NOW - timedelta(days=ENTRIO_FULL_RESYNC_AFTER_DAYS)).isoformat()
        updates, unread = self.reader.read("Entrio", self.connector, NOW, recent, self.processed)
        self.assertEqual((updates, unread), ([], 0))
        self.connector.fetch_full_catalog.assert_not_called()

    def test_the_alerts_already_processed_are_forgotten(self) -> None:
        # The catalogue is whole again, so an alert from before it says nothing new.
        self.resync([company(n) for n in range(10)])
        self.assertEqual(self.processed, set())


class TestWithoutAGracePeriod(FullResyncCase):
    def test_what_left_the_catalogue_is_deleted_and_the_new_one_stored(self) -> None:
        self.resync([company(n) for n in range(1, 11)])
        self.assertEqual([item["entrioID"] for item in self.reader.last_deleted], ["e-0"])
        self.assertEqual(self.stored(), sorted(f"e-{n}" for n in range(1, 11)))

    def test_a_catalogue_that_lost_too_much_deletes_nothing(self) -> None:
        with self.assertLogs(LOGGER, "ERROR") as logs:
            self.resync([company(n) for n in range(5)])
        self.assertIn("5 of 10", logs.records[0].getMessage())
        self.assertEqual(self.reader.last_deleted, [])
        # The stored catalogue is the new one all the same: the next run compares
        # with what Entrio last returned.
        self.assertEqual(self.stored(), [f"e-{n}" for n in range(5)])

    def test_the_share_that_stops_deletion_is_more_than_a_fifth(self) -> None:
        # Two of ten is the limit and is deleted; three of ten is past it.
        self.resync([company(n) for n in range(2, 10)])
        self.assertEqual([item["entrioID"] for item in self.reader.last_deleted], ["e-0", "e-1"])
        self.store.save_catalog_stream([company(n) for n in range(10)], ENTRIO_CATALOG)
        with self.assertLogs(LOGGER, "ERROR") as logs:
            self.resync([company(n) for n in range(3, 10)])
        self.assertIn("3 of 10", logs.records[0].getMessage())
        self.assertEqual(self.reader.last_deleted, [])

    def test_a_first_run_over_an_empty_store_deletes_nothing(self) -> None:
        self.store.save_catalog_stream([], ENTRIO_CATALOG)
        with self.assertNoLogs(LOGGER, "ERROR"):
            self.resync([company(n) for n in range(3)])
        self.assertEqual(self.reader.last_deleted, [])
        self.assertEqual(self.stored(), ["e-0", "e-1", "e-2"])

    def test_what_one_read_deleted_is_not_reported_by_the_next(self) -> None:
        current = [company(n) for n in range(1, 10)]
        self.resync(current)
        self.assertEqual(len(self.reader.last_deleted), 1)
        self.resync(current)
        self.assertEqual(self.reader.last_deleted, [])

    def test_entries_without_an_id_are_not_counted(self) -> None:
        self.store.save_catalog_stream([company(0), {"name": "no id"}], ENTRIO_CATALOG)
        self.resync([company(0), {"name": "still no id"}, "not an object"])
        self.assertEqual(self.reader.last_deleted, [])


class TestWithAGracePeriod(FullResyncCase):
    def test_a_missing_entry_is_marked_and_kept_until_the_grace_ends(self) -> None:
        current = [company(n) for n in range(1, 10)]
        stale: Dict[str, Any] = {}
        self.resync(current, stale)
        self.assertEqual(self.reader.last_deleted, [])
        self.assertEqual(self.reader.last_stale_markers, {"e-0": NOW.isoformat()})
        self.assertIn("e-0", self.stored())

        # Still missing a day short of the limit: the mark keeps its first date.
        stale["Entrio"] = dict(self.reader.last_stale_markers)
        almost = NOW + timedelta(days=GC_STALE_DAYS_LIMIT - 1)
        self.resync(current, stale, now=almost)
        self.assertEqual(self.reader.last_deleted, [])
        self.assertEqual(self.reader.last_stale_markers, {"e-0": NOW.isoformat()})

        stale["Entrio"] = dict(self.reader.last_stale_markers)
        self.resync(current, stale, now=NOW + timedelta(days=GC_STALE_DAYS_LIMIT))
        self.assertEqual(
            self.reader.last_deleted, [{"entrioID": "e-0", "name": "Vendor 0", "id": "e-0"}]
        )
        self.assertEqual(self.reader.last_stale_markers, {})
        self.assertNotIn("e-0", self.stored())

    def test_the_share_that_stops_marking_is_more_than_a_fifth(self) -> None:
        self.resync([company(n) for n in range(2, 10)], {})
        self.assertEqual(sorted(self.reader.last_stale_markers), ["e-0", "e-1"])
        with self.assertLogs(LOGGER, "ERROR") as logs:
            self.resync([company(n) for n in range(3, 10)], {})
        self.assertIn("3 of 10", logs.records[0].getMessage())
        self.assertEqual(self.reader.last_stale_markers, {})

    def test_a_first_run_over_an_empty_store_marks_nothing(self) -> None:
        self.store.save_catalog_stream([], ENTRIO_CATALOG)
        with self.assertNoLogs(LOGGER, "ERROR"):
            self.resync([company(n) for n in range(3)], {})
        self.assertEqual(self.reader.last_stale_markers, {})
        self.assertEqual(self.stored(), ["e-0", "e-1", "e-2"])

    def test_an_entry_that_comes_back_loses_its_mark(self) -> None:
        stale: Dict[str, Any] = {"Entrio": {"e-0": (NOW - timedelta(days=3)).isoformat()}}
        self.resync([company(n) for n in range(10)], stale)
        self.assertEqual(self.reader.last_stale_markers, {})
        self.assertEqual(self.reader.last_deleted, [])

    def test_a_catalogue_that_lost_too_much_marks_nothing_and_keeps_every_entry(self) -> None:
        stale: Dict[str, Any] = {"Entrio": {"e-9": (NOW - timedelta(days=30)).isoformat()}}
        with self.assertLogs(LOGGER, "ERROR") as logs:
            self.resync([company(n) for n in range(4)], stale)
        # Nine were active (e-9 was already stale) and five of them went missing.
        self.assertIn("5 of 9", logs.records[0].getMessage())
        self.assertEqual(self.reader.last_deleted, [])
        # Not even the entry whose grace had ended is deleted on such a read.
        self.assertEqual(self.reader.last_stale_markers, stale["Entrio"])
        self.assertEqual(self.stored(), [f"e-{n}" for n in range(10)])

    def test_a_mark_that_is_not_a_date_starts_the_grace_again(self) -> None:
        stale: Dict[str, Any] = {"Entrio": {"e-0": "not a date"}}
        self.resync([company(n) for n in range(1, 10)], stale)
        self.assertEqual(self.reader.last_stale_markers, {"e-0": NOW.isoformat()})
        self.assertEqual(self.reader.last_deleted, [])


if __name__ == "__main__":
    unittest.main()
