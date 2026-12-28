import hashlib
import unittest
from datetime import timedelta
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional
from unittest.mock import patch

from _catalog_doubles import MemoryCatalogs

from ardoq_sync.catalog_identity import (
    CONTENT_HASH_FIELD,
    GC_STALE_DAYS_LIMIT,
    HASH_HEX_LENGTH,
    IDENTITY_KEYS,
    catalog_content_hash,
)
from ardoq_sync.connectors.contract import ReadReport
from ardoq_sync.store.volume_files import OVERSIZE_FIELD
from ardoq_sync.sync.lifecycle import (
    GC_SAFETY_THRESHOLD_PERCENT,
    LifecycleOrchestrator,
    catalog_item_id,
    slim_catalog_item,
)
from ardoq_sync.utils.timeutils import utc_now

SERVERS_UNREAD = ReadReport(unread_resource_types=frozenset({"Server"}))
SERVERS_UNREAD_IN_PART = ReadReport(
    unread_resource_types_by_root={"r1": frozenset({"Server"}), "r2": frozenset()}
)


class RecordingCatalogs(MemoryCatalogs):
    """The catalogues of a store, in memory, with a record of what was asked of
    them: how often a stored catalogue was read, which were committed and in
    what order, and what each commit wrote."""

    def __init__(self) -> None:
        super().__init__()
        self.reads = 0
        self.committed_sources: List[str] = []
        self.written: List[List[Dict[str, Any]]] = []

    def stream_catalog(self, source_name: str = "master") -> Iterator[Dict[str, Any]]:
        self.reads += 1
        return super().stream_catalog(source_name)

    def commit_staged_catalog(self, source_name: str, replaced: int = 0) -> None:
        staged = list(self.staged.get(source_name, []))
        super().commit_staged_catalog(source_name, replaced)
        self.written.append(staged)
        self.committed_sources.append(source_name)


class SlimRecordingCatalogs(RecordingCatalogs):
    """Also records how each staged catalogue was to be made smaller."""

    def __init__(self) -> None:
        super().__init__()
        self.slims: List[Any] = []

    def stage_catalog_stream(
        self,
        catalog_items: Iterable[Dict[str, Any]],
        source_name: str = "master",
        slim: Optional[Callable[[Any, int], Any]] = None,
    ) -> int:
        self.slims.append(slim)
        return super().stage_catalog_stream(catalog_items, source_name, slim)


class StagingTest(unittest.TestCase):
    def setUp(self) -> None:
        self.store = SlimRecordingCatalogs()
        self.orchestrator = LifecycleOrchestrator(self.store)

    def test_every_staged_catalogue_is_made_smaller_the_same_way(self) -> None:
        self.orchestrator.stage_catalog_items("Native", [{"id": "1", "name": "A"}])
        self.orchestrator.process_catalog_diff("Flat", [{"id": "2", "name": "B"}], {}, utc_now())
        self.assertEqual(self.store.slims, [slim_catalog_item, slim_catalog_item])

    def test_what_was_discarded_is_not_committed_later(self) -> None:
        self.orchestrator.process_catalog_diff("Flat", [{"id": "2", "name": "B"}], {}, utc_now())
        self.orchestrator.discard_staged_catalogs()
        self.assertEqual(self.store.staged, {})
        self.assertFalse(self.orchestrator.has_staged_catalog("Flat"))
        self.assertEqual(self.orchestrator.commit_catalogs(), [])
        self.assertEqual(self.store.committed_sources, [])

    def test_a_catalogue_that_could_not_be_staged_is_reported_by_the_commit(self) -> None:
        self.store.cannot_stage = {"Flat"}
        self.orchestrator.process_catalog_diff("Flat", [{"id": "2", "name": "B"}], {}, utc_now())
        with self.assertLogs("ardoq_sync.sync.lifecycle", "ERROR") as logs:
            self.assertEqual(self.orchestrator.commit_catalogs(), ["Flat"])
        self.assertIn("Could not write the catalog", logs.output[0])
        self.assertEqual(self.store.committed_sources, [])
        # Reported once: the next commit has nothing left to say of it.
        self.assertEqual(self.orchestrator.commit_catalogs(), [])


class LifecycleTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.store = RecordingCatalogs()
        self.saved = self.store.written
        self.orchestrator = LifecycleOrchestrator(self.store)
        self.now = utc_now()

    def previous(self, items: List[Any]) -> None:
        self.store.baseline = list(items)

    def assert_nothing_committed(self) -> None:
        self.assertEqual(self.store.committed_sources, [])
        self.assertEqual(self.store.committed, {})

    def diff(self, current: Any, stale: Optional[Dict[str, Any]] = None):
        return self.orchestrator.process_catalog_diff("src", current, stale or {}, self.now)


class TestTheContentHash(unittest.TestCase):
    def test_it_is_sixteen_hex_digits_of_the_payload_alone(self) -> None:
        item = {"name": "A", "tier": 1}
        digest = catalog_content_hash(item)
        self.assertEqual(len(digest), HASH_HEX_LENGTH)
        self.assertEqual(HASH_HEX_LENGTH, 16)
        self.assertEqual(digest, hashlib.sha256(b'{"name": "A", "tier": 1}').hexdigest()[:16])
        # Neither what the item is known by nor the hash kept beside it is hashed.
        for key in (*IDENTITY_KEYS, CONTENT_HASH_FIELD):
            with self.subTest(key=key):
                self.assertEqual(catalog_content_hash({**item, key: "x"}), digest)
        self.assertNotEqual(catalog_content_hash({**item, "tier": 2}), digest)


class TestChangeDetection(LifecycleTestCase):
    def test_new_and_changed_items_are_updates(self):
        self.previous([{"id": "1", "val": "old"}, {"id": "2", "val": "same"}])
        updates, deletes, _ = self.diff(
            [
                {"id": "1", "val": "new"},
                {"id": "2", "val": "same"},
                {"id": "3", "val": "brand-new"},
            ]
        )
        self.assertEqual({i["id"] for i in updates}, {"1", "3"})
        self.assertEqual(deletes, [])

    def test_the_stored_catalog_is_read_once_per_diff(self):
        stored = [{"id": str(n), "val": "same"} for n in range(10)]
        self.previous(stored)
        # One item changed and one is missing, so there is something to age.
        current = [{"id": str(n), "val": "new" if n == 0 else "same"} for n in range(9)]
        updates, deletes, markers = self.diff(current)
        self.assertEqual([i["id"] for i in updates], ["0"])
        self.assertEqual((deletes, list(markers)), ([], ["9"]))
        self.assertEqual(self.store.reads, 1)

    def test_more_missing_items_than_one_read_holds_are_read_again(self):
        stored = [{"id": str(n), "val": "same"} for n in range(60)]
        self.previous(stored)
        current = [{"id": str(n), "val": "same"} for n in range(54)]
        with patch("ardoq_sync.sync.lifecycle.MAX_MISSING_ITEMS_HELD", 3):
            _, _, markers = self.diff(current)
        self.assertEqual(sorted(markers, key=int), [str(n) for n in range(54, 60)])
        self.assertEqual(self.store.reads, 2)

    def test_an_unchanged_catalog_produces_nothing(self):
        items = [{"id": "1", "val": "same"}]
        self.previous(items)
        updates, deletes, stale = self.diff([{"id": "1", "val": "same"}])
        self.assertEqual((updates, deletes, stale), ([], [], {}))

    def test_identity_falls_back_across_key_names(self):
        self.previous([])
        updates, _, _ = self.diff(
            [
                {"Identifier": "a"},
                {"identifier": "b"},
                {"name": "c"},
                {"other": "d"},
            ]
        )
        self.assertEqual(len(updates), 4)
        self.assertTrue(all(item.get("id") for item in updates))

    def test_an_entrio_item_is_known_by_its_entrio_id(self):
        self.assertEqual(catalog_item_id({"entrioID": "c1", "name": "Acme"}), "c1")
        self.assertEqual(catalog_item_id({"name": "Acme"}), "Acme")
        self.assertEqual(
            catalog_content_hash({"entrioID": "c1", "val": "x"}),
            catalog_content_hash({"entrioID": "c2", "val": "x"}),
        )

    def test_the_callers_records_are_never_changed(self):
        # The canonical model stages them: an item without an ID must stay without one.
        self.previous([])
        current = [{"other": "d"}, {"id": "1", "val": "x"}]
        updates, _, _ = self.diff(current)
        self.assertEqual(current, [{"other": "d"}, {"id": "1", "val": "x"}])
        self.assertTrue(all(item.get("id") for item in updates))
        self.assertTrue(all(item.get("id") for item in self.saved_after_commit()))

    def saved_after_commit(self) -> List[Dict[str, Any]]:
        self.orchestrator.commit_catalogs()
        return self.saved[-1]

    def test_identity_keys_are_excluded_from_the_content_hash(self):
        first = catalog_content_hash({"id": "1", "val": "x"})
        second = catalog_content_hash({"id": "2", "val": "x"})
        self.assertEqual(first, second)

    def test_hashing_is_order_independent(self):
        self.assertEqual(
            catalog_content_hash({"a": 1, "b": 2}),
            catalog_content_hash({"b": 2, "a": 1}),
        )

    def test_unserialisable_values_do_not_crash_hashing(self):
        catalog_content_hash({"when": utc_now()})


class TestIntraRunDuplicates(LifecycleTestCase):
    """Overlapping pages return a record twice; the catalog holds it once."""

    def test_records_sharing_an_id_collapse_to_the_last_one_read(self):
        self.previous([{"id": "1", "val": "old"}])
        current = iter(
            [
                {"id": "1", "val": "first read"},
                {"id": "2", "val": "same"},
                {"id": "2", "val": "same"},
                {"id": "1", "val": "second read"},
            ]
        )
        with self.assertLogs("ardoq_sync.sync.lifecycle", "INFO") as logs:
            updates, _, _ = self.diff(current)
        self.assertEqual(
            [(u["id"], u["val"]) for u in updates], [("1", "second read"), ("2", "same")]
        )
        self.assertIn("Collapsed 2 duplicate record(s)", "\n".join(logs.output))
        self.orchestrator.commit_catalogs()
        committed = self.saved[-1]
        self.assertEqual(sorted(item["id"] for item in committed), ["1", "2"])
        self.assertEqual(next(i for i in committed if i["id"] == "1")["val"], "second read")

    def test_an_unchanged_duplicate_is_no_update(self):
        self.previous([{"id": "1", "val": "same"}])
        updates, _, _ = self.diff([{"id": "1", "val": "same"}, {"id": "1", "val": "same"}])
        self.assertEqual(updates, [])

    def test_the_breaker_counts_unique_items(self):
        # 10 items before; 7 unique now, read 14 times: a 30% drop still trips it.
        self.previous([{"id": str(i)} for i in range(10)])
        current = [{"id": str(i)} for i in range(7)] * 2
        with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            updates, deletes, _ = self.diff(current)
        self.assertEqual((updates, deletes), ([], []))
        self.assertIn("lifecycle.deletion_breaker.tripped", audit.output[0])
        # 9 unique of 10, read twice, is a 10% drop: under the threshold.
        _, _, stale = self.diff([{"id": str(i)} for i in range(9)] * 2)
        self.assertEqual(list(stale), ["9"])


class TestGenerators(LifecycleTestCase):
    def test_a_generator_input_is_still_persisted(self):
        # Regression: the diff loop consumed the generator, so the catalog was
        # then rewritten from an exhausted iterator and silently emptied.
        self.previous([])
        updates, _, _ = self.diff(({"id": str(i)} for i in range(3)))
        self.assertEqual(len(updates), 3)
        self.orchestrator.commit_catalogs()
        self.assertEqual(len(self.saved[0]), 3)


class TestStagedCatalogs(LifecycleTestCase):
    """The catalog is the next run's baseline; it changes only after state is saved."""

    def test_a_diff_does_not_write_the_catalog(self):
        self.previous([{"id": "1", "val": "old"}])
        self.diff([{"id": "1", "val": "new"}])
        self.assert_nothing_committed()

    def test_commit_writes_each_staged_catalog_once(self):
        self.previous([])
        self.diff([{"id": "1"}])
        self.assertEqual(self.orchestrator.commit_catalogs(), [])
        self.assertEqual(
            self.saved, [[{"id": "1", "_content_hash": catalog_content_hash({"id": "1"})}]]
        )
        self.assertEqual(self.orchestrator.commit_catalogs(), [])
        self.assertEqual(len(self.saved), 1)

    def test_an_unchanged_or_aborted_diff_stages_nothing(self):
        self.previous([{"id": str(i)} for i in range(10)])
        self.diff([{"id": str(i)} for i in range(10)])
        with self.assertLogs("ardoq_sync.sync.lifecycle.LifecycleOrchestrator", "ERROR"):
            self.diff([{"id": "0"}])
        self.orchestrator.commit_catalogs()
        self.assert_nothing_committed()

    def test_a_native_delta_catalog_is_written_before_the_state_and_only_once(self) -> None:
        self.previous([])
        self.diff([{"id": "1"}])
        self.orchestrator.stage_catalog_items("entrio", [{"entrioID": "e1"}])
        self.assertEqual(self.orchestrator.commit_native_catalogs(), [])
        # The diffed source waits for the state; the native one does not.
        self.assertEqual(self.store.committed_sources, ["entrio"])
        self.assertEqual(
            self.store.committed["entrio"],
            [{"entrioID": "e1", "_content_hash": catalog_content_hash({"entrioID": "e1"})}],
        )
        self.assertEqual(self.orchestrator.commit_catalogs(), [])
        self.assertEqual(self.store.committed_sources, ["entrio", "src"])
        self.assertEqual(self.orchestrator.commit_native_catalogs(), [])
        self.assertEqual(self.store.committed_sources, ["entrio", "src"])

    def test_a_native_delta_catalog_that_cannot_be_written_is_returned(self) -> None:
        self.store.cannot_commit = {"entrio"}
        self.orchestrator.stage_catalog_items("entrio", [{"entrioID": "e1"}])
        with self.assertLogs("ardoq_sync.sync.lifecycle.LifecycleOrchestrator", "ERROR"):
            self.assertEqual(self.orchestrator.commit_native_catalogs(), ["entrio"])

    def test_a_catalog_that_cannot_be_written_does_not_stop_the_others(self) -> None:
        self.store.cannot_commit = {"broken"}
        self.previous([])
        for source in ("broken", "healthy"):
            self.orchestrator.process_catalog_diff(source, [{"id": "1"}], {}, self.now)
        with self.assertLogs("ardoq_sync.sync.lifecycle.LifecycleOrchestrator", "ERROR"):
            self.assertEqual(self.orchestrator.commit_catalogs(), ["broken"])
        self.assertEqual(self.store.committed_sources, ["healthy"])
        # The one that failed stays staged beside its catalogue, for the sweep.
        self.assertEqual(sorted(self.store.staged), ["broken"])


class TestSafetyThreshold(LifecycleTestCase):
    def test_a_large_drop_aborts_the_diff(self):
        self.previous([{"id": str(i)} for i in range(10)])
        updates, deletes, _ = self.diff([{"id": str(i)} for i in range(5)])
        self.assertEqual((updates, deletes), ([], []))

    def test_the_catalog_is_not_overwritten_when_aborting(self):
        self.previous([{"id": str(i)} for i in range(10)])
        self.diff([{"id": str(i)} for i in range(5)])
        self.assert_nothing_committed()

    def test_existing_stale_markers_survive_an_abort(self):
        self.previous([{"id": str(i)} for i in range(10)])
        markers = {"src": {"99": self.now.isoformat()}}
        _, _, stale = self.diff([{"id": str(i)} for i in range(5)], markers)
        self.assertEqual(stale, {"99": self.now.isoformat()})

    def test_a_small_drop_is_allowed(self):
        self.previous([{"id": str(i)} for i in range(100)])
        _, _, stale = self.diff([{"id": str(i)} for i in range(90)])
        self.assertEqual(len(stale), 10)

    def test_the_threshold_is_a_fraction(self):
        self.assertLess(GC_SAFETY_THRESHOLD_PERCENT, 1)

    def test_an_empty_fetch_trips_the_breaker(self):
        # A source returning nothing is a 100% drop, not a reason to skip the check.
        self.previous([{"id": str(i)} for i in range(10)])
        with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            updates, deletes, stale = self.diff([])
        self.assertEqual((updates, deletes, stale), ([], [], {}))
        self.assert_nothing_committed()
        self.assertIn("lifecycle.deletion_breaker.tripped", audit.output[0])

    def test_items_already_stale_do_not_count_as_a_new_drop(self):
        # 15 of 100 are already stale; 10 more go missing: 10/85 is under the threshold.
        self.previous([{"id": str(i)} for i in range(100)])
        markers = {"src": {str(i): self.now.isoformat() for i in range(85, 100)}}
        _, _, stale = self.diff([{"id": str(i)} for i in range(75)], markers)
        self.assertEqual(len(stale), 25)


class TestGarbageCollection(LifecycleTestCase):
    """
    Removing one item from a ten-item catalog is a 10% drop, comfortably under
    the 20% safety threshold, so these exercise GC rather than the abort path.
    """

    BASELINE = [{"id": str(i)} for i in range(10)]
    WITHOUT_ONE = [{"id": str(i)} for i in range(9)]
    MISSING_ID = "9"

    def setUp(self):
        super().setUp()
        self.previous(self.BASELINE)

    def test_a_newly_missing_item_is_only_marked_stale(self):
        _, deletes, stale = self.diff(self.WITHOUT_ONE)
        self.assertEqual(deletes, [])
        self.assertIn(self.MISSING_ID, stale)

    def test_an_item_missing_long_enough_is_deleted(self):
        old = (self.now - timedelta(days=GC_STALE_DAYS_LIMIT + 1)).isoformat()
        _, deletes, stale = self.diff(self.WITHOUT_ONE, {"src": {self.MISSING_ID: old}})
        self.assertEqual([d["id"] for d in deletes], [self.MISSING_ID])
        self.assertEqual(stale, {})

    def test_an_item_exactly_at_the_limit_is_deleted(self):
        at_limit = (self.now - timedelta(days=GC_STALE_DAYS_LIMIT)).isoformat()
        _, deletes, _ = self.diff(self.WITHOUT_ONE, {"src": {self.MISSING_ID: at_limit}})
        self.assertEqual([d["id"] for d in deletes], [self.MISSING_ID])

    def test_an_item_within_the_window_stays_marked(self):
        recent = (self.now - timedelta(days=1)).isoformat()
        _, deletes, stale = self.diff(self.WITHOUT_ONE, {"src": {self.MISSING_ID: recent}})
        self.assertEqual(deletes, [])
        self.assertEqual(stale, {self.MISSING_ID: recent})

    SERVERS = [{"id": str(n), "type": "Server"} for n in range(10)]

    def lacking(
        self,
        current: Any,
        report: ReadReport,
        stale: Optional[Dict[str, Any]] = None,
    ) -> Any:
        return self.orchestrator.process_catalog_diff("src", current, stale or {}, self.now, report)

    def test_an_item_the_fetch_may_lack_stays_past_the_limit(self):
        """Its type is unread, so it is not known to be gone; one of another type
        is deleted (ADR 0085). It loses its mark: the days start with the first
        whole fetch that lacks it, as they do for its component."""
        kept, gone = {"id": "9", "type": "Server"}, {"id": "8", "type": "Database"}
        self.previous([*self.BASELINE[:8], gone, kept])
        old = (self.now - timedelta(days=GC_STALE_DAYS_LIMIT + 30)).isoformat()
        current = self.BASELINE[:8]
        _, deletes, stale = self.lacking(current, SERVERS_UNREAD, {"src": {"9": old, "8": old}})
        self.assertEqual([d["id"] for d in deletes], ["8"])
        self.assertEqual(stale, {})
        self.orchestrator.commit_catalogs()
        self.assertIn("9", [catalog_item_id(item) for item in self.saved[-1]])
        _, deletes, stale = self.diff(current, {"src": stale})
        self.assertEqual((deletes, stale["9"]), ([], self.now.isoformat()))

    def test_each_source_names_the_type_its_own_way(self):
        for item, kind in (
            ({"type": "Server"}, "Server"),
            ({"resource_type": "StreamPool"}, "StreamPool"),
            ({"TypeName": "AWS::MSK::Topic"}, "AWS-MSK-Topic"),
            ({"kind": "x"}, ""),
        ):
            for unread, left in ((kind, []), ("Other", ["9"])):
                self.previous([*self.BASELINE[:9], {"id": "9", **item}])
                old = (self.now - timedelta(days=GC_STALE_DAYS_LIMIT + 1)).isoformat()
                with self.subTest(item=item, unread=unread):
                    _, deletes, _ = self.lacking(
                        self.WITHOUT_ONE,
                        ReadReport(unread_resource_types=frozenset({unread})),
                        {"src": {"9": old}},
                    )
                    self.assertEqual([d["id"] for d in deletes], left)

    def test_a_marker_that_does_not_say_its_type_may_be_of_any(self):
        self.previous([*self.BASELINE[:9], {"id": "9", OVERSIZE_FIELD: 5_000_000}])
        old = (self.now - timedelta(days=GC_STALE_DAYS_LIMIT + 1)).isoformat()
        _, deletes, _ = self.lacking(self.WITHOUT_ONE, SERVERS_UNREAD, {"src": {"9": old}})
        self.assertEqual(deletes, [])

    def test_what_the_fetch_may_lack_is_no_part_of_the_drop(self):
        """Half the items are held back: what was given is still taken."""
        held = [{"id": str(n), "type": "Server"} for n in range(5)]
        self.previous([*held, *({"id": str(n), "type": "Rack"} for n in range(5, 10))])
        given = [{"id": str(n), "type": "Rack", "name": "new"} for n in range(5, 10)]
        for bound in (10_000, 2):
            with (
                self.subTest(bound=bound),
                patch("ardoq_sync.sync.lifecycle.MAX_MISSING_ITEMS_HELD", bound),
            ):
                updates, deletes, stale = self.lacking(given, SERVERS_UNREAD)
                self.assertEqual((len(updates), deletes, stale), (5, [], {}))
                self.assertEqual(self.orchestrator.tripped_sources, frozenset())

    def test_a_type_unread_under_one_root_counts_in_the_drop_once(self):
        """Another root listed it whole, so an item that is missing may be gone:
        many of them stop the source, and a few are marked and never deleted
        while the type is unread there."""
        self.previous([{"id": str(n), "type": "Server"} for n in range(10)])
        self.lacking([{"id": "0", "type": "Server"}], SERVERS_UNREAD_IN_PART)
        self.assertEqual(self.orchestrator.tripped_sources, {"src"})

        old = (self.now - timedelta(days=GC_STALE_DAYS_LIMIT + 1)).isoformat()
        given = [{"id": str(n), "type": "Server"} for n in range(6)]
        marks = {str(n): old for n in range(6, 9)}
        self.orchestrator = LifecycleOrchestrator(self.orchestrator.store)
        _, deletes, stale = self.lacking(given, SERVERS_UNREAD_IN_PART, {"src": marks})
        # Three were counted when they were marked, and one is new: 1 of 7.
        self.assertEqual(self.orchestrator.tripped_sources, frozenset())
        self.assertEqual(deletes, [])
        self.assertEqual(stale, dict.fromkeys(("6", "7", "8", "9"), self.now.isoformat()))

    def test_a_type_unread_under_every_root_is_no_part_of_the_drop(self):
        self.previous([{"id": str(n), "type": "Server" if n < 5 else "Rack"} for n in range(10)])
        nowhere = ReadReport(
            unread_resource_types_by_root=dict.fromkeys(("r1", "r2"), frozenset({"Server"}))
        )
        given = [{"id": str(n), "type": "Rack"} for n in range(5, 10)]
        _, deletes, stale = self.lacking(given, nowhere)
        self.assertEqual((deletes, stale), ([], {}))
        self.assertEqual(self.orchestrator.tripped_sources, frozenset())

    def test_the_days_of_such_an_item_run_from_the_last_fetch_that_may_have_lacked_it(self):
        self.previous(self.SERVERS)
        given = self.SERVERS[:9]
        stale: Dict[str, Any] = {}
        start = self.now
        for day in range(GC_STALE_DAYS_LIMIT + 3):
            self.now = start + timedelta(days=day)
            _, deletes, stale = self.lacking(given, SERVERS_UNREAD_IN_PART, {"src": stale})
            self.assertEqual((deletes, stale), ([], {"9": self.now.isoformat()}))
        last = self.now
        for day in range(1, GC_STALE_DAYS_LIMIT):
            self.now = last + timedelta(days=day)
            _, deletes, stale = self.diff(given, {"src": stale})
            self.assertEqual((deletes, stale), ([], {"9": last.isoformat()}))
        self.now = last + timedelta(days=GC_STALE_DAYS_LIMIT)
        _, deletes, _ = self.diff(given, {"src": stale})
        self.assertEqual([d["id"] for d in deletes], ["9"])

    def test_a_fetch_of_nothing_trips_the_breaker_whatever_it_may_lack(self):
        self.previous([{"id": str(n), "type": "Server"} for n in range(5)])
        self.lacking([], ReadReport(untyped_resources=1))
        self.assertEqual(self.orchestrator.tripped_sources, {"src"})

    def test_a_returning_item_loses_its_stale_marker(self):
        old = (self.now - timedelta(days=3)).isoformat()
        _, deletes, stale = self.diff(self.BASELINE, {"src": {self.MISSING_ID: old}})
        self.assertEqual(deletes, [])
        self.assertEqual(stale, {})

    def test_naive_stale_markers_are_comparable(self):
        naive = (self.now - timedelta(days=GC_STALE_DAYS_LIMIT + 1)).replace(tzinfo=None)
        _, deletes, _ = self.diff(self.WITHOUT_ONE, {"src": {self.MISSING_ID: naive.isoformat()}})
        self.assertEqual([d["id"] for d in deletes], [self.MISSING_ID])

    def test_corrupt_stale_markers_restart_the_clock(self):
        _, deletes, stale = self.diff(self.WITHOUT_ONE, {"src": {self.MISSING_ID: "not-a-date"}})
        self.assertEqual(deletes, [])
        self.assertIn(self.MISSING_ID, stale)

    def test_caller_state_is_never_mutated(self):
        markers = {"src": {self.MISSING_ID: "2020-01-01T00:00:00+00:00"}}
        self.diff(self.BASELINE, markers)
        self.assertEqual(markers, {"src": {self.MISSING_ID: "2020-01-01T00:00:00+00:00"}})


class TestStaleItemsAcrossRuns(unittest.TestCase):
    """Runs the orchestrator against a real store across consecutive days."""

    def setUp(self):
        import os
        import shutil
        import tempfile

        from ardoq_sync.store.databricks import DatabricksStore

        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        self.store = DatabricksStore(base, os.path.join(base, "state.json"))
        self.orchestrator = LifecycleOrchestrator(self.store)
        self.start = utc_now()

    def run_day(
        self,
        day: int,
        current: List[Dict[str, Any]],
        state: Dict[str, Any],
        saved_state: bool = True,
    ):
        """One run's diff; the catalog is committed as it is after state is saved."""
        _, deletes, stale = self.orchestrator.process_catalog_diff(
            "src", current, state, self.start + timedelta(days=day)
        )
        if saved_state:
            self.orchestrator.commit_catalogs()
        return [d["id"] for d in deletes], {"src": stale}

    def test_a_run_that_stops_before_saving_state_loses_no_update_or_delete(self):
        # The catalog used to be written during the diff, so the next run compared
        # with it, saw nothing to do, and the update and the delete were gone.
        from ardoq_sync.store.databricks import DatabricksStore

        catalog = [{"id": str(i), "v": 1} for i in range(10)]
        _, state = self.run_day(0, catalog, {})
        _, state = self.run_day(1, catalog[:9], state)
        changed = [{"id": "0", "v": 2}] + catalog[1:9]
        deletes_day = 1 + GC_STALE_DAYS_LIMIT

        crashed = LifecycleOrchestrator(self.store)
        updates, deletes, _ = crashed.process_catalog_diff(
            "src", changed, state, self.start + timedelta(days=deletes_day)
        )
        self.assertEqual(([u["id"] for u in updates], [d["id"] for d in deletes]), (["0"], ["9"]))
        # The process dies here: neither the state nor the catalog was saved.

        rerun = LifecycleOrchestrator(
            DatabricksStore(self.store.dbfs_base_path, self.store.state_file)
        )
        updates, deletes, _ = rerun.process_catalog_diff(
            "src", changed, state, self.start + timedelta(days=deletes_day)
        )
        self.assertEqual(([u["id"] for u in updates], [d["id"] for d in deletes]), (["0"], ["9"]))

    def test_a_missing_item_stays_tracked_until_it_is_hard_deleted(self):
        catalog = [{"id": str(i)} for i in range(10)]
        _, state = self.run_day(0, catalog, {})
        for day in range(1, GC_STALE_DAYS_LIMIT + 1):
            deletes, state = self.run_day(day, catalog[:9], state)
            stored = {item["id"] for item in self.store.stream_catalog("src")}
            self.assertEqual(deletes, [], f"day {day}")
            self.assertIn("9", state["src"], f"day {day}")
            self.assertIn("9", stored, f"day {day}")
        deletes, state = self.run_day(1 + GC_STALE_DAYS_LIMIT, catalog[:9], state)
        self.assertEqual(deletes, ["9"])
        self.assertEqual(state["src"], {})
        self.assertNotIn("9", {item["id"] for item in self.store.stream_catalog("src")})

    def test_a_returning_item_is_no_longer_stale(self):
        catalog = [{"id": str(i)} for i in range(10)]
        _, state = self.run_day(0, catalog, {})
        _, state = self.run_day(1, catalog[:9], state)
        _, state = self.run_day(2, catalog, state)
        self.assertEqual(state["src"], {})


if __name__ == "__main__":
    unittest.main()
