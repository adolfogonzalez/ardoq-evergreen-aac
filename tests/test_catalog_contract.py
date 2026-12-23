"""The catalogue path of a run is written against protocols, not classes.

``ardoq_sync.sync.catalog_contract`` names what the lifecycle, the native-delta
reader and the flat catalogues ask of a store and of a lifecycle. These tests
hold that the real classes and the doubles of ``tests/_catalog_doubles.py``
offer exactly that, and that a store which extends or wraps ``DatabricksStore``
takes the path the store itself takes: staged on disk, read a line at a time,
committed by a rename.
"""

import inspect
import logging
import os
import shutil
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple, cast
from unittest.mock import MagicMock

from _catalog_doubles import (
    Diff,
    MemoryCatalogs,
    ScriptedLifecycle,
    StoreDouble,
    as_lifecycle,
    as_store,
    doubled,
    scripted,
)
from _testsupport import ConfigSandbox, FakeFlags
from test_manager import DeltaStub

from ardoq_sync.catalog_identity import catalog_content_hash
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.sync.catalog_contract import CatalogLifecycle, CatalogStager, CatalogStore
from ardoq_sync.sync.flat_catalogues import FlatCatalogues
from ardoq_sync.sync.lifecycle import LifecycleOrchestrator
from ardoq_sync.sync.manager_handoff import SyncHandoffPublisher, SyncRunState
from ardoq_sync.sync.native_delta import ENTRIO_CATALOG, EntrioAlertReader
from ardoq_sync.utils.exceptions import IntegrationError

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
STORE_METHODS = (
    "commit_staged_catalog",
    "discard_staged_catalog",
    "save_catalog_stream",
    "stage_catalog_stream",
    "stream_catalog",
    "stream_latest_catalog",
)
LIFECYCLE_METHODS = (
    "commit_catalogs",
    "commit_native_catalogs",
    "discard_staged_catalogs",
    "has_staged_catalog",
    "process_catalog_diff",
    "stage_catalog_items",
)
LIFECYCLE_PROPERTIES = ("tripped_sources", "withheld_items")


def named_by(protocol: type) -> Tuple[List[str], List[str]]:
    """The methods and the properties ``protocol`` and its parents name."""
    methods: List[str] = []
    properties: List[str] = []
    for owner in protocol.__mro__:
        if owner.__module__ != CatalogStore.__module__:
            continue
        for name, member in vars(owner).items():
            if name.startswith("_"):
                continue
            if isinstance(member, property):
                properties.append(name)
            elif inspect.isfunction(member):
                methods.append(name)
    return sorted(set(methods)), sorted(set(properties))


def shape(function: Callable[..., Any]) -> List[Tuple[str, Any, Any]]:
    """Each parameter of ``function``: its name, its kind and its default."""
    return [
        (parameter.name, parameter.kind, parameter.default)
        for parameter in inspect.signature(function).parameters.values()
    ]


class StoreOfOurOwn(DatabricksStore):
    """A deployment's store: ``DatabricksStore`` extended, as a subclass."""


class WrappedStore:
    """A store around a ``DatabricksStore``: no subclass of it, and it offers
    only what ``CatalogStore`` names. ``asked`` records what it was asked."""

    def __init__(self, inner: DatabricksStore) -> None:
        self._inner = inner
        self.asked: List[str] = []

    def stream_catalog(self, source_name: str = "master") -> Iterator[Dict[str, Any]]:
        self.asked.append("stream_catalog")
        return self._inner.stream_catalog(source_name)

    def stream_latest_catalog(
        self, source_name: str = "master", *, prefer_staged: bool = True
    ) -> Iterator[Dict[str, Any]]:
        self.asked.append("stream_latest_catalog")
        return self._inner.stream_latest_catalog(source_name, prefer_staged=prefer_staged)

    def save_catalog_stream(
        self,
        catalog_items: Iterable[Dict[str, Any]],
        source_name: str = "master",
        slim: Optional[Callable[[Any, int], Any]] = None,
    ) -> None:
        self.asked.append("save_catalog_stream")
        self._inner.save_catalog_stream(catalog_items, source_name, slim)

    def stage_catalog_stream(
        self,
        catalog_items: Iterable[Dict[str, Any]],
        source_name: str = "master",
        slim: Optional[Callable[[Any, int], Any]] = None,
    ) -> int:
        self.asked.append("stage_catalog_stream")
        return self._inner.stage_catalog_stream(catalog_items, source_name, slim)

    def commit_staged_catalog(self, source_name: str, replaced: int = 0) -> None:
        self.asked.append("commit_staged_catalog")
        self._inner.commit_staged_catalog(source_name, replaced)

    def discard_staged_catalog(self, source_name: str) -> None:
        self.asked.append("discard_staged_catalog")
        self._inner.discard_staged_catalog(source_name)


def stamped(item: Dict[str, Any]) -> Dict[str, Any]:
    """``item`` as a catalogue keeps it: with the hash of its content."""
    return {**item, "_content_hash": catalog_content_hash(item)}


class TheProtocolsTest(unittest.TestCase):
    def test_the_protocols_name_what_this_test_expects(self) -> None:
        # A method added to a protocol must be added to the doubles: this fails first.
        self.assertEqual(named_by(CatalogStore), (list(STORE_METHODS), []))
        self.assertEqual(named_by(CatalogStager), (["stage_catalog_items"], []))
        self.assertEqual(
            named_by(CatalogLifecycle), (list(LIFECYCLE_METHODS), list(LIFECYCLE_PROPERTIES))
        )

    def test_the_store_and_its_doubles_offer_each_method_with_one_signature(self) -> None:
        for implementer in (DatabricksStore, StoreOfOurOwn, WrappedStore, MemoryCatalogs):
            for name in STORE_METHODS:
                with self.subTest(implementer=implementer.__name__, method=name):
                    self.assertEqual(
                        shape(getattr(implementer, name)), shape(getattr(CatalogStore, name))
                    )

    def test_the_lifecycle_and_its_double_offer_each_method_with_one_signature(self) -> None:
        for implementer in (LifecycleOrchestrator, ScriptedLifecycle):
            for name in LIFECYCLE_METHODS:
                with self.subTest(implementer=implementer.__name__, method=name):
                    self.assertEqual(
                        shape(getattr(implementer, name)), shape(getattr(CatalogLifecycle, name))
                    )
        for lifecycle in (LifecycleOrchestrator(MemoryCatalogs()), ScriptedLifecycle()):
            with self.subTest(lifecycle=type(lifecycle).__name__):
                self.assertEqual(lifecycle.tripped_sources, frozenset())
                self.assertEqual(lifecycle.withheld_items, {})

    def test_a_double_is_handed_over_as_its_protocol(self) -> None:
        store = StoreDouble()
        self.assertIs(as_store(store), store)
        self.assertIs(doubled(store), store)
        lifecycle = ScriptedLifecycle(store)
        self.assertIs(as_lifecycle(lifecycle), lifecycle)
        self.assertIs(scripted(lifecycle), lifecycle)
        with self.assertRaisesRegex(AssertionError, "is not a store double"):
            doubled(MagicMock())
        with self.assertRaisesRegex(AssertionError, "is not a scripted lifecycle"):
            scripted(MagicMock())
        with self.assertRaises(AssertionError):
            as_store(MagicMock())


class TheDoublesKeepTheStoresPromisesTest(unittest.TestCase):
    """What the engine relies on of a store's catalogues, held of the double as
    ``StorePathTest`` holds it of the store."""

    def test_a_staged_catalogue_is_read_first_and_committed_by_its_commit(self) -> None:
        store = MemoryCatalogs()
        store.save_catalog_stream([{"id": "old"}], "AWS")
        self.assertEqual(store.stage_catalog_stream(iter([{"id": "new"}]), "AWS"), 0)
        self.assertEqual(list(store.stream_catalog("AWS")), [{"id": "old"}])
        self.assertEqual(list(store.stream_latest_catalog("AWS")), [{"id": "new"}])
        self.assertEqual(
            list(store.stream_latest_catalog("AWS", prefer_staged=False)), [{"id": "old"}]
        )
        store.commit_staged_catalog("AWS")
        self.assertEqual(list(store.stream_catalog("AWS")), [{"id": "new"}])
        self.assertEqual(store.staged, {})

    def test_a_discarded_catalogue_leaves_what_was_committed(self) -> None:
        store = MemoryCatalogs()
        store.save_catalog_stream([{"id": "old"}], "AWS")
        store.stage_catalog_stream([{"id": "new"}], "AWS")
        store.discard_staged_catalog("AWS")
        store.discard_staged_catalog("never staged")
        self.assertEqual(list(store.stream_latest_catalog("AWS")), [{"id": "old"}])

    def test_a_reader_cannot_change_what_is_stored(self) -> None:
        store = MemoryCatalogs()
        store.baseline = [{"id": "1"}]
        list(store.stream_catalog("AWS")).append({"id": "2"})
        self.assertEqual(list(store.stream_catalog("AWS")), [{"id": "1"}])
        # A source with a catalogue of its own no longer reads the baseline.
        store.save_catalog_stream([], "AWS")
        self.assertEqual(list(store.stream_catalog("AWS")), [])
        self.assertEqual(list(store.stream_catalog("GCP")), [{"id": "1"}])

    def test_a_full_volume_fails_the_step_it_is_set_for(self) -> None:
        store = MemoryCatalogs()
        store.cannot_stage = {"AWS"}
        with self.assertRaisesRegex(IntegrationError, "volume full"):
            store.stage_catalog_stream([{"id": "1"}], "AWS")
        self.assertEqual(store.staged, {})
        store.cannot_commit = {"GCP"}
        store.stage_catalog_stream([{"id": "1"}], "GCP")
        with self.assertRaisesRegex(IntegrationError, "volume full"):
            store.commit_staged_catalog("GCP")
        self.assertEqual((store.committed, sorted(store.staged)), ({}, ["GCP"]))

    def test_the_store_double_answers_the_rest_from_its_mock(self) -> None:
        store = StoreDouble()
        self.assertEqual(store.load_state(), {})
        store.save_state({"a": 1})
        store.other.save_state.assert_called_once_with({"a": 1})
        # Its catalogues are its own, not the mock's.
        store.other.stream_catalog.assert_not_called()
        self.assertEqual(list(store.stream_catalog("AWS")), [])

    def test_the_scripted_lifecycle_stages_and_commits_through_its_store(self) -> None:
        store = MemoryCatalogs()
        lifecycle = ScriptedLifecycle(store)
        lifecycle.diff = ([{"id": "1"}], [], {"2": "then"})
        self.assertEqual(lifecycle.process_catalog_diff("AWS", [], {}, NOW), lifecycle.diff)

        def by_source(source: str, *_: object) -> Diff:
            return [{"id": source}], [], {}

        lifecycle.diff_by = by_source
        self.assertEqual(
            lifecycle.process_catalog_diff("GCP", [], {}, NOW), ([{"id": "GCP"}], [], {})
        )
        self.assertEqual(lifecycle.seen.process_catalog_diff.call_count, 2)

        self.assertFalse(lifecycle.has_staged_catalog("entrio"))
        lifecycle.stage_catalog_items("entrio", iter([{"entrioID": "1"}]))
        lifecycle.stage_catalog_items("held", [{"entrioID": "2"}])
        self.assertTrue(lifecycle.has_staged_catalog("entrio"))
        self.assertEqual(sorted(store.staged), ["entrio", "held"])
        lifecycle.native_uncommitted = ["held"]
        self.assertEqual(lifecycle.commit_native_catalogs(), ["held"])
        self.assertEqual(store.committed, {"entrio": [{"entrioID": "1"}]})
        self.assertEqual((sorted(store.staged), sorted(lifecycle.staged_native)), (["held"],) * 2)
        lifecycle.discard_staged_catalogs()
        self.assertEqual((store.staged, lifecycle.staged_native), ({}, {}))
        lifecycle.seen.discard_staged_catalogs.assert_called_once_with()

        lifecycle.uncommitted = ["AWS"]
        self.assertEqual(lifecycle.commit_catalogs(exclude={"GCP"}), ["AWS"])
        lifecycle.seen.commit_catalogs.assert_called_once_with(exclude={"GCP"})

    def test_a_staging_that_fails_is_not_taken_for_staged(self) -> None:
        store = MemoryCatalogs()
        store.cannot_stage = {"entrio"}
        lifecycle = ScriptedLifecycle(store)
        with self.assertRaises(IntegrationError):
            lifecycle.stage_catalog_items("entrio", [{"entrioID": "1"}])
        self.assertFalse(lifecycle.has_staged_catalog("entrio"))
        self.assertEqual(lifecycle.commit_native_catalogs(), [])

    def test_a_scripted_lifecycle_without_a_store_only_records(self) -> None:
        lifecycle = ScriptedLifecycle()
        lifecycle.stage_catalog_items("entrio", [{"entrioID": "1"}])
        self.assertEqual(lifecycle.staged_native, {"entrio": [{"entrioID": "1"}]})
        self.assertEqual(lifecycle.commit_native_catalogs(), [])
        self.assertEqual(lifecycle.staged_native, {})
        lifecycle.stage_catalog_items("entrio", [])
        lifecycle.discard_staged_catalogs()
        self.assertEqual(lifecycle.staged_native, {})


class StorePathTest(ConfigSandbox):
    """Whatever class the store is, its catalogues are staged on disk and read a
    line at a time: the store itself, a subclass of it, and a wrapper."""

    def setUp(self) -> None:
        super().setUp()
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, True)

    def stores(self) -> Iterator[Tuple[str, CatalogStore, DatabricksStore]]:
        """Each kind of store over a folder of its own, and the store on disk
        beneath it, to read what it wrote."""
        for kind in ("itself", "subclass", "wrapper"):
            folder = os.path.join(self.base, kind)
            os.makedirs(folder)
            state_file = os.path.join(folder, "state.json")
            if kind == "subclass":
                disk: DatabricksStore = StoreOfOurOwn(folder, state_file)
            else:
                disk = DatabricksStore(folder, state_file)
            yield kind, (WrappedStore(disk) if kind == "wrapper" else disk), disk

    def staged_files(self, disk: DatabricksStore) -> List[str]:
        return sorted(
            name
            for name in os.listdir(disk.dbfs_base_path)
            if "catalog" in name and not name.endswith("_catalog.jsonl")
        )

    def test_a_diff_is_staged_on_disk_and_committed_by_the_lifecycle(self) -> None:
        for kind, store, disk in self.stores():
            with self.subTest(store=kind):
                disk.save_catalog_stream([stamped({"id": "1", "val": "old"})], "AWS")
                lifecycle = LifecycleOrchestrator(store)
                current = [{"id": "1", "val": "new"}, {"id": "2", "val": "x"}]
                updates, deletes, stale = lifecycle.process_catalog_diff("AWS", current, {}, NOW)
                self.assertEqual(
                    ([item["id"] for item in updates], deletes, stale), (["1", "2"], [], {})
                )
                # Staged beside the catalogue: the catalogue itself is as it was.
                self.assertTrue(lifecycle.has_staged_catalog("AWS"))
                self.assertEqual(len(self.staged_files(disk)), 1)
                self.assertEqual(
                    list(disk.stream_catalog("AWS")), [stamped({"id": "1", "val": "old"})]
                )
                self.assertEqual(
                    list(disk.stream_latest_catalog("AWS")), [stamped(item) for item in current]
                )
                self.assertEqual(lifecycle.commit_catalogs(), [])
                self.assertFalse(lifecycle.has_staged_catalog("AWS"))
                self.assertEqual(self.staged_files(disk), [])
                self.assertEqual(
                    list(disk.stream_catalog("AWS")), [stamped(item) for item in current]
                )
                if isinstance(store, WrappedStore):
                    self.assertEqual(
                        store.asked,
                        ["stream_catalog", "stage_catalog_stream", "commit_staged_catalog"],
                    )

    def test_an_aborted_run_leaves_no_staged_catalogue(self) -> None:
        for kind, store, disk in self.stores():
            with self.subTest(store=kind):
                lifecycle = LifecycleOrchestrator(store)
                lifecycle.process_catalog_diff("AWS", [{"id": "1"}], {}, NOW)
                lifecycle.stage_catalog_items(ENTRIO_CATALOG, [{"entrioID": "e1"}])
                self.assertEqual(len(self.staged_files(disk)), 2)
                lifecycle.discard_staged_catalogs()
                self.assertEqual(self.staged_files(disk), [])
                self.assertEqual(list(disk.stream_catalog("AWS")), [])
                self.assertEqual(lifecycle.commit_catalogs(), [])
                self.assertEqual(lifecycle.commit_native_catalogs(), [])
                self.assertEqual(list(disk.stream_catalog(ENTRIO_CATALOG)), [])

    def test_a_native_delta_reader_stages_what_it_merged(self) -> None:
        for kind, store, disk in self.stores():
            with self.subTest(store=kind):
                disk.save_catalog_stream([{"entrioID": "1", "name": "A"}], ENTRIO_CATALOG)
                lifecycle = LifecycleOrchestrator(store)
                reader = EntrioAlertReader(
                    store, threading.Lock(), logging.getLogger("test.contract"), lifecycle
                )
                reader.merge_into_catalog([{"entrioID": "2", "name": "B"}])
                merged = [{"entrioID": "1", "name": "A"}, {"entrioID": "2", "name": "B"}]
                self.assertEqual(
                    list(disk.stream_catalog(ENTRIO_CATALOG)), [{"entrioID": "1", "name": "A"}]
                )
                self.assertEqual(
                    list(disk.stream_latest_catalog(ENTRIO_CATALOG)),
                    [stamped(item) for item in merged],
                )
                self.assertEqual(lifecycle.commit_native_catalogs(), [])
                self.assertEqual(
                    list(disk.stream_catalog(ENTRIO_CATALOG)), [stamped(item) for item in merged]
                )
                if isinstance(store, WrappedStore):
                    self.assertNotIn("save_catalog_stream", store.asked)

    def test_a_reader_without_a_lifecycle_writes_at_once(self) -> None:
        for kind, store, disk in self.stores():
            with self.subTest(store=kind):
                reader = EntrioAlertReader(
                    store, threading.Lock(), logging.getLogger("test.contract")
                )
                reader.merge_into_catalog([{"entrioID": "2", "name": "B"}])
                self.assertEqual(self.staged_files(disk), [])
                self.assertEqual(
                    list(disk.stream_catalog(ENTRIO_CATALOG)), [{"entrioID": "2", "name": "B"}]
                )

    def test_the_flat_catalogues_read_what_this_run_staged(self) -> None:
        source = DeltaStub("Entrio")
        for kind, store, disk in self.stores():
            with self.subTest(store=kind):
                state = SyncRunState(
                    FakeFlags(),
                    logging.getLogger("test.contract"),
                    MagicMock(),
                    cast(DatabricksStore, store),
                    lambda report: [],
                )
                flat = FlatCatalogues(state, SyncHandoffPublisher(state))
                disk.save_catalog_stream([{"entrioID": "1", "name": "A"}], ENTRIO_CATALOG)
                self.assertEqual(flat.whole(source, {}), [{"entrioID": "1", "name": "A"}])
                state.lifecycle.stage_catalog_items(
                    ENTRIO_CATALOG,
                    [{"entrioID": "1", "name": "A2"}, {"entrioID": "2", "name": "B"}],
                )
                self.assertEqual(
                    flat.whole(source, {"2": NOW.isoformat()}),
                    [stamped({"entrioID": "1", "name": "A2"})],
                )
                state.lifecycle.discard_staged_catalogs()
                self.assertEqual(flat.whole(source, {}), [{"entrioID": "1", "name": "A"}])
                if isinstance(store, WrappedStore):
                    self.assertEqual(
                        [asked for asked in store.asked if asked.startswith("stream")],
                        ["stream_latest_catalog"] * 3,
                    )


if __name__ == "__main__":
    unittest.main()
