import concurrent.futures
import logging
import re
import threading
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union, cast
from unittest.mock import MagicMock, patch

from _ardoq_doubles import OneEnvironment
from _catalog_doubles import ScriptedLifecycle, StoreDouble, doubled, scripted
from _testsupport import ConfigSandbox, FakeFlags, as_mock, make_node

from ardoq_sync.config import Config
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.contract import ReadReport
from ardoq_sync.models import ResourceNode
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.sync import manager_handoff
from ardoq_sync.sync.catalog_ops import (
    ARDOQ_PUSH_THRESHOLD,
    delete_operations,
    resolve_name,
    should_push,
    upsert_operations,
)
from ardoq_sync.sync.connector_discovery import close_quietly, discover_connectors
from ardoq_sync.sync.flat_catalogues import FlatCatalogues
from ardoq_sync.sync.gated_defaults import ardoq_settings
from ardoq_sync.sync.manager import SyncManager
from ardoq_sync.sync.manager_handoff import SyncHandoffPublisher, SyncRunState
from ardoq_sync.sync.manager_trees import TreeSyncRunner
from ardoq_sync.sync.native_delta import (
    ENTRIO_CATALOG,
    MAX_PROCESSED_ALERT_IDS,
    EntrioAlertReader,
    alert_id,
)
from ardoq_sync.sync.run_switches import PinnedFlags
from ardoq_sync.sync.tree_copy import read_tree
from ardoq_sync.utils.exceptions import (
    APIError,
    AuthenticationError,
    ConfigurationError,
)
from ardoq_sync.utils.timeutils import utc_now


class StubConnector(SourceConnector):
    """Connector double with no native delta support."""

    def __init__(
        self,
        name: str = "Stub",
        data: Optional[List[Dict[str, Any]]] = None,
        workspace: str = "ws-stub",
    ):
        super().__init__(source_name=name)
        self._data = data or []
        self._workspace = workspace

    def fetch_data(self):
        return self._data

    def get_ardoq_workspace_id(self):
        return self._workspace

    @property
    def report(self) -> ReadReport:
        """What the stub reports of its read; a test sets it."""
        return self.read_report()

    @report.setter
    def report(self, report: ReadReport) -> None:
        self._report = report

    @classmethod
    def create(cls, flags: Any, session: Any = None, settings: Any = None):
        return cls()


class TreeStub(StubConnector):
    """A connector that also serves a resource tree, or raises ``tree`` when it is an error."""

    def __init__(
        self,
        tree: Union[List[ResourceNode], Exception],
        name: str = "Stub",
        workspace: str = "ws-stub",
    ) -> None:
        super().__init__(name=name, workspace=workspace)
        self.tree = tree

    def fetch_resource_tree(self) -> List[ResourceNode]:
        if isinstance(self.tree, Exception):
            raise self.tree
        return self.tree


class FailingFetch(StubConnector):
    """A connector whose extraction raises."""

    def fetch_data(self) -> List[Dict[str, Any]]:
        raise APIError(f"{self.source_name} Fetch Failed: denied")


def bare_manager(connectors: Optional[List[Any]] = None, flags: Optional[FakeFlags] = None):
    """Builds a SyncManager without touching DBFS, Ardoq or LaunchDarkly."""
    mgr = SyncManager.__new__(SyncManager)
    mgr._source_filter = None
    store = StoreDouble()
    mgr.state = SyncRunState(
        flags or FakeFlags(),
        logging.getLogger("test.SyncManager"),
        MagicMock(),
        cast(DatabricksStore, store),
        mgr._exposure_rows,
    )
    mgr.handoff = SyncHandoffPublisher(mgr.state)
    mgr.trees = TreeSyncRunner(mgr.state, mgr.handoff)
    mgr.flat = FlatCatalogues(mgr.state, mgr.handoff)
    mgr.state.lifecycle = ScriptedLifecycle(store)
    mgr.state.threat_engine = MagicMock()
    mgr.state.threat_engine.process.return_value = []
    mgr.state.ardoq = cast(Any, OneEnvironment())
    mgr.state.connectors = connectors if connectors is not None else []
    mgr._warehouse = None
    return mgr


class _WatchedLock:
    """A lock that fails a write to the sets it guards made without it held."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.held = False
        self.entered = 0

    def __enter__(self) -> "_WatchedLock":
        self._lock.acquire()
        self.held, self.entered = True, self.entered + 1
        return self

    def __exit__(self, *_: object) -> None:
        self.held = False
        self._lock.release()


_SET_WRITES = (
    "add",
    "update",
    "discard",
    "remove",
    "pop",
    "clear",
    "difference_update",
    "intersection_update",
    "symmetric_difference_update",
    "__ior__",
    "__iand__",
    "__isub__",
    "__ixor__",
)


class _GuardedSet(Set[str]):
    """A set every write to which, by method or by operator, needs the lock held."""

    def __init__(self, lock: _WatchedLock) -> None:
        super().__init__()
        self.lock = lock


def _guarded(name: str) -> Callable[..., Any]:
    write: Callable[..., Any] = getattr(set, name)

    def guarded(self: _GuardedSet, *arguments: Any) -> Any:
        assert self.lock.held, "written without the lock"
        return write(self, *arguments)

    return guarded


for _name in _SET_WRITES:
    setattr(_GuardedSet, _name, _guarded(_name))


class TestRunFailuresAreRecordedUnderTheLock(ConfigSandbox):
    """Sources are read and their trees built on worker threads; some of the
    writes to the run's failure sets took its lock and others did not."""

    def setUp(self) -> None:
        super().setUp()
        self.unreadable = TreeStub(RuntimeError("down"), "AWS", workspace="ws-aws")
        self.refused = TreeStub([make_node("n1", "web")], "Azure", workspace="ws-azure")
        self.mgr = bare_manager(
            [self.unreadable, self.refused],
            FakeFlags(**{"feature.model_aligner.enabled": False}),
        )
        self.lock = _WatchedLock()
        state: Any = self.mgr.state
        state.results_lock = self.lock
        for name in ("failed_sources", "failed_trees", "push_failures"):
            setattr(state, name, _GuardedSet(self.lock))

    def sets(self) -> Tuple[Set[str], Set[str], Set[str]]:
        state = self.mgr.state
        return set(state.failed_sources), set(state.failed_trees), set(state.push_failures)

    def test_a_read_failure_marks_the_source_and_its_tree_when_it_was_the_tree(self) -> None:
        self.mgr.state.record_read_failure("AWS")
        self.assertEqual(self.sets(), ({"AWS"}, set(), set()))
        self.mgr.state.record_read_failure("Azure", tree=True)
        self.assertEqual(self.sets(), ({"AWS", "Azure"}, {"Azure"}, set()))
        self.assertEqual(self.lock.entered, 2)

    def test_a_push_failure_leaves_what_was_read_standing(self) -> None:
        self.mgr.state.record_push_failure(iter(["AWS", "GitHub"]))
        self.assertEqual(self.sets(), (set(), set(), {"AWS", "GitHub"}))
        self.mgr.state.record_push_failure(["Azure"], tree=True)
        self.assertEqual(self.sets(), (set(), {"Azure"}, {"AWS", "GitHub", "Azure"}))
        self.mgr.state.record_push_failure([])
        self.assertEqual(self.lock.entered, 3)

    def test_no_write_to_a_failure_set_gets_past_the_guard(self) -> None:
        guarded = _GuardedSet(self.lock)
        writes: Tuple[Callable[[], Any], ...] = (
            lambda: guarded.add("a"),
            lambda: guarded.update(["a"]),
            lambda: guarded.discard("a"),
            lambda: guarded.remove("a"),
            lambda: guarded.pop(),
            lambda: guarded.clear(),
            lambda: guarded.difference_update(["a"]),
            lambda: guarded.intersection_update(["a"]),
            lambda: guarded.symmetric_difference_update(["a"]),
            lambda: guarded.__ior__({"a"}),
            lambda: guarded.__iand__({"a"}),
            lambda: guarded.__isub__({"a"}),
            lambda: guarded.__ixor__({"a"}),
        )
        self.assertEqual(len(writes), len(_SET_WRITES))
        for write in writes:
            with self.assertRaises(AssertionError):
                write()
        with self.lock:
            guarded |= {"a"}
            guarded.add("b")
        self.assertEqual(set(guarded), {"a", "b"})

    def test_a_tree_that_cannot_be_read_or_pushed_is_recorded_with_the_lock_held(self) -> None:
        as_mock(self.mgr.state.ardoq.push_model_tree).side_effect = RuntimeError("refused")
        with self.assertLogs("test.SyncManager", "ERROR"):
            self.mgr.trees.push_model_trees()
        self.assertEqual(self.sets(), ({"AWS"}, {"AWS", "Azure"}, {"Azure"}))

    def test_only_the_run_state_writes_its_failure_sets(self) -> None:
        methods = "|".join(name for name in _SET_WRITES if not name.startswith("__"))
        written = re.compile(
            r"\.(?:failed_sources|failed_trees|push_failures)"
            rf"(?:\.(?:{methods})\(|\s*(?:\|=|&=|-=|\^=))"
        )
        own = Path(manager_handoff.__file__)
        found = {
            path.name: len(written.findall(path.read_text(encoding="utf-8")))
            for path in sorted(own.parent.glob("*.py"))
        }
        self.assertEqual({name: count for name, count in found.items() if count}, {own.name: 4})


class TestNameResolution(unittest.TestCase):
    def test_prefers_the_normalised_name(self):
        self.assertEqual(resolve_name({"normalizedName": "Acme", "name": "Acme Inc"}), "Acme")

    def test_falls_through_the_alternatives(self):
        self.assertEqual(resolve_name({"displayName": "D"}), "D")
        self.assertEqual(resolve_name({"display_name": "S"}), "S")

    def test_returns_none_when_unnamed(self):
        self.assertIsNone(resolve_name({"id": "1"}))


class TestOperationMapping(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-1"
        self.mgr = bare_manager()

    def test_upserts_are_scoped_to_the_workspace(self):
        ops = upsert_operations([{"name": "App"}], "ws1")
        self.assertEqual(ops[0]["op"], "upsert")
        self.assertEqual(ops[0]["match"]["where"], {"rootWorkspace": "ws1", "name": "App"})
        self.assertEqual(ops[0]["data"]["typeId"], "ct-1")

    def test_unnamed_items_produce_no_operations(self):
        self.assertEqual(upsert_operations([{"id": "1"}], "ws1"), [])
        self.assertEqual(delete_operations([{"id": "1"}], "ws1"), [])

    def test_deletes_match_on_workspace_and_name(self):
        ops = delete_operations([{"name": "App"}], "ws1")
        self.assertEqual(ops[0]["op"], "delete")
        self.assertEqual(ops[0]["match"]["where"], {"rootWorkspace": "ws1", "name": "App"})

    def test_descriptions_name_the_source_and_claim_no_tool(self):
        description = upsert_operations([{"name": "App", "type": "Server"}], "ws1", "Entrio")[0][
            "data"
        ]["description"]
        self.assertEqual(description, "Synced from Entrio. Type: Server")
        self.assertNotIn("Maintained By", description)


class TestContentHashing(ConfigSandbox):
    def test_alert_id_prefers_explicit_identifiers(self):
        self.assertEqual(alert_id({"id": "a1", "name": "x"}), "a1")

    def test_alert_id_falls_back_to_a_content_hash(self):
        digest = alert_id({"payload": "x"})
        self.assertEqual(len(digest), 64)
        self.assertEqual(digest, alert_id({"payload": "x"}))


class TestPushScheduling(ConfigSandbox):
    def setUp(self):
        super().setUp()
        self.mgr = bare_manager()
        self.now = utc_now()

    def test_nothing_pending_means_no_push(self):
        self.assertFalse(should_push({}, {}, None, self.now))
        self.assertFalse(should_push({"s": []}, {"s": []}, None, self.now))

    def test_first_ever_push_happens_immediately(self):
        self.assertTrue(should_push({"s": [{"name": "a"}]}, {}, None, self.now))

    def test_volume_threshold_forces_a_push(self):
        buffers = {"s": [{"name": "a"}] * ARDOQ_PUSH_THRESHOLD}
        recent = (self.now - timedelta(seconds=5)).isoformat()
        self.assertTrue(should_push(buffers, {}, recent, self.now))

    def test_recent_push_defers_a_small_batch(self):
        recent = (self.now - timedelta(minutes=1)).isoformat()
        self.assertFalse(should_push({"s": [{"name": "a"}]}, {}, recent, self.now))

    def test_elapsed_interval_releases_a_small_batch(self):
        stale = (self.now - timedelta(minutes=30)).isoformat()
        self.assertTrue(should_push({"s": [{"name": "a"}]}, {}, stale, self.now))

    def test_corrupt_last_push_timestamp_is_treated_as_never(self):
        self.assertTrue(should_push({"s": [{"name": "a"}]}, {}, "garbage", self.now))

    def test_naive_stored_timestamps_do_not_raise(self):
        naive = self.now.replace(tzinfo=None) - timedelta(minutes=30)
        self.assertTrue(should_push({"s": [{"name": "a"}]}, {}, naive.isoformat(), self.now))


class TestPushPending(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-1"
        self.connector = StubConnector(name="Stub", workspace="ws-stub")
        self.mgr = bare_manager([self.connector])

    def test_buffers_are_cleared_after_a_successful_push(self):
        buffers = {"Stub": [{"name": "App"}]}
        self.mgr.flat.push_pending(buffers, {})
        self.assertEqual(buffers["Stub"], [])
        as_mock(self.mgr.state.ardoq.push_batch).assert_called_once()

    def test_buffers_are_retained_when_the_push_fails(self):
        # Losing the buffer would silently drop the changes for good.
        as_mock(self.mgr.state.ardoq.push_batch).side_effect = RuntimeError("ardoq down")
        buffers = {"Stub": [{"name": "App"}]}
        self.mgr.flat.push_pending(buffers, {})
        self.assertEqual(buffers["Stub"], [{"name": "App"}])

    def test_buffers_for_disabled_connectors_are_retained(self):
        buffers = {"Retired": [{"name": "App"}]}
        self.mgr.flat.push_pending(buffers, {})
        as_mock(self.mgr.state.ardoq.push_batch).assert_not_called()
        self.assertEqual(buffers["Retired"], [{"name": "App"}])

    def test_deletes_are_pushed_too(self):
        deletes = {"Stub": [{"name": "Gone"}]}
        self.mgr.flat.push_pending({}, deletes)
        ops = as_mock(self.mgr.state.ardoq.push_batch).call_args.args[0]
        self.assertEqual(ops[0]["op"], "delete")
        self.assertEqual(
            as_mock(self.mgr.state.ardoq.push_batch).call_args.kwargs["deletion_reason"],
            "catalog_gc",
        )


class TreeStubConnector(StubConnector):
    """A connector that builds a model tree."""

    def fetch_resource_tree(self) -> List[ResourceNode]:
        return []


class TestTreeSourcesAreNotPushedFlat(ConfigSandbox):
    """A tree source's catalogue changes were also pushed as flat
    components without provenance, before its tree, which the aligner then took for
    hand-made components."""

    def setUp(self) -> None:
        super().setUp()
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-1"
        self.tree, self.flat = TreeStubConnector(name="Azure"), StubConnector(name="Entrio")
        self.mgr = bare_manager([self.tree, self.flat])
        scripted(self.mgr.state.lifecycle).diff = (
            [{"name": "u"}],
            [{"name": "d"}],
            {"stale": "2026-01-01T00:00:00+00:00"},
        )

    def test_only_a_treeless_source_is_buffered(self) -> None:
        buffers: Dict[str, List[Any]] = {}
        deletes: Dict[str, List[Any]] = {}
        stale: Dict[str, Dict[str, Any]] = {}
        self.mgr._run_connectors(utc_now(), None, set(), stale, buffers, deletes)
        self.assertEqual((sorted(buffers), sorted(deletes)), (["Entrio"], ["Entrio"]))
        self.assertEqual(sorted(stale), ["Azure", "Entrio"])

    def test_items_an_earlier_release_buffered_for_a_tree_source_are_dropped(self) -> None:
        buffers = {"Azure": [{"name": "App"}], "Entrio": [{"name": "Vendor"}]}
        self.mgr.flat.push_pending(buffers, {})
        self.assertEqual(buffers, {"Azure": [], "Entrio": []})
        pushed = [c.args[1] for c in as_mock(self.mgr.state.ardoq.push_batch).call_args_list]
        self.assertEqual(pushed, ["ws-stub"])
        self.assertEqual(as_mock(self.mgr.state.ardoq.push_batch).call_count, 1)


class TestConnectorExecution(ConfigSandbox):
    def test_no_connectors_does_not_crash(self):
        # ThreadPoolExecutor(max_workers=0) raises ValueError.
        mgr = bare_manager([])
        mgr._run_connectors(utc_now(), None, set(), {}, {}, {})

    def test_results_are_merged_per_source(self) -> None:
        mgr = bare_manager([StubConnector(name="A"), StubConnector(name="B")])
        scripted(mgr.state.lifecycle).diff = (
            [{"name": "u"}],
            [{"name": "d"}],
            {"stale-1": "2024-01-01T00:00:00+00:00"},
        )
        buffers: Dict[str, List[Any]] = {}
        deletes: Dict[str, List[Any]] = {}
        stale: Dict[str, Dict[str, Any]] = {}
        mgr._run_connectors(utc_now(), None, set(), stale, buffers, deletes)
        self.assertEqual(sorted(buffers), ["A", "B"])
        self.assertEqual(sorted(deletes), ["A", "B"])
        self.assertEqual(sorted(stale), ["A", "B"])

    def test_one_failing_connector_does_not_stop_the_others(self) -> None:
        good, bad = StubConnector(name="Good"), StubConnector(name="Bad")
        mgr = bare_manager([bad, good])

        def diff(
            source_name: str, *args: Any, **kwargs: Any
        ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, str]]:
            if source_name == "Bad":
                raise RuntimeError("extraction failed")
            return ([{"name": "u"}], [], {})

        scripted(mgr.state.lifecycle).diff_by = diff
        buffers: Dict[str, List[Any]] = {}
        mgr._run_connectors(utc_now(), None, set(), {}, buffers, {})
        self.assertEqual(list(buffers), ["Good"])

    def test_a_buffer_carried_across_runs_holds_each_item_once(self) -> None:
        mgr = bare_manager([StubConnector(name="A")])
        scripted(mgr.state.lifecycle).diff = (
            [{"id": "1", "v": "new"}, {"name": "two", "v": "new"}],
            [{"id": "9"}],
            {},
        )
        buffers: Dict[str, List[Any]] = {
            "A": [{"id": "1", "v": "old"}, {"id": "3"}, {"name": "two", "v": "old"}, "unkeyed"]
        }
        deletes: Dict[str, List[Any]] = {"A": [{"id": "9"}]}
        mgr._run_connectors(utc_now(), None, set(), {}, buffers, deletes)
        self.assertEqual(
            buffers["A"],
            [{"id": "3"}, {"id": "1", "v": "new"}, {"name": "two", "v": "new"}, "unkeyed"],
        )
        self.assertEqual(deletes["A"], [{"id": "9"}])

    def test_raw_payload_is_archived_before_diffing(self):
        connector = StubConnector(name="A", data=[{"id": "1"}])
        mgr = bare_manager([connector])
        mgr._process_connector(connector, utc_now(), None, set(), {})
        as_mock(mgr.state.store.write_source_raw).assert_called_once_with("A", [{"id": "1"}])


class TestModelTreePush(ConfigSandbox):
    def setUp(self):
        super().setUp()
        self.connector = TreeStub([make_node("n1", "Root")], name="Tree", workspace="ws-tree")
        self.mgr = bare_manager([self.connector])

    def test_tree_is_pushed_to_the_connector_workspace(self):
        self.mgr.state.flags = FakeFlags(**{"feature.model_aligner.enabled": False})
        self.mgr.trees.push_model_trees()
        self.assertEqual(as_mock(self.mgr.state.ardoq.push_model_tree).call_args.args[1], "ws-tree")

    def test_tree_is_pushed_exactly_once_per_connector(self):
        # Regression: manager and aligner both pushed the tree.
        self.mgr.trees.push_model_trees()
        self.assertEqual(as_mock(self.mgr.state.ardoq.push_model_tree).call_count, 1)

    def test_the_aligner_owns_the_push_when_enabled(self):
        with patch("ardoq_sync.sync.manager_trees.ModelAligner") as aligner_cls:
            self.mgr.trees.push_model_trees()
        aligner_cls.return_value.align_workspace.assert_called_once()
        as_mock(self.mgr.state.ardoq.push_model_tree).assert_not_called()

    def test_connectors_without_a_tree_are_skipped(self):
        mgr = bare_manager([StubConnector(name="Flat")])
        mgr.trees.push_model_trees()
        as_mock(mgr.state.ardoq.push_model_tree).assert_not_called()

    def test_empty_tree_is_not_pushed(self):
        self.connector.tree = []
        self.mgr.trees.push_model_trees()
        as_mock(self.mgr.state.ardoq.push_model_tree).assert_not_called()

    def _empty_source(self, orphan_deletion: bool, held_in_ardoq: int) -> Any:
        """A manager whose one source returns no tree, with the real aligner."""
        connector = TreeStub([], name="AWS", workspace="ws-aws")
        flags = FakeFlags(**{"feature.aligner_orphan_deletion.enabled": orphan_deletion})
        mgr = bare_manager([connector], flags)
        mgr.state.orphan_marks = {}
        as_mock(mgr.state.ardoq.fetch_components).return_value = [
            {
                "_id": f"c{index}",
                "name": f"bucket-{index}",
                "description": "Text\n\nSource: AWS | Type: AWS-S3-Bucket",
            }
            for index in range(held_in_ardoq)
        ]
        return mgr

    def test_a_source_that_drops_to_none_is_not_taken_as_read(self):
        # With orphan deletion on the breaker holds the source back; with it off
        # no breaker runs, and the empty read was staged as the source's whole
        # catalogue, which marked every record of it absent.
        for orphan_deletion in (True, False):
            with self.subTest(orphan_deletion=orphan_deletion):
                mgr = self._empty_source(orphan_deletion, held_in_ardoq=10)
                with self.assertLogs(level="WARNING"):
                    mgr.trees.push_model_trees()
                self.assertEqual(mgr.state.withheld_this_run, {"AWS"})
                as_mock(mgr.state.store.write_source_raw).assert_not_called()
                as_mock(mgr.state.ardoq.push_model_tree).assert_not_called()
                as_mock(mgr.state.ardoq.delete_components).assert_not_called()

    def test_a_source_with_nothing_before_and_nothing_now_is_read_as_empty(self):
        for orphan_deletion in (True, False):
            with self.subTest(orphan_deletion=orphan_deletion):
                mgr = self._empty_source(orphan_deletion, held_in_ardoq=0)
                mgr.trees.push_model_trees()
                self.assertEqual(mgr.state.withheld_this_run, set())
                as_mock(mgr.state.store.write_source_raw).assert_called_once_with("AWS_tree", [])

    def test_an_empty_source_is_judged_the_same_with_the_aligner_off(self):
        # With the aligner off nothing read the workspace, so a source that owned
        # nothing was held back on every run and its empty read never staged.
        cases: List[Tuple[int, Set[str]]] = [(0, set()), (3, {"AWS"})]
        for held, withheld in cases:
            with self.subTest(held_in_ardoq=held):
                mgr = self._empty_source(True, held_in_ardoq=held)
                mgr.state.flags = FakeFlags(**{"feature.model_aligner.enabled": False})
                if withheld:
                    with self.assertLogs(level="WARNING"):
                        mgr.trees.push_model_trees()
                else:
                    mgr.trees.push_model_trees()
                self.assertEqual(mgr.state.withheld_this_run, withheld)
                self.assertEqual(as_mock(mgr.state.store.write_source_raw).called, not withheld)
                as_mock(mgr.state.ardoq.delete_components).assert_not_called()
                as_mock(mgr.state.ardoq.delete_owned_components).assert_not_called()

    def test_an_empty_source_whose_workspace_cannot_be_read_is_held_back(self):
        mgr = self._empty_source(True, held_in_ardoq=0)
        as_mock(mgr.state.ardoq.fetch_components).side_effect = APIError("unavailable")
        with self.assertLogs(level="WARNING"):
            mgr.trees.push_model_trees()
        self.assertEqual(mgr.state.withheld_this_run, {"AWS"})
        as_mock(mgr.state.store.write_source_raw).assert_not_called()

    def test_disabled_aligner_still_pushes_once(self):
        self.mgr.state.flags = FakeFlags(**{"feature.model_aligner.enabled": False})
        self.mgr.trees.push_model_trees()
        self.assertEqual(as_mock(self.mgr.state.ardoq.push_model_tree).call_count, 1)

    def test_threat_engine_failure_does_not_block_the_push(self):
        cloud = TreeStub([make_node("n1", "Root", source="AWS")], name="AWS", workspace="ws-aws")
        mgr = bare_manager([cloud], FakeFlags(**{"feature.model_aligner.enabled": False}))
        as_mock(mgr.state.threat_engine.process).side_effect = RuntimeError("rules broken")
        with self.assertLogs("test.SyncManager", "ERROR"):
            mgr.trees.push_model_trees()
        as_mock(mgr.state.ardoq.push_model_tree).assert_called_once()
        # A source the engine could not evaluate keeps the links it has.
        self.assertEqual(mgr.state.threat_matches, {})

    def test_a_failing_connector_does_not_stop_the_rest(self):
        broken = TreeStub(RuntimeError("boom"), name="Broken")
        mgr = bare_manager(
            [broken, self.connector], flags=FakeFlags(**{"feature.model_aligner.enabled": False})
        )
        mgr.trees.push_model_trees()
        as_mock(mgr.state.ardoq.push_model_tree).assert_called_once()

    def test_with_either_switch_off_the_aligner_pushes_and_judges_nothing(self):
        for flag in ("feature.model_aligner.enabled", "feature.aligner_orphan_deletion.enabled"):
            with self.subTest(flag):
                self.mgr.state.flags = FakeFlags(**{flag: False})
                self.mgr.state.orphan_marks = {"ws-tree|Tree": {"gone": "2026-01-01T00:00:00"}}
                with patch("ardoq_sync.sync.manager_trees.ModelAligner") as aligner_cls:
                    self.mgr.trees.push_model_trees()
                aligner_cls.return_value.align_workspace.assert_called_once()
                self.assertIs(aligner_cls.call_args.args[4], False)


class EntrioStub(StubConnector):
    """A stub the manager takes for the Entrio connector, by its module."""

    __module__ = "ardoq_sync.connectors.entrio"


class TestConstruction(ConfigSandbox):
    """Every other test builds the manager with __new__, so the
    constructor itself ran in no test."""

    def build(self, sources: Optional[List[str]] = None, enricher: Any = None):
        aws, entrio = StubConnector("AWS"), EntrioStub("Entrio")
        warehouse = MagicMock()

        def asks_for_the_warehouse(
            flags: Any, store: Any, warehouse: Callable[[], Any], settings: Any
        ) -> None:
            warehouse()

        seams = {
            "DatabricksStore": MagicMock(),
            "discover_connectors": MagicMock(return_value=[aws, entrio]),
            "build_enricher": enricher or MagicMock(return_value=None),
            "build_publisher": MagicMock(side_effect=asks_for_the_warehouse),
            "build_read_model_publisher": MagicMock(side_effect=asks_for_the_warehouse),
            "configured_warehouse_client": MagicMock(return_value=warehouse),
            "ArdoqMultiClient": MagicMock(),
        }
        patches = [patch(f"ardoq_sync.sync.manager.{name}", mock) for name, mock in seams.items()]
        patches.append(
            patch("ardoq_sync.canonical.orchestrator.build_canonical_publisher", return_value=None)
        )
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        flags = FakeFlags()
        return SyncManager(flags, sources=sources), seams, (aws, entrio), flags

    def test_the_constructor_wires_its_collaborators(self) -> None:
        mgr, seams, (aws, entrio), flags = self.build()
        self.assertEqual(mgr.state.connectors, [aws, entrio])
        self.assertIs(mgr.state.entrio_connector, entrio)
        self.assertEqual(mgr.state.withheld, {})
        self.assertIsNone(mgr.state.intel_enricher)
        self.assertIsNone(mgr.state.uc_publisher)
        self.assertIsNone(mgr.state.canonical)
        self.assertIsNone(mgr.state.read_model)
        # Built without settings, the manager hands none on: each part reads Config.
        # The Ardoq clients take those in force, without the eight rotation fields
        # while the feature is off, so the sync neither writes nor empties them.
        handed = seams["ArdoqMultiClient"].call_args
        # Every part reads the flags a run reads once as it first found them.
        (pinned,) = handed.args
        self.assertIsInstance(pinned, PinnedFlags)
        self.assertIs(seams["discover_connectors"].call_args.args[0], pinned)
        self.assertEqual(handed.kwargs["settings"], ardoq_settings(flags, Config.current()))
        self.assertNotIn("active_state", handed.kwargs["settings"].attribute_registry)
        # Two publishers asked for the warehouse; one client was built.
        seams["configured_warehouse_client"].assert_called_once_with(None)
        self.assertIs(mgr.state.store, seams["DatabricksStore"].return_value)

    def test_a_source_filter_keeps_the_excluded_connectors_for_closing(self) -> None:
        mgr, _, (aws, entrio), _ = self.build(sources=["aws"])
        self.assertEqual(mgr.state.connectors, [aws])
        self.assertEqual(mgr.state.excluded, [entrio])
        with self.assertRaises(ConfigurationError):
            self.build(sources=["github"])

    def test_a_failed_enrichment_set_up_leaves_the_sync_running(self) -> None:
        with self.assertLogs("ardoq_sync.sync.manager.SyncManager", "ERROR"):
            mgr, *_ = self.build(enricher=MagicMock(side_effect=RuntimeError("no key")))
        self.assertIsNone(mgr.state.intel_enricher)


class TestSharedWarehouse(ConfigSandbox):
    def test_the_publishers_share_one_warehouse_client(self) -> None:
        mgr = bare_manager()
        client = MagicMock()
        with patch(
            "ardoq_sync.sync.manager.configured_warehouse_client", return_value=client
        ) as build:
            self.assertIs(mgr._shared_warehouse(), client)
            self.assertIs(mgr._shared_warehouse(), client)
        build.assert_called_once_with(None)


class TestStatePersistence(ConfigSandbox):
    def test_run_persists_the_expected_state_keys(self):
        mgr = bare_manager([DeltaStub("Entrio")])
        mgr.run()
        state = as_mock(mgr.state.store.save_state).call_args.args[0]
        for key in (
            "last_run_timestamp",
            "last_processed_date",
            "processed_alert_ids",
            "pending_buffers",
            "pending_deletes",
            "stale_items",
            "last_ardoq_push_timestamp",
        ):
            self.assertIn(key, state)

    def test_catalogs_are_committed_only_after_the_state_is_saved(self):
        mgr = bare_manager([])
        order = MagicMock()
        order.attach_mock(as_mock(mgr.state.store.save_state), "save_state")
        order.attach_mock(scripted(mgr.state.lifecycle).seen.commit_catalogs, "commit_catalogs")
        order.attach_mock(
            scripted(mgr.state.lifecycle).seen.commit_native_catalogs, "commit_native"
        )
        mgr.run()
        self.assertEqual(
            [call[0] for call in order.mock_calls],
            ["commit_native", "save_state", "commit_catalogs"],
        )

    def test_a_native_catalog_that_was_not_written_records_none_of_its_alerts(self):
        mgr = bare_manager([DeltaStub("Entrio"), StubConnector("Azure")])
        today = utc_now().strftime("%Y-%m-%d")
        as_mock(mgr.state.store.load_state).return_value = {
            "last_processed_date": today,
            "last_run_timestamp": "2026-12-01T00:00:00+00:00",
            "processed_alert_ids": ["before"],
        }
        scripted(mgr.state.lifecycle).native_uncommitted = ["entrio"]

        def run_connectors(
            now: datetime,
            last_run: Any,
            alerts: Set[Any],
            stale: Dict[str, Any],
            buffers: Dict[str, Any],
            deletes: Dict[str, Any],
        ):
            alerts.add("read-this-run")

        with (
            patch.object(mgr, "_run_connectors", side_effect=run_connectors),
            self.assertLogs("test.SyncManager", "ERROR"),
        ):
            mgr.run()
        saved = as_mock(mgr.state.store.save_state).call_args.args[0]
        self.assertEqual(saved["processed_alert_ids"], ["before"])
        # The window stays where it was, so the alert is read again.
        self.assertEqual(saved["last_run_timestamp"], "2026-12-01T00:00:00+00:00")
        self.assertIn("Entrio", mgr.state.failed_sources)
        as_mock(mgr.state.audit.log).assert_any_call(
            "run.native_catalog.failure", run_id=mgr.state.run_id, catalogs=["entrio"]
        )

    def test_no_catalog_is_committed_when_the_state_cannot_be_saved(self):
        mgr = bare_manager([])
        as_mock(mgr.state.store.save_state).side_effect = RuntimeError("state too large")
        with self.assertRaises(RuntimeError):
            mgr.run()
        scripted(mgr.state.lifecycle).seen.commit_catalogs.assert_not_called()

    def test_alert_cache_resets_on_a_new_day(self):
        mgr = bare_manager([DeltaStub("Entrio")])
        as_mock(mgr.state.store.load_state).return_value = {
            "last_processed_date": "1999-01-01",
            "processed_alert_ids": ["old-1", "old-2"],
        }
        mgr.run()
        self.assertEqual(
            as_mock(mgr.state.store.save_state).call_args.args[0]["processed_alert_ids"], []
        )

    def test_the_alert_cache_is_bounded(self):
        mgr = bare_manager([DeltaStub("Entrio")])
        ids = {f"a-{i:06d}" for i in range(MAX_PROCESSED_ALERT_IDS + 10)}
        with self.assertLogs("test.SyncManager", "WARNING"):
            recorded = mgr.flat.alert_window(utc_now(), "2026-11-20", ids)
        self.assertEqual(len(recorded["processed_alert_ids"]), MAX_PROCESSED_ALERT_IDS)
        self.assertLessEqual(set(recorded["processed_alert_ids"]), ids)

    def test_alert_cache_survives_within_the_same_day(self):
        mgr = bare_manager([DeltaStub("Entrio")])
        as_mock(mgr.state.store.load_state).return_value = {
            "last_processed_date": utc_now().strftime("%Y-%m-%d"),
            "processed_alert_ids": ["keep-1"],
        }
        mgr.run()
        saved = as_mock(mgr.state.store.save_state).call_args.args[0]
        self.assertEqual(saved["processed_alert_ids"], ["keep-1"])

    def test_run_publishes_to_unity_catalog_after_saving_state(self) -> None:
        mgr = bare_manager([StubConnector("azure"), StubConnector("github")])
        mgr.state.uc_publisher = MagicMock()
        order: List[str] = []

        def record(step: str) -> Callable[..., None]:
            def side_effect(*args: Any, **kwargs: Any) -> None:
                order.append(step)

            return side_effect

        as_mock(mgr.state.store.save_state).side_effect = record("state")
        as_mock(mgr.state.uc_publisher).publish.side_effect = record("publish")
        as_mock(mgr.state.store.load_state).return_value = {
            "pending_deletes": {"github": [{"id": "gone"}]},
            "last_ardoq_push_timestamp": utc_now().isoformat(),
        }
        mgr.run()
        self.assertEqual(order, ["state", "publish"])
        sources, stale, _, pending = mgr.state.uc_publisher.publish.call_args.args
        self.assertEqual(sorted(sources), ["azure", "github"])
        self.assertIsInstance(stale, dict)
        self.assertEqual(pending, {"azure": 0, "github": 1})

    def test_a_failed_source_keeps_its_last_published_catalogue(self):
        # A failed source's cached catalogue was published again,
        # with this run's time, as if it had just been read.
        mgr = bare_manager([StubConnector("azure"), FailingFetch("github")])
        mgr.state.uc_publisher = MagicMock()
        with self.assertLogs("test.SyncManager", "ERROR"):
            mgr.run()
        sources = mgr.state.uc_publisher.publish.call_args.args[0]
        self.assertEqual(sources, ["azure"])

    def test_one_run_id_joins_audit_events_and_the_published_run(self):
        mgr = bare_manager([])
        mgr.state.uc_publisher = MagicMock()
        mgr.run()
        events = {c.args[0]: c.kwargs for c in as_mock(mgr.state.audit.log).call_args_list}
        run_id = events["run.start"]["run_id"]
        self.assertRegex(run_id, r"^\d{8}T\d{6}Z-[0-9a-f]{8}$")
        self.assertEqual(events["run.complete"]["run_id"], run_id)
        self.assertEqual(mgr.state.uc_publisher.publish.call_args.kwargs["run_id"], run_id)

    def test_a_completed_run_names_the_sources_that_failed(self):
        healthy, broken = StubConnector("Azure"), FailingFetch("AWS")
        mgr = bare_manager([healthy, broken])
        with self.assertLogs("test.SyncManager", "WARNING") as logs:
            mgr.run()
        events = {c.args[0]: c.kwargs for c in as_mock(mgr.state.audit.log).call_args_list}
        self.assertEqual(events["run.complete"]["failed_sources"], "AWS")
        self.assertIn("AWS did not finish", "\n".join(logs.output))

        clean = bare_manager([StubConnector("Azure")])
        clean.run()
        events = {c.args[0]: c.kwargs for c in as_mock(clean.state.audit.log).call_args_list}
        self.assertEqual(events["run.complete"]["failed_sources"], "none")

    def test_a_tree_that_cannot_be_read_loses_the_source_not_the_run(self):
        # Ardoq refused nothing: a source that could not be read is a failed source,
        # as when its extraction fails, and a scheduled run of several goes on.
        mgr = bare_manager(
            [TreeStub(APIError("GitHub repo fetch failed"), name="GitHub"), StubConnector()]
        )
        with self.assertLogs("test.SyncManager", "ERROR"):
            mgr.run()
        events = {c.args[0]: c.kwargs for c in as_mock(mgr.state.audit.log).call_args_list}
        self.assertEqual(events["run.complete"]["failed_sources"], "GitHub")
        self.assertEqual(mgr.state.push_failures, set())
        self.assertEqual(mgr.state.failed_sources, {"GitHub"})

    def test_a_source_read_only_as_a_tree_counts_its_nodes_as_extracted(self):
        tree = [ResourceNode(id="a", name="A", depth=0, source="VMware")]
        mgr = bare_manager([TreeStub(tree, name="VMware")])
        mgr.run()
        self.assertEqual(mgr.state.extracted["VMware"], 1)

    def test_a_crashed_run_is_audited_and_re_raised(self):
        mgr = bare_manager([])
        as_mock(mgr.state.store.load_state).side_effect = RuntimeError("state unreadable")
        with self.assertRaises(RuntimeError):
            mgr.run()
        start, failure = as_mock(mgr.state.audit.log).call_args_list
        self.assertEqual(failure.args, ("run.failure",))
        self.assertEqual(failure.kwargs["error"], "state unreadable")
        self.assertEqual(failure.kwargs["run_id"], start.kwargs["run_id"])

    def test_unity_catalog_failure_does_not_fail_the_run(self):
        mgr = bare_manager([])
        mgr.state.uc_publisher = MagicMock()
        mgr.state.uc_publisher.publish.side_effect = RuntimeError("warehouse down")
        with self.assertLogs("test.SyncManager", "ERROR"):
            mgr.run()
        self.assertEqual(as_mock(mgr.state.audit.log).call_args.args, ("run.complete",))

    def test_accepted_withheld_entries_stay_cleared_when_in_flight_run_refreshes_at(self):
        from ardoq_sync.sync.run_records import merge_operator_state

        loaded = {
            "aligner_withheld": {"ws|AWS": {"names": ["A"], "at": "2026-12-01T00:00:00+00:00"}},
            "lifecycle_withheld": {
                "AWS": {"workspace_id": "ws", "ids": ["d1"], "at": "2026-12-01T00:00:00+00:00"}
            },
        }
        on_disk = {
            "aligner_withheld": {},
            "aligner_orphans": {"ws|AWS": {"A": "2026-12-01T00:05:00+00:00"}},
            "lifecycle_withheld": {},
            "stale_items": {"AWS": {"d1": "2026-12-01T00:05:00+00:00"}},
        }
        state: Dict[str, Any] = {
            "aligner_withheld": {"ws|AWS": {"names": ["A"], "at": "2026-12-01T00:10:00+00:00"}},
            "aligner_orphans": {},
            "lifecycle_withheld": {
                "AWS": {"workspace_id": "ws", "ids": ["d1"], "at": "2026-12-01T00:10:00+00:00"}
            },
            "stale_items": {"AWS": {}},
        }
        merge_operator_state(state, loaded, on_disk)
        self.assertEqual(state["aligner_withheld"], {})
        self.assertEqual(state["lifecycle_withheld"], {})
        self.assertEqual(state["aligner_orphans"], {"ws|AWS": {"A": "2026-12-01T00:05:00+00:00"}})
        self.assertEqual(state["stale_items"], {"AWS": {"d1": "2026-12-01T00:05:00+00:00"}})

    def test_empty_flat_source_still_reconciles_carried_secondary_drift(self):
        connector = StubConnector(name="Flat", data=[], workspace="ws-flat")
        mgr = bare_manager([connector])
        as_mock(mgr.state.store.load_state).return_value = {"drifted_environments": [3]}
        as_mock(mgr.state.ardoq.drifted_environments).return_value = []
        mgr.run()
        as_mock(mgr.state.ardoq.reconcile_carried_flat_items).assert_called_once_with(
            "ws-flat", set(), "Flat"
        )

    def test_lifecycle_persists_content_hash_and_streams_staged_catalog_to_disk(self):
        import os
        import shutil
        import tempfile

        from ardoq_sync.catalog_identity import CONTENT_HASH_FIELD, catalog_content_hash
        from ardoq_sync.store.databricks import DatabricksStore
        from ardoq_sync.sync.lifecycle import LifecycleOrchestrator

        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        store = DatabricksStore(base, os.path.join(base, "state.json"))
        lifecycle = LifecycleOrchestrator(store)
        now = utc_now()
        updates, deletes, stale = lifecycle.process_catalog_diff(
            "AWS", [{"id": "i-1", "name": " web "}], {}, now
        )
        self.assertEqual((len(updates), deletes, stale), (1, [], {}))
        # Staged on disk, not held in RAM, and not yet visible as committed.
        self.assertFalse(hasattr(lifecycle, "_staged"))
        self.assertTrue(lifecycle.has_staged_catalog("AWS"))
        self.assertEqual(len(list(store.stream_latest_catalog("AWS"))), 1)
        self.assertEqual(list(store.stream_catalog("AWS")), [])
        self.assertEqual(lifecycle.commit_catalogs(), [])
        (stored,) = list(store.stream_catalog("AWS"))
        self.assertEqual(
            stored[CONTENT_HASH_FIELD], catalog_content_hash({"id": "i-1", "name": " web "})
        )
        with patch("ardoq_sync.catalog_identity.hashlib.sha256") as sha:
            sha.return_value.hexdigest.return_value = stored[CONTENT_HASH_FIELD] + "0" * 48
            lifecycle2 = LifecycleOrchestrator(store)
            # The read of the stored catalog reuses each persisted _content_hash
            # without hashing the stored row again.
            hashes, missing = lifecycle2._read_stored_catalog("AWS", {"i-1"})
            self.assertEqual(hashes, {"i-1": stored[CONTENT_HASH_FIELD]})
            self.assertEqual(missing, [])
            sha.assert_not_called()


class TestConnectorLifecycle(ConfigSandbox):
    def _closable(self, name: str):
        connector = StubConnector(name)
        self.enterContext(patch.object(connector, "close"))
        return connector

    def test_a_run_closes_every_connector_including_the_filtered_out_ones(self):
        ran, skipped = self._closable("Ran"), self._closable("Skipped")
        mgr = bare_manager([ran])
        mgr.state.excluded = [skipped]
        mgr.run()
        as_mock(ran.close).assert_called_once_with()
        as_mock(skipped.close).assert_called_once_with()

    def test_connectors_are_closed_when_the_run_fails(self):
        connector = self._closable("Stub")
        mgr = bare_manager([connector])
        as_mock(mgr.state.store.load_state).side_effect = RuntimeError("state unreadable")
        with self.assertRaises(RuntimeError):
            mgr.run()
        as_mock(connector.close).assert_called_once_with()

    def test_one_connector_that_cannot_close_does_not_keep_the_others_open(self):
        failing, healthy = self._closable("Failing"), self._closable("Healthy")
        as_mock(failing.close).side_effect = RuntimeError("pool busy")
        mgr = bare_manager([failing, healthy])
        with self.assertLogs("test.SyncManager", "WARNING"):
            mgr.run()
        as_mock(healthy.close).assert_called_once_with()

    def test_an_enrichment_closes_the_connectors_too(self):
        connector = self._closable("Stub")
        mgr = bare_manager([connector])
        mgr.state.intel_enricher = MagicMock(providers=["GTI"])
        with patch.object(mgr.trees, "push_model_trees"):
            mgr.enrich_model_trees()
        as_mock(connector.close).assert_called_once_with()

    def test_an_enrichment_whose_tree_cannot_be_read_fails(self):
        # It re-pushes every tree, so a tree it could not read is its failure.
        mgr = bare_manager([TreeStub(APIError("AWS read failed"), name="AWS")])
        mgr.state.intel_enricher = MagicMock(providers=["GTI"])
        with self.assertLogs("test.SyncManager", "ERROR"):
            with self.assertRaisesRegex(APIError, "Not pushed to Ardoq: AWS"):
                mgr.enrich_model_trees()
        events = [c.args[0] for c in as_mock(mgr.state.audit.log).call_args_list]
        self.assertIn("intel_enrichment.failure", events)
        self.assertNotIn("intel_enrichment.complete", events)


class TestEntrioCatalogMerge(ConfigSandbox):
    def test_entries_that_are_not_objects_are_dropped_not_fatal(self):
        mgr = bare_manager()
        stored: Any = [{"entrioID": "a", "v": 1}, "stored junk", {"name": "no id"}]
        doubled(mgr.state.store).committed[ENTRIO_CATALOG] = stored
        updates: Any = [{"entrioID": "a", "v": 2}, "update junk", None, {"entrioID": "b"}]
        with self.assertLogs("test.SyncManager", "WARNING") as logs:
            EntrioAlertReader(
                mgr.state.store, mgr.flat._alert_lock, mgr.state.log
            ).merge_into_catalog(updates)
        saved = doubled(mgr.state.store).committed[ENTRIO_CATALOG]
        self.assertEqual(saved, [{"entrioID": "a", "v": 2}, {"entrioID": "b"}])
        self.assertEqual(len(logs.output), 2)


class TestMemoryBounds(ConfigSandbox):
    def test_at_most_six_sources_run_at_once(self):
        # One thread per source held every estate at once.
        mgr = bare_manager([StubConnector(name=f"S{n}") for n in range(9)])
        with patch(
            "ardoq_sync.sync.manager.concurrent.futures.ThreadPoolExecutor",
            wraps=concurrent.futures.ThreadPoolExecutor,
        ) as pool:
            mgr.run()
        self.assertEqual(pool.call_args.kwargs["max_workers"], 6)

    def test_a_tree_sources_raw_records_are_dropped_once_its_tree_is_built(self):
        tree = TreeStub([make_node("n1", "Node", source="AWS")], name="AWS")
        mgr = bare_manager([tree])
        mgr.state.extracted_records["AWS"] = [{"id": "n1"}]
        tree.resource_tree_from = lambda records: [make_node("n1", "Node", source="AWS")]  # type: ignore[assignment]
        read_tree(mgr.state, tree)
        self.assertNotIn("AWS", mgr.state.extracted_records)


class TestConnectorDiscovery(ConfigSandbox):
    def _discover(self, failure: Any):
        mgr = bare_manager()
        with patch("ardoq_sync.connectors.entrio.EntrioConnector.create", side_effect=failure):
            mgr._init_connectors()
        return mgr

    def test_an_unreadable_secret_or_an_unsafe_setting_stops_the_run(self):
        for failure in (
            APIError("APIM lookup failed."),
            AuthenticationError("denied"),
            ConfigurationError("may not name a local host"),
        ):
            with self.subTest(failure=type(failure).__name__):
                with self.assertRaises(type(failure)):
                    self._discover(failure)

    def test_a_run_stopped_by_a_factory_closes_the_connectors_it_opened(self):
        import importlib
        import inspect
        import pkgutil

        # The connectors created before the failure stayed open.
        opened = StubConnector("Earlier")
        opened.close = MagicMock()  # type: ignore[method-assign]

        def good_create(cls: Any, flags: Any, settings: Any = None) -> Any:
            return opened

        def bad_create(cls: Any, flags: Any, settings: Any = None) -> Any:
            raise APIError("APIM lookup failed.")

        good = type("Good", (SourceConnector,), {"create": classmethod(good_create)})
        bad = type("Bad", (SourceConnector,), {"create": classmethod(bad_create)})
        modules = [MagicMock(__name__="first"), MagicMock(__name__="second")]
        good.__module__, bad.__module__ = "first", "second"
        # patch.object: a string target is resolved with importlib.import_module,
        # which this test replaces.
        with (
            patch.object(
                pkgutil,
                "iter_modules",
                return_value=[(None, "a", False), (None, "b", False)],
            ),
            patch.object(importlib, "import_module", side_effect=modules),
            patch.object(
                inspect,
                "getmembers",
                side_effect=[[("Good", good)], [("Bad", bad)]],
            ),
            patch.object(inspect, "isabstract", return_value=False),
            self.assertRaises(APIError),
        ):
            discover_connectors(FakeFlags(), logging.getLogger("test.discovery"))
        opened.close.assert_called_once_with()

    def test_any_other_factory_failure_only_skips_that_source(self):
        with self.assertLogs("test.SyncManager", "ERROR"):
            mgr = self._discover(RuntimeError("bad setting"))
        self.assertNotIn("Entrio", [c.source_name for c in mgr.state.connectors])

    def test_a_connector_module_that_cannot_be_imported_is_a_failed_source(self):
        import importlib
        import pkgutil

        # Whatever a module raises as it is imported, not an ImportError alone.
        for failure in (ImportError("no such library"), AttributeError("renamed upstream")):
            failed: set[str] = set()
            with (
                self.subTest(failure=type(failure).__name__),
                patch.object(pkgutil, "iter_modules", return_value=[(None, "broken", False)]),
                patch.object(importlib, "import_module", side_effect=failure),
                self.assertLogs("test.discovery", "ERROR") as logged,
                self.assertLogs("ardoq_sync.audit", "INFO") as audited,
            ):
                found = discover_connectors(
                    FakeFlags(), logging.getLogger("test.discovery"), failed
                )
                self.assertEqual(found, [])
                self.assertEqual(failed, {"broken"})
                self.assertIn(str(failure), logged.output[0])
                event = audited.output[0]
                self.assertIn("connector.discovery.failure", event)
                self.assertIn("broken", event)
                self.assertIn(type(failure).__name__, event)

    def test_a_connector_that_cannot_be_closed_is_logged_not_raised(self):
        connector = StubConnector("Entrio")
        connector.close = MagicMock(side_effect=OSError("socket already gone"))  # type: ignore[method-assign]
        with self.assertLogs("test.discovery", "WARNING") as logged:
            close_quietly(connector, logging.getLogger("test.discovery"))
        self.assertIn("Could not close Entrio", logged.output[0])


class DeltaStub(StubConnector):
    @property
    def supports_native_delta(self):
        return True


class TestReadModelResults(ConfigSandbox):
    def test_a_sync_publishes_per_source_results_environments_and_evidence(self):
        mgr = bare_manager([StubConnector("Azure"), StubConnector("AWS")])
        mgr.state.read_model = MagicMock()
        scripted(mgr.state.lifecycle).tripped_sources = frozenset({"AWS"})
        as_mock(mgr.state.ardoq.environment_statuses).return_value = ["prod"]

        def run_connectors(
            now: datetime,
            last_run: Any,
            alerts: Set[Any],
            stale: Dict[str, Any],
            buffers: Dict[str, Any],
            deletes: Dict[str, Any],
        ):
            mgr.state.record_extracted("Azure", 7)
            mgr.state.changes["Azure"] = (3, 1)
            stale["Azure"] = {"vm-1": "2026-11-01T00:00:00+00:00"}

        with patch.object(mgr, "_run_connectors", side_effect=run_connectors):
            mgr.run("job_" + "3" * 32)
        run_id, request_id, results = mgr.state.read_model.publish_run_results.call_args.args
        self.assertEqual((run_id, request_id), (mgr.state.run_id, "job_" + "3" * 32))
        self.assertEqual(
            results,
            [
                {
                    "source_id": "AWS",
                    "extracted": 0,
                    "upserts": 0,
                    "deletes": 0,
                    "stale": 0,
                    "breaker_tripped": True,
                },
                {
                    "source_id": "Azure",
                    "extracted": 7,
                    "upserts": 3,
                    "deletes": 1,
                    "stale": 1,
                    "breaker_tripped": False,
                },
            ],
        )
        mgr.state.read_model.publish_environments.assert_called_once_with(["prod"])
        mgr.state.read_model.publish_evidence.assert_called_once_with()

    def test_every_created_connector_is_published_as_enabled_even_when_filtered(self):
        mgr = bare_manager([StubConnector("GitHub")])
        mgr.state.excluded = [StubConnector("Azure")]
        mgr.state.read_model = MagicMock()
        with patch.object(mgr, "_run_connectors"):
            mgr.run()
        run_id, sources = mgr.state.read_model.publish_enabled_sources.call_args.args
        self.assertEqual((run_id, sorted(sources)), (mgr.state.run_id, ["Azure", "GitHub"]))


if __name__ == "__main__":
    unittest.main()
