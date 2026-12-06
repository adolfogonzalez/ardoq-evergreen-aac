"""A run never records, publishes or prunes on the word of work that did not finish:
a tree Ardoq did not take, a read a deletion breaker held back, or a state file an
operator changed while the run was going."""

import os
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, Iterator, List
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags, as_mock
from test_manager import StubConnector, TreeStub, bare_manager

from ardoq_sync.models import ResourceNode
from ardoq_sync.store import databricks
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.sync import manager_trees
from ardoq_sync.sync.aligner import ModelAligner, accept_withheld_orphans
from ardoq_sync.sync.client import ArdoqClient
from ardoq_sync.sync.lifecycle import (
    LIFECYCLE_WITHHELD_KEY,
    LifecycleOrchestrator,
    accept_withheld_items,
)
from ardoq_sync.sync.run_records import merge_operator_state, run_results
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import FF_FEATURE_MODEL_TREE

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def node(name: str, source: str = "AWS") -> ResourceNode:
    return ResourceNode(id=name, name=name, depth=0, source=source)


def owned(name: str, source: str = "AWS") -> Dict[str, Any]:
    return {"_id": name, "name": name, "description": f"x\nSource: {source} | Type: vm"}


def reads(*states: Dict[str, Any]) -> Callable[[], Dict[str, Any]]:
    """A ``load_state`` that returns ``states`` in turn, then the last one again; a
    fresh copy each time, as a file read is."""
    remaining = list(states) or [{}]

    def load_state() -> Dict[str, Any]:
        state = remaining.pop(0) if len(remaining) > 1 else remaining[0]
        return {key: value for key, value in state.items()}

    return load_state


class CatalogStore:
    """The catalogues of a store, in memory."""

    def __init__(self, catalogs: Dict[str, List[Dict[str, Any]]]) -> None:
        self.catalogs = catalogs

    def stream_catalog(self, source_name: str = "master") -> Iterator[Dict[str, Any]]:
        return iter([dict(item) for item in self.catalogs.get(source_name, [])])

    def save_catalog_stream(
        self, items: Iterable[Dict[str, Any]], source_name: str, slim: Any = None
    ) -> None:
        self.catalogs[source_name] = [dict(item) for item in items]


class UnpushedTreeTest(ConfigSandbox):
    """A source whose tree did not reach Ardoq is as if it had not run."""

    def run_with_refused_tree(self) -> Any:
        mgr = bare_manager([TreeStub([node("App")], name="AWS"), StubConnector(name="Entrio")])
        as_mock(mgr.ardoq.push_model_tree).side_effect = APIError("PROD 503")
        as_mock(mgr.lifecycle.process_catalog_diff).return_value = (
            [{"id": "new"}],
            [],
            {"gone": NOW.isoformat()},
        )
        as_mock(mgr.store.load_state).side_effect = reads(
            {"stale_items": {"AWS": {"old": "2026-11-28T00:00:00+00:00"}}}
        )
        mgr.uc_publisher = MagicMock()
        mgr.canonical = MagicMock()
        mgr.state.canonical_exposures = {"AWS": [{"cve": "CVE-1"}]}
        with self.assertLogs("ardoq_sync.sync.aligner.ModelAligner", "ERROR"):
            with self.assertRaisesRegex(APIError, "Not pushed to Ardoq: AWS"):
                mgr.run()
        return mgr

    def test_its_stale_markers_are_put_back_and_its_catalogue_is_not_committed(self) -> None:
        mgr = self.run_with_refused_tree()
        state = as_mock(mgr.store.save_state).call_args.args[0]
        self.assertEqual(state["stale_items"]["AWS"], {"old": "2026-11-28T00:00:00+00:00"})
        # Entrio's markers, from the same diff double, stand.
        self.assertEqual(state["stale_items"]["Entrio"], {"gone": NOW.isoformat()})
        as_mock(mgr.lifecycle.commit_catalogs).assert_called_once_with(exclude={"AWS"})

    def test_it_is_not_published_as_synced(self) -> None:
        mgr = self.run_with_refused_tree()
        published = as_mock(mgr.uc_publisher.publish).call_args.args[0]
        self.assertEqual(published, ["Entrio"])
        _, batches, exposures, finops = as_mock(mgr.canonical.publish).call_args.args
        for staged in (batches, exposures, finops):
            self.assertNotIn("AWS", staged)
        results = {
            r["source_id"]: r
            for r in run_results(
                ["AWS", "Entrio"],
                mgr.state.extracted,
                mgr.state.changes,
                state_stale(mgr),
                frozenset(),
            )
        }
        self.assertEqual((results["AWS"]["upserts"], results["AWS"]["stale"]), (0, 1))
        self.assertEqual(results["Entrio"]["upserts"], 1)

    def test_an_excluded_source_keeps_its_stored_catalogue(self) -> None:
        store = CatalogStore({"AWS": [{"id": "a"}], "GCP": [{"id": "a"}]})
        lifecycle = LifecycleOrchestrator(store)  # type: ignore[arg-type]
        for source in ("AWS", "GCP"):
            lifecycle.process_catalog_diff(source, [{"id": "a"}, {"id": "b"}], {}, NOW)
        self.assertEqual(lifecycle.commit_catalogs(exclude={"AWS"}), [])
        self.assertEqual(store.catalogs["AWS"], [{"id": "a"}])
        self.assertEqual({i["id"] for i in store.catalogs["GCP"]}, {"a", "b"})
        # Dropped, not kept for a later commit.
        lifecycle.commit_catalogs()
        self.assertEqual(store.catalogs["AWS"], [{"id": "a"}])


def state_stale(mgr: Any) -> Dict[str, Dict[str, Any]]:
    stale: Dict[str, Dict[str, Any]] = as_mock(mgr.store.save_state).call_args.args[0][
        "stale_items"
    ]
    return stale


class HeldBackSourceTest(ConfigSandbox):
    """A source a deletion breaker held back may have been read in part."""

    def tripped_run(self) -> Any:
        mgr = bare_manager(
            [TreeStub([node("Kept")], name="AWS"), TreeStub([node("Repo", "GCP")], name="GCP")]
        )
        as_mock(mgr.lifecycle).tripped_sources = frozenset({"AWS"})
        as_mock(mgr.lifecycle).withheld_items = {"AWS": ["a", "b"]}
        mgr.canonical = MagicMock()
        with (
            patch.object(manager_trees, "CrossWorkspaceLinkReconciler") as reconciler,
            patch.object(manager_trees, "ServiceNowLinks") as servicenow,
            self.assertLogs("test.SyncManager", "WARNING"),
        ):
            reconciler.return_value.reconcile_repository_links.return_value = 0
            reconciler.return_value.reconcile_threat_model_links.return_value = 0
            reconciler.return_value.reconcile_runtime_links.return_value = 0
            reconciler.return_value.reconcile_threat_engine_links.return_value = 0
            servicenow.return_value.reconcile.return_value = 0
            mgr.run()
        self.reconciler, self.servicenow = reconciler, servicenow
        return mgr

    def test_bronze_and_the_canonical_model_keep_the_last_whole_read(self) -> None:
        mgr = self.tripped_run()
        written = [c.args[0] for c in as_mock(mgr.store.write_source_raw).call_args_list]
        self.assertIn("GCP_tree", written)
        self.assertNotIn("AWS_tree", written)
        _, batches, _, _ = as_mock(mgr.canonical.publish).call_args.args
        self.assertNotIn("AWS", batches)

    def test_no_link_is_pruned_on_its_word(self) -> None:
        self.tripped_run()
        for call in self.reconciler.call_args_list:
            healthy = [c.source_name for c in call.args[2]]
            self.assertEqual(healthy, ["GCP"])
            self.assertEqual({source for source, _ in call.args[4]}, {"GCP"})
        matches = self.reconciler.return_value.reconcile_threat_engine_links.call_args.args[0]
        self.assertNotIn("AWS", matches)
        pushed_trees = self.servicenow.return_value.reconcile.call_args.args[0]
        self.assertEqual(sorted(pushed_trees), ["GCP"])

    def test_what_it_withheld_is_kept_for_the_operator_then_dropped(self) -> None:
        mgr = self.tripped_run()
        state = as_mock(mgr.store.save_state).call_args.args[0]
        entry = state[LIFECYCLE_WITHHELD_KEY]["AWS"]
        self.assertEqual((entry["workspace_id"], entry["ids"]), ("ws-stub", ["a", "b"]))
        again = bare_manager([TreeStub([node("Kept")], name="AWS")])
        as_mock(again.store.load_state).side_effect = reads(
            {LIFECYCLE_WITHHELD_KEY: {"AWS": entry, "Other": {"ids": ["x"]}}}
        )
        again.run()
        saved = as_mock(again.store.save_state).call_args.args[0][LIFECYCLE_WITHHELD_KEY]
        # AWS ran without tripping; Other did not run.
        self.assertEqual(saved, {"Other": {"ids": ["x"]}})

    def test_an_aligner_that_withheld_deletions_keeps_the_links_too(self) -> None:
        mgr = bare_manager([TreeStub([node("Kept")], name="AWS")])
        mgr.state.orphan_marks = {}
        as_mock(mgr.ardoq.fetch_components).return_value = [
            owned("Kept"),
            owned("Gone-1"),
            owned("Gone-2"),
        ]
        as_mock(mgr.store.load_state).side_effect = reads()
        with (
            patch.object(manager_trees, "CrossWorkspaceLinkReconciler") as reconciler,
            patch.object(manager_trees, "ServiceNowLinks") as servicenow,
            self.assertLogs("ardoq_sync.sync.aligner.ModelAligner", "ERROR"),
        ):
            for name in ("repository", "threat_model", "runtime", "threat_engine"):
                getattr(reconciler.return_value, f"reconcile_{name}_links").return_value = 0
            servicenow.return_value.reconcile.return_value = 0
            mgr.run()
        self.assertEqual([c.source_name for c in reconciler.call_args.args[2]], [])
        self.assertEqual(servicenow.return_value.reconcile.call_args.args[0], {})
        state = as_mock(mgr.store.save_state).call_args.args[0]
        self.assertEqual(state["aligner_withheld"]["ws-stub|AWS"]["names"], ["Gone-1", "Gone-2"])


class AcceptedRemovalTest(unittest.TestCase):
    """An accepted removal lets the source sync again."""

    def test_the_catalogue_breaker_trips_until_its_items_are_accepted(self) -> None:
        store = CatalogStore({"Lucidchart": [{"id": f"d{n}"} for n in range(4)]})
        current = [{"id": "d0"}, {"id": "d1"}, {"id": "d2"}]
        state: Dict[str, Any] = {"stale_items": {}}
        for _ in range(2):
            lifecycle = LifecycleOrchestrator(store)  # type: ignore[arg-type]
            with self.assertLogs("ardoq_sync.sync.lifecycle.LifecycleOrchestrator", "ERROR"):
                lifecycle.process_catalog_diff("Lucidchart", current, state["stale_items"], NOW)
            self.assertEqual(lifecycle.tripped_sources, {"Lucidchart"})
            self.assertEqual(lifecycle.withheld_items, {"Lucidchart": ["d3"]})
        state[LIFECYCLE_WITHHELD_KEY] = {
            "Lucidchart": {"workspace_id": "ws-1", "ids": ["d3"], "at": NOW.isoformat()}
        }
        self.assertEqual(accept_withheld_items(state, "ws-other", "Lucidchart", NOW), 0)
        self.assertEqual(accept_withheld_items(state, "ws-1", "AWS", NOW), 0)
        self.assertEqual(accept_withheld_items(state, "ws-1", "Lucidchart", NOW), 1)
        self.assertEqual(state[LIFECYCLE_WITHHELD_KEY], {})
        self.assertEqual(state["stale_items"]["Lucidchart"], {"d3": NOW.isoformat()})
        # Nothing accepted twice.
        self.assertEqual(accept_withheld_items(state, "ws-1", "Lucidchart", NOW), 0)

        lifecycle = LifecycleOrchestrator(store)  # type: ignore[arg-type]
        _, deletes, stale = lifecycle.process_catalog_diff(
            "Lucidchart", current, state["stale_items"], NOW + timedelta(days=1)
        )
        self.assertEqual(lifecycle.tripped_sources, frozenset())
        self.assertEqual((deletes, sorted(stale)), ([], ["d3"]))
        lifecycle = LifecycleOrchestrator(store)  # type: ignore[arg-type]
        _, deletes, stale = lifecycle.process_catalog_diff(
            "Lucidchart", current, {"Lucidchart": stale}, NOW + timedelta(days=8)
        )
        self.assertEqual(([d["id"] for d in deletes], stale), (["d3"], {}))

    def test_a_source_that_returns_no_tree_trips_the_aligner_breaker(self) -> None:
        ardoq = MagicMock()
        ardoq.fetch_components.return_value = [owned("A"), owned("B"), owned("Hand", "Manual")]
        aligner = ModelAligner(ardoq)
        with self.assertLogs("ardoq_sync.sync.aligner.ModelAligner", "WARNING"):
            marks = aligner.align_workspace("ws-1", [], "AWS", {}, NOW)
        self.assertEqual(marks, {})
        self.assertEqual(aligner.last_withheld, ["A", "B"])
        ardoq.push_model_tree.assert_not_called()
        ardoq.delete_owned_components.assert_not_called()

        state: Dict[str, Any] = {"aligner_withheld": {"ws-1|AWS": {"names": ["A", "B"]}}}
        self.assertEqual(accept_withheld_orphans(state, "ws-1", "AWS", NOW), 2)
        accepted = state["aligner_orphans"]["ws-1|AWS"]
        with self.assertLogs("ardoq_sync.sync.aligner.ModelAligner", "WARNING"):
            later = aligner.align_workspace("ws-1", [], "AWS", accepted, NOW + timedelta(days=8))
        self.assertEqual(aligner.last_withheld, [])
        self.assertEqual(later, {})
        names = ardoq.delete_owned_components.call_args.args[1]
        self.assertEqual(names, ["A", "B"])

    def test_a_source_with_nothing_in_the_workspace_is_still_skipped(self) -> None:
        ardoq = MagicMock()
        ardoq.fetch_components.return_value = [owned("Hand", "Manual")]
        aligner = ModelAligner(ardoq)
        self.assertEqual(aligner.align_workspace("ws-1", [], "AWS", {"x": "t"}, NOW), {"x": "t"})
        self.assertEqual(aligner.last_withheld, [])
        self.assertTrue(aligner.last_source_absent)
        # Without marks there is nothing to age, but the workspace is still read:
        # the caller has to know whether the source owns anything there.
        ardoq.fetch_components.reset_mock()
        self.assertIsNone(aligner.align_workspace("ws-1", [], "AWS", None, NOW))
        ardoq.fetch_components.assert_called_once_with("ws-1")
        self.assertTrue(aligner.last_source_absent)
        ardoq.delete_owned_components.assert_not_called()

    def test_the_sync_aligns_a_source_whose_tree_came_back_empty(self) -> None:
        mgr = bare_manager([TreeStub([], name="AWS")])
        mgr.state.orphan_marks = {}
        as_mock(mgr.ardoq.fetch_components).return_value = [owned("A"), owned("B")]
        as_mock(mgr.store.load_state).side_effect = reads()
        with self.assertLogs("ardoq_sync.sync.aligner.ModelAligner", "WARNING"):
            mgr.run()
        state = as_mock(mgr.store.save_state).call_args.args[0]
        self.assertEqual(state["aligner_withheld"]["ws-stub|AWS"]["names"], ["A", "B"])
        as_mock(mgr.ardoq.push_model_tree).assert_not_called()


class OversizeCatalogItemTest(unittest.TestCase):
    def test_an_item_too_long_for_a_catalogue_line_is_not_new_on_every_run(self) -> None:
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        store = DatabricksStore(base, os.path.join(base, "state.json"))
        items = [{"id": "big", "name": "Big", "blob": "x" * 2000}, {"id": "small"}]
        with patch.object(databricks, "MAX_CATALOG_LINE_CHARS", 500):
            first = LifecycleOrchestrator(store)
            updates, _, _ = first.process_catalog_diff("AWS", items, {}, NOW)
            self.assertEqual(len(updates), 2)
            with self.assertLogs("ardoq_sync.store.databricks.DatabricksStore", "WARNING"):
                self.assertEqual(first.commit_catalogs(), [])
            stored = {item["id"]: item for item in store.stream_catalog("AWS")}
            self.assertEqual(sorted(stored), ["big", "small"])
            self.assertNotIn("blob", stored["big"])
            # Unchanged, it is no update; changed, it is one; and it never reads as gone.
            again = LifecycleOrchestrator(store)
            updates, deletes, stale = again.process_catalog_diff("AWS", items, {}, NOW)
            self.assertEqual((updates, deletes, stale), ([], [], {}))
            items[0]["blob"] = "y" * 2000
            updates, _, _ = LifecycleOrchestrator(store).process_catalog_diff("AWS", items, {}, NOW)
            self.assertEqual([item["id"] for item in updates], ["big"])


class DriftReplayTest(ConfigSandbox):
    def test_a_native_delta_source_sends_its_stored_catalogue_again(self) -> None:
        mgr = bare_manager()
        as_mock(mgr.store.stream_catalog).return_value = iter(
            [{"entrioID": "1", "name": "A"}, {"entrioID": "2", "name": "B"}]
        )
        entrio = MagicMock(source_name="Entrio", supports_native_delta=True)
        self.assertEqual(
            mgr._whole_flat_catalog(entrio, {"2": NOW.isoformat()}),
            [{"entrioID": "1", "name": "A"}],
        )
        mgr.state.extracted_records["Flat"] = [{"id": "f"}]
        flat = MagicMock(source_name="Flat", supports_native_delta=False)
        self.assertEqual(mgr._whole_flat_catalog(flat, {}), [{"id": "f"}])
        self.assertEqual(
            mgr._whole_flat_catalog(MagicMock(source_name="X", supports_native_delta=False), {}),
            [],
        )


class DriftDeleteCatchUpTest(ConfigSandbox):
    def test_a_resync_for_drift_names_what_each_flat_source_should_still_have(self) -> None:
        flags = FakeFlags(**{FF_FEATURE_MODEL_TREE: False})
        connector = StubConnector(name="Flat", data=[{"id": "1", "name": "A"}])
        mgr = bare_manager([connector], flags)
        as_mock(mgr.store.load_state).side_effect = reads({"drifted_environments": [3]})
        stored = [
            {"id": "1", "name": "A"},
            {"id": "2", "name": "In grace"},
            {"id": "3", "name": "Aged"},
        ]

        def stream(source: str) -> Iterator[Dict[str, Any]]:
            return iter(stored)

        as_mock(mgr.store.stream_catalog).side_effect = stream
        as_mock(mgr.lifecycle.process_catalog_diff).return_value = (
            [],
            [{"id": "3", "name": "Aged"}],
            {"2": NOW.isoformat()},
        )
        mgr.run()
        as_mock(mgr.ardoq.reconcile_carried_flat_items).assert_called_once_with(
            "ws-stub", {"A", "In grace"}, "Flat"
        )

    def test_without_drift_no_environment_is_caught_up(self) -> None:
        flags = FakeFlags(**{FF_FEATURE_MODEL_TREE: False})
        mgr = bare_manager([StubConnector(name="Flat", data=[{"id": "1", "name": "A"}])], flags)
        as_mock(mgr.store.load_state).side_effect = reads()
        mgr.run()
        as_mock(mgr.ardoq.reconcile_carried_flat_items).assert_not_called()


class StateMergeTest(ConfigSandbox):
    def test_an_acceptance_saved_during_the_run_survives_it(self) -> None:
        loaded = {
            "aligner_withheld": {"ws|AWS": {"names": ["A"]}},
            "aligner_orphans": {"ws|AWS": {"Old": "t0"}},
            "stale_items": {"AWS": {"x": "t0"}, "GCP": {"g": "t0"}},
            "archives": None,
            "lifecycle_withheld": {"AWS": {"ids": ["d1"]}},
        }
        on_disk = {
            # accept_orphans took the withheld entries and stamped what they named.
            "aligner_withheld": {},
            "aligner_orphans": {"ws|AWS": {"Old": "t0", "A": "t1"}},
            "stale_items": {"AWS": {"x": "t0", "d1": "t1"}, "GCP": {"g": "t0"}},
            "archives": {"ws-9": {"1": "/a.json"}},
            "lifecycle_withheld": {},
        }
        state: Dict[str, Any] = {
            "last_run_timestamp": "now",
            # The run tripped again, and aged its own orphans and stale items.
            "aligner_withheld": {"ws|AWS": {"names": ["A"]}},
            "aligner_orphans": {"ws|AWS": {"Old": "t0"}, "ws|GCP": {"New": "t2"}},
            "stale_items": {"AWS": {"y": "t2"}, "GCP": {"g": "t0"}},
            "lifecycle_withheld": {"AWS": {"ids": ["d1"]}},
        }
        joined = merge_operator_state(state, loaded, on_disk)
        self.assertEqual(sorted(joined), sorted(loaded))
        self.assertEqual(state["aligner_withheld"], {})
        self.assertEqual(state["lifecycle_withheld"], {})
        self.assertEqual(
            state["aligner_orphans"], {"ws|AWS": {"Old": "t0", "A": "t1"}, "ws|GCP": {"New": "t2"}}
        )
        self.assertEqual(state["stale_items"], {"AWS": {"d1": "t1", "y": "t2"}, "GCP": {"g": "t0"}})
        self.assertEqual(state["archives"], {"ws-9": {"1": "/a.json"}})
        self.assertEqual(state["last_run_timestamp"], "now")

    def test_an_unchanged_file_changes_nothing(self) -> None:
        loaded = {"stale_items": {"AWS": {"x": "t0"}}}
        state: Dict[str, Any] = {"stale_items": {"AWS": {"y": "t1"}}}
        self.assertEqual(
            merge_operator_state(state, loaded, {"stale_items": {"AWS": {"x": "t0"}}}), []
        )
        self.assertEqual(state, {"stale_items": {"AWS": {"y": "t1"}}})

    def test_the_run_saves_its_state_joined_with_the_file(self) -> None:
        flags = FakeFlags(**{FF_FEATURE_MODEL_TREE: False})
        mgr = bare_manager([StubConnector(name="AWS")], flags)
        as_mock(mgr.store.load_state).side_effect = reads(
            {"aligner_withheld": {"ws|AWS": {"names": ["A"]}}},
            {"aligner_withheld": {}, "aligner_orphans": {"ws|AWS": {"A": "t1"}}},
        )
        with self.assertLogs("test.SyncManager", "WARNING"):
            mgr.run()
        state = as_mock(mgr.store.save_state).call_args.args[0]
        self.assertEqual(state["aligner_orphans"], {"ws|AWS": {"A": "t1"}})
        self.assertEqual(state["aligner_withheld"], {})
        events = [c.args[0] for c in as_mock(mgr._audit.log).call_args_list]
        self.assertIn("state.merged", events)

    def test_the_estates_a_run_read_are_released_when_it_ends(self) -> None:
        mgr = bare_manager([TreeStub([node("App")], name="AWS")])
        mgr.canonical = MagicMock()
        as_mock(mgr.store.load_state).side_effect = reads()
        mgr.run()
        self.assertEqual(
            (mgr.state.pushed_trees, mgr.state.canonical_records, mgr.state.extracted_records),
            ({}, {}, {}),
        )


if __name__ == "__main__":
    unittest.main()


class ClientLifecycleTest(ConfigSandbox):
    def test_closing_the_manager_closes_every_client_it_holds(self) -> None:
        mgr = bare_manager([StubConnector(name="AWS")])
        mgr._warehouse = MagicMock()
        mgr.intel_enricher = MagicMock()
        as_mock(mgr.ardoq.close).side_effect = RuntimeError("pool gone")
        with self.assertLogs("test.SyncManager", "WARNING"):
            mgr.close()
        as_mock(mgr.ardoq.close).assert_called_once_with()
        as_mock(mgr._warehouse).close.assert_called_once_with()
        as_mock(mgr.intel_enricher).close.assert_called_once_with()

    def test_a_client_closes_the_session_it_made_and_leaves_one_it_was_given(self) -> None:
        own = ArdoqClient(base_url_override="https://a.example.com", token_override="t")
        with patch.object(own.session, "close") as close:
            own.close()
        close.assert_called_once_with()
        given = MagicMock()
        ArdoqClient(
            base_url_override="https://a.example.com", token_override="t", session=given
        ).close()
        given.close.assert_not_called()
        for client in (
            SqlWarehouseClient("https://adb-1.2.azuredatabricks.net", "w1", MagicMock()),
        ):
            session = client._sessions.get()
            with patch.object(session, "close") as closed:
                client.close()
            closed.assert_called_once_with()


class RestoreMarkMergeTest(unittest.TestCase):
    def test_a_restore_marked_during_a_run_is_not_lost_when_the_run_saves(self) -> None:
        state: Dict[str, Any] = {"last_run_timestamp": "now"}
        on_disk = {"restores_in_progress": {"ws-1": "2026-12-01T12:00:00+00:00"}}
        self.assertEqual(merge_operator_state(state, {}, on_disk), ["restores_in_progress"])
        self.assertEqual(state["restores_in_progress"], on_disk["restores_in_progress"])
        # And one cleared during a run stays cleared.
        cleared: Dict[str, Any] = {"restores_in_progress": {"ws-1": "t"}}
        merge_operator_state(cleared, {"restores_in_progress": {"ws-1": "t"}}, {})
        self.assertEqual(cleared["restores_in_progress"], {})
