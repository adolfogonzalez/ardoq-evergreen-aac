"""``DatabricksStore`` keeps nothing itself: each call goes to the collaborator
that owns that family of files, with the arguments it was given, and the two
resets reduce the catalogues before they save the state."""

import inspect
import os
import shutil
import tempfile
import unittest
from typing import Any, Callable, Dict, List, Set, Tuple
from unittest.mock import MagicMock, call, patch

from ardoq_sync.store import state_file
from ardoq_sync.store.catalog_files import CatalogFiles
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.kept_files import KeptFiles
from ardoq_sync.store.raw_files import RawFiles
from ardoq_sync.store.stage_batches import StageBatches
from ardoq_sync.store.state_file import StateFile
from ardoq_sync.store.volume_folder import VolumeFolder, safe_name, workspace_key
from ardoq_sync.utils.exceptions import IntegrationError

# The attribute of the store each collaborator is held in.
COLLABORATORS: Dict[str, type] = {
    "_state": StateFile,
    "_catalogs": CatalogFiles,
    "_batches": StageBatches,
    "_raw": RawFiles,
    "_kept": KeptFiles,
}
# What a collaborator offers the store alone, and no caller of the store.
STORE_ONLY: Dict[str, Set[str]] = {
    "_state": {"forget_sources", "kept_by_a_reset", "save_reset"},
    "_catalogs": {"catalog_path", "forget_source", "keep_only_stale"},
    # The store names a catalogue by its source; the batches take its path.
    "_batches": {
        "staged_catalog_path",
        "stage_catalog_stream",
        "commit_staged_catalog",
        "discard_staged_catalog",
        "discard_all_staged_catalogs",
    },
    "_raw": {"carried_kind_path"},
    "_kept": set(),
}


def public_methods(owner: type) -> Dict[str, Callable[..., Any]]:
    found: Dict[str, Callable[..., Any]] = {}
    for name, member in vars(owner).items():
        if isinstance(member, staticmethod):
            member = member.__func__
        if inspect.isfunction(member) and not name.startswith("_"):
            found[name] = member
    return found


def passed_on() -> List[Tuple[str, str]]:
    return [
        (held, name)
        for held, owner in COLLABORATORS.items()
        for name in public_methods(owner)
        if name not in STORE_ONLY[held]
    ]


class StoreCase(unittest.TestCase):
    def setUp(self) -> None:
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.store = DatabricksStore(self.base, os.path.join(self.base, "sync_state.json"))


class TestEveryCallIsPassedOn(StoreCase):
    def test_the_store_offers_every_method_of_a_collaborator_but_the_ones_it_keeps(self) -> None:
        offered = public_methods(DatabricksStore)
        for held, name in passed_on():
            self.assertIn(name, offered, f"{held}.{name} is not offered by the store")
        # And nothing it keeps back is offered under the same name by mistake.
        for held, kept in STORE_ONLY.items():
            self.assertLessEqual(kept, set(public_methods(COLLABORATORS[held])), held)
            if held != "_batches":
                self.assertFalse(kept & set(offered), held)
        self.assertGreaterEqual(len(passed_on()), 38)

    def test_each_method_has_the_signature_of_the_one_it_passes_to(self) -> None:
        for held, name in passed_on():
            mine = inspect.signature(getattr(DatabricksStore, name))
            theirs = inspect.signature(getattr(COLLABORATORS[held], name))
            self.assertEqual(mine, theirs, f"{held}.{name}")

    def test_each_call_reaches_its_collaborator_with_what_it_was_given(self) -> None:
        for held, name in passed_on():
            parameters = [
                p
                for p in inspect.signature(getattr(COLLABORATORS[held], name)).parameters.values()
                if p.name != "self"
            ]
            given = {p.name: object() for p in parameters}
            positional = [given[p.name] for p in parameters if p.kind is p.POSITIONAL_OR_KEYWORD]
            keyword = {p.name: given[p.name] for p in parameters if p.kind is p.KEYWORD_ONLY}
            answer = object()
            with (
                self.subTest(method=f"{held}.{name}"),
                patch.object(getattr(self.store, held), name, return_value=answer) as passed,
            ):
                returned = getattr(self.store, name)(*positional, **keyword)
                passed.assert_called_once_with(*positional, **keyword)
                declared = inspect.signature(getattr(DatabricksStore, name)).return_annotation
                self.assertIs(returned, None if declared is None else answer)

    def test_a_default_left_out_is_the_collaborators_default(self) -> None:
        self.store.save_catalog_stream([{"id": "a"}], "AWS")
        with patch.object(self.store._catalogs, "stream_latest_catalog") as passed:
            self.store.stream_latest_catalog("AWS")
        passed.assert_called_once_with("AWS", prefer_staged=True)
        with patch.object(self.store._kept, "save_backup") as saved:
            self.store.save_backup("ws", {})
        saved.assert_called_once_with("ws", {}, "full", None, None)

    def test_the_names_are_the_folders(self) -> None:
        for value in ("My Source", " x ", "", "a" * 300, "abc-0123456789abcdef"):
            self.assertEqual(DatabricksStore.safe_name(value), safe_name(value))
        for value in ("Ws_1", "a" * 300, "UPPER lower"):
            self.assertEqual(DatabricksStore.workspace_key(value), workspace_key(value))


class TestTheCollaboratorsAreOneStore(StoreCase):
    def test_every_collaborator_writes_in_the_one_folder(self) -> None:
        folder = self.store._folder
        self.assertIsInstance(folder, VolumeFolder)
        self.assertEqual(folder.base_path, self.base)
        for held in ("_state", "_catalogs", "_raw", "_kept"):
            self.assertIs(getattr(self.store, held)._folder, folder, held)
        self.assertEqual(self.store._batches.dbfs_base_path, self.base)
        self.assertIs(self.store._catalogs._batches, self.store._batches)

    def test_every_collaborator_logs_as_the_store(self) -> None:
        name = "ardoq_sync.store.databricks.DatabricksStore"
        self.assertEqual(self.store._log.name, name)
        for held in ("_folder", "_state", "_catalogs", "_batches", "_kept"):
            self.assertIs(getattr(self.store, held)._log, self.store._log, held)
        for held in ("_state", "_batches", "_kept"):
            self.assertIs(getattr(self.store, held)._audit, self.store._audit, held)

    def test_the_state_is_the_file_the_store_was_given(self) -> None:
        self.assertEqual(self.store._state.state_file, self.store.state_file)
        self.store.save_state({"a": 1})
        self.assertTrue(os.path.isfile(self.store.state_file))

    def test_the_base_folder_is_made_when_the_store_is(self) -> None:
        base = os.path.join(self.base, "not", "there", "yet")
        DatabricksStore(base, os.path.join(base, "sync_state.json"))
        self.assertTrue(os.path.isdir(base))

    def test_what_is_staged_is_swept_from_where_the_batches_and_catalogues_put_it(self) -> None:
        old = os.path.join(self.base, "publish", "run-1")
        os.makedirs(old)
        os.utime(old, (1, 1))
        self.assertEqual(self.store.sweep_orphans(), ["publish/run-1"])
        self.assertFalse(os.path.exists(old))


class TestAResetReducesTheCataloguesBeforeItSavesTheState(StoreCase):
    def watched(self) -> MagicMock:
        """One mock both collaborators' reset methods report to, in order."""
        seen = MagicMock()
        for held, names in (
            ("_catalogs", ("forget_source", "keep_only_stale")),
            ("_state", ("forget_sources", "save_reset")),
        ):
            for name in names:
                patcher = patch.object(
                    getattr(self.store, held), name, side_effect=getattr(seen, name)
                )
                patcher.start()
                self.addCleanup(patcher.stop)
        return seen

    def test_the_sources_catalogues_go_in_order_with_their_marks_and_then_the_state(self) -> None:
        state = {"stale_items": {"GCP": {"g": 1}, "Other": {"o": 1}}, "pending_buffers": {}}
        self.store.save_state(state)
        seen = self.watched()
        self.store.reset_sources(["GCP", "AWS"], True)
        held = self.store.load_state()
        self.assertEqual(
            seen.mock_calls,
            [
                call.forget_source("AWS", None),
                call.forget_source("GCP", {"g": 1}),
                call.forget_sources(held, ["GCP", "AWS"], True, None),
            ],
        )

    def test_a_state_without_marks_gives_each_source_none(self) -> None:
        self.store.save_state({"stale_items": {}})
        with open(self.store.state_file, "w", encoding="utf-8") as handle:
            handle.write('{"stale_items": "not a map"}')
        seen = self.watched()
        self.store.reset_sources(["AWS"])
        self.assertEqual(seen.mock_calls[0], call.forget_source("AWS", None))
        self.assertEqual(seen.mock_calls[1].args[1:], (["AWS"], False, None))

    def test_a_catalogue_that_cannot_be_reduced_leaves_the_state_as_it_was(self) -> None:
        self.store.save_state({"pending_buffers": {"AWS": [1]}})
        seen = self.watched()
        seen.forget_source.side_effect = OSError("denied")
        with self.assertRaises(OSError):
            self.store.reset_sources(["AWS"])
        seen.forget_sources.assert_not_called()
        self.assertEqual(self.store.load_state()["pending_buffers"], {"AWS": [1]})

    def test_the_whole_reset_keeps_the_stale_catalogues_and_then_saves_what_it_kept(self) -> None:
        self.store.save_state({"stale_items": {"AWS": {"a": 1}}, "pending_buffers": {"AWS": [1]}})
        seen = self.watched()
        self.store.reset_state()
        kept = {"stale_items": {"AWS": {"a": 1}}}
        self.assertEqual(
            seen.mock_calls, [call.keep_only_stale({"AWS": {"a": 1}}), call.save_reset(kept)]
        )

    def test_a_reset_that_kept_no_stale_items_reduces_every_catalogue(self) -> None:
        self.store.save_state({"pending_deletes": {"AWS": [1]}})
        seen = self.watched()
        self.store.reset_state()
        self.assertEqual(
            seen.mock_calls,
            [call.keep_only_stale({}), call.save_reset({"pending_deletes": {"AWS": [1]}})],
        )


class TestWhatAResetLeaves(StoreCase):
    """The same resets, on the files."""

    ROWS: List[Dict[str, Any]] = [{"id": "a", "v": 1}, {"id": "b", "v": 2}]

    def test_a_source_reset_keeps_the_stale_items_of_its_catalogue_and_drops_the_staged(
        self,
    ) -> None:
        for source in ("AWS", "GCP", "OCI"):
            self.store.save_catalog_stream(self.ROWS, source)
        self.store.stage_catalog_stream(self.ROWS[:1], "AWS")
        self.store.save_state(
            {
                "stale_items": {"AWS": {"b": "2026-01-01"}, "GCP": {}},
                "pending_buffers": {"AWS": [1], "GCP": [2], "OCI": [3]},
                "tree_copies": {"w|AWS": {}, "w|OCI": {}, "w|AWSX": {}, "w|XAWS": {}},
                "last_run_timestamp": "t",
                "processed_alert_ids": ["1"],
            }
        )
        with self.assertLogs(self.store._log, "INFO") as logs:
            self.store.reset_sources(["GCP", "AWS"])
        self.assertIn("Sync state reset for AWS, GCP", logs.output[-1])
        self.assertEqual(list(self.store.stream_catalog("AWS")), self.ROWS[1:])
        self.assertEqual(list(self.store.stream_latest_catalog("AWS")), self.ROWS[1:])
        self.assertEqual(list(self.store.stream_catalog("GCP")), [])
        self.assertFalse(os.path.exists(os.path.join(self.base, "gcp_catalog.jsonl")))
        self.assertEqual(list(self.store.stream_catalog("OCI")), self.ROWS)
        state = self.store.load_state()
        self.assertEqual(state["pending_buffers"], {"OCI": [3]})
        self.assertEqual(state["tree_copies"], {"w|OCI": {}, "w|AWSX": {}, "w|XAWS": {}})
        self.assertEqual(state["stale_items"], {"AWS": {"b": "2026-01-01"}, "GCP": {}})
        # The alert window is forgotten only when asked.
        self.assertEqual(state["last_run_timestamp"], "t")
        self.store.reset_sources(["OCI"], forget_alert_window=True)
        state = self.store.load_state()
        self.assertNotIn("last_run_timestamp", state)
        self.assertNotIn("processed_alert_ids", state)

    def test_a_whole_reset_keeps_what_leaves_ardoq_and_no_catalogue_but_the_stale(self) -> None:
        for source in ("AWS", "GCP"):
            self.store.save_catalog_stream(self.ROWS, source)
        self.store.save_state(
            {
                "stale_items": {"AWS": {"a": "2026-01-01"}},
                "pending_deletes": {"AWS": [1]},
                "pending_buffers": {"AWS": [1]},
                "last_run_timestamp": "t",
                # Kept only as a map: the state does not put this key right on reading.
                "archives": "not a map",
            }
        )
        with self.assertLogs(self.store._log, "INFO") as logs:
            self.store.reset_state()
        self.assertIn("Sync state reset - next run will perform a full sync.", logs.output[-1])
        self.assertEqual(list(self.store.stream_catalog("AWS")), self.ROWS[:1])
        self.assertFalse(os.path.exists(os.path.join(self.base, "gcp_catalog.jsonl")))
        self.assertEqual(
            self.store.load_state(),
            {"stale_items": {"AWS": {"a": "2026-01-01"}}, "pending_deletes": {"AWS": [1]}},
        )


class TestTheLimitOfAFileIsItsCallers(StoreCase):
    def test_a_file_at_the_limit_is_read_and_one_byte_more_is_refused(self) -> None:
        path = os.path.join(self.base, "sized.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("x" * 10)
        self.store._folder.check_file_size(path, 10)
        with self.assertRaisesRegex(IntegrationError, r"sized\.json exceeds .* \(9 bytes\)"):
            self.store._folder.check_file_size(path, 9)
        # A file that is not there has no size to refuse.
        self.store._folder.check_file_size(os.path.join(self.base, "absent.json"), 1)

    def test_the_state_is_read_within_the_states_limit_and_no_other(self) -> None:
        self.store.save_state({"key": "x" * 200})
        with (
            patch.object(state_file, "MAX_STATE_FILE_BYTES", 100),
            self.assertRaisesRegex(IntegrationError, r"exceeds maximum allowed size \(100 bytes\)"),
        ):
            self.store.load_state()
        with patch.object(state_file, "MAX_MASKING_NAMES_BYTES", 100):
            self.assertEqual(self.store.load_state(), {"key": "x" * 200})


if __name__ == "__main__":
    unittest.main()
