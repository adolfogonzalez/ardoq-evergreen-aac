import json
import os
import shutil
import stat
import tempfile
import unittest
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest.mock import patch

from ardoq_sync.masking import departed
from ardoq_sync.models import ResourceNode
from ardoq_sync.store import (
    catalog_files,
    databricks,
    kept_files,
    raw_files,
    stage_batches,
    state_file,
)
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.stage_batches import STAGE_DIRNAME, StagedBatch
from ardoq_sync.store.volume_files import ORPHAN_AGE_SECONDS, OVERSIZE_FIELD, TEMP_SUFFIX
from ardoq_sync.store.volume_folder import MAX_NAME_LENGTH, VolumeFolder
from ardoq_sync.utils.exceptions import IntegrationError, SecurityError
from ardoq_sync.utils.security import redact_sensitive_fields


class StoreTestCase(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.state_file = os.path.join(self.base, "state.json")
        self.store = DatabricksStore(self.base, self.state_file)
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)


class TestStagedBatches(StoreTestCase):
    """Records the sync stages for the canonical job (ADR 0015)."""

    RUN = "20261120T120000Z-0123abcd"

    def test_a_staged_batch_reads_back_exactly_as_written(self):
        rows = [{"id": "a", "name": "caf\u00e9"}, ["not", "an", "object"], "text", None]
        path = self.store.write_stage_batch(self.RUN, "aws", rows)
        self.assertEqual(path, os.path.join(self.base, STAGE_DIRNAME, self.RUN, "aws.jsonl"))
        self.assertEqual(list(self.store.read_stage_batch(path)), rows)

    def test_a_record_too_long_for_a_line_is_staged_as_a_marker(self):
        # Written whole, its line failed every later read of the batch.
        big = {"id": "big", "name": "Big", "blob": "x" * 500}
        with patch.object(stage_batches, "MAX_STAGE_LINE_CHARS", 200):
            with self.assertLogs("ardoq_sync.store.databricks.DatabricksStore", "WARNING"):
                path = self.store.write_stage_batch(self.RUN, "aws", [big, {"id": "ok"}])
            rows = list(self.store.read_stage_batch(path))
        size = len(json.dumps(big)) + 1
        self.assertEqual(rows, [{"id": "big", "name": "Big", OVERSIZE_FIELD: size}, {"id": "ok"}])

    def test_a_marker_that_cannot_fit_fails_the_write(self):
        with patch.object(stage_batches, "MAX_STAGE_LINE_CHARS", 10):
            with self.assertLogs(level="ERROR"), self.assertRaises(IntegrationError):
                self.store.write_stage_batch(self.RUN, "aws", [{"id": "x" * 50}])
        self.assertEqual(self.store.list_stage_batches(), [])

    def test_a_batch_is_listed_only_once_its_commit_is_marked(self):
        self.store.begin_stage_run(self.RUN)
        self.store.write_stage_batch(self.RUN, "aws", [{"id": "a"}])
        self.store.write_stage_batch(self.RUN, "azure", [{"id": "z"}])
        self.assertEqual(self.store.list_stage_batches(), [])
        self.store.commit_stage_run(self.RUN)
        batch_dir = os.path.join(self.base, STAGE_DIRNAME, self.RUN)
        marker = os.path.join(batch_dir, stage_batches.COMMIT_MARKER)
        self.assertTrue(os.path.exists(marker))
        self.assertEqual([b.name for b in self.store.list_stage_batches()], ["aws", "azure"])
        # As a rename that copies file by file leaves it part of the way: the files
        # that have arrived are not a batch until the marker follows them.
        os.remove(marker)
        with (
            self.assertLogs("ardoq_sync.store.databricks.DatabricksStore", "WARNING") as logs,
            self.assertLogs("ardoq_sync.audit", "INFO") as audit,
        ):
            self.assertEqual(self.store.list_stage_batches(), [])
        self.assertIn(self.RUN, logs.output[0])
        (event,) = [json.loads(record.getMessage()) for record in audit.records]
        self.assertEqual(
            (event["event"], event["batch_id"]), ("canonical.stage.unmarked_batch", self.RUN)
        )
        # An hour old it is still there, unseen, in case its commit is under way.
        old = os.path.getmtime(batch_dir) - 3600
        os.utime(batch_dir, (old, old))
        with self.assertLogs("ardoq_sync.audit", "INFO"):
            self.assertEqual(self.store.list_stage_batches(), [])
        self.assertEqual(self.store.sweep_orphans(), [])
        self.assertTrue(os.path.isdir(batch_dir))
        # A day old, no commit is under way: the sweep removes it.
        old = os.path.getmtime(batch_dir) - 25 * 3600
        os.utime(batch_dir, (old, old))
        with self.assertLogs("ardoq_sync.audit", "INFO"):
            self.assertEqual(self.store.sweep_orphans(), [os.path.join(STAGE_DIRNAME, self.RUN)])
        self.assertFalse(os.path.exists(batch_dir))

    def test_an_unmarked_batch_is_cleaned_up_when_its_run_aborts(self):
        self.store.begin_stage_run(self.RUN)
        self.store.write_stage_batch(self.RUN, "aws", [{"id": "a"}])
        self.store.commit_stage_run(self.RUN)
        batch_dir = os.path.join(self.base, STAGE_DIRNAME, self.RUN)
        os.remove(os.path.join(batch_dir, stage_batches.COMMIT_MARKER))
        self.store.abort_stage_run(self.RUN)
        self.assertFalse(os.path.exists(batch_dir))

    def test_store_composes_stage_batches_without_inheriting_it(self):
        self.assertNotIsInstance(self.store, stage_batches.StageBatches)
        self.assertFalse(hasattr(databricks, "MAX_STAGE_LINE_CHARS"))

    def test_reset_retains_stale_items_keyed_by_entrio_id(self):
        self.store.save_catalog_stream(
            [{"entrioID": "e-keep", "name": "Keep"}, {"entrioID": "e-drop", "name": "Drop"}],
            "entrio",
        )
        self.store.save_state({"stale_items": {"entrio": {"e-keep": "2026-12-01T00:00:00+00:00"}}})
        self.store.reset_sources(["entrio"])
        self.assertEqual([i["entrioID"] for i in self.store.stream_catalog("entrio")], ["e-keep"])

    def test_a_file_staged_outside_a_transaction_is_its_own_batch(self):
        path = self.store.write_stage_batch(self.RUN, "aws", [{"id": "a"}])
        self.assertEqual([b.path for b in self.store.list_stage_batches()], [path])
        self.store.remove_stage_batch(path)
        self.assertFalse(os.path.exists(os.path.dirname(path)))

    def test_an_aborted_transaction_leaves_nothing_to_list(self):
        self.store.begin_stage_run(self.RUN)
        self.store.write_stage_batch(self.RUN, "aws", [{"id": "a"}])
        self.store.abort_stage_run(self.RUN)
        self.assertEqual(self.store.list_stage_batches(), [])
        self.assertEqual(os.listdir(os.path.join(self.base, STAGE_DIRNAME)), [])

    def test_values_json_cannot_hold_are_staged_as_text(self):
        from datetime import datetime, timezone

        stamp = datetime(2026, 11, 20, tzinfo=timezone.utc)
        path = self.store.write_stage_batch(self.RUN, "aws", [{"seen": stamp}])
        self.assertEqual(list(self.store.read_stage_batch(path)), [{"seen": str(stamp)}])

    def test_batches_are_listed_by_run_then_name_and_strays_are_ignored(self):
        later = self.store.write_stage_batch("20261121T000000Z-0123abcd", "aws", [{}])
        azure = self.store.write_stage_batch(self.RUN, "azure", [{}])
        aws = self.store.write_stage_batch(self.RUN, "aws", [{}])
        stray = os.path.join(self.base, STAGE_DIRNAME, self.RUN, "tmpabc123")
        with open(stray, "w", encoding="utf-8") as handle:
            handle.write("partial")
        self.assertEqual(
            self.store.list_stage_batches(),
            [
                StagedBatch(self.RUN, "aws", aws),
                StagedBatch(self.RUN, "azure", azure),
                StagedBatch("20261121T000000Z-0123abcd", "aws", later),
            ],
        )

    def test_unsafe_parts_are_refused(self):
        for batch_id, name in (("../x", "aws"), (self.RUN, "a/b"), ("", "aws"), (self.RUN, "")):
            with self.subTest(batch_id=batch_id, name=name), self.assertRaises(IntegrationError):
                self.store.write_stage_batch(batch_id, name, [])

    def test_only_the_staging_folder_can_be_read_or_removed(self):
        outside = os.path.join(self.base, "state.json")
        with open(outside, "w", encoding="utf-8") as handle:
            handle.write("{}")
        with self.assertRaises(SecurityError):
            list(self.store.read_stage_batch(outside))
        with self.assertRaises(SecurityError):
            self.store.remove_stage_batch(outside)
        self.assertTrue(os.path.exists(outside))

    def test_corrupt_or_oversized_lines_fail_the_read(self):
        path = self.store.write_stage_batch(self.RUN, "aws", [{"id": "a"}])
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("{not json\n")
        with self.assertRaises(IntegrationError):
            list(self.store.read_stage_batch(path))
        path = self.store.write_stage_batch(self.RUN, "azure", [{"id": "longer-than-8"}])
        with patch.object(stage_batches, "MAX_STAGE_LINE_CHARS", 8):
            with self.assertRaises(IntegrationError):
                list(self.store.read_stage_batch(path))

    def test_removing_the_last_file_removes_its_run_folder(self):
        path = self.store.write_stage_batch(self.RUN, "aws", [{}])
        self.store.remove_stage_batch(path)
        self.assertFalse(os.path.exists(os.path.dirname(path)))
        self.assertEqual(self.store.list_stage_batches(), [])
        # A second removal is logged, not raised.
        with self.assertLogs("ardoq_sync.store.databricks", "WARNING"):
            self.store.remove_stage_batch(path)


class TestPathContainment(StoreTestCase):
    def test_absolute_paths_outside_the_base_are_blocked(self):
        # Fixtures for the containment check; nothing is created at these paths.
        for path in ("/etc/passwd", "/var/tmp/elsewhere"):  # noqa: S108
            with self.assertRaises(SecurityError, msg=path):
                self.store._folder.ensure_dir(path)

    def test_traversal_out_of_the_base_is_blocked(self):
        with self.assertRaises(SecurityError):
            self.store.load_backup(os.path.join(self.base, "..", "escape.json"))

    def test_a_sibling_sharing_the_prefix_is_blocked(self):
        # A plain startswith() check would accept "<base>-evil".
        sibling = self.base + "-evil"
        os.makedirs(sibling, exist_ok=True)
        self.addCleanup(shutil.rmtree, sibling, ignore_errors=True)
        with self.assertRaises(SecurityError):
            self.store.load_backup(os.path.join(sibling, "x.json"))

    def test_paths_inside_the_base_are_allowed(self):
        self.assertTrue(
            os.path.isdir(self.store._folder.ensure_dir(os.path.join(self.base, "sub")))
        )

    def test_deleting_outside_the_base_is_blocked(self):
        with self.assertRaises(SecurityError):
            self.store.delete_backup("/etc/passwd")

    def test_empty_base_path_is_rejected(self):
        with self.assertRaises(IntegrationError):
            DatabricksStore("", "state.json")


class TestSafeName(unittest.TestCase):
    def test_traversal_components_are_removed(self):
        self.assertNotIn("/", DatabricksStore.safe_name("../../etc/passwd"))
        self.assertNotIn("..", DatabricksStore.safe_name("../../etc/passwd"))

    def test_source_names_keep_the_files_they_have_always_had(self):
        # Drift reads <source>_tree_raw.json by these names.
        for name, token in (
            ("Azure", "azure"),
            ("AWS_tree", "aws_tree"),
            ("IBM_ACE", "ibm_ace"),
            ("ArchitectureAsCode", "architectureascode"),
            ("threat_intel", "threat_intel"),
            ("20261116T180000Z-ab12cd34", "20261116t180000z-ab12cd34"),
        ):
            with self.subTest(name=name):
                self.assertEqual(DatabricksStore.safe_name(name), token)

    def test_a_name_that_had_to_be_changed_carries_a_digest(self):
        self.assertRegex(DatabricksStore.safe_name("My Source"), r"^my_source-[0-9a-f]{16}$")
        self.assertNotEqual(
            DatabricksStore.safe_name("My Source"), DatabricksStore.safe_name("my_source")
        )

    def test_shell_metacharacters_are_dropped(self):
        name = DatabricksStore.safe_name("a;rm -rf&b$(id)`x`|y")
        self.assertRegex(name, r"^[a-z0-9_-]+$")

    def test_long_names_are_bounded_and_stay_distinct(self):
        first, second = ("s" * 200 + "a", "s" * 200 + "b")
        tokens = {DatabricksStore.safe_name(first), DatabricksStore.safe_name(second)}
        self.assertEqual(len(tokens), 2)
        self.assertTrue(all(len(token) <= MAX_NAME_LENGTH for token in tokens))

    def test_empty_input_yields_a_placeholder(self):
        self.assertEqual(DatabricksStore.safe_name(""), "unnamed")
        self.assertRegex(DatabricksStore.safe_name("///"), r"^unnamed-[0-9a-f]{16}$")


class TestWorkspaceKey(unittest.TestCase):
    def test_a_lower_case_id_is_its_own_key(self):
        for workspace_id in ("ws-cloud-inventory", "5f1a2b3c4d5e6f7a8b9c0d1e", "a" * 96):
            with self.subTest(workspace_id=workspace_id):
                self.assertEqual(DatabricksStore.workspace_key(workspace_id), workspace_id)

    def test_ids_that_share_32_characters_get_different_keys(self):
        # Both used to be filed under their first 32 characters.
        prod = "ws-enterprise-architecture-domain-prod"
        uat = "ws-enterprise-architecture-domain-uat"
        self.assertEqual(prod[:32], uat[:32])
        self.assertNotEqual(DatabricksStore.workspace_key(prod), DatabricksStore.workspace_key(uat))

    def test_ids_that_differ_only_in_case_get_different_keys(self):
        keys = {DatabricksStore.workspace_key(i) for i in ("WS-A", "ws-a", "Ws-A")}
        self.assertEqual(len(keys), 3)
        self.assertIn("ws-a", keys)

    def test_every_key_is_a_bounded_lower_case_token(self):
        for workspace_id in ("W" * 128, "w" * 128, "Ws_Mixed-Case", "x-" + "0" * 16):
            with self.subTest(workspace_id=workspace_id[:12]):
                key = DatabricksStore.workspace_key(workspace_id)
                self.assertRegex(key, r"^[a-z0-9_-]{1,%d}$" % MAX_NAME_LENGTH)

    def test_an_id_shaped_like_a_digested_key_cannot_take_another_ids_key(self):
        digested = DatabricksStore.workspace_key("WS-A")
        self.assertNotEqual(DatabricksStore.workspace_key(digested), digested)

    def test_the_longest_backup_id_fits_the_api_limit(self):
        from ardoq_sync.api.service.records import BACKUP_ID_PATTERN

        for workspace_id in ("W" * 128, "w" * 128):
            key = DatabricksStore.workspace_key(workspace_id)
            self.assertRegex(f"{key}_backup_delta_20261116T180000Z", BACKUP_ID_PATTERN)

    def test_an_empty_id_is_refused(self):
        with self.assertRaises(IntegrationError):
            DatabricksStore.workspace_key("")


class TestAtomicWrite(StoreTestCase):
    def test_content_and_permissions(self):
        target = os.path.join(self.base, "test.json")
        self.store._folder.atomic_write(target, {"key": "value"})
        with open(target, encoding="utf-8") as f:
            self.assertEqual(json.load(f), {"key": "value"})
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)

    def test_no_temp_files_are_left_behind_on_failure(self):
        with self.assertRaises(IntegrationError):
            self.store._folder.atomic_write(os.path.join(self.base, "x.json"), {"bad": {1, 2}})
        leftovers = [n for n in os.listdir(self.base) if n.startswith("tmp")]
        self.assertEqual(leftovers, [])

    def test_an_existing_file_survives_a_failed_write(self):
        target = os.path.join(self.base, "keep.json")
        self.store._folder.atomic_write(target, {"good": 1})
        with self.assertRaises(IntegrationError):
            self.store._folder.atomic_write(target, {"bad": {1, 2}})
        with open(target, encoding="utf-8") as f:
            self.assertEqual(json.load(f), {"good": 1})


class TestCatalogStreaming(StoreTestCase):
    def test_round_trip(self):
        items = [{"id": "1"}, {"id": "2"}, {"id": "3"}]
        self.store.save_catalog_stream(items, "test_source")
        self.assertEqual(list(self.store.stream_catalog("test_source")), items)

    def test_each_record_is_written_on_its_own_line(self):
        # Regression: a literal backslash-n put the entire catalog on one line,
        # so it read back as a single malformed record.
        self.store.save_catalog_stream([{"id": str(i)} for i in range(3)], "src")
        with open(os.path.join(self.base, "src_catalog.jsonl"), encoding="utf-8") as f:
            raw = f.read()
        self.assertNotIn("\\n", raw)
        self.assertEqual(len(raw.strip().splitlines()), 3)

    def test_missing_catalog_streams_nothing(self):
        self.assertEqual(list(self.store.stream_catalog("never_written")), [])

    def test_corrupt_lines_are_skipped(self):
        path = os.path.join(self.base, "broken_catalog.jsonl")
        with open(path, "w", encoding="utf-8") as f:
            f.write('{"id": "1"}\nnot json\n\n{"id": "2"}\n')
        self.assertEqual([i["id"] for i in self.store.stream_catalog("broken")], ["1", "2"])

    def test_oversized_lines_are_skipped_without_losing_their_neighbours(self):
        path = os.path.join(self.base, "huge_catalog.jsonl")
        with open(path, "w", encoding="utf-8") as f:
            f.write('{"id": "1"}\n{"id": "' + "x" * 500 + '"}\n{"id": "2"}\n')
        with (
            patch.object(catalog_files, "MAX_CATALOG_LINE_CHARS", 64),
            patch.object(catalog_files, "_READ_CHUNK_CHARS", 16),
            self.assertLogs("ardoq_sync.store.databricks", "WARNING"),
        ):
            ids = [i["id"] for i in self.store.stream_catalog("huge")]
        self.assertEqual(ids, ["1", "2"])

    def test_oversized_final_line_without_newline_is_skipped(self):
        path = os.path.join(self.base, "tail_catalog.jsonl")
        with open(path, "w", encoding="utf-8") as f:
            f.write('{"id": "1"}\n{"id": "' + "x" * 500 + '"}')
        with (
            patch.object(catalog_files, "MAX_CATALOG_LINE_CHARS", 64),
            self.assertLogs("ardoq_sync.store.databricks", "WARNING"),
        ):
            self.assertEqual([i["id"] for i in self.store.stream_catalog("tail")], ["1"])

    def test_streamed_records_are_sanitised(self):
        dirty = "bad" + chr(0) + "value"
        path = os.path.join(self.base, "dirty_catalog.jsonl")
        with open(path, "w", encoding="utf-8") as f:
            f.write(json.dumps({"name": dirty}) + "\n")
        self.assertEqual(next(self.store.stream_catalog("dirty"))["name"], "badvalue")

    def test_a_generator_source_is_written_in_full(self):
        self.store.save_catalog_stream(({"id": str(i)} for i in range(5)), "gen")
        self.assertEqual(len(list(self.store.stream_catalog("gen"))), 5)

    def test_save_replaces_rather_than_appends(self):
        self.store.save_catalog_stream([{"id": "1"}, {"id": "2"}], "src")
        self.store.save_catalog_stream([{"id": "3"}], "src")
        self.assertEqual([i["id"] for i in self.store.stream_catalog("src")], ["3"])

    def test_source_names_cannot_escape_the_base(self):
        self.store.save_catalog_stream([{"id": "1"}], "../../evil")
        (name,) = [n for n in os.listdir(self.base) if n.endswith("_catalog.jsonl")]
        self.assertRegex(name, r"^evil-[0-9a-f]{16}_catalog\.jsonl$")


class TestState(StoreTestCase):
    def test_missing_state_reads_as_empty(self):
        self.assertEqual(self.store.load_state(), {})

    def test_round_trip(self):
        self.store.save_state({"last_run_timestamp": "2024-01-01T00:00:00+00:00"})
        self.assertEqual(self.store.load_state()["last_run_timestamp"], "2024-01-01T00:00:00+00:00")

    def test_a_state_the_volume_cannot_look_at_is_never_an_empty_one(self):
        # A look at the file that failed read as no state, and the run that
        # followed wrote over it, the count of the record of the masked names
        # with it. Only a file that is not there is no state.
        kept = {"masking_names_generation": 2}
        with open(self.state_file, "w", encoding="utf-8") as handle:
            json.dump(kept, handle)
        real_stat = os.stat
        real_open: Callable[..., Any] = open

        def stat_fails(path: Any, *args: Any, **kwargs: Any) -> Any:
            if str(path) == os.path.realpath(self.state_file):
                raise OSError(5, "Input/output error")
            return real_stat(path, *args, **kwargs)

        def open_fails(path: Any, *args: Any, **kwargs: Any) -> Any:
            if str(path) == os.path.realpath(self.state_file):
                raise OSError(5, "Input/output error")
            return real_open(path, *args, **kwargs)

        with patch.object(os, "stat", stat_fails):
            self.assertEqual(DatabricksStore(self.base, self.state_file).load_state(), kept)
        with (
            patch("builtins.open", open_fails),
            self.assertLogs("ardoq_sync.store.databricks", "ERROR"),
            self.assertRaisesRegex(IntegrationError, "reading sync state"),
        ):
            DatabricksStore(self.base, self.state_file).load_state()
        self.assertEqual(self.store.load_state(), kept)

    def test_a_damaged_state_file_stops_the_run_and_is_kept(self):
        # It read as empty, so queued deletions and stale markers
        # were forgotten and the next save overwrote the file for good.
        for content in ("{not json", json.dumps(["a", "list"])):
            with self.subTest(content=content):
                with open(self.state_file, "w", encoding="utf-8") as f:
                    f.write(content)
                with self.assertLogs("ardoq_sync.store.databricks", "ERROR"):
                    with self.assertRaisesRegex(IntegrationError, "reset it to start over"):
                        self.store.load_state()
                with open(f"{self.state_file}.corrupt", encoding="utf-8") as f:
                    self.assertEqual(f.read(), content)
        self.store.reset_state()
        self.assertEqual(self.store.load_state(), {})

    def test_malformed_containers_are_coerced(self):
        self.store.save_state(
            {
                "pending_buffers": "not a dict",
                "pending_deletes": 42,
                "stale_items": None,
                "processed_alert_ids": "not a list",
            }
        )
        state = self.store.load_state()
        self.assertEqual(state["pending_buffers"], {})
        self.assertEqual(state["pending_deletes"], {})
        self.assertEqual(state["stale_items"], {})
        self.assertEqual(state["processed_alert_ids"], [])

    def test_reset_forgets_what_was_synced(self):
        self.store.save_state(
            {
                "pending_buffers": {"Azure": [{"id": "vm-1"}]},
                "last_run_timestamp": "2026-11-01T00:00:00+00:00",
                "processed_alert_ids": ["a1"],
                "last_ardoq_push_timestamp": "2026-11-01T00:00:00+00:00",
            }
        )
        self.store.reset_state()
        self.assertEqual(self.store.load_state(), {})

    def test_reset_removes_the_catalogs_change_detection_compares_with(self):
        # A catalog left behind would make the next run see no changes, so a purged
        # workspace would never be refilled and the dropped buffers never found again.
        self.store.save_catalog_stream([{"id": "vm-1"}], "Azure")
        self.store.save_catalog_stream([{"entrioID": "e-1"}], "entrio")
        self.store.save_state({"pending_buffers": {"Azure": [{"id": "vm-1"}]}})
        self.store.reset_state()
        self.assertEqual(list(self.store.stream_catalog("Azure")), [])
        self.assertEqual(list(self.store.stream_catalog("entrio")), [])
        self.assertEqual([n for n in os.listdir(self.base) if n.endswith("_catalog.jsonl")], [])

    def test_reset_keeps_what_was_already_leaving_ardoq(self):
        stale = {"Azure": {"vm-gone": "2026-11-01T00:00:00+00:00"}}
        deletes = {"AWS": [{"id": "i-old", "name": "old"}]}
        orphans = {"ws-1|Azure": {"Old VM": "2026-11-01T00:00:00+00:00"}}
        self.store.save_catalog_stream(
            [{"id": "vm-1", "name": "kept"}, {"id": "vm-gone", "name": "gone"}], "Azure"
        )
        self.store.save_state(
            {
                "pending_buffers": {"Azure": [{"id": "vm-1"}]},
                "pending_deletes": deletes,
                "stale_items": stale,
                "aligner_orphans": orphans,
                "archives": {"ws-1": {"4": "/x.json"}},
            }
        )
        self.store.reset_state()
        self.assertEqual(
            self.store.load_state(),
            {
                "pending_deletes": deletes,
                "stale_items": stale,
                "aligner_orphans": orphans,
                "archives": {"ws-1": {"4": "/x.json"}},
            },
        )
        # Only the stale item stays, so it is still deleted once its grace period ends.
        self.assertEqual(
            list(self.store.stream_catalog("Azure")), [{"id": "vm-gone", "name": "gone"}]
        )

    def test_a_failed_reset_leaves_the_state_untouched(self):
        self.store.save_catalog_stream([{"id": "vm-1"}], "Azure")
        self.store.save_state({"pending_buffers": {"Azure": [{"id": "vm-1"}]}})
        with (
            patch("os.remove", side_effect=OSError("read-only volume")),
            self.assertRaises(IntegrationError),
        ):
            self.store.reset_state()
        self.assertEqual(self.store.load_state()["pending_buffers"], {"Azure": [{"id": "vm-1"}]})

    def test_oversized_state_is_refused(self):
        with open(self.state_file, "w", encoding="utf-8") as f:
            f.write(" " * (50 * 1024 * 1024 + 1))
        with self.assertRaises(IntegrationError):
            self.store.load_state()


class TestScopedReset(StoreTestCase):
    def test_only_the_named_sources_forget_what_they_synced(self):
        self.store.save_catalog_stream([{"id": "a1"}, {"id": "a2"}], "AWS")
        self.store.save_catalog_stream([{"id": "g1"}], "GCP")
        self.store.save_catalog_stream([{"id": "z1"}], "Azure")
        self.store.save_state(
            {
                "last_run_timestamp": "2026-12-01T00:00:00+00:00",
                "processed_alert_ids": ["x"],
                "pending_buffers": {"AWS": [{"id": "a1"}], "GCP": [{"id": "g1"}]},
                "stale_items": {"AWS": {"a2": "2026-11-30T00:00:00+00:00"}},
                "aligner_orphans": {"ws|GCP": {"Old": "t"}},
                "tree_copies": {"ws|AWS": "d1", "ws2|AWS": "d2", "ws|GCP": "d3", "ws|AWSIam": "d4"},
            }
        )
        with self.assertLogs("ardoq_sync.audit", "INFO"):
            self.store.reset_sources({"AWS", "Azure"})
        # No push is known to have left the Bronze copy of a source that was
        # reset; the others' digests stay.
        self.assertEqual(
            self.store.load_state()["tree_copies"], {"ws|GCP": "d3", "ws|AWSIam": "d4"}
        )
        # AWS keeps only the item still in its grace period; Azure's catalogue is gone.
        self.assertEqual([i["id"] for i in self.store.stream_catalog("AWS")], ["a2"])
        self.assertEqual(list(self.store.stream_catalog("Azure")), [])
        self.assertEqual([i["id"] for i in self.store.stream_catalog("GCP")], ["g1"])
        state = self.store.load_state()
        self.assertEqual(state["pending_buffers"], {"GCP": [{"id": "g1"}]})
        self.assertEqual(state["stale_items"], {"AWS": {"a2": "2026-11-30T00:00:00+00:00"}})
        self.assertEqual(state["aligner_orphans"], {"ws|GCP": {"Old": "t"}})
        self.assertEqual(state["last_run_timestamp"], "2026-12-01T00:00:00+00:00")
        self.store.reset_sources({"Entrio"}, forget_alert_window=True)
        state = self.store.load_state()
        self.assertNotIn("last_run_timestamp", state)
        self.assertNotIn("processed_alert_ids", state)
        self.assertEqual(state["pending_buffers"], {"GCP": [{"id": "g1"}]})


class TestTheRecordOfMaskedNames(StoreTestCase):
    """The record of the names of the masked trees (ADR 0061): a file of its
    own beside the sync state, which no reset touches."""

    KEPT = {
        "ws1": {
            "AWS": {"key": "0123456789abcdef", "names": {"a" * 24: "masked-000000000001 1"}},
            "GCP": {"key": "0123456789abcdef", "names": {"b" * 24: "masked-000000000002 2"}},
        }
    }

    def names_file(self) -> str:
        return os.path.join(self.base, "masking_departed_names.json")

    def written(self) -> str:
        with open(self.names_file(), encoding="utf-8") as handle:
            return handle.read()

    def write(self, content: object) -> None:
        with open(self.names_file(), "w", encoding="utf-8") as handle:
            handle.write(content if isinstance(content, str) else json.dumps(content))

    def refused(self, problem: str) -> None:
        with (
            self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR"),
            self.assertRaisesRegex(IntegrationError, problem),
        ):
            self.store.load_masking_names()

    def test_it_is_a_file_of_its_own_beside_the_state_read_back_as_written(self):
        self.assertEqual(self.store.load_masking_names(), {})
        self.assertFalse(os.path.exists(self.names_file()))
        self.store.save_masking_names(self.KEPT)
        self.assertEqual(self.store.load_masking_names(), self.KEPT)
        self.assertEqual(os.path.dirname(self.names_file()), os.path.dirname(self.state_file))
        self.assertEqual(self.store.load_state(), {})
        written = self.written()
        # One line, without indentation: 51 bytes a name, not 63.
        self.assertNotIn("\n", written)
        self.assertNotIn(": ", written)
        self.assertIn('"' + "a" * 24 + '":"masked-000000000001 1"', written)
        self.assertEqual(json.loads(written), {"generation": 1, "names": self.KEPT})

    def test_no_part_of_it_is_left_out_by_its_name(self):
        # It holds digests and pseudonyms: a source or a workspace named as
        # a credential is, is a source or a workspace.
        named = {
            workspace: {source: self.KEPT["ws1"]["AWS"] for source in ("Secrets", "API Keys")}
            for workspace in ("token", "authorization", "ws1")
        }
        self.assertNotEqual(redact_sensitive_fields(named), named)
        self.store.save_masking_names(named)
        self.assertEqual(self.store.load_masking_names(), named)
        self.assertEqual(DatabricksStore(self.base, self.state_file).load_masking_names(), named)

    def test_what_the_file_holds_is_what_was_meant_or_the_save_fails(self):
        self.store.save_masking_names(self.KEPT)
        replace = self.store._folder.atomic_replace

        def other(
            filepath: str,
            write: Callable[[Any], Any],
            before_replace: Optional[Callable[[], None]] = None,
        ) -> None:
            replace(
                filepath, lambda handle: handle.write('{"generation":2,"names":{}}'), before_replace
            )

        with (
            patch.object(self.store._folder, "atomic_replace", other),
            self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR"),
            self.assertRaisesRegex(IntegrationError, "not written whole"),
        ):
            self.store.save_masking_names(self.KEPT)
        # One that cannot be read back at all is no better.
        with (
            patch.object(
                self.store._folder, "file_digest", side_effect=IntegrationError("Storage Error")
            ),
            self.assertRaises(IntegrationError),
        ):
            self.store.save_masking_names(self.KEPT)
        # The file counts the write this store tried and holds another text:
        # this store cannot tell its own from another process's, and writes
        # over neither. A store that reads it writes on.
        with (
            self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR"),
            self.assertRaisesRegex(IntegrationError, "written by another process"),
        ):
            self.store.save_masking_names(self.KEPT)
        self.assertEqual(json.loads(self.written()), {"generation": 2, "names": {}})
        fresh = DatabricksStore(self.base, self.state_file)
        self.assertEqual(fresh.load_masking_names(), {})
        fresh.save_masking_names(self.KEPT)
        self.assertEqual(fresh.load_masking_names(), self.KEPT)

    def test_a_write_that_failed_is_written_over_only_where_the_file_holds_its_text(self):
        self.store.save_masking_names(self.KEPT)
        self.store.save_state({})
        sync = DatabricksStore(self.base, self.state_file)
        maintenance = DatabricksStore(self.base, self.state_file)
        sync.load_masking_names()
        maintenance.load_masking_names()
        # The sync's write fails before its file is in place, and another
        # process writes the record: the sync's next write would drop its names.
        with (
            patch("os.replace", side_effect=OSError(28, "No space left on device")),
            self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR"),
            self.assertRaises(IntegrationError),
        ):
            sync.save_masking_names({**self.KEPT, "tried": 1})
        added = {**self.KEPT, "added": 1}
        maintenance.save_masking_names(added)
        with (
            self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR") as logs,
            self.assertRaisesRegex(IntegrationError, "written by another process"),
        ):
            sync.save_masking_names({**self.KEPT, "tried": 2})
        self.assertIn("write number 2 and this run read or wrote number 1", logs.output[0])
        self.assertEqual(json.loads(self.written()), {"generation": 2, "names": added})
        # A write whose file is in place, and which could not be read back,
        # left the very text the store tried: it writes over its own.
        digest = maintenance._folder.file_digest
        calls: List[str] = []

        def unread_once(filepath: str) -> str:
            # The check before the write reads the file; the read-back fails.
            calls.append(filepath)
            return "" if len(calls) == 2 else digest(filepath)

        with (
            patch.object(maintenance._folder, "file_digest", unread_once),
            self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR"),
            self.assertRaisesRegex(IntegrationError, "not written whole"),
        ):
            maintenance.save_masking_names({**added, "again": 1})
        maintenance.save_masking_names(added)
        self.assertEqual(json.loads(self.written()), {"generation": 3, "names": added})

    def test_a_record_another_process_wrote_while_one_was_written_is_not_written_over(self):
        # The check is made once the new text is written beside the file, last
        # before the rename: what another process wrote while the text was
        # written is found, and the temporary file goes.
        self.store.save_masking_names(self.KEPT)
        self.store.save_state({})
        first = DatabricksStore(self.base, self.state_file)
        second = DatabricksStore(self.base, self.state_file)
        first.load_masking_names()
        second.load_masking_names()
        replace = VolumeFolder.atomic_replace
        lost = {**self.KEPT, "lost": 1}

        def while_written(
            folder: VolumeFolder,
            filepath: str,
            write: Callable[[Any], Any],
            before_replace: Optional[Callable[[], None]] = None,
        ) -> None:
            def written_then_another(handle: Any) -> None:
                write(handle)
                if folder is first._folder:
                    second.save_masking_names(lost)

            replace(folder, filepath, written_then_another, before_replace)

        with (
            patch.object(VolumeFolder, "atomic_replace", while_written),
            self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR") as logs,
            self.assertRaisesRegex(IntegrationError, "written by another process"),
        ):
            first.save_masking_names(self.KEPT)
        self.assertIn("write number 2 and this run read or wrote number 1", logs.output[0])
        self.assertEqual(json.loads(self.written()), {"generation": 2, "names": lost})
        self.assertEqual([name for name in os.listdir(self.base) if TEMP_SUFFIX in name], [])

    def test_a_record_gone_when_the_state_is_saved_is_one_written_over(self):
        # Gone after this run wrote it, it holds the names this run added no
        # more: the state says so, and the next run pushes nothing masked.
        self.store.save_masking_names(self.KEPT)
        os.remove(self.names_file())
        with (
            self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR") as logs,
            self.assertLogs("ardoq_sync.audit", "INFO") as audit,
        ):
            self.store.save_state({})
        self.assertIn("no longer the one this run wrote", logs.output[0])
        self.assertIn("record_replaced", audit.output[0])
        self.assertEqual(self.store.load_state(), {"masking_names_generation": "unreadable"})

    def test_a_record_another_process_wrote_over_between_check_and_write_is_found(self):
        # A volume offers no exclusive create to hold between the check and the
        # rename: two writers that checked the same count both write it, and
        # the one whose text was replaced finds out and refuses.
        self.store.save_masking_names(self.KEPT)
        self.store.save_state({})
        first = DatabricksStore(self.base, self.state_file)
        second = DatabricksStore(self.base, self.state_file)
        first.load_masking_names()
        second.load_masking_names()
        replace = VolumeFolder.atomic_replace
        lost = {**self.KEPT, "lost": 1}

        def between(
            folder: VolumeFolder,
            filepath: str,
            write: Callable[[Any], Any],
            before_replace: Optional[Callable[[], None]] = None,
        ) -> None:
            def checked_then_written_over() -> None:
                if before_replace is not None:
                    before_replace()
                if folder is first._folder and not json.loads(self.written()).get("names", {}).get(
                    "lost"
                ):
                    second.save_masking_names(lost)

            replace(folder, filepath, write, checked_then_written_over)

        with patch.object(VolumeFolder, "atomic_replace", between):
            first.save_masking_names(self.KEPT)
        self.assertEqual(json.loads(self.written()), {"generation": 2, "names": self.KEPT})
        # Its next write is refused.
        with (
            self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR") as logs,
            self.assertRaisesRegex(IntegrationError, "written by another process"),
        ):
            second.save_masking_names(lost)
        self.assertIn("write number 2 and this run read or wrote number 2", logs.output[0])
        # So is the next run, by the state it saves.
        with (
            self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR") as logs,
            self.assertLogs("ardoq_sync.audit", "INFO") as audit,
        ):
            second.save_state({})
        self.assertIn("no longer the one this run wrote", logs.output[0])
        self.assertIn("ardoq.masking.withheld", audit.output[0])
        self.assertIn("record_replaced", audit.output[0])
        self.assertEqual(second.load_state(), {"masking_names_generation": "unreadable"})
        with (
            self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR"),
            self.assertRaisesRegex(IntegrationError, "does not say which record"),
        ):
            DatabricksStore(self.base, self.state_file).load_masking_names()
        # The writer whose text the file holds is not stopped by it.
        first.save_masking_names(self.KEPT)
        self.assertEqual(json.loads(self.written())["generation"], 3)

    def test_each_write_counts_one_more_and_the_state_keeps_the_count(self):
        for count in (1, 2, 3):
            self.store.save_masking_names(self.KEPT)
            self.assertEqual(json.loads(self.written())["generation"], count)
        # A deployment that never wrote the record has no count in its state.
        other = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other, ignore_errors=True)
        never = DatabricksStore(other, os.path.join(other, "state.json"))
        never.load_masking_names()
        never.save_state({"other": 1})
        self.assertEqual(never.load_state(), {"other": 1})
        self.store.save_state({"other": 1})
        self.assertEqual(self.store.load_state(), {"other": 1, "masking_names_generation": 3})
        # Whatever the state it is given says: the count is the store's.
        again = DatabricksStore(self.base, self.state_file)
        state = again.load_state()
        state["masking_names_generation"] = 1
        again.save_state(state)
        self.assertEqual(again.load_state()["masking_names_generation"], 3)
        # A run that stopped before its state was saved left a newer record.
        again.save_masking_names(self.KEPT)
        later = DatabricksStore(self.base, self.state_file)
        self.assertEqual(later.load_masking_names(), self.KEPT)
        later.save_state(later.load_state())
        self.assertEqual(later.load_state()["masking_names_generation"], 4)

    def test_a_record_that_is_gone_while_the_state_counts_one_is_an_error(self):
        self.store.save_masking_names(self.KEPT)
        self.store.save_state({})
        os.remove(self.names_file())
        for store in (self.store, DatabricksStore(self.base, self.state_file)):
            with self.subTest(fresh=store is not self.store):
                with (
                    self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR") as logs,
                    self.assertRaisesRegex(IntegrationError, "is gone"),
                ):
                    store.load_masking_names()
                self.assertIn("write number 1", logs.output[0])
                # And it is not written over as if there had never been one.
                with self.assertRaises(IntegrationError):
                    DatabricksStore(self.base, self.state_file).save_masking_names({})
                self.assertFalse(os.path.exists(self.names_file()))

    def test_an_older_copy_of_the_record_is_an_error(self):
        self.store.save_masking_names(self.KEPT)
        older = self.written()
        self.store.save_masking_names({})
        self.store.save_state({})
        self.write(older)
        fresh = DatabricksStore(self.base, self.state_file)
        with (
            self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR") as logs,
            self.assertRaisesRegex(IntegrationError, "older than the one last written"),
        ):
            fresh.load_masking_names()
        self.assertIn("write number 1 and the sync state saw number 2", logs.output[0])
        with self.assertRaises(IntegrationError):
            fresh.save_masking_names(self.KEPT)
        self.assertEqual(self.written(), older)

    def test_a_count_in_the_state_that_is_none_is_an_error_and_is_kept(self):
        counts: Tuple[object, ...] = ("3", -1, True, 1.5, None, [])
        for damaged in counts:
            with self.subTest(damaged=damaged):
                self.write({"generation": 5, "names": self.KEPT})
                with open(self.state_file, "w", encoding="utf-8") as handle:
                    json.dump({"masking_names_generation": damaged}, handle)
                store = DatabricksStore(self.base, self.state_file)
                with (
                    self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR"),
                    self.assertRaisesRegex(IntegrationError, "does not say which record"),
                ):
                    store.load_masking_names()
                store.save_state(store.load_state())
                with open(self.state_file, encoding="utf-8") as handle:
                    self.assertEqual(json.load(handle), {"masking_names_generation": damaged})

    def test_no_reset_of_the_state_touches_it_or_forgets_its_count(self):
        self.store.save_masking_names(self.KEPT)
        self.store.save_state({"pending_buffers": {"AWS": [{"id": "a1"}]}})
        self.store.reset_sources({"AWS"})
        self.assertEqual(self.store.load_masking_names(), self.KEPT)
        self.store.reset_sources({"AWS", "GCP"}, forget_alert_window=True)
        self.assertEqual(self.store.load_masking_names(), self.KEPT)
        for store in (self.store, DatabricksStore(self.base, self.state_file)):
            store.reset_state()
            self.assertEqual(store.load_masking_names(), self.KEPT)
            self.assertEqual(store.load_state(), {"masking_names_generation": 1})

    def test_a_reset_of_a_damaged_state_takes_the_count_from_the_record(self):
        self.store.save_masking_names(self.KEPT)
        self.store.save_masking_names(self.KEPT)
        with open(self.state_file, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        store = DatabricksStore(self.base, self.state_file)
        with self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR"):
            store.reset_state()
        self.assertEqual(store.load_state(), {"masking_names_generation": 2})
        # Where the record cannot be read either, the state that replaces the
        # damaged one says so: no masked push is made until the operator puts
        # the record back or resets it, also once the file is gone.
        self.write("{not json")
        with open(self.state_file, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        store = DatabricksStore(self.base, self.state_file)
        with self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR"):
            store.reset_state()
        self.assertEqual(store.load_state(), {"masking_names_generation": "unreadable"})
        os.remove(self.names_file())
        for fresh in (store, DatabricksStore(self.base, self.state_file)):
            with (
                self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR"),
                self.assertRaisesRegex(IntegrationError, "does not say which record"),
            ):
                fresh.load_masking_names()
            with self.assertRaises(IntegrationError), self.assertLogs(level="ERROR"):
                fresh.save_masking_names({})
        self.assertFalse(os.path.exists(self.names_file()))
        # The operator accepts the loss: a new record starts.
        with self.assertLogs(databricks.__name__ + ".DatabricksStore", "WARNING"):
            store.reset_masking_names()
        self.assertEqual(store.load_state(), {})
        self.assertEqual(store.load_masking_names(), {})

    def test_a_lower_count_in_a_state_read_later_lowers_none_the_store_holds(self):
        self.store.save_masking_names(self.KEPT)
        self.store.save_masking_names(self.KEPT)
        self.store.save_state({})
        store = DatabricksStore(self.base, self.state_file)
        self.assertEqual(store.load_state(), {"masking_names_generation": 2})
        # An older copy of the state is put back while the run holds the newer.
        with open(self.state_file, "w", encoding="utf-8") as handle:
            json.dump({"masking_names_generation": 1}, handle)
        store.load_state()
        store.save_state({})
        self.assertEqual(store.load_state(), {"masking_names_generation": 2})
        # So an older copy of the record is still refused.
        self.write({"generation": 1, "names": self.KEPT})
        with (
            self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR"),
            self.assertRaisesRegex(IntegrationError, "older than the one last written"),
        ):
            DatabricksStore(self.base, self.state_file).load_masking_names()

    def test_a_record_another_process_wrote_since_it_was_read_is_not_written_over(self):
        self.store.save_masking_names(self.KEPT)
        self.store.save_state({})
        sync = DatabricksStore(self.base, self.state_file)
        maintenance = DatabricksStore(self.base, self.state_file)
        self.assertEqual(sync.load_masking_names(), self.KEPT)
        self.assertEqual(maintenance.load_masking_names(), self.KEPT)
        added = {**self.KEPT, "added": 1}
        maintenance.save_masking_names(added)
        with (
            self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR") as logs,
            self.assertRaisesRegex(IntegrationError, "written by another process"),
        ):
            sync.save_masking_names(self.KEPT)
        self.assertIn("write number 2 and this run read or wrote number 1", logs.output[0])
        self.assertEqual(json.loads(self.written()), {"generation": 2, "names": added})
        # A file written in another order is read whole for its count.
        self.write({"names": added, "generation": 3})
        with self.assertRaises(IntegrationError), self.assertLogs(level="ERROR"):
            maintenance.save_masking_names(self.KEPT)
        self.assertEqual(json.loads(self.written()), {"names": added, "generation": 3})
        # One that cannot be read is not written over either.
        self.write("{not json")
        with self.assertRaises(IntegrationError), self.assertLogs(level="ERROR"):
            maintenance.save_masking_names(self.KEPT)
        self.assertEqual(self.written(), "{not json")
        # A store that read the newest writes on.
        self.write({"generation": 3, "names": added})
        latest = DatabricksStore(self.base, self.state_file)
        self.assertEqual(latest.load_masking_names(), added)
        latest.save_masking_names(self.KEPT)
        self.assertEqual(json.loads(self.written())["generation"], 4)

    def test_a_record_another_process_started_after_a_reset_is_not_written_over(self):
        # A reset forgets the writes the store tried with the record it removes,
        # so the first record written after it is no older than they were.
        self.store.save_masking_names(self.KEPT)
        self.store.save_masking_names(self.KEPT)
        self.store.save_state({})
        with self.assertLogs(databricks.__name__ + ".DatabricksStore", "WARNING"):
            self.store.reset_masking_names()
        other = DatabricksStore(self.base, self.state_file)
        self.assertEqual(other.load_masking_names(), {})
        added = {**self.KEPT, "added": 1}
        other.save_masking_names(added)
        with (
            self.assertLogs(databricks.__name__ + ".DatabricksStore", "ERROR") as logs,
            self.assertRaisesRegex(IntegrationError, "written by another process"),
        ):
            self.store.save_masking_names(self.KEPT)
        self.assertIn("write number 1 and this run read or wrote number 0", logs.output[0])
        self.assertEqual(json.loads(self.written()), {"generation": 1, "names": added})

    def test_only_its_own_reset_removes_it_and_starts_a_new_one(self):
        self.store.save_masking_names(self.KEPT)
        self.store.save_masking_names(self.KEPT)
        self.store.save_state({"other": 1})
        store = DatabricksStore(self.base, self.state_file)
        with self.assertLogs(databricks.__name__ + ".DatabricksStore", "WARNING") as logs:
            self.assertEqual(store.reset_masking_names(), 2)
        self.assertIn("write number 2", logs.output[0])
        self.assertFalse(os.path.exists(self.names_file()))
        self.assertEqual(store.load_state(), {"other": 1})
        for fresh in (store, DatabricksStore(self.base, self.state_file)):
            self.assertEqual(fresh.load_masking_names(), {})
        store.save_masking_names(self.KEPT)
        self.assertEqual(json.loads(self.written())["generation"], 1)

    def test_its_reset_is_for_a_record_that_is_gone_or_cannot_be_read_too(self):
        self.store.save_masking_names(self.KEPT)
        self.store.save_state({})
        for damage in (lambda: os.remove(self.names_file()), lambda: self.write("{not json")):
            damage()
            store = DatabricksStore(self.base, self.state_file)
            with self.assertLogs(databricks.__name__ + ".DatabricksStore", "WARNING"):
                self.assertEqual(store.reset_masking_names(), 1)
            self.assertEqual(store.load_masking_names(), {})
            store.save_masking_names(self.KEPT)
            store.save_state(store.load_state())
        # A count that was none is forgotten with it.
        with open(self.state_file, "w", encoding="utf-8") as handle:
            json.dump({"masking_names_generation": "x", "other": 1}, handle)
        store = DatabricksStore(self.base, self.state_file)
        with self.assertLogs(databricks.__name__ + ".DatabricksStore", "WARNING"):
            store.reset_masking_names()
        self.assertEqual(store.load_state(), {"other": 1})

    def test_a_reset_removes_nothing_out_of_the_base(self):
        outside = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        target = os.path.join(outside, "elsewhere.json")
        with open(target, "w", encoding="utf-8") as handle:
            handle.write("{}")
        os.symlink(target, self.names_file())
        with self.assertRaises(SecurityError):
            self.store.reset_masking_names()
        self.assertTrue(os.path.islink(self.names_file()))
        self.assertTrue(os.path.exists(target))

    def test_a_reset_that_cannot_remove_the_file_leaves_the_state_refusing(self):
        self.store.save_masking_names(self.KEPT)
        self.store.save_state({})
        with (
            patch.object(os, "remove", side_effect=PermissionError("denied")),
            self.assertRaisesRegex(IntegrationError, "removing the record"),
        ):
            self.store.reset_masking_names()
        self.assertEqual(self.store.load_state(), {"masking_names_generation": 1})
        self.assertEqual(self.store.load_masking_names(), self.KEPT)

    def test_a_reset_no_longer_takes_a_part_of_the_state_by_workspace_and_source(self):
        by_source = {"ws1": {"AWS": {"x": 1}, "GCP": {"x": 2}}}
        self.store.save_state({"masking_departed_names": by_source})
        self.store.reset_sources({"AWS"})
        self.assertEqual(self.store.load_state()["masking_departed_names"], by_source)

    def test_one_that_cannot_be_read_is_an_error_and_never_an_empty_record(self):
        whole: Dict[str, Any] = {"generation": 1, "names": self.KEPT}
        contents: Tuple[object, ...] = (
            "{not json",
            "",
            "[1, 2]",
            '"text"',
            "null",
            "{}",
            # As an earlier version wrote it: the names alone.
            self.KEPT,
            {"names": self.KEPT},
            {"generation": 1},
            {**whole, "generation": 0},
            {**whole, "generation": -1},
            {**whole, "generation": "1"},
            {**whole, "generation": True},
            {**whole, "names": []},
            {**whole, "names": None},
            {**whole, "more": 1},
            # Nested deeper than the parser goes: an error of its own.
            "[" * 100_000 + "]" * 100_000,
        )
        for damaged in contents:
            with self.subTest(damaged=str(damaged)[:40]):
                self.write(damaged)
                before = self.written()
                self.refused("record of the names")
                # Nor is it written over by a store that could not read it.
                with self.assertRaises(IntegrationError), self.assertLogs(level="ERROR"):
                    DatabricksStore(self.base, self.state_file).save_masking_names({})
                self.assertEqual(self.written(), before)

    def test_only_a_file_that_is_not_there_is_no_record(self):
        self.store.save_masking_names(self.KEPT)
        real_open: Any = open
        for error in (
            OSError(5, "Input/output error"),
            PermissionError(13, "Permission denied"),
            IsADirectoryError(21, "Is a directory"),
            TimeoutError(60, "Operation timed out"),
        ):
            with self.subTest(error=type(error).__name__):

                def failing(path: Any, *args: Any, error: OSError = error, **kwargs: Any) -> Any:
                    if str(path).endswith("masking_departed_names.json"):
                        raise error
                    return real_open(path, *args, **kwargs)

                with patch("builtins.open", failing):
                    self.refused("could not be read")
        with patch.object(os, "fstat", side_effect=OSError(5, "Input/output error")):
            self.refused("could not be read")
        # No look at the file comes before the read that could say it is not there.
        with (
            patch.object(os.path, "exists", side_effect=AssertionError),
            patch.object(os.path, "getsize", side_effect=AssertionError),
        ):
            self.assertEqual(self.store.load_masking_names(), self.KEPT)
        os.remove(self.names_file())
        fresh_base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, fresh_base, ignore_errors=True)
        fresh = DatabricksStore(fresh_base, os.path.join(fresh_base, "state.json"))
        self.assertEqual(fresh.load_masking_names(), {})

    def test_one_too_large_to_read_back_is_refused_and_the_one_before_stays(self):
        self.store.save_masking_names(self.KEPT)
        with (
            patch.object(state_file, "MAX_MASKING_NAMES_BYTES", 64),
            self.assertRaisesRegex(IntegrationError, "exceed"),
        ):
            self.store.save_masking_names(self.KEPT)
        self.assertEqual(self.store.load_masking_names(), self.KEPT)
        with patch.object(state_file, "MAX_MASKING_NAMES_BYTES", 64):
            self.refused("could not be read")

    def test_it_may_be_larger_than_the_state_and_holds_a_full_record(self):
        self.assertEqual(state_file.MAX_MASKING_NAMES_BYTES, 128 * 1024 * 1024)
        # The longest a name is written: a dated one under a longer pseudonym.
        longest = len('"' + "a" * 24 + '":"masked-' + "0" * 24 + ' 24 2026-12-21",')
        self.assertEqual(longest, 75)
        self.assertLess(departed.MAX_ENTRIES * longest, state_file.MAX_MASKING_NAMES_BYTES * 0.6)

    def test_a_link_out_of_the_base_is_refused(self):
        outside = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        os.symlink(os.path.join(outside, "elsewhere.json"), self.names_file())
        with self.assertRaises(SecurityError):
            self.store.save_masking_names(self.KEPT)
        with self.assertRaises(SecurityError):
            self.store.load_masking_names()


class TestRawAndBackups(StoreTestCase):
    def test_dataclasses_are_serialised(self):
        node = ResourceNode(id="n1", name="Root", depth=0, source="AWS")
        self.store.write_source_raw("aws_tree", [node])
        with open(os.path.join(self.base, "aws_tree_raw.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f)[0]["id"], "n1")

    def test_credentials_are_redacted_from_raw_payloads(self):
        node = ResourceNode(
            id="n1",
            name="Root",
            depth=0,
            source="Ansible",
            extra_fields={"host_vars": {"ansible_password": "hunter2"}},
        )
        self.store.write_source_raw("ansible_tree", [node])
        with open(os.path.join(self.base, "ansible_tree_raw.json"), encoding="utf-8") as f:
            written = json.load(f)
        self.assertEqual(
            written[0]["extra_fields"]["host_vars"]["ansible_password"], "***REDACTED***"
        )
        self.assertEqual(node.extra_fields["host_vars"]["ansible_password"], "hunter2")

    def test_a_raw_payload_is_refused_as_soon_as_it_passes_the_limit(self):
        records = [{"id": str(number), "blob": "x" * 100} for number in range(1000)]
        with patch.object(raw_files, "MAX_RAW_SOURCE_BYTES", 1000):
            # Nine items fit; the write stopped at the tenth, not after the thousandth.
            calls: List[object] = []
            real = raw_files.raw_item

            def counting(item: object) -> object:
                calls.append(item)
                return real(item)

            with patch.object(raw_files, "raw_item", counting):
                with self.assertRaisesRegex(IntegrationError, "limit"):
                    self.store.write_source_raw("big", records)
        self.assertLess(len(calls), 12)
        self.assertEqual(os.listdir(self.base), [])

    def test_values_json_cannot_hold_are_written_as_text_in_raw_payloads(self):
        stamp = datetime(2026, 12, 1, tzinfo=timezone.utc)
        node = ResourceNode(
            id="n1", name="Root", depth=0, source="AWS", extra_fields={"seen": stamp, "s": {1}}
        )
        self.store.write_source_raw("aws_tree", [node, {"id": "plain"}])
        with open(os.path.join(self.base, "aws_tree_raw.json"), encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn(", ", text.split("extra_fields")[0])
        loaded = json.loads(text)
        self.assertEqual(loaded[0]["extra_fields"], {"seen": str(stamp), "s": [1]})
        self.assertEqual(loaded[1], {"id": "plain"})
        self.store.write_source_raw("empty", [])
        with open(os.path.join(self.base, "empty_raw.json"), encoding="utf-8") as f:
            self.assertEqual(f.read(), "[]")

    def test_a_backup_whose_counts_cannot_be_written_is_not_kept(self):
        real = self.store._folder.atomic_write

        def failing(path: str, *args: object, **kwargs: object) -> None:
            if path.endswith(".counts.json"):
                raise IntegrationError("Storage Error: full")
            real(path, *args, **kwargs)  # type: ignore[arg-type]

        with patch.object(self.store._folder, "atomic_write", side_effect=failing):
            with self.assertRaises(IntegrationError):
                self.store.save_backup(
                    "ws-1", {"components": []}, counts={"components": 0, "references": 0}
                )
        self.assertEqual(os.listdir(os.path.join(self.base, "backups")), [])

    def test_a_backup_that_cannot_be_deleted_keeps_its_counts(self):
        path = self.store.save_backup(
            "ws-1", {"components": []}, counts={"components": 0, "references": 0}
        )
        counts = path[: -len(".json")] + ".counts.json"
        self.assertTrue(os.path.exists(counts), os.listdir(os.path.dirname(path)))
        real_remove = os.remove

        def refuse_backup(target: str) -> None:
            if target == os.path.realpath(path):
                raise OSError("busy")
            real_remove(target)

        with patch("os.remove", side_effect=refuse_backup):
            with self.assertLogs(level="ERROR"):
                self.store.delete_backup(path)
        self.assertTrue(os.path.exists(counts))
        self.assertEqual(self.store.backup_counts(path), {"components": 0, "references": 0})
        self.store.delete_backup(path)
        self.assertEqual(os.listdir(os.path.dirname(path)), [])

    def test_a_file_is_removed_where_the_volume_has_no_permissions(self):
        target = os.path.join(self.base, "leftover.json")
        with open(target, "w", encoding="utf-8") as handle:
            handle.write("{}")
        with patch("os.chmod", side_effect=OSError("not supported")):
            self.store._folder.remove_quietly(target)
        self.assertFalse(os.path.exists(target))

    def test_an_archive_too_large_to_read_back_is_refused_before_it_is_written(self):
        with patch.object(kept_files, "MAX_BACKUP_FILE_BYTES", 64):
            with self.assertLogs(level="ERROR"), self.assertRaises(IntegrationError):
                self.store.save_archive("ws-1", "1", {"blob": "x" * 200}, "<html></html>")
        self.assertEqual(os.listdir(os.path.join(self.base, "archives", "1")), [])

    def test_what_a_stopped_process_left_behind_is_swept_after_a_day(self):
        old = datetime.now(timezone.utc).timestamp() - ORPHAN_AGE_SECONDS - 60
        made: List[str] = []

        def leftover(
            *parts: str, folder: bool = False, aged: bool = True, marked: bool = False
        ) -> str:
            path = os.path.join(self.base, *parts)
            os.makedirs(path if folder else os.path.dirname(path), exist_ok=True)
            if folder:
                names = ("part.jsonl", stage_batches.COMMIT_MARKER) if marked else ("part.jsonl",)
                for name in names:
                    with open(os.path.join(path, name), "w", encoding="utf-8") as handle:
                        handle.write("{}")
            else:
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write("{}")
            if aged:
                os.utime(path, (old, old))
            made.append(path)
            return path

        gone = [
            leftover("tmpabc.tmp"),
            leftover("backups", "tmpdef.tmp"),
            leftover("publish", "20261101T000000Z-0123abcd", folder=True),
            leftover("canonical_stage", ".staging-20261101T000000Z-0123abcd", folder=True),
            leftover("canonical_stage", "20261101T000000Z-0000dead", folder=True),
        ]
        kept = [
            leftover("tmpnew.tmp", aged=False),
            leftover("aws_catalog.jsonl"),
            leftover("publish", "20261201T000000Z-0123abcd", folder=True, aged=False),
            leftover("canonical_stage", "20261101T000000Z-0123abcd", folder=True, marked=True),
            leftover("canonical_stage", "20261201T000000Z-0000beef", folder=True, aged=False),
            leftover("canonical_stage", ".staging-new", folder=True, aged=False),
        ]
        with self.assertLogs("ardoq_sync.audit", "INFO"):
            removed = self.store.sweep_orphans()
        self.assertEqual(len(removed), len(gone))
        for path in gone:
            self.assertFalse(os.path.exists(path), path)
        for path in kept:
            self.assertTrue(os.path.exists(path), path)
        self.assertEqual(self.store.sweep_orphans(), [])

    def test_plain_payloads_are_written_as_is(self):
        self.store.write_source_raw("src", [{"id": "1"}])
        with open(os.path.join(self.base, "src_raw.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f), [{"id": "1"}])

    def test_state_and_catalogue_reads_never_follow_a_link_out_of_the_base(self):
        # Writes were contained, the reads were not.
        outside = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        target = os.path.join(outside, "elsewhere.json")
        with open(target, "w", encoding="utf-8") as f:
            f.write("{}")
        os.symlink(target, self.state_file)
        with self.assertRaises(SecurityError):
            self.store.load_state()
        os.symlink(target, os.path.join(self.base, "aws_catalog.jsonl"))
        with self.assertRaises(SecurityError):
            list(self.store.stream_catalog("aws"))

    def test_backup_round_trip(self):
        path = self.store.save_backup("ws1", {"components": [{"_id": "c1"}]})
        self.assertEqual(self.store.load_backup(path)["components"], [{"_id": "c1"}])

    def test_backups_in_one_second_get_their_own_ordered_names(self):
        # A second backup in the same second overwrote the first.
        moment = datetime(2026, 11, 22, 10, 0, 0, tzinfo=timezone.utc)
        with patch.object(kept_files, "datetime", wraps=datetime) as clock:
            clock.now.return_value = moment
            paths = [
                self.store.save_backup("ws1", {"n": 1}, "full"),
                self.store.save_backup("ws1", {"n": 2}, "delta"),
                self.store.save_backup("ws1", {"n": 3}, "delta"),
                self.store.save_backup("ws2", {"n": 4}, "full"),
            ]
        self.assertEqual(len(set(paths)), 4)
        stamps = [os.path.basename(p).rsplit("_", 1)[1] for p in paths]
        self.assertEqual(
            stamps,
            [
                "20261122T100000Z.json",
                "20261122T100001Z.json",
                "20261122T100002Z.json",
                "20261122T100000Z.json",
            ],
        )
        self.assertEqual([self.store.load_backup(p)["n"] for p in paths], [1, 2, 3, 4])

    def test_backups_are_compact_with_their_counts_beside_them(self):
        # Indented backups hit the 50 MiB state bound at about
        # 25,000 records, and listing them loaded every one to count it.
        path = self.store.save_backup(
            "ws1", {"components": [{"_id": "c1"}]}, counts={"components": 1, "references": 0}
        )
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), '{"components":[{"_id":"c1"}]}')
        self.assertEqual(self.store.backup_counts(path), {"components": 1, "references": 0})
        self.assertEqual(
            [os.path.basename(p) for p in self.store.list_backups()], [os.path.basename(path)]
        )
        self.assertGreater(kept_files.MAX_BACKUP_FILE_BYTES, state_file.MAX_STATE_FILE_BYTES)
        self.store.delete_backup(path)
        self.assertEqual(os.listdir(os.path.dirname(path)), [])
        self.assertIsNone(self.store.backup_counts(path))

    def test_oversized_backup_is_refused_on_load(self):
        path = os.path.join(self.base, "big.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"components": ["x" * 200]}, f)
        with patch.object(kept_files, "MAX_BACKUP_FILE_BYTES", 100):
            with self.assertRaisesRegex(IntegrationError, "exceeds maximum allowed size"):
                self.store.load_backup(path)

    def test_backup_that_could_not_be_read_back_is_not_written(self):
        with patch.object(kept_files, "MAX_BACKUP_FILE_BYTES", 100):
            with self.assertRaisesRegex(IntegrationError, "read limit"):
                self.store.save_backup("ws1", {"components": ["x" * 200]})
        self.assertEqual(self.store.list_backups(), [])
        self.assertEqual(os.listdir(os.path.join(self.base, "backups")), [])

    def test_oversized_state_keeps_the_previous_state(self):
        self.store.save_state({"last_run_timestamp": "2026-11-01T00:00:00+00:00"})
        with patch.object(state_file, "MAX_STATE_FILE_BYTES", 100):
            with self.assertRaises(IntegrationError):
                self.store.save_state({"processed_alert_ids": ["x" * 200]})
        self.assertEqual(self.store.load_state()["last_run_timestamp"], "2026-11-01T00:00:00+00:00")
        self.assertEqual(sorted(os.listdir(self.base)), ["state.json"])

    def test_listing_filters_by_workspace(self):
        self.store.save_backup("ws1", {})
        self.store.save_backup("ws2", {})
        self.assertEqual(len(self.store.list_backups("ws1")), 1)
        self.assertEqual(len(self.store.list_backups()), 2)

    def test_workspaces_with_a_common_prefix_never_see_each_others_backups(self):
        prod = "ws-enterprise-architecture-domain-prod"
        uat = "ws-enterprise-architecture-domain-uat"
        self.store.save_backup(prod, {"components": ["prod"]})
        self.store.save_backup(uat, {"components": ["uat"]})
        (prod_backup,) = self.store.list_backups(prod)
        (uat_backup,) = self.store.list_backups(uat)
        self.assertEqual(self.store.load_backup(prod_backup), {"components": ["prod"]})
        self.assertEqual(self.store.load_backup(uat_backup), {"components": ["uat"]})

    def test_an_id_that_extends_another_with_backup_is_not_listed_under_it(self):
        # "ws_backup_full_backup_full_<stamp>.json" also starts with "ws_backup_".
        self.store.save_backup("ws", {})
        self.store.save_backup("ws_backup_full", {})
        self.assertEqual(len(self.store.list_backups("ws")), 1)
        self.assertEqual(len(self.store.list_backups("ws_backup_full")), 1)

    def test_only_full_and_delta_backups_are_written(self):
        with self.assertRaises(IntegrationError):
            self.store.save_backup("ws1", {}, backup_type="../escape")

    def test_missing_backup_raises(self):
        with self.assertRaises(IntegrationError):
            self.store.load_backup(os.path.join(self.base, "backups", "nope.json"))

    def test_non_object_backup_is_refused(self):
        path = os.path.join(self.base, "bad.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(["not", "an", "object"], f)
        with self.assertRaises(IntegrationError):
            self.store.load_backup(path)

    def test_delete_removes_the_file(self):
        path = self.store.save_backup("ws1", {})
        self.store.delete_backup(path)
        self.assertFalse(os.path.exists(path))

    def test_lower_environments_back_up_to_their_own_directory(self):
        prod = self.store.save_backup("ws1", {}, "full")
        uat = self.store.save_backup("ws1", {}, "full", priority=3)
        backups = os.path.join(os.path.realpath(self.base), "backups")
        self.assertEqual(os.path.dirname(prod), backups)
        self.assertEqual(os.path.dirname(uat), os.path.join(backups, "env-3"))

        def names(paths: List[str]) -> List[str]:
            return [os.path.basename(p) for p in paths]

        self.assertEqual(names(self.store.list_backups("ws1")), names([prod]))
        self.assertEqual(names(self.store.list_backups("ws1", priority=3)), names([uat]))
        self.assertEqual(self.store.list_backups("ws1", priority=2), [])
        self.assertEqual(self.store.load_backup(uat), {})

    def test_backup_priority_must_be_a_positive_integer(self):
        for priority in (0, -1, True):
            with self.subTest(priority=priority), self.assertRaises(IntegrationError):
                self.store.save_backup("ws1", {}, priority=priority)

    def test_deleting_a_missing_backup_is_a_no_op(self):
        self.store.delete_backup(os.path.join(self.base, "backups", "gone.json"))


class TestArchivesAndSnapshots(StoreTestCase):
    def test_archive_and_ledger_are_kept_read_only_per_environment(self):
        path = self.store.save_archive("ws1", "4", {"components": []}, "<html></html>")
        self.assertEqual(
            os.path.dirname(path), os.path.join(os.path.realpath(self.base), "archives", "4")
        )
        ledger = path[: -len(".json")] + ".html"
        for written in (path, ledger):
            self.assertTrue(os.path.isfile(written))
            self.assertEqual(stat.S_IMODE(os.stat(written).st_mode), 0o400)
        with open(path, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle), {"components": []})

    def test_archives_in_the_same_second_get_distinct_names(self):
        first = self.store.save_archive("ws1", "4", {}, "")
        second = self.store.save_archive("ws1", "4", {}, "")
        self.assertNotEqual(first, second)

    def test_a_failed_write_leaves_no_partial_archive(self) -> None:
        real_write = self.store._folder.write_exclusive
        calls: List[str] = []

        def fail_on_ledger(path: str, text: str) -> None:
            calls.append(path)
            if path.endswith(".html"):
                raise OSError("volume full")
            real_write(path, text)

        with (
            patch.object(self.store._folder, "write_exclusive", side_effect=fail_on_ledger),
            self.assertRaises(IntegrationError),
        ):
            self.store.save_archive("ws1", "4", {}, "")
        self.assertEqual(os.listdir(os.path.join(self.base, "archives", "4")), [])
        self.assertEqual(len(calls), 2)

    def test_environment_names_cannot_escape_the_archive_directory(self):
        path = self.store.save_archive("../ws1", "../../etc", {}, "")
        archives = os.path.join(os.path.realpath(self.base), "archives")
        self.assertTrue(path.startswith(archives + os.sep))

    def test_archives_are_recorded_per_environment_and_legacy_paths_kept(self):
        legacy = os.path.join(self.base, "legacy.json")
        with open(legacy, "w", encoding="utf-8") as handle:
            handle.write("{}")
        self.store.save_state({"archives": {"ws1": legacy, "ws2": "/gone.json"}})
        path = self.store.save_archive("ws1", "3", {}, "")
        self.store.record_archives("ws1", {"3": path}, legacy_environment="4")
        self.store.record_archives("ws2", {}, legacy_environment="4")
        archives = self.store.load_state()["archives"]
        self.assertEqual(archives["ws1"], {"4": legacy, "3": path})
        self.assertEqual(archives["ws2"], {})

    def test_a_recorded_path_outside_the_base_is_never_trusted(self):
        outside = tempfile.NamedTemporaryFile(delete=False)
        outside.close()
        self.addCleanup(os.remove, outside.name)
        self.store.save_state({"archives": {"ws1": {"4": outside.name}}})
        self.assertFalse(self.store.has_archive("ws1", "4", "4"))
        self.store.record_archives("ws1", {}, legacy_environment="4")
        self.assertEqual(self.store.load_state()["archives"]["ws1"], {})

    def test_has_archive_reads_per_environment_and_legacy_entries(self):
        path = self.store.save_archive("ws1", "3", {}, "")
        self.store.record_archives("ws1", {"3": path}, legacy_environment="4")
        self.assertTrue(self.store.has_archive("ws1", "3", "4"))
        self.assertFalse(self.store.has_archive("ws1", "4", "4"))
        self.store.save_state({"archives": {"ws2": path}})
        self.assertTrue(self.store.has_archive("ws2", "4", "4"))
        self.assertFalse(self.store.has_archive("ws3", "4", "4"))

    def test_reset_keeps_the_archive_record(self):
        path = self.store.save_archive("ws1", "4", {}, "")
        self.store.record_archives("ws1", {"4": path}, legacy_environment="4")
        self.store.save_state({**self.store.load_state(), "pending_buffers": {"a": [1]}})
        self.store.reset_state()
        self.assertEqual(self.store.load_state(), {"archives": {"ws1": {"4": path}}})


if __name__ == "__main__":
    unittest.main()
