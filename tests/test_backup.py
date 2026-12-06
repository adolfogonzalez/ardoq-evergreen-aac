import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Sequence
from unittest.mock import MagicMock

from _testsupport import backup_path, component, reference, same_workspace

from ardoq_sync.sync.backup import BackupManager
from ardoq_sync.sync.field_model import WorkspaceFields
from ardoq_sync.sync.restore_reconcile import index_by_id
from ardoq_sync.utils.exceptions import APIError, IntegrationError
from ardoq_sync.utils.json_types import EMPTY_OBJECT


class BackupTestCase(unittest.TestCase):
    def setUp(self):
        self.ardoq = MagicMock()
        # Without per-environment workspace IDs every ID resolves to itself.
        self.ardoq.resolve_workspace.side_effect = same_workspace
        self.ardoq.configured_workspace.side_effect = same_workspace
        self.store = MagicMock()
        self.store.list_backups.return_value = []
        # As for backups written before counts were kept beside them.
        self.store.backup_counts.return_value = None
        self.mgr = BackupManager(self.ardoq, self.store)


class TestTimestampParsing(BackupTestCase):
    def test_parses_full_and_delta_names(self):
        for kind in ("full", "delta"):
            dt = self.mgr._get_timestamp_from_filename(backup_path("ws1", kind, "20240115T093000Z"))
            self.assertEqual(dt, datetime(2024, 1, 15, 9, 30, tzinfo=timezone.utc))

    def test_returns_none_for_unparseable_names(self):
        for name in (
            backup_path("ws1", "full", "NOTATIMESTAMP"),
            "/dbfs/backups/ws1_snapshot_20240115T093000Z.json",
            "/dbfs/backups/ws1_backup_full_20240115T093000Z.txt",
            "random.json",
        ):
            self.assertIsNone(self.mgr._get_timestamp_from_filename(name), name)

    def test_rejects_impossible_calendar_dates(self):
        self.assertIsNone(
            self.mgr._get_timestamp_from_filename(backup_path("ws1", "full", "20241332T990000Z"))
        )


class TestBackupChain(BackupTestCase):
    def test_no_backups_yields_empty_chain(self):
        self.assertEqual(self.mgr._get_backup_chain("ws1"), (None, []))

    def test_deltas_without_a_full_backup_are_unusable(self):
        self.store.list_backups.return_value = [backup_path("ws1", "delta", "20240102T000000Z")]
        self.assertEqual(self.mgr._get_backup_chain("ws1"), (None, []))

    def test_returns_latest_full_plus_following_deltas(self):
        self.store.list_backups.return_value = [
            backup_path("ws1", "full", "20240101T000000Z"),
            backup_path("ws1", "delta", "20240102T000000Z"),
            backup_path("ws1", "full", "20240103T000000Z"),
            backup_path("ws1", "delta", "20240104T000000Z"),
            backup_path("ws1", "delta", "20240105T000000Z"),
        ]
        full, deltas = self.mgr._get_backup_chain("ws1")
        assert full is not None
        self.assertIn("20240103T000000Z", full)
        self.assertEqual(
            [d.split("_")[-1] for d in deltas],
            ["20240104T000000Z.json", "20240105T000000Z.json"],
        )

    def test_target_timestamp_excludes_later_backups(self):
        self.store.list_backups.return_value = [
            backup_path("ws1", "full", "20240101T000000Z"),
            backup_path("ws1", "delta", "20240102T000000Z"),
            backup_path("ws1", "delta", "20240109T000000Z"),
        ]
        full, deltas = self.mgr._get_backup_chain("ws1", "20240105T000000Z")
        assert full is not None
        self.assertIn("20240101T000000Z", full)
        self.assertEqual(len(deltas), 1)
        self.assertIn("20240102T000000Z", deltas[0])

    def test_malformed_target_timestamp_is_refused(self):
        self.store.list_backups.return_value = [backup_path("ws1", "full", "20240101T000000Z")]
        self.assertEqual(self.mgr._get_backup_chain("ws1", "2024-01-05"), (None, []))

    def test_unparseable_names_do_not_break_chain_building(self):
        self.store.list_backups.return_value = [
            backup_path("ws1", "full", "20240101T000000Z"),
            backup_path("ws1", "full", "NOTATIMESTAMP"),
            "/dbfs/backups/ws1_unrelated.json",
        ]
        full, deltas = self.mgr._get_backup_chain("ws1")
        assert full is not None
        self.assertIn("20240101T000000Z", full)
        self.assertEqual(deltas, [])


class TestStateReconstruction(BackupTestCase):
    def test_index_by_id_skips_malformed_records(self):
        indexed = index_by_id([component("c1", "A"), {"name": "no id"}, "not a dict", None])
        self.assertEqual(list(indexed), ["c1"])

    def test_index_by_id_tolerates_non_list_input(self):
        self.assertEqual(index_by_id(None), {})
        self.assertEqual(index_by_id({"unexpected": "shape"}), {})

    def test_deltas_are_replayed_in_order(self):
        self.store.load_backup.side_effect = [
            {"components": [component("c1", "A"), component("c2", "B")], "references": []},
            {
                "components": {"upsert": [component("c1", "A-updated")], "delete": ["c2"]},
                "references": {"upsert": [reference("r1", "c1", "c1")], "delete": []},
            },
        ]
        state = self.mgr._reconstruct_state("full.json", ["delta1.json"])
        names = {c["_id"]: c["name"] for c in state["components"]}
        self.assertEqual(names, {"c1": "A-updated"})
        self.assertEqual([r["_id"] for r in state["references"]], ["r1"])

    def test_delta_with_missing_sections_is_tolerated(self):
        self.store.load_backup.side_effect = [
            {"components": [component("c1", "A")], "references": []},
            {"workspace": {}},
        ]
        state = self.mgr._reconstruct_state("full.json", ["delta1.json"])
        self.assertEqual(len(state["components"]), 1)


class TestDeltaComputation(BackupTestCase):
    def test_detects_changes_additions_and_removals(self):
        prev = {"components": [component("c1", "A"), component("c2", "B")], "references": []}
        delta = self.mgr._compute_delta(
            prev, [component("c1", "A-changed"), component("c3", "C")], []
        )
        self.assertEqual({c["_id"] for c in delta["components"]["upsert"]}, {"c1", "c3"})
        self.assertEqual(delta["components"]["delete"], ["c2"])

    def test_identical_state_produces_no_operations(self):
        comps = [component("c1", "A")]
        refs = [reference("r1", "c1", "c1")]
        delta = self.mgr._compute_delta({"components": comps, "references": refs}, comps, refs)
        self.assertEqual(delta["components"], {"upsert": [], "delete": []})
        self.assertEqual(delta["references"], {"upsert": [], "delete": []})


class TestBackupAll(BackupTestCase):
    def setUp(self):
        super().setUp()
        self.ardoq.fetch_workspaces.return_value = [{"_id": "ws1", "name": "Prod"}]
        self.ardoq.fetch_components.return_value = [component("c1", "A")]
        self.ardoq.fetch_references.return_value = []

    def test_a_lower_environment_reads_and_writes_its_own_backups(self):
        uat = BackupManager(self.ardoq, self.store, priority=3)
        uat.backup_all()
        self.assertEqual(self.store.save_backup.call_args.kwargs["priority"], 3)
        self.assertTrue(
            all(call.kwargs.get("priority") == 3 for call in self.store.list_backups.call_args_list)
        )

    def test_first_run_takes_a_full_backup(self):
        self.mgr.backup_all()
        self.store.save_backup.assert_called_once()
        self.assertEqual(self.store.save_backup.call_args.kwargs["backup_type"], "full")

    def test_workspace_fetch_failure_aborts_without_writing(self):
        self.ardoq.fetch_workspaces.side_effect = APIError("down")
        self.assertFalse(self.mgr.backup_all())
        self.store.save_backup.assert_not_called()

    def test_backing_up_every_workspace_succeeds(self):
        self.assertTrue(self.mgr.backup_all())

    def test_workspaces_without_an_id_are_skipped(self):
        self.ardoq.fetch_workspaces.return_value = [{"name": "no id"}]
        self.mgr.backup_all()
        self.store.save_backup.assert_not_called()

    def test_one_failing_workspace_does_not_abort_the_rest(self):
        self.ardoq.fetch_workspaces.return_value = [
            {"_id": "ws1", "name": "Broken"},
            {"_id": "ws2", "name": "Fine"},
        ]
        self.ardoq.fetch_components.side_effect = [APIError("boom"), [component("c1", "A")]]
        self.assertFalse(self.mgr.backup_all())
        self.store.save_backup.assert_called_once()

    def test_storage_errors_are_contained_per_workspace(self):
        self.ardoq.fetch_workspaces.return_value = [
            {"_id": "ws1", "name": "First"},
            {"_id": "ws2", "name": "Second"},
        ]
        self.store.save_backup.side_effect = IntegrationError("disk full")
        with self.assertLogs("ardoq_sync.sync.backup", "ERROR") as logs:
            self.assertFalse(self.mgr.backup_all())
        # The second workspace is still tried after the first one's write fails.
        self.assertEqual(self.store.save_backup.call_count, 2)
        failures = [line for line in logs.output if "Failed to backup workspace" in line]
        self.assertEqual(len(failures), 2)

    def test_recent_full_backup_produces_a_delta(self):
        recent = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.store.list_backups.return_value = [backup_path("ws1", "full", recent)]
        self.store.load_backup.return_value = {"components": [], "references": []}
        self.mgr.backup_all()
        self.assertEqual(self.store.save_backup.call_args.kwargs["backup_type"], "delta")


class TestBackupWorkspace(TestBackupAll):
    def test_backs_up_only_the_named_workspace(self):
        self.ardoq.fetch_workspaces.return_value = [
            {"_id": "ws1", "name": "Prod"},
            {"_id": "ws2", "name": "Other"},
        ]
        self.assertTrue(self.mgr.backup_workspace("ws2"))
        self.assertEqual(self.store.save_backup.call_args.args[0], "ws2")
        self.ardoq.fetch_components.assert_called_once_with("ws2")

    def test_full_is_forced_on_request(self):
        recent = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.store.list_backups.return_value = [backup_path("ws1", "full", recent)]
        self.store.load_backup.return_value = {"components": [], "references": []}
        self.assertTrue(self.mgr.backup_workspace("ws1", force_full=True))
        self.assertEqual(self.store.save_backup.call_args.kwargs["backup_type"], "full")

    def test_unknown_workspace_and_failures_return_false(self):
        self.assertFalse(self.mgr.backup_workspace("missing"))
        self.ardoq.fetch_components.side_effect = APIError("down")
        self.assertFalse(self.mgr.backup_workspace("ws1"))
        self.ardoq.fetch_workspaces.side_effect = APIError("down")
        self.assertFalse(self.mgr.backup_workspace("ws1"))
        self.store.save_backup.assert_not_called()

    def test_expired_full_backup_forces_a_new_full(self):
        old = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y%m%dT%H%M%SZ")
        self.store.list_backups.return_value = [backup_path("ws1", "full", old)]
        self.store.load_backup.return_value = {"components": [], "references": []}
        self.mgr.backup_all(full_interval_days=7)
        self.assertEqual(self.store.save_backup.call_args.kwargs["backup_type"], "full")

    def test_force_full_overrides_an_existing_chain(self):
        recent = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.store.list_backups.return_value = [backup_path("ws1", "full", recent)]
        self.mgr.backup_all(force_full=True)
        self.assertEqual(self.store.save_backup.call_args.kwargs["backup_type"], "full")

    def test_unchanged_workspace_writes_no_delta(self):
        recent = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.store.list_backups.return_value = [backup_path("ws1", "full", recent)]
        self.store.load_backup.return_value = {
            "components": [component("c1", "A")],
            "references": [],
        }
        self.mgr.backup_all()
        self.store.save_backup.assert_not_called()


class TestRestore(BackupTestCase):
    def test_missing_chain_pushes_nothing(self):
        self.assertFalse(self.mgr.restore_workspace("ws1"))
        self.ardoq.push_batch.assert_not_called()

    def test_a_lower_environment_without_backups_fails_and_sends_nothing(self):
        uat = BackupManager(self.ardoq, self.store, priority=3)
        self.assertFalse(uat.restore_workspace("ws1"))
        self.store.list_backups.assert_called_with("ws1", priority=3)
        self.ardoq.push_batch.assert_not_called()

    def _ops(
        self,
        components: Sequence[Dict[str, Any]] = (),
        references: Sequence[Dict[str, Any]] = (),
        delete_components: Sequence[str] = (),
        delete_references: Sequence[str] = (),
        live_components: Sequence[Dict[str, Any]] = (),
        live_references: Sequence[Dict[str, Any]] = (),
    ) -> List[Dict[str, Any]]:
        diff = {
            "components": {"upsert": list(components), "delete": list(delete_components)},
            "references": {"upsert": list(references), "delete": list(delete_references)},
        }
        return self.mgr._build_restore_ops(
            "ws1", diff, list(live_components), list(live_references)
        )

    def test_references_are_deleted_before_components(self):
        ops = self._ops(delete_components=["c1"], delete_references=["r1"])
        kinds = [(op["op"], op["type"]) for op in ops]
        self.assertLess(kinds.index(("delete", "reference")), kinds.index(("delete", "component")))

    def test_delete_ops_use_a_match_clause(self):
        op = self._ops(delete_components=["c1"])[0]
        self.assertEqual(op["match"], {"type": "component", "where": {"_id": "c1"}})

    def test_incomplete_records_are_not_restored(self):
        self.assertEqual(
            self._ops(components=[{"_id": "c1"}, {"name": "no id"}], references=[{"source": "a"}]),
            [],
        )

    def test_reference_type_zero_is_preserved(self):
        # `type` of 0 is falsy but valid; it must not be filtered out.
        ops = self._ops(references=[reference("r1", "a", "b", ref_type=0)])
        self.assertEqual(len(ops), 1)
        self.assertEqual((ops[0]["op"], ops[0]["data"]["type"]), ("create", 0))

    def test_a_component_that_still_exists_is_updated_by_id_with_every_writable_field(self):
        backed_up = component(
            "c1",
            "Billing",
            typeId="app",
            parent="p1",
            description="Invoices",
            customFields={"Inherent_Risk_Score": 3, "ServiceNow_SysID": "abc"},
            color="#fff",
            icon="cloud",
            image=None,
            shape="box",
            _version=4,
            _meta={"lastUpdated": "2026-01-01"},
            type="Application",
            componentKey="APP-1",
            rootWorkspace="ws1",
        )
        live = component("c1", "Billing (renamed)", typeId="app", customFields={})
        (op,) = self._ops(components=[backed_up], live_components=[live])
        self.assertEqual((op["op"], op["match"]["where"]), ("update", {"_id": "c1"}))
        self.assertEqual(
            op["data"],
            {
                "name": "Billing",
                "parent": "p1",
                "description": "Invoices",
                "customFields": {"Inherent_Risk_Score": 3, "ServiceNow_SysID": "abc"},
                "color": "#fff",
                "icon": "cloud",
                "image": None,
                "shape": "box",
            },
        )

    def test_fields_set_since_the_backup_are_cleared(self):
        # An update changes only the fields it names, so a parent,
        # a style or a custom field set after the backup survived the restore.
        self.ardoq.fetch_workspace_fields.return_value = WorkspaceFields(
            {"app": frozenset({"Survey_Owner_Email", "Notes"})}
        )
        backed_up = component("c1", "Billing", typeId="app", customFields={"Notes": "old"})
        live = component(
            "c1",
            "Billing",
            typeId="app",
            parent="p9",
            color="#000",
            customFields={"Notes": "new", "Survey_Owner_Email": "a@b.co", "Risk_Calc": 7},
        )
        (op,) = self._ops(components=[backed_up], live_components=[live])
        self.assertEqual(op["data"]["parent"], None)
        self.assertEqual(op["data"]["color"], None)
        # A calculated field the workspace model does not let a request write is left.
        self.assertEqual(op["data"]["customFields"], {"Notes": "old", "Survey_Owner_Email": None})
        self.ardoq.fetch_workspace_fields.assert_called_with("ws1")

    def test_without_the_workspace_model_no_custom_field_is_cleared(self):
        self.ardoq.fetch_workspace_fields.return_value = None
        backed_up = component("c1", "Billing", typeId="app", customFields={})
        live = component("c1", "Billing", typeId="app", customFields={"Notes": "new"})
        (op,) = self._ops(components=[backed_up], live_components=[live])
        self.assertNotIn("customFields", op["data"])

    def test_a_reference_text_set_since_the_backup_is_cleared(self):
        backed_up = reference("r1", "a", "b", ref_type=2)
        live = {**reference("r1", "a", "b", ref_type=2), "displayText": "added later"}
        (op,) = self._ops(references=[backed_up], live_references=[live])
        self.assertEqual((op["op"], op["data"]["displayText"]), ("update", None))

    def test_a_deleted_component_is_created_with_its_fields_and_its_old_id_as_batch_id(self):
        backed_up = component(
            "c1",
            "Billing",
            typeId="app",
            parent=None,
            description=None,
            customFields={"Survey_Owner_Email": "owner@example.com"},
            _version=2,
        )
        (op,) = self._ops(components=[backed_up])
        self.assertEqual((op["op"], op["batchId"]), ("create", "c1"))
        self.assertNotIn("match", op)
        self.assertEqual(
            op["data"],
            {
                "rootWorkspace": "ws1",
                "name": "Billing",
                "typeId": "app",
                "customFields": {"Survey_Owner_Email": "owner@example.com"},
            },
        )

    def test_components_that_share_a_name_are_restored_separately(self):
        # Matching on workspace and name would restore both onto one component.
        twins = [
            component("c1", "HTTP Input", typeId="node", parent="flow-a"),
            component("c2", "HTTP Input", typeId="node", parent="flow-b"),
        ]
        ops = self._ops(components=twins, live_components=[twins[0]])
        self.assertEqual(
            [
                (op["op"], op.get("batchId"), (op.get("match") or EMPTY_OBJECT).get("where"))
                for op in ops
            ],
            [("create", "c2", None), ("update", None, {"_id": "c1"})],
        )

    def test_parents_are_created_before_their_children(self):
        family = [
            component("grandchild", "C", typeId="t", parent="child"),
            component("child", "B", typeId="t", parent="root"),
            component("root", "A", typeId="t"),
        ]
        ops = self._ops(components=family)
        self.assertEqual([op["batchId"] for op in ops], ["root", "child", "grandchild"])
        self.assertEqual([op["data"].get("parent") for op in ops], [None, "root", "child"])

    def test_a_parent_cycle_in_a_backup_does_not_loop(self):
        cycle = [
            component("a", "A", typeId="t", parent="b"),
            component("b", "B", typeId="t", parent="a"),
        ]
        self.assertEqual(sorted(op["batchId"] for op in self._ops(components=cycle)), ["a", "b"])

    def test_a_type_that_changed_since_the_backup_is_reported_not_sent(self):
        backed_up = component("c1", "A", typeId="application")
        live = component("c1", "A", typeId="server")
        with self.assertLogs("ardoq_sync.sync.backup.BackupManager", "WARNING") as logs:
            (op,) = self._ops(components=[backed_up], live_components=[live])
        self.assertNotIn("typeId", op["data"])
        self.assertIn("keep their current one", logs.output[0])

    def test_a_reference_that_still_exists_is_updated_and_a_retyped_one_is_replaced(self):
        kept = {
            **reference("r1", "a", "b", ref_type=2),
            "description": "calls",
            "customFields": {"weight": 1},
            "_version": 3,
        }
        retyped = reference("r2", "a", "c", ref_type=2)
        ops = self._ops(
            references=[kept, retyped],
            live_references=[
                reference("r1", "a", "b", ref_type=2),
                reference("r2", "a", "c", ref_type=5),
            ],
        )
        self.assertEqual(
            [(op["op"], (op.get("match") or EMPTY_OBJECT).get("where")) for op in ops],
            [("update", {"_id": "r1"}), ("delete", {"_id": "r2"}), ("create", None)],
        )
        self.assertEqual(
            ops[0]["data"],
            {"source": "a", "target": "b", "description": "calls", "customFields": {"weight": 1}},
        )
        self.assertEqual(ops[2]["data"], {"source": "a", "target": "c", "type": 2})

    def test_matching_live_state_issues_no_operations(self):
        self.store.list_backups.return_value = [backup_path("ws1", "full", "20240101T000000Z")]
        self.store.load_backup.return_value = {
            "components": [component("c1", "A")],
            "references": [],
        }
        self.ardoq.fetch_components.return_value = [component("c1", "A")]
        self.ardoq.fetch_references.return_value = []
        self.assertTrue(self.mgr.restore_workspace("ws1"))
        self.ardoq.push_batch.assert_not_called()

    def test_divergent_live_state_is_reverted(self):
        self.store.list_backups.return_value = [backup_path("ws1", "full", "20240101T000000Z")]
        self.store.load_backup.return_value = {
            "components": [component("c1", "A")],
            "references": [],
        }
        self.ardoq.fetch_components.return_value = [component("c2", "Rogue")]
        self.ardoq.fetch_references.return_value = []
        self.assertTrue(self.mgr.restore_workspace("ws1"))
        ops = self.ardoq.push_batch.call_args.args[0]
        self.assertIn(("delete", "component"), [(o["op"], o["type"]) for o in ops])
        self.assertIn(("create", "component"), [(o["op"], o["type"]) for o in ops])
        # One request, so Ardoq applies the restore as a single transaction.
        self.assertEqual(
            self.ardoq.push_batch.call_args.kwargs,
            {"deletion_reason": "restore", "trigger": "operator", "atomic": True},
        )

    def test_live_fetch_failure_aborts_before_pushing(self):
        self.store.list_backups.return_value = [backup_path("ws1", "full", "20240101T000000Z")]
        self.store.load_backup.return_value = {"components": [], "references": []}
        self.ardoq.fetch_components.side_effect = APIError("down")
        self.assertFalse(self.mgr.restore_workspace("ws1"))
        self.ardoq.push_batch.assert_not_called()

    def test_corrupt_backup_aborts_before_pushing(self):
        self.store.list_backups.return_value = [backup_path("ws1", "full", "20240101T000000Z")]
        self.store.load_backup.side_effect = IntegrationError("corrupt")
        self.assertFalse(self.mgr.restore_workspace("ws1"))
        self.ardoq.push_batch.assert_not_called()

    def test_a_failed_push_returns_false(self):
        self.store.list_backups.return_value = [backup_path("ws1", "full", "20240101T000000Z")]
        self.store.load_backup.return_value = {
            "components": [component("c1", "A")],
            "references": [],
        }
        self.ardoq.fetch_components.return_value = []
        self.ardoq.fetch_references.return_value = []
        self.ardoq.push_batch.side_effect = APIError("rejected")
        self.assertFalse(self.mgr.restore_workspace("ws1"))


class TestCleanup(BackupTestCase):
    def _expired(self, days: int = 60):
        return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y%m%dT%H%M%SZ")

    def test_a_single_chain_is_never_deleted(self):
        self.store.list_backups.return_value = [backup_path("ws1", "full", self._expired())]
        self.mgr.cleanup_old_backups(retention_days=14)
        self.store.delete_backup.assert_not_called()

    def test_expired_chain_and_its_deltas_are_removed(self):
        old, newer = self._expired(60), self._expired(1)
        self.store.list_backups.return_value = [
            backup_path("ws1", "full", old),
            backup_path("ws1", "delta", self._expired(59)),
            backup_path("ws1", "full", newer),
        ]
        self.mgr.cleanup_old_backups(retention_days=14)
        deleted = {c.args[0] for c in self.store.delete_backup.call_args_list}
        self.assertEqual(len(deleted), 2)
        self.assertTrue(all(newer not in path for path in deleted))

    def test_a_delta_in_its_full_backups_second_goes_with_it_and_before_it(self):
        # A delta stamped in its full backup's second was never
        # removed, and the full backup went before its deltas.
        old, newer = self._expired(60), self._expired(1)
        full, delta = backup_path("ws1", "full", old), backup_path("ws1", "delta", old)
        self.store.list_backups.return_value = [
            delta,
            backup_path("ws1", "full", newer),
            full,
            backup_path("ws1", "delta", newer),
        ]
        self.mgr.cleanup_old_backups(retention_days=14)
        self.assertEqual(
            [c.args[0] for c in self.store.delete_backup.call_args_list], [delta, full]
        )

    def test_recent_chains_are_retained(self):
        self.store.list_backups.return_value = [
            backup_path("ws1", "full", self._expired(3)),
            backup_path("ws1", "full", self._expired(1)),
        ]
        self.mgr.cleanup_old_backups(retention_days=14)
        self.store.delete_backup.assert_not_called()

    def test_workspaces_are_grouped_independently(self):
        self.store.list_backups.return_value = [
            backup_path("ws1", "full", self._expired(60)),
            backup_path("ws1", "full", self._expired(1)),
            backup_path("ws2", "full", self._expired(60)),
        ]
        self.mgr.cleanup_old_backups(retention_days=14)
        deleted = {c.args[0] for c in self.store.delete_backup.call_args_list}
        self.assertTrue(all("ws2" not in path for path in deleted))


class TestDescribeBackupsFromCounts(BackupTestCase):
    def test_counts_kept_beside_a_backup_spare_loading_it(self):
        self.store.list_backups.return_value = [backup_path("ws1", "full", "20261101T000000Z")]
        self.store.backup_counts.return_value = {"components": 7, "references": 3}
        rows, _ = self.mgr.describe_backups(set())
        self.assertEqual((rows[0]["component_count"], rows[0]["reference_count"]), (7, 3))
        self.store.load_backup.assert_not_called()

    def test_a_backup_is_saved_with_its_counts(self):
        self.ardoq.fetch_workspaces.return_value = [{"_id": "ws1", "name": "Prod"}]
        self.ardoq.fetch_components.return_value = [component("c1", "A"), component("c2", "B")]
        self.ardoq.fetch_references.return_value = []
        self.mgr.backup_all()
        self.assertEqual(
            self.store.save_backup.call_args.kwargs["counts"], {"components": 2, "references": 0}
        )


class TestDescribeBackups(BackupTestCase):
    def test_new_backups_are_described_and_deltas_name_their_full(self):
        self.store.list_backups.return_value = [
            backup_path("ws1", "delta", "20261102T000000Z"),
            backup_path("ws1", "full", "20261101T000000Z"),
            backup_path("ws1", "delta", "20261101T000000Z"),
            backup_path("ws2", "full", "20261101T000000Z"),
        ]

        def load_backup(path: str) -> Dict[str, Any]:
            if "_full_" in path:
                return {"components": [component("c1", "A")], "references": []}
            return {
                "components": {"upsert": [component("c2", "B")], "delete": ["c1"]},
                "references": {"upsert": [], "delete": ["r1"]},
            }

        self.store.load_backup.side_effect = load_backup
        rows, on_disk = self.mgr.describe_backups({"ws2_backup_full_20261101T000000Z"})
        self.assertEqual(len(on_disk), 4)
        by_id = {row["backup_id"]: row for row in rows}
        self.assertEqual(
            set(by_id),
            {
                "ws1_backup_full_20261101T000000Z",
                "ws1_backup_delta_20261101T000000Z",
                "ws1_backup_delta_20261102T000000Z",
            },
        )
        delta = by_id["ws1_backup_delta_20261102T000000Z"]
        self.assertEqual(delta["base_backup_id"], "ws1_backup_full_20261101T000000Z")
        self.assertEqual((delta["component_count"], delta["reference_count"]), (2, 1))
        full = by_id["ws1_backup_full_20261101T000000Z"]
        self.assertEqual(
            (full["kind"], full["base_backup_id"], full["component_count"]), ("full", None, 1)
        )
        self.assertEqual(full["created_at"], "2026-11-01T00:00:00+00:00")
        self.assertEqual(full["workspace_key"], "ws1")

    def test_unreadable_backups_are_skipped(self):
        self.store.list_backups.return_value = [backup_path("ws1", "full", "20261101T000000Z")]
        self.store.load_backup.side_effect = IntegrationError("corrupt")
        rows, on_disk = self.mgr.describe_backups(set())
        self.assertEqual(rows, [])
        self.assertEqual(on_disk, {"ws1_backup_full_20261101T000000Z"})

    def test_live_secrets_inside_arrays_and_after_id_remapping_survive_restore(self):
        from ardoq_sync.sync.backup import with_live_secrets
        from ardoq_sync.sync.field_model import WorkspaceFields
        from ardoq_sync.utils.security import REDACTED

        wanted = {
            "components": [
                {
                    "_id": "c-old",
                    "rootWorkspace": "ws1",
                    "name": "Vault",
                    "typeId": "ct-1",
                    "customFields": {
                        "api_token": REDACTED,
                        "endpoints": [{"url": "https://v.example.com", "client_secret": REDACTED}],
                    },
                }
            ],
            "references": [],
        }
        live_same_id = [
            {
                "_id": "c-old",
                "rootWorkspace": "ws1",
                "name": "Vault",
                "typeId": "ct-1",
                "customFields": {
                    "api_token": "live-tok",
                    "endpoints": [{"url": "https://v.example.com", "client_secret": "live-sec"}],
                },
            }
        ]
        restored = with_live_secrets(wanted, live_same_id, [])
        self.assertEqual(
            restored["components"][0]["customFields"],
            {
                "api_token": "live-tok",
                "endpoints": [{"url": "https://v.example.com", "client_secret": "live-sec"}],
            },
        )

        # Resumed phased restore: c-old was recreated as c-new and repopulated with live secrets.
        self.store.list_backups.return_value = [backup_path("ws1", "full", "20261101T000000Z")]
        self.store.load_backup.return_value = wanted
        self.ardoq.fetch_components.return_value = [{**live_same_id[0], "_id": "c-new"}]
        self.ardoq.fetch_references.return_value = []
        self.ardoq.fetch_workspace_fields.return_value = WorkspaceFields(
            {"ct-1": frozenset({"api_token", "endpoints"})}
        )
        self.assertTrue(self.mgr.restore_workspace("ws1"))
        self.ardoq.push_batch.assert_not_called()

    def test_a_reordered_list_restores_each_secret_to_its_own_element(self):
        from ardoq_sync.sync.backup import with_live_secrets
        from ardoq_sync.utils.security import REDACTED

        def endpoint(url: str, value: str) -> dict[str, str]:
            return {"url": url, "client_secret": value}

        def component(endpoints: list[dict[str, str]]) -> dict[str, object]:
            return {"_id": "c1", "name": "Vault", "customFields": {"endpoints": endpoints}}

        first, second = "https://a.example.com", "https://b.example.com"
        wanted = {
            "components": [component([endpoint(first, REDACTED), endpoint(second, REDACTED)])],
            "references": [],
        }
        # The live list was reordered since the backup.
        live = [component([endpoint(second, "live-b"), endpoint(first, "live-a")])]
        restored = with_live_secrets(wanted, live, [])
        self.assertEqual(
            restored["components"][0]["customFields"]["endpoints"],
            [endpoint(first, "live-a"), endpoint(second, "live-b")],
        )
        # An element the live list no longer has takes no other element's secret.
        shortened = [component([endpoint(second, "live-b")])]
        restored = with_live_secrets(wanted, shortened, [])
        self.assertEqual(
            restored["components"][0]["customFields"]["endpoints"],
            [{"url": first}, endpoint(second, "live-b")],
        )
        # Two elements alike in everything but the secret keep their order.
        twins = {
            "components": [component([endpoint(first, REDACTED), endpoint(first, REDACTED)])],
            "references": [],
        }
        live_twins = [component([endpoint(first, "one"), endpoint(first, "two")])]
        self.assertEqual(
            with_live_secrets(twins, live_twins, [])["components"][0]["customFields"]["endpoints"],
            [endpoint(first, "one"), endpoint(first, "two")],
        )


if __name__ == "__main__":
    unittest.main()
