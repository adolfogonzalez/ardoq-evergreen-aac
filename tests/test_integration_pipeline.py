"""End-to-end pipeline tests against the stateful fake Ardoq.

These exercise mapper -> client -> batch -> server state -> backup -> restore as
one system. See _fake_ardoq.py for exactly which parts of the contract are
assumed rather than confirmed.
"""

import unittest
from typing import Any, Dict
from unittest.mock import patch

from _fake_ardoq import BASE_URL, FakeArdoq, fake_session
from _testsupport import ConfigSandbox, make_node

from ardoq_sync.config import Config
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.sync.aligner import ModelAligner
from ardoq_sync.sync.backup import BackupManager
from ardoq_sync.sync.client import ArdoqClient
from ardoq_sync.utils.exceptions import APIError


class PipelineTestCase(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {}
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-fallback"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"

        self.server = FakeArdoq()
        self.ws = self.server.create_workspace("Cloud Inventory")
        self.client = ArdoqClient(
            base_url_override=BASE_URL, token_override="t", session=fake_session(self.server)
        )
        patcher = patch("ardoq_sync.sync.client.time.sleep")
        patcher.start()
        self.addCleanup(patcher.stop)

    def named(self, name: str) -> Dict[str, Any]:
        """The component called ``name`` in the test workspace; fails when it is missing."""
        component = self.server.component_named(self.ws, name)
        if component is None:
            self.fail(f"no component named {name!r}")
        return component

    def small_tree(self):
        return [
            make_node("root", "AWS Account", depth=0, source="AWS"),
            make_node("root#eu", "eu-west-1", depth=1, source="AWS", parent_id="root"),
            make_node("root#eu#i-1", "web-1", depth=2, source="AWS", parent_id="root#eu"),
        ]


class TestOrphanLifecycle(PipelineTestCase):
    """An owned orphan is marked, then deleted after 7 days; others survive."""

    def test_an_owned_orphan_is_deleted_after_the_grace_period_and_nothing_else(self):
        from datetime import datetime, timedelta, timezone

        start = datetime(2026, 11, 1, tzinfo=timezone.utc)
        tree = self.small_tree() + [
            make_node(f"root#eu#i-{i}", f"web-{i}", depth=2, source="AWS", parent_id="root#eu")
            for i in range(2, 9)
        ]
        self.client.push_model_tree(tree, self.ws)
        self.client.push_model_tree(
            [make_node("azure-vm", "azure-vm-1", depth=0, source="Azure")], self.ws
        )
        self.client.push_batch(
            [
                {
                    "op": "upsert",
                    "type": "component",
                    "match": {
                        "type": "component",
                        "where": {"rootWorkspace": self.ws, "name": "Notes"},
                    },
                    "data": {
                        "rootWorkspace": self.ws,
                        "typeId": "ct-general",
                        "name": "Notes",
                        "description": "Added by an architect",
                    },
                }
            ],
            self.ws,
        )
        aligner = ModelAligner(self.client)
        smaller = [n for n in tree if n.name != "web-8"]
        marks = aligner.align_workspace(self.ws, smaller, "AWS", {}, start)
        assert marks is not None
        self.assertEqual(list(marks), ["web-8"])
        self.assertIsNotNone(self.server.component_named(self.ws, "web-8"))
        with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            marks = aligner.align_workspace(
                self.ws, smaller, "AWS", marks, start + timedelta(days=7)
            )
        self.assertEqual(marks, {})
        names = {c["name"] for c in self.server.components_in(self.ws)}
        self.assertNotIn("web-8", names)
        self.assertTrue({"azure-vm-1", "Notes", "web-7"} <= names)
        self.assertIn("ardoq.component.deleted", "".join(r.getMessage() for r in audit.records))


class TestTreePush(PipelineTestCase):
    def test_a_tree_lands_as_components_and_references(self):
        self.client.push_model_tree(self.small_tree(), self.ws)
        self.assertEqual(len(self.server.components_in(self.ws)), 3)
        self.assertEqual(len(self.server.references_in(self.ws)), 2)

    def test_parent_batch_ids_resolve_to_real_component_ids(self):
        self.client.push_model_tree(self.small_tree(), self.ws)
        child = self.named("web-1")
        region = self.named("eu-west-1")
        self.assertEqual(child["parent"], region["_id"])
        self.assertIn(child["parent"], self.server.components)

    def test_containment_references_point_at_real_components(self):
        self.client.push_model_tree(self.small_tree(), self.ws)
        ids = {c["_id"] for c in self.server.components_in(self.ws)}
        for reference in self.server.references_in(self.ws):
            self.assertIn(reference["source"], ids)
            self.assertIn(reference["target"], ids)

    def test_pushing_twice_is_idempotent(self):
        # Upserts must converge, not accumulate duplicates on every sync.
        for _ in range(3):
            self.client.push_model_tree(self.small_tree(), self.ws)
        self.assertEqual(len(self.server.components_in(self.ws)), 3)
        self.assertEqual(len(self.server.references_in(self.ws)), 2)

    def test_a_renamed_node_is_added_rather_than_renamed(self):
        # Components are matched by name, so a rename reads as a new component.
        self.client.push_model_tree(self.small_tree(), self.ws)
        renamed = self.small_tree()
        renamed[2].name = "web-1-renamed"
        self.client.push_model_tree(renamed, self.ws)
        self.assertEqual(len(self.server.components_in(self.ws)), 4)

    def test_nodes_that_share_a_name_become_separate_components(self):
        # Matched on name and workspace alone, the second node overwrote the first
        # and took its place under the wrong parent.
        nodes = [
            make_node("flow-a", "Flow A", depth=0, source="IBM_ACE"),
            make_node("flow-b", "Flow B", depth=0, source="IBM_ACE"),
            make_node("flow-a-in", "HTTP Input", depth=1, source="IBM_ACE", parent_id="flow-a"),
            make_node("flow-b-in", "HTTP Input", depth=1, source="IBM_ACE", parent_id="flow-b"),
        ]
        for _ in range(2):
            self.client.push_model_tree(nodes, self.ws)
        components = {c["name"]: c for c in self.server.components_in(self.ws)}
        self.assertEqual(
            sorted(components),
            ["Flow A", "Flow B", "HTTP Input (Flow A)", "HTTP Input (Flow B)"],
        )
        for flow in ("Flow A", "Flow B"):
            self.assertEqual(components[f"HTTP Input ({flow})"]["parent"], components[flow]["_id"])

    def test_connections_become_reference_rows(self):
        nodes = [
            make_node("a", "A", depth=0, source="S", connections=["b"]),
            make_node("b", "B", depth=0, source="S"),
        ]
        self.client.push_model_tree(nodes, self.ws)
        self.assertEqual(len(self.server.references_in(self.ws)), 1)

    def test_every_request_is_authenticated(self):
        self.client.push_model_tree(self.small_tree(), self.ws)
        self.client.fetch_components(self.ws)
        self.assertEqual(self.server.unauthenticated_requests, [])


class TestBatchChunking(PipelineTestCase):
    """A tree larger than one batch must still resolve its cross-chunk links."""

    def large_tree(self, leaves: int = 250):
        nodes = [make_node("root", "Root", depth=0, source="S")]
        nodes += [
            make_node(f"leaf-{i}", f"Leaf {i}", depth=1, source="S", parent_id="root")
            for i in range(leaves)
        ]
        return nodes

    def test_a_tree_spanning_several_batches_lands_intact(self):
        nodes = self.large_tree()
        self.client.push_model_tree(nodes, self.ws)
        self.assertEqual(len(self.server.components_in(self.ws)), len(nodes))
        self.assertEqual(len(self.server.references_in(self.ws)), len(nodes) - 1)

    def test_more_than_one_request_was_actually_made(self):
        self.client.push_model_tree(self.large_tree(), self.ws)
        self.assertGreater(len(self.server.batch_requests), 1)

    def test_every_leaf_is_parented_to_the_root(self):
        self.client.push_model_tree(self.large_tree(), self.ws)
        root = self.named("Root")
        leaves = [c for c in self.server.components_in(self.ws) if c["name"] != "Root"]
        self.assertTrue(all(leaf.get("parent") == root["_id"] for leaf in leaves))

    def test_no_reference_is_left_dangling(self):
        self.client.push_model_tree(self.large_tree(), self.ws)
        ids = {c["_id"] for c in self.server.components_in(self.ws)}
        dangling = [
            r
            for r in self.server.references_in(self.ws)
            if r["source"] not in ids or r["target"] not in ids
        ]
        self.assertEqual(dangling, [])


class TestPagination(PipelineTestCase):
    def test_reads_page_through_more_than_one_page_of_components(self):
        nodes = [make_node(f"n-{i}", f"Node {i}", depth=0, source="S") for i in range(1200)]
        self.client.push_model_tree(nodes, self.ws)
        self.assertEqual(len(self.client.fetch_components(self.ws)), 1200)

    def test_reads_are_scoped_to_one_workspace(self):
        other = self.server.create_workspace("Other")
        self.client.push_model_tree([make_node("a", "A", depth=0, source="S")], self.ws)
        self.client.push_model_tree([make_node("b", "B", depth=0, source="S")], other)
        self.assertEqual(len(self.client.fetch_components(self.ws)), 1)


class TestPurgeAndDelete(PipelineTestCase):
    def test_purge_empties_the_workspace_but_keeps_it(self):
        self.client.push_model_tree(self.small_tree(), self.ws)
        self.client.purge_workspace(self.ws)
        self.assertEqual(self.server.components_in(self.ws), [])
        self.assertIn(self.ws, self.server.workspaces)

    def test_delete_removes_the_workspace(self):
        self.client.delete_workspace(self.ws)
        self.assertNotIn(self.ws, self.server.workspaces)

    def test_deleting_a_missing_workspace_raises(self):
        with self.assertRaises(APIError):
            self.client.delete_workspace("ws-does-not-exist")


class TestMetamodel(PipelineTestCase):
    def test_component_types_are_discovered_and_applied(self):
        Config.TYPE_REGISTRY = {"S_0": "Fallback"}
        self.client.push_model_tree([make_node("a", "A", depth=0, source="S")], self.ws)
        self.assertEqual(self.named("A")["typeId"], "ct-fallback")

    def test_an_unknown_type_falls_back_to_the_configured_default(self):
        Config.TYPE_REGISTRY = {"S_0": "Type That Does Not Exist"}
        self.client.push_model_tree([make_node("a", "A", depth=0, source="S")], self.ws)
        self.assertEqual(self.named("A")["typeId"], "ct-fallback")


class TestBackupRestoreRoundTrip(PipelineTestCase):
    """The property that matters most: a restore must converge on the backup."""

    def setUp(self):
        super().setUp()
        import shutil
        import tempfile

        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.store = DatabricksStore(self.base, f"{self.base}/state.json")
        self.backup = BackupManager(self.client, self.store)

    def _snapshot(self):
        comps = {(c["name"], c.get("typeId")) for c in self.server.components_in(self.ws)}
        refs = {(r["source"], r["target"], r["type"]) for r in self.server.references_in(self.ws)}
        return comps, refs

    def test_full_backup_captures_live_state(self):
        self.client.push_model_tree(self.small_tree(), self.ws)
        self.backup.backup_all()
        path = self.store.list_backups(self.ws)[0]
        self.assertEqual(len(self.store.load_backup(path)["components"]), 3)

    def test_restore_reverts_an_unwanted_addition(self):
        self.client.push_model_tree(self.small_tree(), self.ws)
        self.backup.backup_all()
        expected = self._snapshot()

        self.client.push_model_tree(
            [make_node("rogue", "Rogue Component", depth=0, source="S")], self.ws
        )
        self.assertNotEqual(self._snapshot(), expected)

        self.backup.restore_workspace(self.ws)
        self.assertEqual(self._snapshot()[0], expected[0])

    def test_restore_reinstates_a_deleted_component(self):
        self.client.push_model_tree(self.small_tree(), self.ws)
        self.backup.backup_all()
        expected_names = {c["name"] for c in self.server.components_in(self.ws)}

        victim = self.named("web-1")
        del self.server.components[victim["_id"]]

        self.backup.restore_workspace(self.ws)
        self.assertEqual({c["name"] for c in self.server.components_in(self.ws)}, expected_names)

    def _named_snapshot(self):
        names = {c["_id"]: c["name"] for c in self.server.components_in(self.ws)}
        parents = {
            (c["name"], names.get(c.get("parent"))) for c in self.server.components_in(self.ws)
        }
        refs = {
            (names.get(r["source"]), names.get(r["target"]))
            for r in self.server.references_in(self.ws)
        }
        return parents, refs

    def test_restore_after_ardoq_deletes_a_referenced_component(self):
        # The fake kept a deleted component's references, so a
        # restore was never tested against the references Ardoq removes with it.
        tree = [
            *self.small_tree(),
            make_node("root#eu#db", "db-1", depth=2, source="AWS", parent_id="root#eu"),
        ]
        tree[2].connections = ["root#eu#db"]
        self.client.push_model_tree(tree, self.ws)
        self.backup.backup_all()
        expected = self._named_snapshot()
        self.assertIn(("web-1", "db-1"), expected[1])

        victim = self.named("db-1")["_id"]
        self.client.push_batch(
            [{"op": "delete", "type": "component", "match": {"where": {"_id": victim}}}],
            self.ws,
        )
        ends = {(r["source"], r["target"]) for r in self.server.references_in(self.ws)}
        self.assertTrue(ends)
        self.assertFalse(any(victim in pair for pair in ends))

        self.assertTrue(self.backup.restore_workspace(self.ws))
        self.assertEqual(self._named_snapshot(), expected)

    def test_a_restore_too_large_for_one_request_is_sent_in_phases(self):
        # A restore was always one request, however large.
        tree = [
            *self.small_tree(),
            make_node("root#eu#db", "db-1", depth=2, source="AWS", parent_id="root#eu"),
        ]
        tree[2].connections = ["root#eu#db"]
        self.client.push_model_tree(tree, self.ws)
        self.backup.backup_all()
        expected = self._named_snapshot()
        # Since the backup: a rogue subtree, web-1 moved under it, db-1 deleted.
        rogue = self._add("Rogue")
        self._add("Rogue child", parent=rogue)
        self.server.components[self.named("web-1")["_id"]]["parent"] = rogue
        self.client.push_batch(
            [
                {
                    "op": "delete",
                    "type": "component",
                    "match": {"where": {"_id": self.named("db-1")["_id"]}},
                }
            ],
            self.ws,
        )
        before = len(self.server.batch_requests)
        with patch("ardoq_sync.sync.backup.MAX_ATOMIC_RESTORE_OPERATIONS", 1):
            self.assertTrue(self.backup.restore_workspace(self.ws))
        self.assertGreater(len(self.server.batch_requests) - before, 1)
        self.assertEqual(self._named_snapshot(), expected)

    def test_a_failed_phase_stops_the_restore_and_a_rerun_finishes_it(self):
        self.client.push_model_tree(self.small_tree(), self.ws)
        self.backup.backup_all()
        expected = self._named_snapshot()
        account = self.named("AWS Account")["_id"]
        self.server.components[account]["name"] = "Renamed by hand"
        web = self.named("web-1")["_id"]
        self.server.components[web]["parent"] = account
        region = self.named("eu-west-1")["_id"]
        self.client.push_batch(
            [{"op": "delete", "type": "component", "match": {"where": {"_id": region}}}],
            self.ws,
        )
        original = self.client.push_batch

        def refuse_creates(operations: Any, *args: Any, **kwargs: Any) -> Any:
            if kwargs.get("atomic"):
                raise APIError("Ardoq refused the request")
            return original(operations, *args, **kwargs)

        with (
            patch("ardoq_sync.sync.backup.MAX_ATOMIC_RESTORE_OPERATIONS", 1),
            patch.object(self.client, "push_batch", side_effect=refuse_creates),
            self.assertLogs("ardoq_sync.sync.backup", "ERROR"),
        ):
            self.assertFalse(self.backup.restore_workspace(self.ws))
        # The update phase ran before the creates were refused.
        self.assertEqual(self.server.components[account]["name"], "AWS Account")
        self.assertIsNone(self.server.component_named(self.ws, "eu-west-1"))
        with patch("ardoq_sync.sync.backup.MAX_ATOMIC_RESTORE_OPERATIONS", 1):
            self.assertTrue(self.backup.restore_workspace(self.ws))
        self.assertEqual(self._named_snapshot(), expected)

    def test_the_fake_refuses_a_delete_that_would_orphan_a_child(self):
        self.client.push_model_tree(self.small_tree(), self.ws)
        region = self.named("eu-west-1")["_id"]
        with self.assertRaises(APIError):
            self.client.push_batch(
                [{"op": "delete", "type": "component", "match": {"where": {"_id": region}}}],
                self.ws,
            )
        self.assertEqual(self.named("web-1")["parent"], region)

    def test_restoring_an_unchanged_workspace_issues_no_operations(self):
        self.client.push_model_tree(self.small_tree(), self.ws)
        self.backup.backup_all()
        before = len(self.server.batch_requests)
        self.backup.restore_workspace(self.ws)
        self.assertEqual(len(self.server.batch_requests), before)

    def test_restore_is_idempotent(self):
        self.client.push_model_tree(self.small_tree(), self.ws)
        self.backup.backup_all()
        self.client.push_model_tree([make_node("rogue", "Rogue", depth=0, source="S")], self.ws)
        self.backup.restore_workspace(self.ws)
        first = self._snapshot()
        self.backup.restore_workspace(self.ws)
        self.assertEqual(self._snapshot(), first)

    def _add(self, name: str, **fields: Any):
        """A component Ardoq users created by hand, with fields the sync never writes."""
        comp_id = self.server._next_id("c")
        self.server.components[comp_id] = {
            "_id": comp_id,
            "rootWorkspace": self.ws,
            "name": name,
            "typeId": "ct-general",
            **fields,
        }
        return comp_id

    def test_restore_brings_back_custom_fields_and_style(self):
        comp_id = self._add(
            "Billing",
            description="Invoices",
            color="#ff0000",
            customFields={"Inherent_Risk_Score": 3, "ServiceNow_SysID": "abc123"},
        )
        self.backup.backup_all()
        backed_up = dict(self.server.components[comp_id])

        self.server.components[comp_id].update(
            customFields={"Inherent_Risk_Score": 1},
            color=None,
            description="edited",
        )
        self.assertTrue(self.backup.restore_workspace(self.ws))
        self.assertEqual(self.server.components[comp_id], backed_up)

    def test_restore_recreates_a_deleted_component_with_its_custom_fields(self):
        comp_id = self._add("Billing", customFields={"Survey_Owner_Email": "o@example.com"})
        self.backup.backup_all()
        del self.server.components[comp_id]

        self.assertTrue(self.backup.restore_workspace(self.ws))
        restored = self.named("Billing")
        self.assertEqual(restored["customFields"], {"Survey_Owner_Email": "o@example.com"})

    def test_restore_keeps_components_that_share_a_name_apart(self):
        flow_a, flow_b = self._add("Flow A"), self._add("Flow B")
        node_a = self._add("HTTP Input", parent=flow_a, description="in A")
        node_b = self._add("HTTP Input", parent=flow_b, description="in B")
        self.backup.backup_all()

        self.server.components[node_a]["description"] = "changed"
        del self.server.components[node_b]
        self.assertTrue(self.backup.restore_workspace(self.ws))

        nodes = sorted(
            (c["parent"], c["description"])
            for c in self.server.components_in(self.ws)
            if c["name"] == "HTTP Input"
        )
        self.assertEqual(nodes, sorted([(flow_a, "in A"), (flow_b, "in B")]))

    def test_restore_reverts_a_rename_without_leaving_a_duplicate(self):
        comp_id = self._add("Billing")
        self.backup.backup_all()
        self.server.components[comp_id]["name"] = "Billing v2"

        self.assertTrue(self.backup.restore_workspace(self.ws))
        self.assertEqual(
            [(c["_id"], c["name"]) for c in self.server.components_in(self.ws)],
            [(comp_id, "Billing")],
        )

    def test_restore_recreates_a_deleted_branch_under_its_new_parent(self):
        parent = self._add("Platform")
        child = self._add("Service", parent=parent)
        other = self._add("Consumer")
        ref_id = self.server._next_id("r")
        self.server.references[ref_id] = {
            "_id": ref_id,
            "source": other,
            "target": child,
            "type": 2,
            "rootWorkspace": self.ws,
            "description": "calls",
        }
        self.backup.backup_all()
        for gone in (parent, child):
            del self.server.components[gone]
        del self.server.references[ref_id]

        self.assertTrue(self.backup.restore_workspace(self.ws))
        new_parent = self.named("Platform")
        new_child = self.named("Service")
        self.assertEqual(new_child["parent"], new_parent["_id"])
        (restored_ref,) = self.server.references_in(self.ws)
        self.assertEqual(
            (restored_ref["source"], restored_ref["target"], restored_ref["description"]),
            (other, new_child["_id"], "calls"),
        )
        # One request, so the restore is one Ardoq transaction.
        self.assertEqual(set(self.server.batch_requests[-1]["components"]), {"create"})

    def test_delta_backup_then_reconstruct_matches_live(self):
        self.client.push_model_tree(self.small_tree(), self.ws)
        self.backup.backup_all(force_full=True)

        self.client.push_model_tree([make_node("extra", "Extra", depth=0, source="S")], self.ws)
        self.backup.backup_all()  # writes a delta on top of the full

        full_path, deltas = self.backup._get_backup_chain(self.ws)
        self.assertTrue(deltas, "expected a delta backup to have been written")
        assert full_path is not None

        reconstructed = self.backup._reconstruct_state(full_path, deltas)
        self.assertEqual(
            {c["name"] for c in reconstructed["components"]},
            {c["name"] for c in self.server.components_in(self.ws)},
        )


if __name__ == "__main__":
    unittest.main()
