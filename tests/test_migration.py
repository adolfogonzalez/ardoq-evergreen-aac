import json
import logging
import os
import shutil
import tempfile
import threading
import unittest
from typing import Any, Dict, List, Tuple
from unittest.mock import MagicMock, patch

from _testsupport import as_mock, same_workspace

from ardoq_sync.migration import IRIUSRISK_ARCHIVE_ENVIRONMENT, MigrationManager
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.sync.multi_client import ArdoqEnvironment
from ardoq_sync.utils.exceptions import APIError, IntegrationError, ValidationError

LABELS = {4: "PROD", 3: "UAT", 2: "QA", 1: "DEV"}


def environment(priority: int, workspaces: Tuple[Any, ...] = ("ws1", "ws2")):
    client = MagicMock()
    # An environment without per-environment workspace IDs knows each by its own ID.
    client.resolve_workspace.side_effect = same_workspace
    client.fetch_workspaces.return_value = [{"_id": ws, "name": ws} for ws in workspaces]
    client.fetch_components.return_value = [{"_id": "c1", "name": "Billing", "typeId": "t"}]
    client.fetch_references.return_value = []
    return ArdoqEnvironment(
        priority, LABELS[priority], f"{LABELS[priority].lower()}.example", client
    )


class MigrationTestCase(unittest.TestCase):
    """A real store in a temporary directory, so archives are checked on disk."""

    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base)
        self.store = DatabricksStore(self.base, os.path.join(self.base, "sync_state.json"))
        self.environments = [environment(4), environment(3)]
        self.ardoq = MagicMock()
        self.ardoq.environments.side_effect = lambda: list(self.environments)
        self.ardoq.fetch_workspaces.side_effect = lambda: self.environments[
            0
        ].client.fetch_workspaces()
        self.mgr = MigrationManager(self.ardoq, self.store, sleep=lambda _: None)

    def client(self, priority: int):
        return next(e.client for e in self.environments if e.priority == priority)

    def archive_files(self, priority: int):
        directory = os.path.join(self.base, "archives", str(priority))
        return sorted(os.listdir(directory)) if os.path.isdir(directory) else []

    def events(self, records: List[logging.LogRecord]) -> List[Dict[str, Any]]:
        return [json.loads(record.getMessage()) for record in records]


class TestArchives(MigrationTestCase):
    def test_archive_records_the_environment_and_keeps_the_ledger(self):
        path = self.mgr.create_legacy_archive("ws1", self.environments[0])
        assert path is not None
        with open(path, encoding="utf-8") as handle:
            archive = json.load(handle)
        self.assertEqual(
            archive["environment"], {"priority": 4, "label": "PROD", "host": "prod.example"}
        )
        self.assertEqual(archive["components"][0]["name"], "Billing")
        self.assertTrue(os.path.isfile(path[: -len(".json")] + ".html"))

    def test_a_fetch_or_storage_failure_returns_none(self):
        as_mock(self.client(4).fetch_components).side_effect = APIError("down")
        self.assertIsNone(self.mgr.create_legacy_archive("ws1", self.environments[0]))
        self.assertEqual(self.archive_files(4), [])

    def test_archive_workspace_archives_every_environment_and_changes_nothing(self):
        self.assertTrue(self.mgr.archive_workspace("ws1"))
        self.assertEqual(len(self.archive_files(4)), 2)
        self.assertEqual(len(self.archive_files(3)), 2)
        for env in self.environments:
            as_mock(env.client.purge_workspace).assert_not_called()
            as_mock(env.client.delete_workspace).assert_not_called()
        recorded = self.store.load_state()["archives"]["ws1"]
        self.assertEqual(sorted(recorded), ["3", "4"])
        with self.assertRaises(ValidationError):
            self.mgr.archive_workspace("")

    def test_archive_workspace_fails_when_production_lacks_it(self):
        self.environments[0] = environment(4, workspaces=())
        self.assertFalse(self.mgr.archive_workspace("ws1"))

    def test_iriusrisk_archive_is_kept_in_its_own_directory(self):
        connector = MagicMock()
        connector.fetch_data.return_value = [{"name": "p1"}]
        with patch(
            "ardoq_sync.connectors.iriusrisk.IriusRiskConnector.create", return_value=connector
        ):
            path = self.mgr.archive_iriusrisk()
        assert path is not None
        self.assertEqual(os.path.basename(os.path.dirname(path)), IRIUSRISK_ARCHIVE_ENVIRONMENT)
        connector.close.assert_called_once_with()
        failing = MagicMock()
        failing.fetch_data.side_effect = RuntimeError("IriusRisk down")
        with (
            patch(
                "ardoq_sync.connectors.iriusrisk.IriusRiskConnector.create", return_value=failing
            ),
            self.assertLogs("ardoq_sync.migration", "ERROR"),
        ):
            self.assertIsNone(self.mgr.archive_iriusrisk())
        failing.close.assert_called_once_with()
        with patch("ardoq_sync.connectors.iriusrisk.IriusRiskConnector.create", return_value=None):
            self.assertIsNone(self.mgr.archive_iriusrisk())


class TestLedgerRendering(MigrationTestCase):
    def render(self, components: List[Any], workspace_id: str = "ws1"):
        return self.mgr.render_ledger(
            workspace_id, {"components": components, "archived_at": "2024-01-01T00:00:00+00:00"}
        )

    def test_component_fields_are_rendered(self):
        html = self.render([{"name": "Billing", "typeId": "ct-1", "description": "core"}])
        self.assertIn("<td>Billing</td>", html)
        self.assertIn("<td>ct-1</td>", html)

    def test_html_in_every_column_and_the_header_is_escaped(self):
        html = self.render(
            [
                {
                    "name": '"><img src=x onerror=alert(1)>',
                    "typeId": "<b>t</b>",
                    "description": "<iframe></iframe>",
                }
            ],
            workspace_id="<script>bad</script>",
        )
        for payload in ("<img src=x", "<b>t</b>", "<iframe>", "<script>bad"):
            self.assertNotIn(payload, html)

    def test_dollar_signs_in_data_are_not_treated_as_placeholders(self):
        html = self.render([{"name": "Cost $USD ${not_a_placeholder}", "typeId": "t"}])
        self.assertIn("${not_a_placeholder}", html)

    def test_non_dict_components_are_skipped(self):
        html = self.render(["oops", None, {"name": "Real", "typeId": "t"}])
        self.assertIn("<td>Real</td>", html)


class TestWorkspaceIdParsing(MigrationTestCase):
    def test_splits_strips_and_ignores_empty_entries(self):
        self.assertEqual(MigrationManager._parse_workspace_ids(" a , b ,c "), ["a", "b", "c"])
        self.assertEqual(MigrationManager._parse_workspace_ids(",, ,"), [])


class TestDestructiveOperations(MigrationTestCase):
    def test_purge_archives_then_changes_every_environment_and_keeps_archives(self):
        self.assertTrue(self.mgr.purge_workspace("ws1", "ws1"))
        for priority in (4, 3):
            as_mock(self.client(priority).purge_workspace).assert_called_once_with("ws1")
            self.assertEqual(len(self.archive_files(priority)), 2)
        state = self.store.load_state()
        self.assertEqual(sorted(state["archives"]["ws1"]), ["3", "4"])
        for path in state["archives"]["ws1"].values():
            self.assertTrue(os.path.isfile(path))

    def test_delete_uses_the_delete_endpoint_everywhere(self):
        self.assertTrue(self.mgr.delete_workspace("ws1", "ws1"))
        for priority in (4, 3):
            as_mock(self.client(priority).delete_workspace).assert_called_once_with("ws1")
            as_mock(self.client(priority).purge_workspace).assert_not_called()

    def test_production_is_changed_first_and_alone(self) -> None:
        order: List[str] = []
        lock = threading.Lock()

        def record(label: str):
            def step(*_: Any) -> None:
                with lock:
                    order.append(label)

            return step

        self.environments.append(environment(2))
        for env in self.environments:
            as_mock(env.client.purge_workspace).side_effect = record(env.label)
        self.assertTrue(self.mgr.purge_workspace("ws1", "ws1"))
        self.assertEqual(order[0], "PROD")
        self.assertEqual(sorted(order[1:]), ["QA", "UAT"])

    def test_a_production_failure_stops_before_any_lower_environment(self):
        as_mock(self.client(4).purge_workspace).side_effect = APIError("prod down")
        self.assertFalse(self.mgr.purge_workspace("ws1", "ws1"))
        as_mock(self.client(3).purge_workspace).assert_not_called()
        self.assertEqual(self.archive_files(3), [])

    def test_a_failed_production_archive_leaves_every_environment_unchanged(self):
        as_mock(self.client(4).fetch_components).side_effect = APIError("down")
        with self.assertLogs("ardoq_sync.audit", "INFO") as logs:
            self.assertFalse(self.mgr.purge_workspace("ws1", "ws1"))
        for env in self.environments:
            as_mock(env.client.purge_workspace).assert_not_called()
        names = [event["event"] for event in self.events(logs.records)]
        self.assertEqual(names, ["migration.archive.failure", "migration.purge.failure"])

    def test_a_lower_environment_is_retried_and_its_failure_reported(self):
        as_mock(self.client(3).purge_workspace).side_effect = APIError("uat down")
        with self.assertLogs("ardoq_sync.migration", "ERROR") as logs:
            self.assertFalse(self.mgr.purge_workspace("ws1", "ws1"))
        self.assertEqual(as_mock(self.client(3).purge_workspace).call_count, 3)
        as_mock(self.client(4).purge_workspace).assert_called_once()
        self.assertTrue(any("failed in: UAT" in r.getMessage() for r in logs.records))

    def test_a_transient_lower_failure_recovers_on_retry(self):
        as_mock(self.client(3).purge_workspace).side_effect = [APIError("blip"), None]
        self.assertTrue(self.mgr.purge_workspace("ws1", "ws1"))

    def test_a_lower_environment_without_the_workspace_is_skipped(self):
        self.environments[1] = environment(3, workspaces=("other",))
        with self.assertLogs("ardoq_sync.audit", "INFO") as logs:
            self.assertTrue(self.mgr.purge_workspace("ws1", "ws1"))
        as_mock(self.client(3).purge_workspace).assert_not_called()
        self.assertIn("migration.purge.skipped", [e["event"] for e in self.events(logs.records)])

    def test_production_without_the_workspace_fails(self):
        self.environments[0] = environment(4, workspaces=("other",))
        self.assertFalse(self.mgr.purge_workspace("ws1", "ws1"))
        as_mock(self.client(3).purge_workspace).assert_not_called()

    def test_progress_is_logged_in_plain_english(self):
        with self.assertLogs("ardoq_sync.migration", "INFO") as logs:
            self.mgr.delete_workspace("ws1", "ws1")
        messages = " ".join(r.getMessage() for r in logs.records)
        self.assertIn("Deleting workspace 'ws1' in PROD", messages)
        self.assertNotIn("eing", messages)

    def test_a_rerun_deletion_finishes_the_lower_environment_production_lost(self):
        as_mock(self.client(3).delete_workspace).side_effect = APIError("uat down")
        with self.assertLogs("ardoq_sync.migration", "ERROR"):
            self.assertFalse(self.mgr.delete_workspace("ws1", "ws1"))
        self.environments[0] = environment(4, workspaces=("ws2",))
        as_mock(self.client(3).delete_workspace).reset_mock(side_effect=True)
        self.assertTrue(self.mgr.delete_workspace("ws1", "ws1"))
        as_mock(self.client(4).delete_workspace).assert_not_called()
        as_mock(self.client(3).delete_workspace).assert_called_once_with("ws1")

    def test_a_run_stopped_after_production_is_deleted_can_be_resumed(self):
        # The archive record was written only after every lower
        # environment, so a run killed in between could never be resumed.
        def killed(_: str) -> None:
            raise KeyboardInterrupt

        as_mock(self.client(3).delete_workspace).side_effect = killed
        with self.assertRaises(KeyboardInterrupt):
            self.mgr.delete_workspace("ws1", "ws1")
        self.assertTrue(self.store.has_archive("ws1", "4", "4"))
        self.environments[0] = environment(4, workspaces=("ws2",))
        as_mock(self.client(3).delete_workspace).reset_mock(side_effect=True)
        self.assertTrue(self.mgr.delete_workspace("ws1", "ws1"))
        as_mock(self.client(3).delete_workspace).assert_called_once_with("ws1")

    def test_a_deletion_without_a_production_archive_is_not_resumed(self):
        self.environments[0] = environment(4, workspaces=("ws2",))
        self.assertFalse(self.mgr.delete_workspace("ws1", "ws1"))
        as_mock(self.client(3).delete_workspace).assert_not_called()

    def test_a_purge_is_never_resumed_without_the_production_workspace(self):
        self.assertTrue(self.mgr.purge_workspace("ws1", "ws1"))
        self.environments[0] = environment(4, workspaces=("ws2",))
        self.assertFalse(self.mgr.purge_workspace("ws1", "ws1"))
        as_mock(self.client(3).purge_workspace).assert_called_once()

    def test_audit_events_name_the_environment(self):
        with self.assertLogs("ardoq_sync.audit", "INFO") as logs:
            self.mgr.purge_workspace("ws1", "ws1")
        prod = [
            (e["event"], e["environment"])
            for e in self.events(logs.records)
            if e.get("environment") == "PROD"
        ]
        self.assertEqual(
            prod,
            [
                ("migration.archive.complete", "PROD"),
                ("migration.purge.start", "PROD"),
                ("migration.purge.success", "PROD"),
            ],
        )

    def test_state_is_reset_after_success_but_keeps_the_archives(self):
        self.store.save_state({"pending_buffers": {"a": [1]}})
        self.assertTrue(self.mgr.purge_workspace("ws1", "ws1"))
        state = self.store.load_state()
        self.assertEqual(sorted(state), ["archives"])

    def test_confirmation_mismatch_and_invalid_ids_are_refused(self):
        with (
            self.assertLogs("ardoq_sync.audit", "INFO") as logs,
            self.assertRaises(ValidationError),
        ):
            self.mgr.purge_workspace("ws1", "ws2")
        self.assertEqual(self.events(logs.records)[0]["event"], "migration.purge.cancelled")
        with self.assertRaises(IntegrationError):
            self.mgr.purge_workspace("ws1; DROP", "ws1; DROP")
        with self.assertRaises(ValidationError):
            self.mgr.delete_workspace("", "")
        for env in self.environments:
            as_mock(env.client.purge_workspace).assert_not_called()


class TestInteractiveConfirmation(MigrationTestCase):
    def test_only_the_exact_action_word_proceeds(self):
        for answer in ("y", "yes", "PURGE", "delete", ""):
            with patch("builtins.input", return_value=answer):
                self.mgr._apply_to_workspaces("purge", ["ws1"])
        as_mock(self.client(4).purge_workspace).assert_not_called()
        with patch("builtins.input", return_value="purge"):
            self.mgr._apply_to_workspaces("purge", ["ws1"])
        as_mock(self.client(4).purge_workspace).assert_called_once_with("ws1")

    def test_malformed_ids_are_skipped_and_others_continue(self):
        as_mock(self.client(4).purge_workspace).side_effect = [APIError("boom"), None]
        with patch("builtins.input", return_value="purge"):
            self.mgr._apply_to_workspaces("purge", ["ws1; DROP TABLE users", "ws1", "ws2"])
        self.assertEqual(as_mock(self.client(4).purge_workspace).call_count, 2)

    def test_cancellation_is_audited_and_an_empty_list_asks_nothing(self):
        with (
            patch("builtins.input", return_value="no"),
            self.assertLogs("ardoq_sync.audit", "INFO") as logs,
        ):
            self.mgr._apply_to_workspaces("delete", ["ws1", "ws2"])
        events = [e["event"] for e in self.events(logs.records)]
        self.assertEqual(events, ["migration.delete.cancelled"])
        with patch("builtins.input") as prompt:
            self.mgr._apply_to_workspaces("purge", [])
        prompt.assert_not_called()


class TestWizard(MigrationTestCase):
    def test_no_workspaces_or_a_fetch_failure_resets_nothing(self):
        self.store.save_state({"pending_buffers": {"a": [1]}})
        self.environments[0] = environment(4, workspaces=())
        self.mgr.run_interactive_wizard()
        self.ardoq.fetch_workspaces.side_effect = APIError("down")
        self.mgr.run_interactive_wizard()
        self.assertEqual(self.store.load_state()["pending_buffers"], {"a": [1]})

    def test_skipping_both_prompts_destroys_nothing_and_resets_state(self):
        self.store.save_state({"pending_buffers": {"a": [1]}})
        with patch("builtins.input", return_value=""):
            self.mgr.run_interactive_wizard()
        for env in self.environments:
            as_mock(env.client.purge_workspace).assert_not_called()
            as_mock(env.client.delete_workspace).assert_not_called()
        self.assertEqual(self.store.load_state(), {})


if __name__ == "__main__":
    unittest.main()
