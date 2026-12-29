import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

from _ardoq_doubles import one_environment
from _testsupport import ConfigValues, as_mock, same_workspace, setting

from ardoq_sync import cli_arguments
from ardoq_sync import main as cli
from ardoq_sync.config import Config
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.store.evidence import verify_envelope
from ardoq_sync.sync.multi_client import ArdoqEnvironment
from ardoq_sync.utils.exceptions import APIError


class TestContinuousScheduleOwner(unittest.TestCase):
    def test_refuses_once_databricks_owns_the_schedule(self):
        with (
            patch.object(cli, "load_schedule_owner", return_value="databricks"),
            patch.object(cli, "run_scheduled") as scheduled,
            patch.object(cli._audit, "log") as audit,
            self.assertLogs("ardoq_sync.main", "ERROR"),
        ):
            self.assertEqual(cli.run_continuous(), cli.EXIT_FAILURE)
        scheduled.assert_not_called()
        audit.assert_called_once_with("scheduler.continuous.refused")

    def test_stops_before_the_next_cycle_when_the_owner_changes(self):
        with (
            patch.object(cli, "load_schedule_owner", side_effect=["continuous", "databricks"]),
            patch.object(cli, "run_scheduled") as scheduled,
            patch("ardoq_sync.main.time.sleep") as sleep,
        ):
            self.assertEqual(cli.run_continuous(), cli.EXIT_FAILURE)
        scheduled.assert_called_once_with()
        sleep.assert_called_once()

    def test_main_exits_with_failure(self):
        with (
            patch.object(cli, "setup_root_logger"),
            patch.object(cli, "load_schedule_owner", return_value="databricks"),
        ):
            self.assertEqual(cli.main(["--continuous"]), cli.EXIT_FAILURE)

    def test_an_unreadable_owner_stops_the_scheduler_without_a_cycle(self):
        with (
            patch.object(cli, "setup_root_logger"),
            patch.object(cli, "load_schedule_owner", side_effect=APIError("APIM")),
            patch.object(cli, "run_scheduled") as scheduled,
            self.assertLogs("ardoq_sync.main", "ERROR"),
        ):
            self.assertEqual(cli.main(["--continuous"]), cli.EXIT_FAILURE)
        scheduled.assert_not_called()


class TestArgumentParsing(unittest.TestCase):
    def test_modes_are_mutually_exclusive(self):
        with self.assertRaises(SystemExit):
            cli_arguments.build_parser().parse_args(["--backup", "--continuous"])

    def test_restore_requires_two_arguments(self):
        with self.assertRaises(SystemExit):
            cli_arguments.build_parser().parse_args(["--restore", "ws1"])

    def test_unknown_flags_are_rejected(self):
        with self.assertRaises(SystemExit):
            cli_arguments.build_parser().parse_args(["--delete-everything"])

    def test_no_arguments_selects_a_single_sync(self):
        args = cli_arguments.build_parser().parse_args([])
        self.assertFalse(any([args.backup, args.continuous, args.migrate, args.verify_secrets]))


class TestSchedule(unittest.TestCase):
    def test_next_run_is_the_upcoming_slot_today(self):
        now = datetime(2024, 1, 15, 7, 30, tzinfo=timezone.utc)
        self.assertEqual(cli._next_run_time(now).hour, 12)

    def test_after_the_last_slot_it_rolls_to_tomorrow(self):
        now = datetime(2024, 1, 15, 19, 0, tzinfo=timezone.utc)
        nxt = cli._next_run_time(now)
        self.assertEqual((nxt.day, nxt.hour), (16, 0))

    def test_exactly_on_a_slot_moves_to_the_next_one(self):
        now = datetime(2024, 1, 15, 6, 0, tzinfo=timezone.utc)
        self.assertEqual(cli._next_run_time(now).hour, 12)

    def test_next_run_is_always_in_the_future(self):
        for hour in range(24):
            now = datetime(2024, 1, 15, hour, 17, tzinfo=timezone.utc)
            self.assertGreater(cli._next_run_time(now), now)


class TestDispatch(unittest.TestCase):
    """Each mode must route to exactly one action and always release the flag client."""

    def setUp(self):
        patcher = patch.object(cli, "setup_root_logger")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_default_runs_a_single_sync(self):
        with patch.object(cli, "run_once") as run_once:
            self.assertEqual(cli.main([]), cli.EXIT_OK)
        run_once.assert_called_once()

    def test_backup_mode_routes_to_backup_and_returns_its_outcome(self):
        # --backup exited 0 when every backup failed.
        for outcome in (cli.EXIT_OK, cli.EXIT_FAILURE):
            with self.subTest(outcome=outcome):
                with patch.object(cli, "run_backup", return_value=outcome) as run_backup:
                    self.assertEqual(cli.main(["--backup"]), outcome)
                run_backup.assert_called_once()

    def test_restore_latest_passes_none_as_the_timestamp(self):
        with patch.object(cli, "restore") as restore:
            cli.main(["--restore", "ws1", "latest"])
        restore.assert_called_once_with("ws1", None, None)

    def test_restore_forwards_an_explicit_timestamp(self):
        with patch.object(cli, "restore") as restore:
            cli.main(["--restore", "ws1", "20240115T120000Z"])
        restore.assert_called_once_with("ws1", "20240115T120000Z", None)

    def test_restore_takes_an_environment_priority(self):
        with patch.object(cli, "restore") as restore:
            cli.main(["--restore", "ws1", "latest", "--environment", "3"])
        restore.assert_called_once_with("ws1", None, 3)

    def test_environment_is_validated_and_only_applies_to_a_restore(self):
        for argv in (
            ["--restore", "ws1", "latest", "--environment", "0"],
            ["--restore", "ws1", "latest", "--environment", "11"],
            ["--restore", "ws1", "latest", "--environment", "x"],
            ["--backup", "--environment", "3"],
            ["--environment", "3"],
        ):
            with (
                self.subTest(argv=argv),
                redirect_stdout(io.StringIO()),
                patch("sys.stderr", io.StringIO()),
                self.assertRaises(SystemExit) as exit_,
            ):
                cli.main(argv)
            self.assertEqual(exit_.exception.code, 2)

    def test_failures_are_reported_as_a_nonzero_exit(self):
        with patch.object(cli, "run_once", side_effect=RuntimeError("boom")):
            self.assertEqual(cli.main([]), cli.EXIT_FAILURE)

    def test_keyboard_interrupt_exits_cleanly(self):
        with patch.object(cli, "run_once", side_effect=KeyboardInterrupt):
            self.assertEqual(cli.main([]), cli.EXIT_FAILURE)

    def test_run_once_always_closes_the_flag_client(self):
        flags = MagicMock()
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_build_flags", return_value=flags),
            patch.object(cli, "SyncManager") as manager_cls,
        ):
            manager_cls.return_value.run.side_effect = RuntimeError("sync failed")
            with self.assertRaises(RuntimeError):
                cli.run_once()
        flags.close.assert_called_once()

    def test_migration_always_closes_the_flag_client(self):
        flags = MagicMock()
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_build_flags", return_value=flags),
            patch.object(cli, "_new_store"),
            patch.object(cli, "ArdoqMultiClient", side_effect=RuntimeError("no envs")),
        ):
            with self.assertRaises(RuntimeError):
                cli.run_migration()
        flags.close.assert_called_once()


class TestOperations(unittest.TestCase):
    """--operation is what the Databricks sync job runs (ADR 0009)."""

    REQUEST = "job_" + "0" * 32

    def setUp(self):
        patcher = patch.object(cli, "setup_root_logger")
        patcher.start()
        self.addCleanup(patcher.stop)

    def _job_args(
        self,
        operation: str,
        sources: str = "",
        workspace: str = "",
        confirm: str = "",
        request: str = "",
        kind: str = "",
        target: str = "",
        providers: str = "",
        environment: str = "",
    ):
        # The job always passes every parameter; unused ones arrive empty.
        return [
            "--operation",
            operation,
            "--sources",
            sources,
            "--workspace-id",
            workspace,
            "--confirm",
            confirm,
            "--backup-kind",
            kind,
            "--target",
            target,
            "--providers",
            providers,
            "--environment",
            environment,
            "--request-id",
            request,
        ]

    def test_scheduled_runs_backup_then_a_full_sync(self) -> None:
        order: List[str] = []
        with (
            patch.object(cli, "run_backup", side_effect=lambda: order.append("backup")),
            patch.object(cli, "run_once", side_effect=lambda: order.append("sync")),
        ):
            self.assertEqual(cli.main(self._job_args("scheduled")), cli.EXIT_OK)
        self.assertEqual(order, ["backup", "sync"])

    def test_a_failed_backup_does_not_stop_the_scheduled_sync(self):
        with (
            patch.object(cli, "run_backup", side_effect=RuntimeError("down")),
            patch.object(cli, "run_once") as run_once,
        ):
            self.assertEqual(cli.main(self._job_args("scheduled")), cli.EXIT_OK)
        run_once.assert_called_once_with()

    def test_sync_passes_sources_and_request(self):
        with patch.object(cli, "run_once") as run_once:
            cli.main(self._job_args("sync", "Azure, AWS", request=self.REQUEST))
        run_once.assert_called_once_with(["Azure", "AWS"], self.REQUEST)
        with patch.object(cli, "run_once") as run_once:
            cli.main(["--sources", "GitHub"])
        run_once.assert_called_once_with(["GitHub"], None)

    def test_purge_delete_and_archive_route_to_the_migration(self):
        for operation, confirm in (("purge", "ws1"), ("delete", "ws1"), ("archive", "")):
            with (
                self.subTest(operation),
                patch.object(
                    cli, "run_workspace_migration", return_value=cli.EXIT_FAILURE
                ) as migration,
            ):
                code = cli.main(
                    self._job_args(
                        operation, workspace="ws1", confirm=confirm, request=self.REQUEST
                    )
                )
            self.assertEqual(code, cli.EXIT_FAILURE)
            migration.assert_called_once_with(operation, "ws1", confirm, self.REQUEST)

    def test_backup_restore_resync_enrichment_and_migration_route(self):
        with patch.object(cli, "run_backup_workspace", return_value=cli.EXIT_OK) as backup:
            cli.main(self._job_args("backup", workspace="ws1", request=self.REQUEST))
            cli.main(self._job_args("backup", workspace="ws1", kind="full"))
        self.assertEqual(backup.call_args_list[0].args, ("ws1", "auto"))
        self.assertEqual(backup.call_args_list[1].args, ("ws1", "full"))
        with patch.object(cli, "run_restore", return_value=cli.EXIT_OK) as restore:
            cli.main(self._job_args("restore", workspace="ws1", confirm="ws1"))
            cli.main(
                self._job_args("restore", workspace="ws1", confirm="ws1", target="20260101T000000Z")
            )
            cli.main(self._job_args("restore", workspace="ws1", confirm="ws1", environment="2"))
        self.assertEqual(restore.call_args_list[0].args, ("ws1", "ws1", "latest", None))
        self.assertEqual(restore.call_args_list[1].args, ("ws1", "ws1", "20260101T000000Z", None))
        self.assertEqual(restore.call_args_list[2].args, ("ws1", "ws1", "latest", 2))
        with patch.object(cli, "run_once") as run_once:
            cli.main(self._job_args("resync", "Entrio", request=self.REQUEST))
        run_once.assert_called_once_with(["Entrio"], self.REQUEST, full_resync=True)
        with patch.object(cli, "run_intel_enrichment") as enrich:
            cli.main(self._job_args("intel_enrich", providers="sentinel, GTI"))
            cli.main(self._job_args("intel_enrich"))
        self.assertEqual(enrich.call_args_list[0].args, (["Sentinel", "GTI"], None))
        self.assertEqual(enrich.call_args_list[1].args, (None, None))
        with patch.object(cli, "migrate_iriusrisk", return_value=cli.EXIT_OK) as migrate:
            self.assertEqual(cli.main(self._job_args("iriusrisk_migrate")), cli.EXIT_OK)
        migrate.assert_called_once_with()

    def test_ardoq_readiness_routes_with_the_request_id(self):
        with patch.object(cli, "run_ardoq_readiness", return_value=cli.EXIT_OK) as readiness:
            self.assertEqual(
                cli.main(self._job_args("ardoq_readiness", request=self.REQUEST)), cli.EXIT_OK
            )
        readiness.assert_called_once_with(self.REQUEST)

    def test_run_ardoq_readiness_signs_the_result_and_prints_its_counts(self):
        settings = EngineSettings(hmac_salt_key="k" * 40)
        flags = MagicMock()
        multi = MagicMock()
        multi.environments.return_value = []
        store = MagicMock()
        store.write_evidence.return_value = "evidence/ardoq_readiness/1.json"
        out = io.StringIO()
        with (
            patch.object(cli, "_load_config", return_value=settings),
            patch.object(cli, "_build_flags", return_value=flags),
            patch.object(cli, "_new_store", return_value=store),
            patch.object(cli, "ArdoqMultiClient", return_value=multi),
            patch.object(cli, "_publish_read_model") as publish,
            redirect_stdout(out),
        ):
            self.assertEqual(cli.run_ardoq_readiness(self.REQUEST), cli.EXIT_OK)
        category, source, content = store.write_evidence.call_args.args
        self.assertEqual((category, source), ("ardoq_readiness", "Ardoq"))
        self.assertEqual(content["runId"], self.REQUEST)
        publish.assert_called_once_with(store, flags=flags, settings=settings)
        multi.close.assert_called_once_with()
        flags.close.assert_called_once_with()
        printed = json.loads(out.getvalue())
        self.assertEqual(printed["evidence"], "evidence/ardoq_readiness/1.json")
        self.assertEqual(printed["gaps"], 0)

    def test_run_ardoq_readiness_closes_its_clients_when_the_check_fails(self):
        flags = MagicMock()
        multi = MagicMock()
        multi.environments.side_effect = APIError("down")
        with (
            patch.object(cli, "_load_config", return_value=EngineSettings()),
            patch.object(cli, "_build_flags", return_value=flags),
            patch.object(cli, "_new_store"),
            patch.object(cli, "ArdoqMultiClient", return_value=multi),
            self.assertRaises(APIError),
        ):
            cli.run_ardoq_readiness(None)
        multi.close.assert_called_once_with()
        flags.close.assert_called_once_with()

    def test_accept_orphans_routes_with_one_source_and_a_confirmation(self):
        with patch.object(cli, "run_accept_orphans", return_value=cli.EXIT_OK) as accept:
            code = cli.main(
                self._job_args(
                    "accept_orphans", "AWS", workspace="ws1", confirm="ws1", request=self.REQUEST
                )
            )
        self.assertEqual(code, cli.EXIT_OK)
        accept.assert_called_once_with("ws1", "AWS", "ws1")
        for sources, confirm in (("", "ws1"), ("AWS,Azure", "ws1"), ("AWS", "")):
            with (
                self.subTest(sources=sources, confirm=confirm),
                self.assertRaises(SystemExit),
                patch("sys.stderr"),
            ):
                cli.main(
                    self._job_args("accept_orphans", sources, workspace="ws1", confirm=confirm)
                )

    def test_run_accept_orphans_marks_the_withheld_components(self):
        store = MagicMock()
        state = {"aligner_withheld": {"ws1|AWS": {"names": ["A"]}}}
        store.load_state.return_value = state
        with (
            patch.object(cli, "_load_config"),
            patch.object(cli, "_new_store", return_value=store),
            patch.object(cli._audit, "log") as audit,
        ):
            self.assertEqual(cli.run_accept_orphans("ws1", "AWS", "ws1"), cli.EXIT_OK)
        self.assertEqual(
            list(store.save_state.call_args.args[0]["aligner_orphans"]["ws1|AWS"]), ["A"]
        )
        audit.assert_called_once_with(
            "aligner.orphans.accepted",
            workspace_id="ws1",
            source="AWS",
            accepted=1,
            accepted_items=0,
            trigger="operator",
        )

    def test_run_accept_orphans_refuses_a_mismatch_or_nothing_withheld(self):
        store = MagicMock()
        store.load_state.return_value = {}
        with (
            patch.object(cli, "_load_config"),
            patch.object(cli, "_new_store", return_value=store),
            patch.object(cli._audit, "log") as audit,
            self.assertLogs("ardoq_sync.main", "ERROR"),
        ):
            self.assertEqual(cli.run_accept_orphans("ws1", "AWS", "ws2"), cli.EXIT_FAILURE)
            audit.assert_called_once_with(
                "aligner.orphans.acceptance_cancelled", workspace_id="ws1", source="AWS"
            )
            self.assertEqual(cli.run_accept_orphans("ws1", "AWS", "ws1"), cli.EXIT_FAILURE)
        store.save_state.assert_not_called()

    def test_reset_masking_names_routes_with_its_confirmation(self):
        with patch.object(cli, "run_reset_masking_names", return_value=cli.EXIT_OK) as reset:
            self.assertEqual(cli.main(["--reset-masking-names", "anything"]), cli.EXIT_OK)
        reset.assert_called_once_with("anything")
        for more in (["--operation", "sync"], ["--backup"], ["--sources", "AWS"]):
            with (
                self.subTest(more=more),
                self.assertRaises(SystemExit),
                patch("sys.stderr", io.StringIO()),
            ):
                cli.main(["--reset-masking-names", "forget-departed-names", *more])

    def test_an_empty_reset_confirmation_is_refused_and_never_a_sync(self):
        # A job or a shell that passes an empty value still asked for a reset.
        with (
            patch.object(cli, "run_scheduled") as scheduled,
            patch.object(cli, "_load_config") as load,
            patch.object(cli._audit, "log") as audit,
            self.assertLogs("ardoq_sync.main", "ERROR") as logs,
        ):
            self.assertEqual(cli.main(["--reset-masking-names", ""]), cli.EXIT_FAILURE)
        scheduled.assert_not_called()
        load.assert_not_called()
        audit.assert_called_once_with("ardoq.masking.record_reset_cancelled")
        self.assertIn("forget-departed-names", logs.output[0])
        with self.assertRaises(SystemExit), patch("sys.stderr", io.StringIO()):
            cli.main(["--reset-masking-names", "", "--backup"])

    def test_run_reset_masking_names_removes_the_record_and_is_audited(self):
        store = MagicMock()
        store.reset_masking_names.return_value = 7
        with (
            patch.object(cli, "_load_config"),
            patch.object(cli, "_new_store", return_value=store),
            patch.object(cli._audit, "log") as audit,
            self.assertLogs("ardoq_sync.main", "WARNING") as logs,
        ):
            self.assertEqual(cli.run_reset_masking_names("forget-departed-names"), cli.EXIT_OK)
        store.reset_masking_names.assert_called_once_with()
        audit.assert_called_once_with(
            "ardoq.masking.record_reset", generation=7, trigger="operator"
        )
        self.assertIn("was reset", logs.output[0])

    def test_run_reset_masking_names_refuses_another_confirmation(self):
        for confirm in ("", "yes", "forget-departed-names ", "FORGET-DEPARTED-NAMES"):
            with (
                self.subTest(confirm=confirm),
                patch.object(cli, "_load_config") as load,
                patch.object(cli, "_new_store") as store,
                patch.object(cli._audit, "log") as audit,
                self.assertLogs("ardoq_sync.main", "ERROR") as logs,
            ):
                self.assertEqual(cli.run_reset_masking_names(confirm), cli.EXIT_FAILURE)
                audit.assert_called_once_with("ardoq.masking.record_reset_cancelled")
                self.assertIn("forget-departed-names", logs.output[0])
                load.assert_not_called()
                store.assert_not_called()

    def test_run_restore_refuses_a_mismatched_confirmation(self):
        with (
            patch.object(cli, "restore") as restore,
            patch.object(cli._audit, "log") as audit,
            self.assertLogs("ardoq_sync.main", "ERROR"),
        ):
            self.assertEqual(cli.run_restore("ws1", "ws2", "latest"), cli.EXIT_FAILURE)
        restore.assert_not_called()
        audit.assert_called_once_with("restore.cancelled", workspace_id="ws1")
        with patch.object(cli, "restore", return_value=cli.EXIT_OK) as restore:
            self.assertEqual(cli.run_restore("ws1", "ws1", "latest"), cli.EXIT_OK)
        restore.assert_called_once_with("ws1", None, None)

    def _environments(self, *priorities: int) -> List[ArdoqEnvironment]:
        envs: List[ArdoqEnvironment] = []
        for priority in priorities:
            client = MagicMock()
            client.resolve_workspace.side_effect = same_workspace
            client.fetch_workspaces.return_value = [{"_id": "ws1"}]
            envs.append(ArdoqEnvironment(priority, f"P{priority}", f"p{priority}", client))
        return envs

    def test_run_backup_workspace_forces_full_only_when_asked(self):
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_new_store"),
            patch.object(cli, "_build_flags", return_value=MagicMock()),
            patch.object(cli, "_publish_read_model") as publish,
            patch.object(cli, "ArdoqMultiClient") as multi,
            patch.object(cli, "BackupManager") as cls,
        ):
            multi.return_value.environments.return_value = self._environments(4)
            cls.return_value.backup_workspace.return_value = False
            self.assertEqual(cli.run_backup_workspace("ws1", "auto"), cli.EXIT_FAILURE)
            cls.return_value.backup_workspace.return_value = True
            self.assertEqual(cli.run_backup_workspace("ws1", "full"), cli.EXIT_OK)
        self.assertEqual(
            [c.kwargs for c in cls.return_value.backup_workspace.call_args_list],
            [{"force_full": False}, {"force_full": True}],
        )
        self.assertEqual(publish.call_count, 2)

    def test_backups_cover_every_environment_in_its_own_directory(self) -> None:
        envs = self._environments(4, 3, 2)
        as_mock(envs[2].client).fetch_workspaces.return_value = []
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_new_store") as store,
            patch.object(cli, "_build_flags", return_value=MagicMock()),
            patch.object(cli, "_publish_read_model") as publish,
            patch.object(cli, "ArdoqMultiClient") as multi,
            patch.object(cli, "BackupManager") as cls,
        ):
            managers: List[MagicMock] = []

            def build(client: MagicMock, _store: MagicMock, priority: Optional[int]):
                manager = MagicMock(ardoq=client, priority=priority)
                manager.backup_workspace.return_value = True
                managers.append(manager)
                return manager

            cls.side_effect = build
            multi.return_value.environments.return_value = envs
            self.assertEqual(cli.run_backup_workspace("ws1", "auto"), cli.EXIT_OK)
            cli.run_backup()
        self.assertEqual([m.priority for m in managers], [None, 3, 2, None, 3, 2])
        # QA lacks the workspace, so only PROD and UAT back it up.
        self.assertEqual([m.backup_workspace.call_count for m in managers[:3]], [1, 1, 0])
        self.assertEqual([m.backup_all.call_count for m in managers[3:]], [1, 1, 1])
        self.assertIs(publish.call_args.args[0], store.return_value)

    def test_one_environment_failing_its_backup_does_not_stop_the_others(self):
        envs = self._environments(4, 3)
        managers = [MagicMock(priority=None), MagicMock(priority=3)]
        managers[0].backup_all.side_effect = RuntimeError("prod down")
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_new_store"),
            patch.object(cli, "_build_flags", return_value=MagicMock()),
            patch.object(cli, "_publish_read_model"),
            patch.object(cli, "ArdoqMultiClient") as multi,
            patch.object(cli, "BackupManager", side_effect=managers),
            self.assertLogs("ardoq_sync.main", "ERROR"),
        ):
            multi.return_value.environments.return_value = envs
            self.assertEqual(cli.run_backup(), cli.EXIT_FAILURE)
        managers[1].backup_all.assert_called_once()

    def test_a_backup_fails_when_any_workspace_was_not_backed_up(self):
        envs = self._environments(4, 3)
        for outcomes, expected in (((True, True), cli.EXIT_OK), ((True, False), cli.EXIT_FAILURE)):
            managers = [MagicMock(priority=None), MagicMock(priority=3)]
            for manager, outcome in zip(managers, outcomes, strict=True):
                manager.backup_all.return_value = outcome
            with (
                self.subTest(outcomes=outcomes),
                patch.object(Config, "load", side_effect=Config.current),
                patch.object(cli, "_new_store"),
                patch.object(cli, "_build_flags", return_value=MagicMock()),
                patch.object(cli, "_publish_read_model"),
                patch.object(cli, "ArdoqMultiClient") as multi,
                patch.object(cli, "BackupManager", side_effect=managers),
            ):
                multi.return_value.environments.return_value = envs
                if expected == cli.EXIT_OK:
                    self.assertEqual(cli.run_backup(), expected)
                else:
                    with self.assertLogs("ardoq_sync.main", "ERROR"):
                        self.assertEqual(cli.run_backup(), expected)

    def test_restore_uses_the_named_environment_and_fails_for_an_unknown_one(self):
        envs = self._environments(4, 3)
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_new_store") as new_store,
            patch.object(cli, "_build_flags", return_value=MagicMock()),
            patch.object(cli, "ArdoqMultiClient") as multi,
            patch.object(cli, "BackupManager") as cls,
        ):
            multi.return_value.environments.return_value = envs
            cls.return_value.restore_workspace.return_value = True
            self.assertEqual(cli.restore("ws1", None), cli.EXIT_OK)
            # The catalogs still held what was pushed after the
            # backup, so incremental runs left the restored components as they were.
            new_store.return_value.reset_state.assert_called_once_with()
            self.assertEqual(cli.restore("ws1", None, 3), cli.EXIT_OK)
            with self.assertLogs("ardoq_sync.main", "ERROR"):
                self.assertEqual(cli.restore("ws1", None, 1), cli.EXIT_FAILURE)
        self.assertEqual(
            [(c.args[0], c.args[2]) for c in cls.call_args_list],
            [(envs[0].client, None), (envs[1].client, 3)],
        )

    def test_a_restore_resets_only_the_sources_of_the_restored_workspace(self):
        with (
            setting("AWS_ARDOQ_WORKSPACE_ID", "ws-aws"),
            setting("ARDOQ_WORKSPACE_ID", "ws-default"),
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_new_store") as new_store,
            patch.object(cli, "_build_flags", return_value=MagicMock()),
            patch.object(cli, "ArdoqMultiClient") as multi,
            patch.object(cli, "BackupManager") as cls,
        ):
            multi.return_value.environments.return_value = self._environments(4)
            cls.return_value.restore_workspace.return_value = True
            self.assertEqual(cli.restore("ws-aws", None), cli.EXIT_OK)
            store = new_store.return_value
            # With the workspace: what the sources were named in another is kept.
            store.reset_sources.assert_called_once_with(
                {"AWS"}, forget_alert_window=False, workspace_ids={"ws-aws"}
            )
            store.reset_state.assert_not_called()
            # The default workspace is Entrio's, whose alert window is forgotten too.
            store.reset_sources.reset_mock()
            self.assertEqual(cli.restore("ws-default", None), cli.EXIT_OK)
            sources = store.reset_sources.call_args.args[0]
            self.assertIn("Entrio", sources)
            self.assertNotIn("AWS", sources)
            self.assertTrue(store.reset_sources.call_args.kwargs["forget_alert_window"])
            self.assertEqual(store.reset_sources.call_args.kwargs["workspace_ids"], {"ws-default"})

    def test_a_restore_by_the_id_the_environment_knows_resets_the_configured_one(self):
        """The record of what a push named is kept by the configured ID. A
        workspace restored by the ID its environment knows it by is the same
        workspace, and both IDs are handed on."""
        # A second route, of a workspace that is not the one restored.
        routes = {4: {"ws-aws": "live-aws", "ws-default": "live-default"}}
        with (
            setting("AWS_ARDOQ_WORKSPACE_ID", "ws-aws"),
            setting("ARDOQ_WORKSPACE_ID", "ws-default"),
            setting("ARDOQ_WORKSPACE_ROUTES", routes),
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_new_store") as new_store,
            patch.object(cli, "_build_flags", return_value=MagicMock()),
            patch.object(cli, "ArdoqMultiClient") as multi,
            patch.object(cli, "BackupManager") as cls,
        ):
            multi.return_value.environments.return_value = self._environments(4)
            cls.return_value.restore_workspace.return_value = True
            store = new_store.return_value
            for restored in ("live-aws", "ws-aws"):
                with self.subTest(restored=restored):
                    store.reset_sources.reset_mock()
                    self.assertEqual(cli.restore(restored, None), cli.EXIT_OK)
                    store.reset_sources.assert_called_once_with(
                        {"AWS"},
                        forget_alert_window=False,
                        workspace_ids={restored, "ws-aws"},
                    )

    def test_a_failed_restore_keeps_the_sync_state(self):
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_new_store") as new_store,
            patch.object(cli, "_build_flags", return_value=MagicMock()),
            patch.object(cli, "ArdoqMultiClient") as multi,
            patch.object(cli, "BackupManager") as cls,
        ):
            multi.return_value.environments.return_value = self._environments(4)
            cls.return_value.restore_workspace.return_value = False
            self.assertEqual(cli.restore("ws1", None), cli.EXIT_FAILURE)
        new_store.return_value.reset_state.assert_not_called()

    def test_publish_read_model_needs_the_publisher_and_closes_flags(self):
        flags = MagicMock()
        store, manager = MagicMock(), MagicMock()
        with (
            patch.object(cli, "_build_flags", return_value=flags),
            patch.object(cli, "build_read_model_publisher", return_value=None),
        ):
            cli._publish_read_model(store, manager)
        with (
            patch.object(cli, "_build_flags", return_value=flags),
            patch.object(cli, "build_read_model_publisher") as build,
        ):
            cli._publish_read_model(store, manager)
            cli._publish_read_model(store)
        publisher = build.return_value
        publisher.publish_backups.assert_called_once_with(manager.describe_backups)
        self.assertEqual(publisher.publish_evidence.call_count, 2)
        self.assertEqual(flags.close.call_count, 3)

    def test_invalid_combinations_are_refused(self):
        cases = [
            self._job_args("purge", workspace="ws1"),
            self._job_args("purge", confirm="ws1"),
            self._job_args("sync", workspace="ws1", confirm="ws1"),
            self._job_args("purge", "Azure", "ws1", "ws1"),
            self._job_args("scheduled", "Azure"),
            self._job_args("sync", request="job_123"),
            self._job_args("scheduled", request=self.REQUEST),
            ["--backup", "--sources", "Azure"],
            ["--sources", "Azure;rm"],
            ["--sources", ",".join(f"S{i}" for i in range(21))],
            ["--operation", "delete"],
            self._job_args("delete", workspace="ws1"),
            self._job_args("archive", workspace="ws1", confirm="ws1"),
            self._job_args("backup"),
            self._job_args("backup", workspace="ws1", kind="weekly"),
            self._job_args("sync", kind="full"),
            self._job_args("restore", workspace="ws1", confirm="ws1", target="yesterday"),
            self._job_args("purge", workspace="ws1", confirm="ws1", target="latest"),
            self._job_args("resync"),
            self._job_args("intel_enrich", providers="shodan"),
            self._job_args("sync", providers="gti"),
            self._job_args("archive", workspace="ws 1"),
        ]
        for argv in cases:
            with (
                self.subTest(argv=argv),
                redirect_stdout(io.StringIO()),
                patch("sys.stderr", io.StringIO()),
                self.assertRaises(SystemExit),
            ):
                cli.main(argv)

    def test_run_workspace_migration_uses_the_migration_manager_and_closes_flags(self):
        flags = MagicMock()
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_build_flags", return_value=flags),
            patch.object(cli, "_new_store"),
            patch.object(cli, "ArdoqMultiClient") as multi,
            patch("ardoq_sync.migration.MigrationManager") as manager_cls,
        ):
            manager = manager_cls.return_value
            manager.purge_workspace.return_value = True
            manager.delete_workspace.return_value = False
            manager.archive_workspace.return_value = True
            self.assertEqual(cli.run_workspace_migration("purge", "ws1", "ws1", None), cli.EXIT_OK)
            self.assertEqual(
                cli.run_workspace_migration("delete", "ws1", "ws1", None), cli.EXIT_FAILURE
            )
            self.assertEqual(cli.run_workspace_migration("archive", "ws1", "", None), cli.EXIT_OK)
        manager.purge_workspace.assert_called_once_with("ws1", "ws1")
        manager.delete_workspace.assert_called_once_with("ws1", "ws1")
        manager.archive_workspace.assert_called_once_with("ws1")
        self.assertIs(manager_cls.call_args.args[0], multi.return_value)
        self.assertEqual(flags.close.call_count, 3)

    def test_run_once_forwards_the_filter_and_request(self):
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_build_flags", return_value=MagicMock()) as build,
            patch.object(cli, "SyncManager") as manager_cls,
        ):
            cli.run_once(["Azure"], self.REQUEST)
        # The run's settings are handed to the manager, not read from a global.
        manager_cls.assert_called_once_with(build.return_value, ["Azure"], Config.current())
        manager_cls.return_value.run.assert_called_once_with(self.REQUEST, full_resync=False)

    def test_run_intel_enrichment_closes_flags(self):
        flags = MagicMock()
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_build_flags", return_value=flags),
            patch.object(cli, "SyncManager") as manager_cls,
        ):
            cli.run_intel_enrichment(["GTI"], self.REQUEST)
        manager_cls.return_value.enrich_model_trees.assert_called_once_with(["GTI"], self.REQUEST)
        flags.close.assert_called_once()


class TestSecretVerification(unittest.TestCase):
    def test_configuration_failure_exits_nonzero(self):
        with patch.object(Config, "load", side_effect=RuntimeError("no apim")):
            self.assertEqual(cli.verify_secrets(), cli.EXIT_FAILURE)

    def test_secret_values_are_never_printed(self):
        secret = "super-secret-token-value"  # noqa: S105 - dummy value
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(
                EngineSettings,
                "describe_provider",
                return_value={
                    "provider": "SecretsManager",
                    "apim_service": "svc",
                    "resource_group": "rg",
                },
            ),
            setting("ENTRIO_API_KEY", secret),
            setting("ARDOQ_API_TOKEN", ""),
            setting("ENTRIO_BASE_URL", ""),
            setting("ARDOQ_BASE_URL", ""),
            patch("builtins.print") as printer,
        ):
            self.assertEqual(cli.verify_secrets(), cli.EXIT_OK)
        printed = "\n".join(str(c.args[0]) for c in printer.call_args_list if c.args)
        self.assertNotIn(secret, printed)
        self.assertIn("***", printed)

    def test_provider_details_are_reported(self):
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(
                EngineSettings,
                "describe_provider",
                return_value={
                    "provider": "SecretsManager",
                    "apim_service": "apim-prod",
                    "resource_group": "rg-prod",
                },
            ),
            patch("builtins.print") as printer,
        ):
            cli.verify_secrets()
        printed = "\n".join(str(c.args[0]) for c in printer.call_args_list if c.args)
        self.assertIn("apim-prod", printed)

    def _printed(self, **changes: Any) -> str:
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(
                EngineSettings,
                "describe_provider",
                return_value={
                    "provider": "SecretsManager",
                    "apim_service": "s",
                    "resource_group": "r",
                },
            ),
            patch("builtins.print") as printer,
        ):
            with Config.use(replace(Config.current(), **changes)):
                self.assertEqual(cli.verify_secrets(), cli.EXIT_OK)
        return "\n".join(str(c.args[0]) for c in printer.call_args_list if c.args)

    def test_each_numbered_ardoq_environment_is_reported_under_its_own_names(self):
        printed = self._printed(
            ardoq_base_url="",
            ardoq_api_token="",
            ardoq_environments={
                4: {"url": "https://prod.example.com", "token": "token-four", "org_label": None},
                1: {"url": "https://dev.example.com", "token": "token-one", "org_label": None},
            },
        )
        for name in (
            "ARDOQ_API_TOKEN_1",
            "ARDOQ_BASE_URL_1",
            "ARDOQ_API_TOKEN_4",
            "ARDOQ_BASE_URL_4",
        ):
            self.assertIn(f"[OK] {name}", printed)
        self.assertLess(printed.index("ARDOQ_BASE_URL_1"), printed.index("ARDOQ_BASE_URL_4"))
        self.assertNotIn("[FAIL] ARDOQ", printed)
        self.assertNotIn("token-four", printed)

    def test_the_unnumbered_environment_keeps_its_unnumbered_names(self):
        printed = self._printed(
            ardoq_base_url="https://prod.example.com/",
            ardoq_api_token="token-four",
            ardoq_environments={
                4: {"url": "https://prod.example.com", "token": "token-four", "org_label": None}
            },
        )
        self.assertIn("[OK] ARDOQ_API_TOKEN ", printed)
        self.assertIn("[OK] ARDOQ_BASE_URL ", printed)
        self.assertNotIn("ARDOQ_BASE_URL_4", printed)

    def test_no_environment_at_all_reports_the_unnumbered_pair_as_missing(self):
        printed = self._printed(ardoq_base_url="", ardoq_api_token="", ardoq_environments={})
        self.assertIn("[FAIL] ARDOQ_API_TOKEN", printed)
        self.assertIn("[FAIL] ARDOQ_BASE_URL", printed)


class TestSecretVerificationAudit(unittest.TestCase):
    def test_success_and_failure_are_audited_without_secret_values(self):
        with (
            patch.object(Config, "load", side_effect=RuntimeError("no apim")),
            patch("builtins.print"),
            self.assertLogs("ardoq_sync.audit", "INFO") as logs,
        ):
            cli.verify_secrets()
        events = [r.getMessage() for r in logs.records]
        self.assertIn("secrets.verify.start", events[0])
        self.assertIn("secrets.verify.failure", events[1])


class TestLogForwardingStartup(unittest.TestCase):
    def test_cribl_forwarding_starts_after_configuration_loads(self):
        with (
            patch.object(Config, "load", side_effect=Config.current) as load,
            setting("CRIBL_INGEST_URL", "https://cribl.example.com"),
            setting("CRIBL_AUTH_TOKEN", "tok"),
            patch.object(cli, "attach_cribl_handler") as attach,
        ):
            cli._load_config()
        load.assert_called_once_with()
        attach.assert_called_once_with("https://cribl.example.com", "tok", Config.CRIBL_LOG_LEVEL)


LIBRARY = [
    ResourceNode(
        id="t", name="Injection", depth=0, source="IriusRiskLibrary", resource_type="Threat"
    )
]


class TestIriusRiskModes(unittest.TestCase):
    def test_missing_connector_exits_nonzero(self):
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_build_flags", return_value=MagicMock()),
            patch("ardoq_sync.connectors.iriusrisk.IriusRiskConnector.create", return_value=None),
        ):
            self.assertEqual(cli.migrate_iriusrisk(), cli.EXIT_FAILURE)

    def test_empty_library_is_not_an_error(self):
        connector = MagicMock()
        connector.fetch_threat_libraries.return_value = []
        connector.parse_libraries.return_value = []
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_build_flags", return_value=MagicMock()),
            patch(
                "ardoq_sync.connectors.iriusrisk.IriusRiskConnector.create", return_value=connector
            ),
            patch.object(cli, "ArdoqMultiClient") as multi,
        ):
            self.assertEqual(cli.migrate_iriusrisk(), cli.EXIT_OK)
        multi.return_value.push_model_tree.assert_not_called()

    def test_parsed_nodes_are_pushed_to_the_connector_workspace(self):
        connector = MagicMock()
        connector.parse_libraries.return_value = LIBRARY
        connector.get_ardoq_workspace_id.return_value = "ws-irius"
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_build_flags", return_value=MagicMock()),
            patch.object(cli, "_new_store") as store,
            patch.object(cli, "build_canonical_publisher", return_value=None),
            patch(
                "ardoq_sync.connectors.iriusrisk.IriusRiskConnector.create", return_value=connector
            ),
            patch.object(cli, "ArdoqMultiClient") as multi,
        ):
            self.assertEqual(cli.migrate_iriusrisk(), cli.EXIT_OK)
        self.assertEqual(multi.return_value.push_model_tree.call_args.args[1], "ws-irius")
        # Bronze holds the library's tree beside the sync's trees.
        store.return_value.write_source_raw.assert_called_once_with(
            "IriusRiskLibrary_tree", LIBRARY
        )
        connector.close.assert_called_once_with()

    def migrate(self, multi: Any, store: MagicMock) -> None:
        connector = MagicMock()
        # Copies: the aligner may name a node of its tree otherwise.
        connector.parse_libraries.return_value = [replace(node) for node in LIBRARY]
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_build_flags", return_value=MagicMock()),
            patch.object(cli, "_new_store", return_value=store),
            patch.object(cli, "build_canonical_publisher", return_value=None),
            patch(
                "ardoq_sync.connectors.iriusrisk.IriusRiskConnector.create", return_value=connector
            ),
            patch.object(cli, "ArdoqMultiClient", return_value=multi),
        ):
            self.assertEqual(cli.migrate_iriusrisk(), cli.EXIT_OK)

    def test_a_component_of_another_owner_is_not_taken_over(self):
        for description, name in (
            ("Drawn by an architect", "Injection (IriusRiskLibrary)"),
            # The library's own, of an earlier migration, is written again.
            ("Source: IriusRiskLibrary | Type: Threat", "Injection"),
        ):
            with self.subTest(description):
                calls = MagicMock(may_mask=False)
                own = "Source: IriusRiskLibrary | Type: Threat"
                calls.fetch_components.return_value = [
                    {"_id": "c-1", "name": "Injection", "description": description},
                    {"_id": "c-2", "name": "Left the library", "description": own},
                ]
                with self.assertLogs("ardoq_sync.sync.aligner", "WARNING") as logged:
                    self.migrate(one_environment(calls), MagicMock())
                # Said and not deleted: a migration keeps no marks.
                self.assertIn("Orphans: ['Left the library']", "\n".join(logged.output))
                calls.delete_owned_components.assert_not_called()
                pushed = calls.push_model_tree.call_args.args[0]
                self.assertEqual([node.name for node in pushed], [name])

    def test_the_client_is_handed_the_masking_record_before_it_pushes(self):
        multi, store = MagicMock(may_mask=True), MagicMock()
        state: Dict[str, Any] = {"environment_masking": {"states": {"1": "masked"}}, "other": 1}
        store.load_state.return_value = state
        self.migrate(multi, store)
        order = ["masking_states", "open_departed_names", "push_model_tree"]
        self.assertEqual(
            [name for name, _, _ in multi.mock_calls if name in order],
            order,
        )
        multi.masking_states.assert_called_once_with(state["environment_masking"])
        multi.open_departed_names.assert_called_once_with(store, state)
        # Nothing of the state changed, so it is not written.
        store.save_state.assert_not_called()

    def test_a_record_the_state_held_is_moved_and_the_state_saved_without_it(self):
        multi, store = MagicMock(may_mask=True), MagicMock()
        state: Dict[str, Any] = {"masking_departed_names": {"ws": {}}, "other": 1}
        store.load_state.return_value = state

        def moved(_: object, held: Dict[str, Any]) -> None:
            del held["masking_departed_names"]

        multi.open_departed_names.side_effect = moved
        self.migrate(multi, store)
        store.save_state.assert_called_once_with({"other": 1})
        # One that could not be moved stays in the state as it is.
        store.reset_mock()
        store.load_state.return_value = {"masking_departed_names": {"ws": {}}}
        multi.open_departed_names.side_effect = None
        self.migrate(multi, store)
        store.save_state.assert_not_called()

    def test_a_deployment_without_a_masking_key_reads_no_state_for_it(self):
        multi, store = MagicMock(may_mask=False), MagicMock()
        self.migrate(multi, store)
        store.load_state.assert_not_called()
        multi.masking_states.assert_not_called()
        multi.open_departed_names.assert_not_called()
        multi.push_model_tree.assert_called_once()

    def test_the_library_is_staged_for_the_canonical_model_when_it_is_on(self):
        connector = MagicMock()
        connector.parse_libraries.return_value = LIBRARY
        publisher = MagicMock()
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_build_flags", return_value=MagicMock()),
            patch.object(cli, "_new_store"),
            patch.object(cli, "build_canonical_publisher", return_value=publisher),
            patch(
                "ardoq_sync.connectors.iriusrisk.IriusRiskConnector.create", return_value=connector
            ),
            patch.object(cli, "ArdoqMultiClient"),
        ):
            self.assertEqual(cli.migrate_iriusrisk(), cli.EXIT_OK)
        run_id, batches = publisher.publish.call_args.args
        self.assertRegex(run_id, r"^\d{8}T\d{6}Z-[0-9a-f]{8}$")
        self.assertEqual(batches, {"IriusRiskLibrary": LIBRARY})

    def test_a_canonical_failure_does_not_fail_the_migration(self):
        connector = MagicMock()
        connector.parse_libraries.return_value = LIBRARY
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_build_flags", return_value=MagicMock()),
            patch.object(cli, "_new_store"),
            patch.object(
                cli, "build_canonical_publisher", side_effect=RuntimeError("warehouse down")
            ),
            patch(
                "ardoq_sync.connectors.iriusrisk.IriusRiskConnector.create", return_value=connector
            ),
            patch.object(cli, "ArdoqMultiClient"),
            self.assertLogs("ardoq_sync.main", "ERROR"),
        ):
            self.assertEqual(cli.migrate_iriusrisk(), cli.EXIT_OK)

    def test_no_component_of_another_owner_is_taken_over(self):
        multi, store = MagicMock(may_mask=False), MagicMock()
        multi.held_as_modelled.return_value = [
            {"_id": "c1", "name": "Injection", "description": "Drawn by an architect"}
        ]
        nodes = [replace(LIBRARY[0])]
        with patch(f"{__name__}.LIBRARY", nodes):
            self.migrate(multi, store)
        pushed = multi.push_model_tree.call_args.args[0]
        self.assertEqual([node.name for node in pushed], ["Injection (IriusRiskLibrary)"])
        multi.delete_components.assert_not_called()

    def test_a_library_that_was_not_pushed_fails_and_is_not_staged(self):
        connector, multi, publisher = MagicMock(), MagicMock(may_mask=False), MagicMock()
        connector.parse_libraries.return_value = LIBRARY
        multi.push_model_tree.side_effect = APIError("refused")
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_build_flags", return_value=MagicMock()),
            patch.object(cli, "_new_store"),
            patch.object(cli, "build_canonical_publisher", return_value=publisher),
            patch(
                "ardoq_sync.connectors.iriusrisk.IriusRiskConnector.create", return_value=connector
            ),
            patch.object(cli, "ArdoqMultiClient", return_value=multi),
            self.assertLogs("ardoq_sync.main", "ERROR"),
        ):
            self.assertEqual(cli.migrate_iriusrisk(), cli.EXIT_FAILURE)
        publisher.publish.assert_not_called()
        multi.close.assert_called_once_with()

    def test_the_connector_is_closed_when_the_migration_fails(self):
        connector = MagicMock()
        connector.fetch_threat_libraries.side_effect = APIError("IriusRisk down")
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_build_flags", return_value=MagicMock()),
            patch(
                "ardoq_sync.connectors.iriusrisk.IriusRiskConnector.create", return_value=connector
            ),
            self.assertRaises(APIError),
        ):
            cli.migrate_iriusrisk()
        connector.close.assert_called_once_with()

    def test_failed_archive_exits_nonzero(self):
        with (
            patch.object(Config, "load", side_effect=Config.current),
            patch.object(cli, "_build_flags", return_value=MagicMock()),
            patch.object(cli, "_new_store"),
            patch.object(cli, "ArdoqMultiClient"),
            patch("ardoq_sync.migration.MigrationManager") as mgr,
        ):
            mgr.return_value.archive_iriusrisk.return_value = None
            self.assertEqual(cli.archive_iriusrisk(), cli.EXIT_FAILURE)


class TestDriftMode(unittest.TestCase):
    """--drift compares the configured architecture with the Bronze inventory."""

    EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
    EXAMPLE = str(EXAMPLES / "architecture-repository")

    def setUp(self):
        for target in ("setup_root_logger", "_publish_read_model"):
            patcher = patch.object(cli, target)
            patcher.start()
            self.addCleanup(patcher.stop)
        loading = patch.object(cli, "_load_config", side_effect=Config.current)
        loading.start()
        self.addCleanup(loading.stop)
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        with open(f"{self.base}/azure_tree_raw.json", "w", encoding="utf-8") as handle:
            json.dump(
                [
                    {
                        "name": "legacy",
                        "resource_type": "microsoft.web/sites",
                        "extra_fields": {"azure_id": "/subscriptions/0/sites/legacy"},
                    }
                ],
                handle,
            )
        self.config = ConfigValues(
            ARCHITECTURE_AS_CODE_MANIFEST_PATH=self.EXAMPLE,
            REFERENCE_PATTERNS_PATH=str(self.EXAMPLES / "reference-architectures"),
            DBFS_BASE_PATH=self.base,
            STATE_FILE=f"{self.base}/sync_state.json",
            HMAC_SALT_KEY="salt",
        )
        self.config.start()
        self.addCleanup(self.config.stop)

    def run_cli(self, *args: Any):
        out = io.StringIO()
        with redirect_stdout(out), self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            code = cli.main(["--drift", *args])
        return code, out.getvalue(), audit

    def test_reports_drift_writes_signed_evidence_and_audits_metrics(self):
        code, out, audit = self.run_cli()
        self.assertEqual(code, cli.EXIT_OK)
        summary = json.loads(out)
        self.assertEqual(
            summary["summary"],
            {
                "phantom": 2,
                "shadow": 1,
                "configuration": 0,
                "resiliency": 0,
                "resiliencyHigh": 0,
            },
        )
        with open(summary["evidence"], encoding="utf-8") as handle:
            content = verify_envelope(json.load(handle), signing_key="salt")
        self.assertEqual(content["summary"]["shadow"], 1)
        self.assertEqual(content["riskPolicyViolations"], [])
        self.assertIn("drift.report", "".join(r.getMessage() for r in audit.records))

    def test_fail_on_drift_uses_its_own_exit_code(self):
        code, _, _ = self.run_cli("--fail-on-drift")
        self.assertEqual(code, cli_arguments.EXIT_DRIFT)

    def test_fail_on_drift_needs_drift_mode(self):
        with self.assertRaises(SystemExit):
            cli.main(["--fail-on-drift"])

    def test_an_unconfigured_manifest_path_fails(self):
        with (
            setting("ARCHITECTURE_AS_CODE_MANIFEST_PATH", None),
            self.assertLogs("ardoq_sync.main", "ERROR"),
        ):
            self.assertEqual(cli.main(["--drift"]), cli.EXIT_FAILURE)


class TestEntryPoint(unittest.TestCase):
    """A Databricks wheel task ignores what its entry point returns."""

    def test_a_failed_run_leaves_through_its_exit_status(self):
        for code in (cli.EXIT_FAILURE, cli_arguments.EXIT_DRIFT):
            with self.subTest(code), patch.object(cli, "main", return_value=code):
                with self.assertRaises(SystemExit) as raised:
                    cli.cli()
                self.assertEqual(raised.exception.code, code)

    def test_a_run_that_passed_returns(self):
        with patch.object(cli, "main", return_value=cli.EXIT_OK):
            cli.cli()

    def test_the_command_and_the_job_tasks_use_that_entry_point(self):
        root = Path(__file__).resolve().parent.parent
        project = (root / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('ardoq-sync = "ardoq_sync.main:cli"', project)
        terraform = (root / "infra" / "terraform" / "databricks.tf").read_text(encoding="utf-8")
        self.assertEqual(terraform.count('entry_point  = "ardoq-sync"'), 2)


if __name__ == "__main__":
    unittest.main()
