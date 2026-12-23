"""A run that loses its Ardoq push, or every source, or a source it was asked for,
fails after saving what it did; a drifted secondary environment stays drifted until a
full run reaches it again."""

import os
import signal
from datetime import datetime, timedelta
from typing import Any, Dict
from unittest.mock import MagicMock, patch

from _catalog_doubles import scripted
from _testsupport import ConfigSandbox, FakeFlags, as_mock
from test_manager import FailingFetch, StubConnector, TreeStub, bare_manager

from ardoq_sync.config import Config
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.sync.run_records import run_problem
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.timeutils import utc_now


def node(name: str = "App") -> ResourceNode:
    return ResourceNode(id=name, name=name, depth=0, source="AWS")


class RunProblemTest(ConfigSandbox):
    def test_a_lost_push_always_fails_the_run(self) -> None:
        self.assertIn("AWS", run_problem(["AWS", "GCP"], [], ["AWS"], False) or "")

    def test_every_source_failing_fails_the_run(self) -> None:
        self.assertEqual(run_problem(["AWS"], ["AWS"], [], False), "Every source failed.")

    def test_a_requested_source_failing_fails_the_run(self) -> None:
        self.assertIn("GCP", run_problem(["AWS", "GCP"], ["GCP"], [], True) or "")

    def test_a_scheduled_run_that_loses_one_source_finishes(self) -> None:
        self.assertIsNone(run_problem(["AWS", "GCP"], ["GCP"], [], False))
        self.assertIsNone(run_problem([], [], [], False))


class FailedPushTest(ConfigSandbox):
    def test_a_tree_ardoq_refused_fails_the_run_after_saving_state(self) -> None:
        # The aligner catches the PROD failure and reports the tree as not pushed.
        mgr = bare_manager([TreeStub([node()], name="AWS"), StubConnector(name="Entrio")])
        as_mock(mgr.state.ardoq.push_model_tree).side_effect = APIError("PROD 503")
        with self.assertLogs("ardoq_sync.sync.aligner.ModelAligner", "ERROR"):
            with self.assertRaisesRegex(APIError, "Not pushed to Ardoq: AWS"):
                mgr.run()
        as_mock(mgr.state.store.save_state).assert_called_once()
        events = [c.args[0] for c in as_mock(mgr.state.audit.log).call_args_list]
        self.assertIn("run.failure", events)
        self.assertNotIn("run.complete", events)

    def test_a_failed_flat_push_keeps_its_buffer_and_the_push_time(self) -> None:
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-1"
        mgr = bare_manager([StubConnector(name="Entrio"), StubConnector(name="Other")])
        scripted(mgr.state.lifecycle).diff = ([{"name": "u"}], [], {})
        as_mock(mgr.state.ardoq.push_batch).side_effect = APIError("PROD 503")
        earlier = (utc_now() - timedelta(hours=1)).isoformat()
        as_mock(mgr.state.store.load_state).return_value = {"last_ardoq_push_timestamp": earlier}
        with self.assertLogs("test.SyncManager", "ERROR"), self.assertRaises(APIError):
            mgr.run()
        state: Dict[str, Any] = as_mock(mgr.state.store.save_state).call_args.args[0]
        self.assertEqual(state["last_ardoq_push_timestamp"], earlier)
        self.assertEqual(state["pending_buffers"]["Entrio"], [{"name": "u"}])

    def test_a_targeted_run_whose_source_failed_fails(self) -> None:
        mgr = bare_manager([FailingFetch(name="AWS"), StubConnector(name="GCP")])
        mgr._source_filter = {"AWS", "GCP"}
        with self.assertLogs("test.SyncManager", "ERROR"):
            with self.assertRaisesRegex(APIError, "Requested source"):
                mgr.run()

    def test_a_scheduled_run_that_loses_one_source_still_finishes(self) -> None:
        mgr = bare_manager([FailingFetch(name="AWS"), StubConnector(name="GCP")])
        with self.assertLogs("test.SyncManager", "ERROR"):
            mgr.run()
        events = {c.args[0]: c.kwargs for c in as_mock(mgr.state.audit.log).call_args_list}
        self.assertEqual(events["run.complete"]["failed_sources"], "AWS")


class FailedEnrichmentTest(ConfigSandbox):
    def test_an_enrichment_whose_tree_ardoq_refused_fails(self) -> None:
        mgr = bare_manager([TreeStub([node()], name="AWS")])
        mgr.state.intel_enricher = MagicMock()
        mgr.state.intel_enricher.enrich.return_value = MagicMock(
            objects={}, errors=[], exposures=[]
        )
        as_mock(mgr.state.ardoq.push_model_tree).side_effect = APIError("PROD 503")
        with self.assertLogs("ardoq_sync.sync.aligner.ModelAligner", "ERROR"):
            with self.assertRaisesRegex(APIError, "Not pushed to Ardoq: AWS"):
                mgr.enrich_model_trees()
        events = [c.args[0] for c in as_mock(mgr.state.audit.log).call_args_list]
        self.assertIn("intel_enrichment.failure", events)


class CarriedDriftTest(ConfigSandbox):
    def multi(self) -> ArdoqMultiClient:
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": "https://prod.ardoq.test", "token": "t", "org_label": None},
            3: {"url": "https://uat.ardoq.test", "token": "t", "org_label": None},
        }
        return ArdoqMultiClient(FakeFlags(), session=MagicMock())

    def test_a_drifted_environment_stays_drifted_until_a_full_run_reaches_it(self) -> None:
        multi = self.multi()
        multi.carry_drift([3])
        statuses = {s.env_id: s.drift_status for s in multi.environment_statuses()}
        self.assertEqual(statuses[3], "drifted")
        self.assertEqual(multi.drifted_environments(full_run=False), [3])
        # A partial run that reached it does not clear it; a full one does.
        multi._record_push(3, succeeded=True)
        self.assertEqual(multi.drifted_environments(full_run=False), [3])
        self.assertEqual(multi.drifted_environments(full_run=True), [])

    def test_a_secondary_that_fails_again_stays_drifted(self) -> None:
        multi = self.multi()
        multi._record_push(3, succeeded=False)
        self.assertEqual(multi.drifted_environments(full_run=True), [3])

    def test_the_run_carries_drift_through_the_state(self) -> None:
        mgr = bare_manager([StubConnector(name="GCP")])
        as_mock(mgr.state.store.load_state).return_value = {"drifted_environments": [3, "bad"]}
        as_mock(mgr.state.ardoq.drifted_environments).return_value = [3]
        mgr.run()
        as_mock(mgr.state.ardoq.carry_drift).assert_called_once_with([3])
        as_mock(mgr.state.ardoq.drifted_environments).assert_called_once_with(full_run=True)
        state = as_mock(mgr.state.store.save_state).call_args.args[0]
        self.assertEqual(state["drifted_environments"], [3])


class MidnightRolloverTest(ConfigSandbox):
    """The dedup cache was cleared at midnight while the alert
    window still began yesterday, so yesterday's alerts were all read again."""

    def recorded(self, cleared_on: str, last_run: str, now: str) -> Any:
        mgr = bare_manager([StubConnector(name="Entrio")])
        as_mock(mgr.state.store.load_state).return_value = {
            "processed_alert_ids": ["a1"],
            "last_processed_date": cleared_on,
            "last_run_timestamp": last_run,
        }
        with (
            patch("ardoq_sync.sync.manager.utc_now", return_value=datetime.fromisoformat(now)),
            patch.object(mgr.flat, "alert_window", return_value={}) as window,
        ):
            mgr._run()
        return window.call_args.args[1:3]

    def test_the_cache_is_kept_while_the_window_reaches_into_yesterday(self) -> None:
        recorded = self.recorded(
            "2026-11-21", "2026-11-21T23:59:00+00:00", "2026-11-22T00:05:00+00:00"
        )
        self.assertEqual(recorded, ("2026-11-21", {"a1"}))

    def test_the_cache_is_cleared_once_the_window_starts_today(self) -> None:
        recorded = self.recorded(
            "2026-11-21", "2026-11-22T00:05:00+00:00", "2026-11-22T00:10:00+00:00"
        )
        self.assertEqual(recorded, ("2026-11-22", set()))


class TerminatedRunTest(ConfigSandbox):
    def test_an_interrupted_run_is_audited_as_failed(self) -> None:
        # Only an Exception was audited; a terminated run was not.
        mgr = bare_manager([StubConnector(name="GCP")])
        with patch.object(mgr, "_run", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                mgr.run()
        events = {c.args[0]: c.kwargs for c in as_mock(mgr.state.audit.log).call_args_list}
        self.assertEqual(events["run.failure"]["error"], "KeyboardInterrupt")

    def test_sigterm_unwinds_the_command_as_an_interrupt(self) -> None:
        from ardoq_sync import main as cli

        def terminated(*_: Any) -> None:
            os.kill(os.getpid(), signal.SIGTERM)

        before = signal.getsignal(signal.SIGTERM)
        with patch.object(cli, "run_once", side_effect=terminated):
            with self.assertLogs("ardoq_sync.main", "INFO") as logs:
                self.assertEqual(cli.main([]), cli.EXIT_FAILURE)
        self.assertIn("Interrupted", "\n".join(logs.output))
        self.assertIs(signal.getsignal(signal.SIGTERM), before)


class FailedFullResyncTest(ConfigSandbox):
    def window_ids(self, fails: bool) -> Any:
        source = FailingFetch(name="Entrio") if fails else StubConnector(name="Entrio")
        mgr = bare_manager([source])
        mgr._source_filter = {"Entrio"}
        as_mock(mgr.state.store.load_state).return_value = {
            "processed_alert_ids": ["a1"],
            "last_processed_date": utc_now().strftime("%Y-%m-%d"),
        }
        with patch.object(mgr.flat, "alert_window", return_value={}) as window:
            try:
                mgr._run(full_resync=True)
            except APIError:
                pass
        return window.call_args.args[2]

    def test_a_failed_full_resync_keeps_the_dedup_cache_it_cleared(self) -> None:
        with self.assertLogs("test.SyncManager", "ERROR"):
            self.assertEqual(self.window_ids(fails=True), {"a1"})

    def test_a_full_resync_that_finishes_records_the_fresh_cache(self) -> None:
        self.assertEqual(self.window_ids(fails=False), set())
