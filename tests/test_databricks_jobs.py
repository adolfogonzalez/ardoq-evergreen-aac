import asyncio
import time
import unittest
from types import SimpleNamespace
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, cast
from unittest.mock import MagicMock, patch

import requests
from _api_support import drain
from _testsupport import FakeResponse
from redis.exceptions import RedisError

from ardoq_sync.api.core.jobs import (
    InMemoryJobStore,
    Job,
    JobCancelled,
    JobContext,
    JobFailed,
    JobStatus,
    LeaseLost,
)
from ardoq_sync.api.problems import ApiProblem
from ardoq_sync.api.service import handlers
from ardoq_sync.api.service.handlers import (
    JOB_SYNC_RUN,
    JOB_WORKSPACE_PURGE,
    build_databricks_handlers,
    job_parameters,
)
from ardoq_sync.store.databricks_jobs import DatabricksJobsClient, RunState
from ardoq_sync.store.sql_warehouse import AZURE_DATABRICKS_SCOPE
from ardoq_sync.utils.exceptions import APIError, ConfigurationError, ValidationError

HOST = "https://adb-123.4.azuredatabricks.net"
JOB_ID = 4242
TOKEN = "job_" + "a" * 32


class FakeCredential:
    def __init__(self) -> None:
        self.scopes: List[Any] = []

    def get_token(self, *scopes: str) -> Any:
        self.scopes.append(scopes)
        return SimpleNamespace(token="tok", expires_on=time.time() + 3600)


def run_payload(life_cycle: str, result: Optional[str] = None, message: str = "", run_id: int = 7):
    state = {"life_cycle_state": life_cycle, "state_message": message}
    if result:
        state["result_state"] = result
    return {"run_id": run_id, "state": state}


class TestDatabricksJobsClient(unittest.TestCase):
    def setUp(self):
        self.session = MagicMock()
        self.credential = FakeCredential()
        self.client = DatabricksJobsClient(HOST, JOB_ID, self.credential, session=self.session)

    def test_run_now_sends_parameters_and_the_idempotency_token(self):
        self.session.post.return_value = FakeResponse(payload={"run_id": 7, "number_in_job": 7})
        self.assertEqual(self.client.run_now({"operation": "sync", "sources": ""}, TOKEN), 7)
        url = self.session.post.call_args.args[0]
        kwargs = self.session.post.call_args.kwargs
        self.assertEqual(url, f"{HOST}/api/2.2/jobs/run-now")
        self.assertEqual(
            kwargs["json"],
            {
                "job_id": JOB_ID,
                "job_parameters": {"operation": "sync", "sources": ""},
                "idempotency_token": TOKEN,
            },
        )
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer tok")
        self.assertEqual(self.credential.scopes, [(AZURE_DATABRICKS_SCOPE,)])

    def test_run_now_rejects_bad_tokens_and_parameters(self) -> None:
        for token in ("", "x" * 65, "job id", "../x"):
            with self.subTest(token=token), self.assertRaises(ValidationError):
                self.client.run_now({}, token)
        invalid: Tuple[Any, ...] = ({"Bad": "x"}, {"ok": 1}, {"ok": "x" * 4097})
        for parameters in invalid:
            with self.subTest(parameters=parameters), self.assertRaises(ValidationError):
                self.client.run_now(parameters, TOKEN)
        self.session.post.assert_not_called()

    def test_run_now_rejects_an_invalid_run_id(self):
        for run_id in (None, "7", 0, True):
            self.session.post.return_value = FakeResponse(payload={"run_id": run_id})
            with self.subTest(run_id=run_id), self.assertRaises(APIError):
                self.client.run_now({}, TOKEN)

    def test_get_run_parses_and_sanitises_state(self):
        self.session.get.return_value = FakeResponse(
            payload=run_payload("TERMINATED", "FAILED", "boom\nline")
        )
        state = self.client.get_run(7)
        self.assertEqual(state, RunState(7, "TERMINATED", "FAILED", "boomline"))
        self.assertTrue(state.is_terminal)
        self.assertEqual(self.session.get.call_args.kwargs["params"], {"run_id": "7"})

    def test_get_run_needs_a_life_cycle_state(self):
        self.session.get.return_value = FakeResponse(payload={"run_id": 7, "state": {}})
        with self.assertRaises(APIError):
            self.client.get_run(7)

    def test_started_and_terminal_states(self):
        for life_cycle in ("QUEUED", "PENDING", "BLOCKED", "WAITING_FOR_RETRY"):
            self.assertFalse(RunState(1, life_cycle, None, "").has_started)
        for life_cycle in ("RUNNING", "TERMINATING"):
            state = RunState(1, life_cycle, None, "")
            self.assertTrue(state.has_started)
            self.assertFalse(state.is_terminal)
        for life_cycle in ("TERMINATED", "SKIPPED", "INTERNAL_ERROR"):
            self.assertTrue(RunState(1, life_cycle, None, "").is_terminal)

    def test_cancel_and_active_runs(self):
        self.session.post.return_value = FakeResponse(payload={})
        self.client.cancel_run(7)
        self.assertEqual(self.session.post.call_args.kwargs["json"], {"run_id": 7})
        self.session.get.return_value = FakeResponse(payload={"runs": [{"run_id": 1}]})
        self.assertTrue(self.client.has_active_run())
        self.assertEqual(
            self.session.get.call_args.kwargs["params"],
            {"job_id": str(JOB_ID), "active_only": "true", "limit": "1"},
        )
        self.session.get.return_value = FakeResponse(payload={"has_more": False})
        self.assertFalse(self.client.has_active_run())

    def test_the_job_must_be_its_own_lock(self):
        self.session.get.return_value = FakeResponse(
            payload={"job_id": JOB_ID, "settings": {"max_concurrent_runs": 1}}
        )
        self.client.require_single_concurrency()
        for settings in ({"max_concurrent_runs": 2}, {}):
            self.session.get.return_value = FakeResponse(payload={"settings": settings})
            with self.subTest(settings=settings), self.assertRaises(ConfigurationError):
                self.client.require_single_concurrency()

    def test_http_failures_and_bad_bodies_raise_api_error(self):
        error = requests.HTTPError(response=SimpleNamespace(status_code=403))
        self.session.get.return_value = FakeResponse(403, {}, raise_for_status=error)
        with self.assertRaises(APIError):
            self.client.has_active_run()
        self.session.get.return_value = FakeResponse(payload=["not", "an", "object"])
        with self.assertRaises(APIError):
            self.client.has_active_run()
        self.session.get.return_value = FakeResponse(payload=ValueError("bad json"))
        with self.assertRaises(APIError):
            self.client.has_active_run()

    def test_rejects_bad_job_ids_and_hosts(self) -> None:
        invalid: Tuple[Any, ...] = (0, -1, True, "1", 2**63)
        for job_id in invalid:
            with self.subTest(job_id=job_id), self.assertRaises(ValidationError):
                DatabricksJobsClient(HOST, job_id, self.credential, session=self.session)
        with self.assertRaises(ConfigurationError):
            DatabricksJobsClient("https://evil.example.com", 1, self.credential)


class FakeEngine(DatabricksJobsClient):
    """Plays back ``states`` for run 7 and records what the handlers asked for."""

    def __init__(self, states: List[RunState]) -> None:
        self.states = list(states)
        self.started: List[Tuple[Mapping[str, str], str]] = []
        self.cancelled: List[int] = []

    def run_now(self, parameters: Mapping[str, str], idempotency_token: str) -> int:
        self.started.append((parameters, idempotency_token))
        return 7

    def get_run(self, run_id: int) -> RunState:
        return self.states.pop(0) if len(self.states) > 1 else self.states[0]

    def cancel_run(self, run_id: int) -> None:
        self.cancelled.append(run_id)


class FlakyEngine(FakeEngine):
    """Fails ``get_run`` with each of ``errors`` in turn, then answers as FakeEngine."""

    def __init__(self, states: List[RunState], errors: Sequence[Exception]) -> None:
        super().__init__(states)
        self.errors = list(errors)

    def get_run(self, run_id: int) -> RunState:
        if self.errors:
            raise self.errors.pop(0)
        return super().get_run(run_id)


def job_like(**fields: Any) -> Job:
    """Just the fields job_parameters reads, standing in for a stored Job."""
    return cast(Job, SimpleNamespace(**fields))


def state(life_cycle: str, result: Optional[str] = None, message: str = ""):
    return RunState(7, life_cycle, result, message)


class TestDatabricksHandlers(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.store = InMemoryJobStore()

    async def _run(
        self,
        engine: FakeEngine,
        job_type: str = JOB_SYNC_RUN,
        request: Optional[Dict[str, Any]] = None,
        cancel: bool = False,
    ) -> Tuple[Job, Dict[str, Any]]:
        request = request or {"source_ids": ["azure", "aws"], "reason": None}
        created = await self.store.create(job_type, request, "alice")
        job = await self.store.claim(created.id, "w", 60)
        assert job is not None
        if cancel:
            await self.store.request_cancel(job.id)
        handler = build_databricks_handlers(engine, poll_seconds=0)[job_type]
        return job, await handler(job, JobContext(self.store, job.id))

    def test_parameters_name_engine_sources_and_always_carry_every_key(self) -> None:
        empty = dict.fromkeys(handlers.JOB_PARAMETER_NAMES, "")

        def expected(**values: str):
            return {**empty, "request_id": TOKEN, **values}

        cases: List[Tuple[str, Dict[str, Any], Dict[str, str]]] = [
            (
                JOB_SYNC_RUN,
                {"source_ids": ["ibm_b2bi", "azure"]},
                expected(operation="sync", sources="Azure,IBM_B2BI"),
            ),
            (JOB_SYNC_RUN, {"source_ids": None}, expected(operation="sync")),
            (
                handlers.JOB_SOURCE_RESYNC,
                {"source_ids": ["entrio"]},
                expected(operation="resync", sources="Entrio"),
            ),
            (
                JOB_WORKSPACE_PURGE,
                {"workspace_id": "ws-1"},
                expected(operation="purge", workspace_id="ws-1", confirm="ws-1"),
            ),
            (
                handlers.JOB_WORKSPACE_DELETION,
                {"workspace_id": "ws-1"},
                expected(operation="delete", workspace_id="ws-1", confirm="ws-1"),
            ),
            (
                handlers.JOB_WORKSPACE_ARCHIVE,
                {"workspace_id": "ws-1"},
                expected(operation="archive", workspace_id="ws-1"),
            ),
            (
                handlers.JOB_WORKSPACE_BACKUP,
                {"workspace_id": "ws-1", "kind": "full"},
                expected(operation="backup", workspace_id="ws-1", backup_kind="full"),
            ),
            (
                handlers.JOB_WORKSPACE_BACKUP,
                {"workspace_id": "ws-1"},
                expected(operation="backup", workspace_id="ws-1", backup_kind="auto"),
            ),
            (
                handlers.JOB_WORKSPACE_RESTORE,
                {"workspace_id": "ws-1", "target": None},
                expected(operation="restore", workspace_id="ws-1", confirm="ws-1", target="latest"),
            ),
            (
                handlers.JOB_WORKSPACE_RESTORE,
                {"workspace_id": "ws-1", "target": "latest", "environment": 3},
                expected(
                    operation="restore",
                    workspace_id="ws-1",
                    confirm="ws-1",
                    target="latest",
                    environment="3",
                ),
            ),
            (handlers.JOB_IRIUSRISK_MIGRATION, {}, expected(operation="iriusrisk_migrate")),
            (
                handlers.JOB_INTEL_ENRICHMENT,
                {"providers": ["gti", "sentinel"]},
                expected(operation="intel_enrich", providers="gti,sentinel"),
            ),
        ]
        for job_type, request, parameters in cases:
            with self.subTest(job_type=job_type, request=request):
                job = job_like(id=TOKEN, type=job_type, request=request)
                self.assertEqual(job_parameters(job), parameters)
        with self.assertRaises(JobFailed):
            job_parameters(job_like(id=TOKEN, type=JOB_SYNC_RUN, request={"source_ids": ["nope"]}))
        with self.assertRaises(JobFailed):
            job_parameters(job_like(id=TOKEN, type="other", request={}))

    async def test_every_job_type_has_a_handler_and_echoes_its_request(self):
        built = build_databricks_handlers(FakeEngine([state("TERMINATED", "SUCCESS")]), 0)
        self.assertEqual(set(built), set(handlers.OPERATIONS))
        _, result = await self._run(
            FakeEngine([state("TERMINATED", "SUCCESS")]),
            handlers.JOB_WORKSPACE_BACKUP,
            {"workspace_id": "ws-1", "kind": "full", "reason": "r"},
        )
        self.assertEqual(result, {"databricks_run_id": 7, "workspace_id": "ws-1", "kind": "full"})

    async def test_follows_the_run_to_success_and_reports_progress(self):
        engine = FakeEngine([state("QUEUED"), state("RUNNING"), state("TERMINATED", "SUCCESS")])
        job, result = await self._run(engine)
        self.assertEqual(result, {"databricks_run_id": 7, "sources": ["azure", "aws"]})
        self.assertEqual(engine.started[0][1], job.id)
        stored = await self.store.get(job.id)
        assert stored is not None
        self.assertEqual(stored.progress.percent, 50)

    async def test_purge_result_names_the_workspace(self):
        engine = FakeEngine([state("TERMINATED", "SUCCESS")])
        _, result = await self._run(
            engine, JOB_WORKSPACE_PURGE, {"workspace_id": "ws-1", "reason": "decommissioned"}
        )
        self.assertEqual(result, {"databricks_run_id": 7, "workspace_id": "ws-1"})

    async def test_cancellation_stops_a_queued_run(self):
        engine = FakeEngine([state("QUEUED"), state("TERMINATED", "CANCELED")])
        with self.assertRaises(JobCancelled):
            await self._run(engine, cancel=True)
        self.assertEqual(engine.cancelled, [7])

    async def test_a_started_run_is_not_cancelled(self):
        engine = FakeEngine([state("RUNNING"), state("TERMINATED", "SUCCESS")])
        _, result = await self._run(engine, cancel=True)
        self.assertEqual(engine.cancelled, [])
        self.assertEqual(result["databricks_run_id"], 7)

    async def test_a_resumed_handler_reports_a_cancel_its_predecessor_sent(self):
        engine = FakeEngine([state("TERMINATED", "CANCELED")])
        with self.assertRaises(JobCancelled):
            await self._run(engine, cancel=True)
        self.assertEqual(engine.cancelled, [])

    async def test_failures_map_to_codes(self):
        cases = [
            (state("TERMINATED", "FAILED", "task failed"), "databricks-run-failed"),
            (state("INTERNAL_ERROR", None, "cluster"), "databricks-run-failed"),
            (state("SKIPPED"), "engine-busy"),
            (state("TERMINATED", "MAXIMUM_CONCURRENT_RUNS_REACHED"), "engine-busy"),
            (state("TERMINATED", "CANCELED"), "databricks-run-cancelled"),
            (state("TERMINATED", "SUCCESS_WITH_FAILURES"), "databricks-run-failed"),
        ]
        for final, code in cases:
            with self.subTest(code=code, final=final), self.assertRaises(JobFailed) as raised:
                await self._run(FakeEngine([final]))
            self.assertEqual(raised.exception.error.code, code)

    async def test_the_engines_message_is_logged_not_returned(self):
        # Databricks' state message reached API callers.
        final = state("TERMINATED", "FAILED", "Cluster cl-9 at /mnt/secret failed")
        with self.assertLogs("ardoq_sync.api.service.handlers", "WARNING") as logs:
            with self.assertRaises(JobFailed) as raised:
                await self._run(FakeEngine([final]))
        self.assertNotIn("secret", raised.exception.error.detail or "")
        self.assertIn("Databricks run 7", raised.exception.error.detail or "")
        self.assertIn("/mnt/secret", "\n".join(logs.output))

    async def test_a_transient_poll_failure_is_retried_while_the_run_goes_on(self):
        # One failed poll failed the job and released its locks
        # while the Databricks run was still changing Ardoq.
        engine = FlakyEngine(
            [state("RUNNING"), state("TERMINATED", "SUCCESS")],
            [APIError("503"), RedisError("down")],
        )
        job, result = await self._run(engine)
        self.assertEqual(result["databricks_run_id"], 7)
        stored = await self.store.get(job.id)
        assert stored is not None
        self.assertEqual(stored.progress.message, "Running in Databricks")

    async def test_a_busy_job_store_does_not_fail_the_job(self):
        engine = FakeEngine([state("RUNNING"), state("TERMINATED", "SUCCESS")])
        busy = ApiProblem(503, "job-store-busy", "Service busy")
        with patch.object(JobContext, "progress", side_effect=busy) as progress:
            _, result = await self._run(engine)
        self.assertEqual(result["databricks_run_id"], 7)
        progress.assert_called()

    async def test_failures_in_a_row_beyond_the_limit_fail_the_job(self):
        failures = [APIError("503")] * handlers.MAX_CONSECUTIVE_POLL_FAILURES
        with self.assertLogs("ardoq_sync.api.service.handlers", "WARNING"):
            with self.assertRaises(APIError):
                await self._run(FlakyEngine([state("RUNNING")], failures))

    async def test_a_lost_lease_or_another_error_is_never_retried(self):
        for error in (LeaseLost("job"), ValidationError("bad"), ApiProblem(404, "x", "y")):
            engine = FakeEngine([state("RUNNING"), state("TERMINATED", "SUCCESS")])
            with (
                self.subTest(error=type(error).__name__),
                patch.object(JobContext, "progress", side_effect=error),
                self.assertRaises(type(error)),
            ):
                await self._run(engine)

    async def test_resuming_reuses_the_job_id_as_token(self):
        engine = FakeEngine([state("TERMINATED", "SUCCESS")])
        job, _ = await self._run(engine)
        handler = build_databricks_handlers(engine, poll_seconds=0)[JOB_SYNC_RUN]
        await handler(job, JobContext(self.store, job.id))
        self.assertEqual([token for _, token in engine.started], [job.id, job.id])

    async def test_store_reaches_completion_through_the_worker(self):
        from ardoq_sync.api.core.jobs import JobWorker

        engine = FakeEngine([state("TERMINATED", "SUCCESS")])
        worker = JobWorker(self.store, build_databricks_handlers(engine, poll_seconds=0))
        worker.start()
        try:
            job = await self.store.create(JOB_SYNC_RUN, {"source_ids": ["azure"]}, "alice")
            await worker.queue_created(job)
            await asyncio.wait_for(drain(worker), 2)
            stored = await self.store.get(job.id)
            assert stored is not None
            self.assertIs(stored.status, JobStatus.COMPLETED)

        finally:
            await worker.stop()


if __name__ == "__main__":
    unittest.main()
