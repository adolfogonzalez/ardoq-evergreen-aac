import asyncio
import json
from typing import Any
from unittest.mock import patch

from _api_support import ADMIN, OPERATE, READ, ApiTestCase, auth, drain

from ardoq_sync.api.core.jobs import Job, JobCancelled, JobConflict, JobContext, JobStatus
from ardoq_sync.api.service.handlers import JOB_SYNC_RUN, JOB_WORKSPACE_PURGE, build_handlers

SYNC = "/api/v1/sync-runs"
PURGE = "/api/v1/workspaces/ws-architecture/purges"
PURGE_BODY = {"confirm": "ws-architecture", "reason": "Workspace decommissioned"}


class TestAcceptedPattern(ApiTestCase):
    async def test_202_then_poll_to_completion(self):
        accepted = await self.client.post(SYNC, headers=auth(OPERATE, key="j-1"), json={})
        self.assertEqual(accepted.status_code, 202)
        job = accepted.json()["data"]
        self.assertEqual(accepted.headers["location"], f"/api/v1/jobs/{job['id']}")
        self.assertEqual(accepted.headers["retry-after"], "2")
        self.assertIn(job["status"], {"pending", "in_progress"})
        self.assertEqual(job["links"]["self"], accepted.headers["location"])

        await drain(self.container.worker)
        polled = await self.client.get(accepted.headers["location"], headers=auth(READ))
        done = polled.json()["data"]
        self.assertEqual(done["status"], "completed")
        self.assertEqual(done["progress"]["percent"], 100)
        # Without source_ids the engine runs every enabled source; the stand-in reports "all".
        self.assertEqual(done["result"]["sources"], ["all"])
        self.assertIsNone(done["request"]["source_ids"])
        self.assertNotIn("retry-after", polled.headers)
        self.assertNotIn("cancel", done["links"])

    async def test_unknown_sources_are_422(self):
        response = await self.client.post(
            SYNC, headers=auth(OPERATE, key="j-2"), json={"source_ids": ["nope"]}
        )
        self.assertEqual(response.status_code, 422)
        self.assertEqual(response.json()["code"], "unknown-source")

    async def test_unknown_body_fields_are_rejected(self):
        response = await self.client.post(
            SYNC, headers=auth(OPERATE, key="j-3"), json={"sources": ["aws"]}
        )
        self.assertEqual(response.status_code, 422)
        self.assertEqual(response.json()["code"], "validation-failed")

    async def test_job_ids_are_validated(self):
        response = await self.client.get("/api/v1/jobs/../../etc", headers=auth(READ))
        self.assertIn(response.status_code, {404, 422})


class BlockingJobsTestCase(ApiTestCase):
    async def asyncSetUp(self):
        self.gate = asyncio.Event()

        async def blocking(job: Job, ctx: JobContext):
            while not self.gate.is_set():
                await ctx.raise_if_cancelled()
                await asyncio.sleep(0.005)
            return {"done": True}

        self.job_handlers = {JOB_SYNC_RUN: blocking, JOB_WORKSPACE_PURGE: blocking}
        await super().asyncSetUp()

    async def asyncTearDown(self):
        self.gate.set()
        await super().asyncTearDown()


class TestConcurrencyAndCancellation(BlockingJobsTestCase):
    async def test_second_sync_while_one_runs_is_409_with_a_link(self):
        first = await self.client.post(SYNC, headers=auth(OPERATE, key="c-1"), json={})
        second = await self.client.post(SYNC, headers=auth(OPERATE, key="c-2"), json={})
        self.assertEqual(second.status_code, 409)
        problem = second.json()
        self.assertEqual(problem["code"], "sync-already-running")
        self.assertEqual(problem["links"]["running_job"], first.headers["location"])

    async def test_requester_can_cancel_and_the_job_stops(self):
        job = (await self.client.post(SYNC, headers=auth(OPERATE, key="x-1"), json={})).json()
        url = f"/api/v1/jobs/{job['data']['id']}/cancellation"
        with self.assertLogs("ardoq_sync.audit", "INFO") as logs:
            response = await self.client.post(url, headers=auth(OPERATE, key="x-2"))
            await asyncio.sleep(0.05)
        self.assertEqual(response.status_code, 202)
        self.assertTrue(response.json()["data"]["cancel_requested"])
        final = await self.container.jobs.get(job["data"]["id"])
        self.assertIs(final.status, JobStatus.CANCELLED)
        events = [json.loads(r.getMessage())["event"] for r in logs.records]
        self.assertIn("job.cancellation.requested", events)
        self.assertIn("job.cancelled", events)

    async def test_only_the_requester_or_an_admin_can_cancel(self):
        job = (
            await self.client.post(SYNC, headers=auth(OPERATE, subject="owner", key="o-1"), json={})
        ).json()["data"]
        url = f"/api/v1/jobs/{job['id']}/cancellation"
        stranger = await self.client.post(url, headers=auth(OPERATE, subject="x", key="o-2"))
        self.assertEqual(stranger.status_code, 403)
        admin = await self.client.post(url, headers=auth(OPERATE, ADMIN, subject="ops", key="o-3"))
        self.assertEqual(admin.status_code, 202)

    async def test_finished_jobs_cannot_be_cancelled(self):
        job = (await self.client.post(SYNC, headers=auth(OPERATE, key="f-1"), json={})).json()
        self.gate.set()
        await drain(self.container.worker)
        response = await self.client.post(
            f"/api/v1/jobs/{job['data']['id']}/cancellation", headers=auth(OPERATE, key="f-2")
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["code"], "job-not-cancellable")
        self.assertEqual(response.json()["detail"], "Job is completed.")

    async def test_a_job_that_finishes_during_the_request_reports_how_it_ended(self):
        # The job is read, then the cancellation is asked for; one that completes in
        # between used to be described by the earlier read: "Job is in_progress."
        job = (await self.client.post(SYNC, headers=auth(OPERATE, key="r-1"), json={})).json()
        job_id = job["data"]["id"]
        jobs = self.container.jobs
        request_cancel = jobs.request_cancel

        async def finish_first(requested_id: str):
            self.gate.set()
            await drain(self.container.worker)
            return await request_cancel(requested_id)

        self.enterContext(patch.object(jobs, "request_cancel", finish_first))
        response = await self.client.post(
            f"/api/v1/jobs/{job_id}/cancellation", headers=auth(OPERATE, key="r-2")
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["detail"], "Job is completed.")


class TestFailuresAndListing(ApiTestCase):
    async def asyncSetUp(self):
        async def failing(job: Job, ctx: JobContext):
            raise RuntimeError("upstream exploded\ninjected-line")

        handlers = dict(build_handlers(step_seconds=0))
        handlers[JOB_WORKSPACE_PURGE] = failing
        self.job_handlers = handlers
        await super().asyncSetUp()

    async def test_failed_jobs_carry_a_sanitised_error(self):
        with self.assertLogs("ardoq_sync.audit", "INFO") as logs:
            accepted = await self.client.post(
                PURGE, headers=auth(ADMIN, key="p-1"), json=PURGE_BODY
            )
            await drain(self.container.worker)
        job = (await self.client.get(accepted.headers["location"], headers=auth(READ))).json()
        self.assertEqual(job["data"]["status"], "failed")
        self.assertEqual(job["data"]["error"]["code"], "job-failed")
        # The API returned the exception text.
        self.assertNotIn("upstream exploded", job["data"]["error"]["detail"])
        self.assertIn("service log", job["data"]["error"]["detail"])
        events = [json.loads(r.getMessage())["event"] for r in logs.records]
        self.assertIn("workspace.purge.requested", events)
        self.assertIn("job.failed", events)

    async def test_only_the_requester_and_operators_see_who_asked_and_for_what(self):
        # Every reader saw each job's requester and request,
        # a workspace administrator's included.
        accepted = await self.client.post(
            PURGE, headers=auth(ADMIN, subject="admin-1", key="p-2"), json=PURGE_BODY
        )
        location = accepted.headers["location"]
        for headers, sees in (
            (auth(READ, subject="reader-1"), False),
            (auth(READ, subject="admin-1"), True),
            (auth(READ, OPERATE, subject="operator-1"), True),
        ):
            job = (await self.client.get(location, headers=headers)).json()["data"]
            with self.subTest(headers=headers, sees=sees):
                self.assertEqual(job["requested_by"] == "admin-1", sees)
                self.assertEqual(bool(job["request"]), sees)
        listed = await self.client.get(
            "/api/v1/jobs",
            params={"requested_by[eq]": "admin-1"},
            headers=auth(READ, subject="reader-1"),
        )
        self.assertEqual(listed.json()["data"], [])

    async def test_list_filters_sorts_and_selects(self):
        await self.client.post(SYNC, headers=auth(OPERATE, key="l-1"), json={})
        await self.client.post(PURGE, headers=auth(ADMIN, key="l-2"), json=PURGE_BODY)
        await drain(self.container.worker)
        response = await self.client.get(
            "/api/v1/jobs",
            params={"status[eq]": "completed", "sort": "-created_at", "fields": "status,type"},
            headers=auth(READ),
        )
        data = response.json()["data"]
        self.assertEqual([item["type"] for item in data], [JOB_SYNC_RUN])
        self.assertEqual(set(data[0]), {"id", "status", "type"})


class TestPurgeGuards(ApiTestCase):
    async def test_purge_needs_admin_scope_and_matching_confirmation(self):
        operator = await self.client.post(PURGE, headers=auth(OPERATE, key="g-1"), json=PURGE_BODY)
        self.assertEqual(operator.status_code, 403)

        mismatch = await self.client.post(
            PURGE,
            headers=auth(ADMIN, key="g-2"),
            json={**PURGE_BODY, "confirm": "ws-cloud-inventory"},
        )
        self.assertEqual(mismatch.status_code, 422)
        self.assertEqual(mismatch.json()["code"], "confirmation-mismatch")

        missing = await self.client.post(
            "/api/v1/workspaces/ws-missing/purges",
            headers=auth(ADMIN, key="g-3"),
            json={**PURGE_BODY, "confirm": "ws-missing"},
        )
        self.assertEqual(missing.status_code, 404)

        accepted = await self.client.post(PURGE, headers=auth(ADMIN, key="g-4"), json=PURGE_BODY)
        self.assertEqual(accepted.status_code, 202)


class TestJobStoreRules(ApiTestCase):
    async def test_cancelling_a_pending_job_is_immediate_and_terminal_states_are_final(self):
        job = await self.container.jobs.create("custom", {}, "user-1")
        cancelled = await self.container.jobs.request_cancel(job.id)
        self.assertIs(cancelled.status, JobStatus.CANCELLED)
        with self.assertRaises(Exception):
            await self.container.jobs.transition(job.id, JobStatus.IN_PROGRESS)

    async def test_unknown_job_types_fail_cleanly(self):
        job = await self.container.jobs.create("unregistered", {}, "user-1")
        await self.container.worker.queue_created(job)
        await drain(self.container.worker)
        final = await self.container.jobs.get(job.id)
        self.assertIs(final.status, JobStatus.FAILED)
        self.assertEqual(final.error.code, "unsupported-job-type")

    def test_job_cancelled_is_an_exception(self):
        # Handlers stop on `except Exception`; asyncio.CancelledError would slip past it.
        with self.assertRaises(Exception):
            raise JobCancelled()

    async def test_a_job_holds_every_key_until_it_ends(self):
        jobs = self.container.jobs
        sync = await jobs.create("custom", {}, "user-1", ("sync", "engine"))
        with self.assertRaises(JobConflict) as raised:
            await jobs.create("custom", {}, "user-1", ("workspace:ws-1", "engine"))
        self.assertEqual(
            (raised.exception.existing_job_id, raised.exception.key), (sync.id, "engine")
        )
        with self.assertRaises(JobConflict) as raised:
            await jobs.create("custom", {}, "user-1", ("sync", "engine"))
        self.assertEqual(raised.exception.key, "sync")
        await jobs.request_cancel(sync.id)
        await jobs.create("custom", {}, "user-1", ("workspace:ws-1", "engine"))

    async def test_a_string_is_not_taken_for_a_sequence_of_keys(self):
        with self.assertRaises(TypeError):
            await self.container.jobs.create("custom", {}, "user-1", "engine")

    async def test_terminal_transition_retries_across_redis_failover_window(self):
        from ardoq_sync.api.core.jobs import (
            TERMINAL_TRANSITION_BACKOFF_SECONDS,
            InMemoryJobStore,
            JobWorker,
        )

        total_window = sum(TERMINAL_TRANSITION_BACKOFF_SECONDS)
        self.assertGreaterEqual(total_window, 1.0)
        self.assertLessEqual(total_window, 5.0)
        self.assertEqual(len(TERMINAL_TRANSITION_BACKOFF_SECONDS), 4)

        store = InMemoryJobStore()
        job = await store.create("sync_run", {}, "user-1")
        claimed = await store.claim(job.id, "owner-1", 60)
        assert claimed is not None

        original_transition = store.transition
        attempts = {"n": 0}

        async def flaky_transition(*args: Any, **kwargs: Any) -> Job:
            attempts["n"] += 1
            if attempts["n"] < 5:
                raise ConnectionError("redis failover")
            return await original_transition(*args, **kwargs)

        worker = JobWorker(
            store,
            {},
            terminal_backoff_seconds=(0.0, 0.0, 0.0, 0.0),
        )
        with (
            patch.object(store, "transition", flaky_transition),
            self.assertLogs("ardoq_sync.api.core.jobs.JobWorker", "WARNING") as logs,
        ):
            await worker._transition_terminal(
                job.id, JobStatus.COMPLETED, owner="owner-1", result={"ok": True}
            )
        self.assertEqual(attempts["n"], 5)
        self.assertEqual(len(logs.records), 4)
        final = await store.get(job.id)
        assert final is not None
        self.assertIs(final.status, JobStatus.COMPLETED)
