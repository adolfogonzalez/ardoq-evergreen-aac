import asyncio
import json
import unittest
from datetime import timedelta
from typing import Any, Dict, List
from unittest.mock import AsyncMock, patch

import fakeredis

from ardoq_sync.api.core.jobs import (
    InMemoryJobQueue,
    InMemoryJobStore,
    InvalidTransition,
    Job,
    JobConflict,
    JobContext,
    JobFailed,
    JobStatus,
    JobWorker,
    LeaseLost,
)
from ardoq_sync.api.core.redis_jobs import (
    ACTIVE_SET_KEY,
    ACTIVE_TTL_SECONDS,
    INDEX_KEY,
    MAX_LISTED_JOBS,
    QUEUE_KEY,
    RedisJobQueue,
    RedisJobStore,
    _active_key,
    _job_key,
    _lease_key,
)


class RedisJobsTestCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.redis = fakeredis.FakeAsyncRedis()
        self.store = RedisJobStore(self.redis, retention_seconds=3600, orphan_after_seconds=0)
        self.queue = RedisJobQueue(self.redis, poll_seconds=0.05)

    async def asyncTearDown(self):
        await self.redis.aclose()

    async def _stored(self, job_id: str) -> Job:
        job = await self.store.get(job_id)
        assert job is not None
        return job


class TestRedisJobStore(RedisJobsTestCase):
    async def test_create_get_and_list_round_trip(self):
        job = await self.store.create("sync_run", {"source_ids": ["aws"]}, "alice", ("sync",))
        loaded = await self._stored(job.id)
        self.assertEqual(loaded, job)
        self.assertEqual(loaded.concurrency_keys, ("sync",))
        self.assertEqual([j.id for j in await self.store.all()], [job.id])
        self.assertIsNone(await self.store.get("job_missing"))

    async def test_concurrency_key_admits_one_active_job(self):
        first = await self.store.create("sync_run", {}, "alice", ("sync",))
        with self.assertRaises(JobConflict) as raised:
            await self.store.create("sync_run", {}, "bob", ("sync",))
        self.assertEqual(raised.exception.existing_job_id, first.id)
        await self.store.transition(first.id, JobStatus.CANCELLED)
        await self.store.create("sync_run", {}, "bob", ("sync",))

    async def test_a_job_holds_every_key_it_is_created_with(self):
        # One engine runs every operation, so each holds the engine's key as well as
        # its own. Keys of different kinds alone let a purge start beside a sync.
        sync = await self.store.create("sync_run", {}, "alice", ("sync", "engine"))
        with self.assertRaises(JobConflict) as raised:
            await self.store.create("workspace_purge", {}, "bob", ("workspace:ws-1", "engine"))
        self.assertEqual(
            (raised.exception.existing_job_id, raised.exception.key), (sync.id, "engine")
        )
        with self.assertRaises(JobConflict) as raised:
            await self.store.create("source_resync", {}, "bob", ("sync", "engine"))
        self.assertEqual(raised.exception.key, "sync")
        # Nothing of the refused jobs was written.
        self.assertFalse(await self.redis.exists(_active_key("workspace:ws-1")))
        self.assertEqual(await self.redis.scard(ACTIVE_SET_KEY), 1)

        await self.store.transition(sync.id, JobStatus.CANCELLED)
        for key in ("sync", "engine"):
            self.assertFalse(await self.redis.exists(_active_key(key)))
        await self.store.create("workspace_purge", {}, "bob", ("workspace:ws-1", "engine"))

    async def test_concurrent_creates_of_different_kinds_produce_exactly_one_job(self):
        kinds = [("sync",), ("workspace:ws-1",), ("intel_enrichment",), ("iriusrisk_migration",)]
        results = await asyncio.gather(
            *(self.store.create("job", {}, "u", (*kind, "engine")) for kind in kinds * 3),
            return_exceptions=True,
        )
        self.assertEqual(sum(1 for r in results if not isinstance(r, Exception)), 1)

    async def test_a_string_is_not_taken_for_a_sequence_of_keys(self):
        with self.assertRaises(TypeError):
            await self.store.create("sync_run", {}, "alice", "sync")

    async def test_a_new_job_is_stored_locked_and_queued_together(self):
        # Queued in a second step, a replica that stopped in between left a job that
        # held its lock and that no worker would ever pick up.
        job = await self.store.create("sync_run", {}, "alice", ("sync",))
        self.assertEqual(await self.redis.lrange(QUEUE_KEY, 0, -1), [job.id.encode()])
        self.assertEqual(await self.redis.smembers(ACTIVE_SET_KEY), {job.id.encode()})
        self.assertEqual(await self.queue.get(), job.id)

    async def test_an_active_job_and_its_locks_cannot_outlive_the_safety_period(self):
        job = await self.store.create("sync_run", {}, "alice", ("sync",))
        for key in (_job_key(job.id), _active_key("sync")):
            ttl = await self.redis.ttl(key)
            self.assertTrue(0 < ttl <= ACTIVE_TTL_SECONDS, f"{key} expires in {ttl}")
        # Each change renews the period, so a job that is being looked after never expires.
        await self.redis.expire(_job_key(job.id), 10)
        await self.redis.expire(_active_key("sync"), 10)
        await self.store.claim(job.id, "w1", 60)
        await self.store.update_progress(job.id, 10, "running", owner="w1")
        for key in (_job_key(job.id), _active_key("sync")):
            self.assertGreater(await self.redis.ttl(key), 10)

    async def test_jobs_stored_before_a_job_could_hold_several_keys_still_load(self):
        job = await self.store.create("sync_run", {}, "alice")
        raw = await self.redis.get(_job_key(job.id))
        assert raw is not None
        stored = json.loads(raw)
        del stored["concurrency_keys"]
        stored["concurrency_key"] = "sync"
        await self.redis.set(_job_key(job.id), json.dumps(stored))
        self.assertEqual((await self._stored(job.id)).concurrency_keys, ("sync",))

    async def test_a_guard_naming_a_missing_job_is_replaced(self):
        await self.redis.set("ardoq-sync:jobs:active:sync", "job_gone")
        job = await self.store.create("sync_run", {}, "alice", ("sync",))
        self.assertEqual(await self.redis.get("ardoq-sync:jobs:active:sync"), job.id.encode())

    async def test_concurrent_creates_produce_exactly_one_job(self):
        results = await asyncio.gather(
            *(self.store.create("sync_run", {}, f"u{i}", ("sync",)) for i in range(10)),
            return_exceptions=True,
        )
        created = [r for r in results if not isinstance(r, Exception)]
        self.assertEqual(len(created), 1)
        self.assertTrue(all(isinstance(r, JobConflict) for r in results if r not in created))

    async def test_transitions_follow_the_lifecycle_and_terminal_jobs_expire(self):
        job = await self.store.create("sync_run", {}, "alice", ("sync",))
        claimed = await self.store.claim(job.id, "w1", 60)
        assert claimed is not None
        self.assertIs(claimed.status, JobStatus.IN_PROGRESS)
        await self.store.update_progress(job.id, 40, "half")
        self.assertEqual((await self._stored(job.id)).progress.percent, 40)
        done = await self.store.transition(job.id, JobStatus.COMPLETED, result={"ok": True})
        self.assertEqual(done.result, {"ok": True})
        self.assertGreater(await self.redis.ttl(_job_key(job.id)), 0)
        self.assertFalse(await self.redis.exists(_lease_key(job.id)))
        self.assertFalse(await self.redis.exists("ardoq-sync:jobs:active:sync"))
        with self.assertRaises(InvalidTransition):
            await self.store.transition(job.id, JobStatus.FAILED)

    async def test_progress_is_ignored_unless_in_progress(self):
        job = await self.store.create("sync_run", {}, "alice")
        await self.store.update_progress(job.id, 40, "early")
        self.assertEqual((await self._stored(job.id)).progress.percent, 0)

    async def test_cancelling_pending_is_immediate_and_in_progress_is_flagged(self):
        pending = await self.store.create("sync_run", {}, "alice")
        self.assertIs((await self.store.request_cancel(pending.id)).status, JobStatus.CANCELLED)
        running = await self.store.create("workspace_purge", {}, "alice")
        await self.store.claim(running.id, "w1", 60)
        flagged = await self.store.request_cancel(running.id)
        self.assertIs(flagged.status, JobStatus.IN_PROGRESS)
        self.assertTrue(await self.store.is_cancel_requested(running.id))
        with self.assertRaises(InvalidTransition):
            await self.store.request_cancel(pending.id)

    async def test_only_one_worker_claims_a_job_and_leases_are_owned(self):
        job = await self.store.create("sync_run", {}, "alice")
        claims = await asyncio.gather(
            self.store.claim(job.id, "w1", 60), self.store.claim(job.id, "w2", 60)
        )
        self.assertEqual(sum(1 for c in claims if c is not None), 1)
        owner = "w1" if claims[0] is not None else "w2"
        other = "w2" if owner == "w1" else "w1"
        self.assertTrue(await self.store.renew(job.id, owner, 60))
        self.assertFalse(await self.store.renew(job.id, other, 60))
        self.assertIsNone(await self.store.claim(job.id, other, 60))

    async def test_a_lapsed_lease_makes_the_job_an_orphan_another_worker_resumes(self):
        job = await self.store.create("sync_run", {}, "alice")
        await self.store.claim(job.id, "w1", 60)
        self.assertEqual(await self.store.orphans(), [])
        await self.redis.delete(_lease_key(job.id))
        self.assertEqual(await self.store.orphans(), [job.id])
        resumed = await self.store.claim(job.id, "w2", 60)
        assert resumed is not None
        self.assertIs(resumed.status, JobStatus.IN_PROGRESS)
        self.assertFalse(await self.store.renew(job.id, "w1", 60))

    async def test_a_worker_whose_lease_was_taken_over_cannot_end_the_job(self):
        # Worker 1 stalls past its lease, worker 2 resumes the job, then worker 1
        # comes back and reports a failure. That used to fail the job, delete worker
        # 2's lease and free the lock while worker 2 and its run were still going.
        job = await self.store.create("sync_run", {}, "alice", ("sync", "engine"))
        await self.store.claim(job.id, "worker-1", 60)
        await self.redis.delete(_lease_key(job.id))
        await self.store.claim(job.id, "worker-2", 60)

        for status in (JobStatus.FAILED, JobStatus.COMPLETED, JobStatus.CANCELLED):
            with self.subTest(status=status), self.assertRaises(LeaseLost):
                await self.store.transition(job.id, status, owner="worker-1")
        with self.assertRaises(LeaseLost):
            await self.store.update_progress(job.id, 90, "stale", owner="worker-1")

        current = await self._stored(job.id)
        self.assertIs(current.status, JobStatus.IN_PROGRESS)
        self.assertEqual(current.progress.percent, 0)
        self.assertEqual(await self.redis.get(_lease_key(job.id)), b"worker-2")
        for key in ("sync", "engine"):
            self.assertEqual(await self.redis.get(_active_key(key)), job.id.encode())

        done = await self.store.transition(job.id, JobStatus.COMPLETED, owner="worker-2")
        self.assertIs(done.status, JobStatus.COMPLETED)
        self.assertFalse(await self.redis.exists(_lease_key(job.id)))

    async def test_a_lapsed_lease_is_a_lost_lease(self):
        job = await self.store.create("sync_run", {}, "alice")
        await self.store.claim(job.id, "worker-1", 60)
        await self.redis.delete(_lease_key(job.id))
        with self.assertRaises(LeaseLost):
            await self.store.transition(job.id, JobStatus.COMPLETED, owner="worker-1")
        self.assertIs((await self._stored(job.id)).status, JobStatus.IN_PROGRESS)

    async def test_an_orphan_is_found_however_many_jobs_came_after_it(self):
        # The sweep used to read the job list, which is cut at its newest 1,000.
        stalled = await self.store.create("sync_run", {}, "alice", ("sync",))
        newer = {
            f"job_{number:032x}": stalled.created_at.timestamp() + number
            for number in range(1, MAX_LISTED_JOBS + 1)
        }
        await self.redis.zadd(INDEX_KEY, newer)
        self.assertNotIn(stalled.id, [job.id for job in await self.store.all()])
        self.assertEqual(await self.store.orphans(), [stalled.id])

    async def test_the_sweep_forgets_jobs_that_ended_or_expired(self):
        ended = await self.store.create("sync_run", {}, "alice")
        expired = await self.store.create("sync_run", {}, "alice")
        await self.store.transition(ended.id, JobStatus.CANCELLED)
        self.assertEqual(await self.redis.smembers(ACTIVE_SET_KEY), {expired.id.encode()})
        await self.redis.sadd(ACTIVE_SET_KEY, ended.id)
        await self.redis.delete(_job_key(expired.id))
        self.assertEqual(await self.store.orphans(), [])
        self.assertEqual(await self.redis.scard(ACTIVE_SET_KEY), 0)

    async def test_pending_jobs_become_orphans_after_the_grace_period(self):
        store = RedisJobStore(self.redis, orphan_after_seconds=3600)
        job = await store.create("sync_run", {}, "alice")
        self.assertEqual(await store.orphans(), [])
        self.assertEqual(await self.store.orphans(), [job.id])

    async def test_index_is_pruned_to_the_retention_window(self):
        job = await self.store.create("sync_run", {}, "alice")
        old = job.created_at - timedelta(hours=2)
        await self.redis.zadd(INDEX_KEY, {job.id: old.timestamp()})
        self.assertEqual(await self.store.all(), [])
        # A listing reads; the recovery sweep is what removes the entry.
        self.assertEqual(await self.redis.zcard(INDEX_KEY), 1)
        await self.store.orphans()
        self.assertEqual(await self.redis.zcard(INDEX_KEY), 0)

    async def test_a_listing_writes_nothing(self):
        await self.store.create("sync_run", {}, "alice")
        with patch.object(self.redis, "zremrangebyscore") as prune:
            self.assertEqual(len(await self.store.all()), 1)
            self.assertEqual(len(await self.store.active()), 1)
        prune.assert_not_called()

    async def test_the_leases_of_running_jobs_are_checked_in_one_round_trip(self):
        store = RedisJobStore(self.redis, retention_seconds=3600, orphan_after_seconds=3600)
        kept = await store.create("sync_run", {}, "alice")
        lost = await store.create("backup", {"workspace_id": "w"}, "bob")
        for job in (kept, lost):
            await store.claim(job.id, "w1", 60)
        await self.redis.delete(_lease_key(lost.id))
        with patch.object(self.redis, "exists", side_effect=AssertionError("one by one")):
            self.assertEqual(await store.orphans(), [lost.id])

    async def test_a_long_listing_is_parsed_off_the_event_loop(self):
        for _ in range(3):
            await self.store.create("sync_run", {}, "alice")
        threads: List[str] = []
        parsed = RedisJobStore._parsed

        def recording(ids: Any, values: Any) -> List[Job]:
            import threading

            threads.append(threading.current_thread().name)
            return parsed(ids, values)

        with (
            patch("ardoq_sync.api.core.redis_jobs.PARSE_INLINE_JOBS", 2),
            patch.object(RedisJobStore, "_parsed", staticmethod(recording)),
        ):
            self.assertEqual(len(await self.store.all()), 3)
        self.assertNotEqual(threads, ["MainThread"])

    async def test_ping(self):
        with patch.object(self.redis, "ping", AsyncMock(return_value=True)) as ping:
            await self.store.ping()
        ping.assert_awaited_once_with()

    async def test_a_ping_redis_refuses_is_raised_to_the_readiness_probe(self):
        with patch.object(self.redis, "ping", AsyncMock(side_effect=ConnectionError("down"))):
            with self.assertRaises(ConnectionError):
                await self.store.ping()


class TestUnreadableJobs(RedisJobsTestCase):
    async def test_one_unreadable_job_stops_neither_the_listing_nor_the_sweep(self):
        # One record in an unexpected shape raised for every job.
        good = await self.store.create("sync_run", {}, "alice")
        await self.redis.set(_job_key("job_bad"), json.dumps({"job": {"id": 1}}))
        await self.redis.zadd(INDEX_KEY, {"job_bad": 9_999_999_999})
        await self.redis.sadd(ACTIVE_SET_KEY, "job_bad")
        with self.assertLogs("ardoq_sync.api.core.redis_jobs", "ERROR"):
            self.assertEqual([j.id for j in await self.store.all()], [good.id])
        with self.assertLogs("ardoq_sync.api.core.redis_jobs", "ERROR"):
            self.assertEqual(await self.store.orphans(), [good.id])
        self.assertFalse(await self.redis.sismember(ACTIVE_SET_KEY, "job_bad"))


class TestShutdownReleasesLeases(RedisJobsTestCase):
    async def test_a_stopped_worker_leaves_the_job_for_another_replica_at_once(self):
        # The lease stayed for its whole term after a shutdown.
        started = asyncio.Event()

        async def handler(job: Job, ctx: JobContext) -> Dict[str, Any]:
            started.set()
            await asyncio.sleep(3600)
            return {}

        worker = JobWorker(
            self.store, {"sync_run": handler}, queue=self.queue, recovery_interval_seconds=3600
        )
        worker.start()
        job = await self.store.create("sync_run", {}, "alice")
        await asyncio.wait_for(started.wait(), 2)
        self.assertTrue(await self.redis.exists(_lease_key(job.id)))
        await worker.stop()
        self.assertFalse(await self.redis.exists(_lease_key(job.id)))
        self.assertEqual(await self.store.orphans(), [job.id])

    async def test_a_lease_another_worker_holds_is_not_released(self):
        job = await self.store.create("sync_run", {}, "alice")
        await self.store.claim(job.id, "other", 60)
        await self.store.release_lease(job.id, "me")
        self.assertTrue(await self.redis.exists(_lease_key(job.id)))


class TestInMemoryRetention(unittest.IsolatedAsyncioTestCase):
    async def test_only_the_newest_finished_jobs_are_kept(self):
        # A long-lived replica kept every job it ever ran.
        store = InMemoryJobStore()
        with patch("ardoq_sync.api.core.jobs.MAX_KEPT_TERMINAL_JOBS", 2):
            ids: List[str] = []
            for _ in range(4):
                job = await store.create("sync_run", {}, "alice")
                await store.claim(job.id, "w", 60)
                await store.transition(job.id, JobStatus.COMPLETED, result={})
                ids.append(job.id)
            running = await store.create("sync_run", {}, "alice")
        self.assertEqual({j.id for j in await store.all()}, {*ids[-2:], running.id})


class TestRedisJobQueue(RedisJobsTestCase):
    async def test_a_job_is_queued_once_and_popped_in_order(self):
        for job_id in ("a", "b", "a"):
            await self.queue.put(job_id)
        self.assertEqual(await self.redis.lrange(QUEUE_KEY, 0, -1), [b"b", b"a"])
        self.assertEqual(await self.queue.get(), "b")
        self.assertEqual(await self.queue.get(), "a")
        self.assertIsNone(await self.queue.get())
        self.queue.task_done()


class TestEachJobQueuedOnce(RedisJobsTestCase):
    async def test_a_created_job_is_queued_once_whoever_queues_it(self):
        # The store queues the job with it; the worker must not push it again.
        worker = JobWorker(self.store, {}, queue=self.queue)
        job = await self.store.create("sync_run", {}, "alice", ("sync",))
        await worker.queue_created(job)
        self.assertEqual(await self.redis.lrange(QUEUE_KEY, 0, -1), [job.id.encode()])

    async def test_the_in_memory_store_leaves_queueing_to_the_worker(self):
        store = InMemoryJobStore()
        queue = InMemoryJobQueue()
        worker = JobWorker(store, {}, queue=queue)
        job = await store.create("sync_run", {}, "alice", ("sync",))
        self.assertFalse(store.queues_on_create)
        await worker.queue_created(job)
        self.assertEqual(await queue.get(), job.id)
        self.assertTrue(queue._queue.empty())


class TestWorkerWithRedis(RedisJobsTestCase):
    async def _wait_for(self, job_id: str, status: JobStatus, timeout: float = 2.0) -> Job:
        deadline = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < deadline:
            job = await self.store.get(job_id)
            if job is not None and job.status is status:
                return job
            await asyncio.sleep(0.01)
        self.fail(f"job did not reach {status}")

    async def test_two_replicas_run_each_job_once(self) -> None:
        runs: List[str] = []

        async def handler(job: Job, ctx: JobContext):
            runs.append(job.id)
            await ctx.progress(50, "working")
            return {"ok": True}

        workers = [
            JobWorker(
                self.store,
                {"sync_run": handler},
                queue=RedisJobQueue(self.redis, 0.05),
                recovery_interval_seconds=3600,
            )
            for _ in range(2)
        ]
        for worker in workers:
            worker.start()
        try:
            job = await self.store.create("sync_run", {}, "alice")
            await self.queue.put(job.id)
            await self.queue.put(job.id)
            done = await self._wait_for(job.id, JobStatus.COMPLETED)
            self.assertEqual(done.result, {"ok": True})
            await asyncio.sleep(0.1)
            self.assertEqual(runs, [job.id])
        finally:
            for worker in workers:
                await worker.stop()

    async def test_recovery_resumes_a_job_whose_worker_vanished(self):
        job = await self.store.create("sync_run", {}, "alice")
        await self.store.claim(job.id, "crashed-worker", 60)
        await self.redis.delete(_lease_key(job.id))

        async def handler(job: Job, ctx: JobContext):
            return {"resumed": True}

        worker = JobWorker(
            self.store, {"sync_run": handler}, queue=self.queue, recovery_interval_seconds=0.05
        )
        worker.start()
        try:
            done = await self._wait_for(job.id, JobStatus.COMPLETED)
            self.assertEqual(done.result, {"resumed": True})
        finally:
            await worker.stop()

    async def test_a_worker_that_loses_its_lease_stops_without_touching_the_job(self):
        job = await self.store.create("sync_run", {}, "alice")
        started = asyncio.Event()

        async def handler(job: Job, ctx: JobContext):
            started.set()
            await asyncio.sleep(0.05)
            await ctx.progress(10, "still here")
            return {"ok": True}

        worker = JobWorker(
            self.store, {"sync_run": handler}, queue=self.queue, recovery_interval_seconds=3600
        )
        worker.start()
        try:
            await self.queue.put(job.id)
            await asyncio.wait_for(started.wait(), 2)
            await self.redis.set(_lease_key(job.id), "another-replica")
            await asyncio.sleep(0.2)
            current = await self._stored(job.id)
            self.assertIs(current.status, JobStatus.IN_PROGRESS)
        finally:
            await worker.stop()

    async def test_a_handler_that_finishes_after_losing_its_lease_changes_nothing(self):
        # No heartbeat tells this handler: it returns normally, and only the
        # transition's lease check stops it completing a job it no longer owns.
        job = await self.store.create("sync_run", {}, "alice", ("sync", "engine"))
        started, finish = asyncio.Event(), asyncio.Event()

        async def handler(job: Job, ctx: JobContext):
            started.set()
            await finish.wait()
            return {"ok": True}

        worker = JobWorker(
            self.store, {"sync_run": handler}, queue=self.queue, recovery_interval_seconds=3600
        )
        worker.start()
        try:
            await asyncio.wait_for(started.wait(), 2)
            await self.redis.set(_lease_key(job.id), "another-replica")
            with self.assertLogs("ardoq_sync.api.core.jobs.JobWorker", "WARNING") as logs:
                finish.set()
                await asyncio.sleep(0.2)
            self.assertIn("Lost the lease", logs.output[0])
            current = await self._stored(job.id)
            self.assertIs(current.status, JobStatus.IN_PROGRESS)
            self.assertIsNone(current.result)
            self.assertEqual(await self.redis.get(_lease_key(job.id)), b"another-replica")
            self.assertEqual(await self.redis.get(_active_key("engine")), job.id.encode())
        finally:
            await worker.stop()

    async def test_an_orphan_no_replica_can_run_is_failed_and_frees_its_lock(self):
        # Left in progress, it held its concurrency key for good.
        job = await self.store.create("retired_type", {}, "alice", ("engine",))
        await self.store.claim(job.id, "crashed-worker", 60)
        await self.redis.delete(_lease_key(job.id))

        worker = JobWorker(self.store, {}, queue=self.queue, recovery_interval_seconds=0.05)
        worker.start()
        try:
            failed = await self._wait_for(job.id, JobStatus.FAILED)
            assert failed.error is not None
            self.assertEqual(failed.error.code, "unsupported-job-type")
            self.assertFalse(await self.redis.exists(_active_key("engine")))
        finally:
            await worker.stop()

    async def test_a_job_another_replica_is_running_is_left_alone_without_a_handler(self):
        job = await self.store.create("new_type", {}, "alice")
        await self.store.claim(job.id, "newer-replica", 60)
        worker = JobWorker(self.store, {}, queue=self.queue, recovery_interval_seconds=3600)
        await worker._process(job.id)
        self.assertIs((await self._stored(job.id)).status, JobStatus.IN_PROGRESS)

    async def test_the_worker_renews_the_lease_while_a_handler_waits(self):
        job = await self.store.create("sync_run", {}, "alice")

        async def handler(job: Job, ctx: JobContext):
            await asyncio.sleep(2.5)
            return {"lease_held": bool(await self.redis.exists(_lease_key(job.id)))}

        worker = JobWorker(
            self.store,
            {"sync_run": handler},
            queue=self.queue,
            lease_seconds=1,
            recovery_interval_seconds=3600,
        )
        worker.start()
        try:
            await self.queue.put(job.id)
            done = await self._wait_for(job.id, JobStatus.COMPLETED, timeout=5)
            self.assertEqual(done.result, {"lease_held": True})
        finally:
            await worker.stop()

    async def test_a_lost_lease_stops_a_handler_that_never_reports(self):
        job = await self.store.create("sync_run", {}, "alice")
        started = asyncio.Event()
        stopped = asyncio.Event()

        async def handler(job: Job, ctx: JobContext):
            started.set()
            try:
                await asyncio.sleep(30)
            finally:
                stopped.set()
            return {"ok": True}

        worker = JobWorker(
            self.store,
            {"sync_run": handler},
            queue=self.queue,
            lease_seconds=1,
            recovery_interval_seconds=3600,
        )
        worker.start()
        try:
            await self.queue.put(job.id)
            await asyncio.wait_for(started.wait(), 2)
            await self.redis.set(_lease_key(job.id), "another-replica")
            await asyncio.wait_for(stopped.wait(), 3)
            current = await self._stored(job.id)
            self.assertIs(current.status, JobStatus.IN_PROGRESS)
        finally:
            await worker.stop()

    async def test_job_failed_carries_its_code(self):
        async def handler(job: Job, ctx: JobContext):
            raise JobFailed("engine-busy", "Another run was active", detail="retry")

        worker = JobWorker(
            self.store, {"sync_run": handler}, queue=self.queue, recovery_interval_seconds=3600
        )
        worker.start()
        try:
            job = await self.store.create("sync_run", {}, "alice")
            await self.queue.put(job.id)
            failed = await self._wait_for(job.id, JobStatus.FAILED)
            assert failed.error is not None
            self.assertEqual(failed.error.code, "engine-busy")
            self.assertEqual(failed.error.detail, "retry")
        finally:
            await worker.stop()


if __name__ == "__main__":
    unittest.main()
