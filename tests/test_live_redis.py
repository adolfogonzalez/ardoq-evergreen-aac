"""Opt-in live test of the API's job store on a real Redis.

Skipped unless ``ARDOQ_LIVE_REDIS_URL`` is set (``docs/testing.md``). With
``ARDOQ_LIVE_REDIS_AUTH=entra`` the client signs in with the Azure identity of
whoever runs the test, which needs a data access policy on the cache; otherwise
the URL alone is used. The client is the one the API builds.

The store's keys are fixed, so the cache must not be one a running API uses: the
test refuses to start while a job is queued or active, and removes its own job.
"""

import asyncio
import time
import unittest
from types import SimpleNamespace
from typing import Any, cast

from _live import REDIS_AUTH, REDIS_URL, have, setting

from ardoq_sync.api.app import REDIS_SOCKET_TIMEOUT_SECONDS, _redis_client
from ardoq_sync.api.core.jobs import QUEUE_POLL_SECONDS, JobConflict, JobStatus
from ardoq_sync.api.core.redis_jobs import (
    ACTIVE_SET_KEY,
    INDEX_KEY,
    QUEUE_KEY,
    RedisJobQueue,
    RedisJobStore,
    _job_key,
)
from ardoq_sync.api.settings import ApiSettings

requires_redis = unittest.skipUnless(have(REDIS_URL), f"set {REDIS_URL} to run")

LOCK = "live-suite"


@requires_redis
class LiveRedisJobs(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        settings = SimpleNamespace(redis_url=setting(REDIS_URL), redis_auth=setting(REDIS_AUTH))
        client = _redis_client(cast(ApiSettings, settings))
        assert client is not None
        self.redis: Any = client
        self.addAsyncCleanup(self.redis.aclose)
        self.assertTrue(await self.redis.ping())
        busy = await self.redis.llen(QUEUE_KEY) + await self.redis.scard(ACTIVE_SET_KEY)
        if busy:
            self.fail("The cache holds a queued or active job: it belongs to a running API.")
        self.store = RedisJobStore(self.redis)
        self.queue = RedisJobQueue(self.redis)

    async def remove(self, job_id: str) -> None:
        await self.redis.delete(_job_key(job_id))
        await self.redis.zrem(INDEX_KEY, job_id)
        await self.redis.lrem(QUEUE_KEY, 0, job_id)

    async def test_a_job_is_created_queued_claimed_and_completed(self) -> None:
        job = await self.store.create("sync_run", {"source_ids": ["aws"]}, "live-suite", (LOCK,))
        self.addAsyncCleanup(self.remove, job.id)
        self.assertEqual(await self.store.get(job.id), job)
        self.assertIn(job.id, [listed.id for listed in await self.store.all()])
        with self.assertRaises(JobConflict):
            await self.store.create("sync_run", {}, "live-suite", (LOCK,))
        self.assertEqual(await self.queue.get(), job.id)
        claimed = await self.store.claim(job.id, "live-suite-worker", 60)
        assert claimed is not None
        self.assertEqual(claimed.status, JobStatus.IN_PROGRESS)
        await self.store.transition(job.id, JobStatus.COMPLETED)
        loaded = await self.store.get(job.id)
        assert loaded is not None
        self.assertEqual(loaded.status, JobStatus.COMPLETED)
        # The lock went with the job: the same key admits another.
        again = await self.store.create("sync_run", {}, "live-suite", (LOCK,))
        self.addAsyncCleanup(self.remove, again.id)
        self.assertEqual(await self.queue.get(), again.id)
        await self.store.transition(again.id, JobStatus.CANCELLED)
        self.assertEqual(await self.redis.scard(ACTIVE_SET_KEY), 0)

    async def test_a_poll_of_the_empty_queue_returns_without_a_timeout(self) -> None:
        # The blocking read outlasts the library's default socket timeout in some
        # releases; the client states one longer than the poll.
        started = time.monotonic()
        self.assertIsNone(await asyncio.wait_for(self.queue.get(), REDIS_SOCKET_TIMEOUT_SECONDS))
        self.assertGreaterEqual(time.monotonic() - started, QUEUE_POLL_SECONDS - 1)


if __name__ == "__main__":
    unittest.main()
