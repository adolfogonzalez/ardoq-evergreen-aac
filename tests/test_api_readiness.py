import asyncio
import unittest
from dataclasses import replace
from unittest.mock import AsyncMock, patch

from _api_support import ApiTestCase

from ardoq_sync.api.core.idempotency import RedisIdempotencyStore
from ardoq_sync.api.service import health

PROBLEM_JSON = "application/problem+json"


class TestReadiness(ApiTestCase):
    async def test_ready_is_public_and_reports_its_checks(self):
        response = await self.client.get("/readyz")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {
                "status": "ready",
                "checks": {"jobWorker": True, "idempotencyStore": True},
            },
        )
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    async def test_an_unreachable_store_is_a_problem_naming_only_the_check(self):
        with patch.object(self.store, "ping", AsyncMock(side_effect=ConnectionError("10.0.0.5"))):
            response = await self.client.get("/readyz")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.headers["Content-Type"], PROBLEM_JSON)
        body = response.json()
        self.assertEqual(body["code"], "not-ready")
        self.assertEqual(body["detail"], "Unavailable: idempotencyStore")
        self.assertNotIn("10.0.0.5", response.text)

    async def test_a_hung_store_times_out(self):
        async def hang():
            await asyncio.sleep(5)

        with (
            patch.object(health, "READY_TIMEOUT_SECONDS", 0.01),
            patch.object(self.store, "ping", hang),
        ):
            response = await self.client.get("/readyz")
        self.assertEqual(response.status_code, 503)

    async def test_the_store_is_pinged_at_most_once_a_second(self):
        # The public probe pinged Redis on every call.
        ping = AsyncMock()
        with patch.object(self.store, "ping", ping):
            for _ in range(5):
                self.assertEqual((await self.client.get("/readyz")).status_code, 200)
        self.assertEqual(ping.await_count, 1)

    async def test_a_stopped_worker_is_not_ready(self):
        await self.container.worker.stop()
        response = await self.client.get("/readyz")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["detail"], "Unavailable: jobWorker")
        self.container.worker.start()

    async def test_liveness_stays_up_when_not_ready(self):
        with patch.object(self.store, "ping", AsyncMock(side_effect=ConnectionError())):
            self.assertEqual((await self.client.get("/healthz")).status_code, 200)


class TestRedisLifecycle(ApiTestCase):
    async def test_the_app_closes_the_redis_client_it_made(self):
        # The lifespan never closed the client's connection pool.
        from ardoq_sync.api import app as api_app

        redis = AsyncMock()
        with patch.object(api_app, "_redis_client", return_value=redis):
            app = api_app.create_app(
                replace(self.settings, dev_seeded=True),
                key_resolver=lambda token: None,
                idempotency_store=self.store,
            )
        async with app.router.lifespan_context(app):
            redis.aclose.assert_not_awaited()
        redis.aclose.assert_awaited_once_with()


class TestRedisPing(unittest.IsolatedAsyncioTestCase):
    async def test_ping_reaches_redis(self):
        redis = AsyncMock()
        await RedisIdempotencyStore(redis).ping()
        redis.ping.assert_awaited_once()


if __name__ == "__main__":
    unittest.main()
