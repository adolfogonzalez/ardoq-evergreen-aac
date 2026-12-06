import asyncio
import json
from unittest.mock import patch

from _api_support import OPERATE, READ, ApiTestCase, auth, drain

DASHBOARD = "/api/v1/mobile/dashboard"
MOBILE_PAYLOAD_BUDGET_BYTES = 2_048


class TestMobileDashboard(ApiTestCase):
    async def test_one_call_returns_the_whole_screen(self):
        await self.client.post("/api/v1/sync-runs", headers=auth(OPERATE, key="b-1"), json={})
        await drain(self.container.worker)
        response = await self.client.get(DASHBOARD, headers=auth(READ))
        self.assertEqual(response.status_code, 200)
        data = response.json()["data"]
        self.assertEqual(set(data), {"sync", "active_jobs", "attention", "sources"})
        self.assertEqual(data["sync"]["status"], "completed")
        self.assertEqual(data["sources"]["total"], 6)
        self.assertEqual(data["attention"]["exploited_exposures"], 3)
        self.assertLess(len(response.content), MOBILE_PAYLOAD_BUDGET_BYTES)

    async def test_the_job_list_is_read_once_per_request(self):
        # Three helpers each read every job record from Redis.
        jobs = self.container.jobs
        with patch.object(jobs, "all", wraps=jobs.all) as read_all:
            response = await self.client.get(DASHBOARD, headers=auth(READ))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(read_all.await_count, 1)

    def _expire_the_dashboard(self) -> None:
        self.container.mobile.clear()

    async def test_polls_that_arrive_together_share_one_build(self) -> None:
        jobs = self.container.jobs
        with patch.object(jobs, "all", wraps=jobs.all) as read_all:
            responses = await asyncio.gather(
                *(self.client.get(DASHBOARD, headers=auth(READ)) for _ in range(5))
            )
        self.assertEqual({response.status_code for response in responses}, {200})
        self.assertEqual(len({response.headers["etag"] for response in responses}), 1)
        self.assertEqual(read_all.await_count, 1)

    async def test_the_dashboard_is_kept_for_the_build_time(self) -> None:
        from ardoq_sync.api.service import bff, container

        self.assertEqual(container.MOBILE_BUILD_SECONDS, 5.0)
        self.assertLess(container.MOBILE_BUILD_SECONDS, bff.MOBILE_CACHE_SECONDS)

    async def test_polls_within_the_build_time_share_one_set_of_reads(self) -> None:
        # Every poll read the whole job list and the newest threat intelligence
        # envelope, megabytes of it, however many phones were polling.
        jobs, data = self.container.jobs, self.container.data
        with (
            patch.object(jobs, "all", wraps=jobs.all) as read_all,
            patch.object(data, "latest_evidence", wraps=data.latest_evidence) as evidence,
        ):
            first = await self.client.get(DASHBOARD, headers=auth(READ))
            second = await self.client.get(DASHBOARD, headers=auth(READ, subject="someone-else"))
            self.assertEqual(first.json()["data"], second.json()["data"])
            self.assertEqual(first.headers["etag"], second.headers["etag"])
            self.assertEqual((read_all.await_count, evidence.await_count), (1, 1))
            # Once it is older than the build time it is built again.
            self._expire_the_dashboard()
            await self.client.get(DASHBOARD, headers=auth(READ))
            self.assertEqual((read_all.await_count, evidence.await_count), (2, 2))

    async def test_etag_revalidation_and_private_caching(self):
        first = await self.client.get(DASHBOARD, headers=auth(READ))
        self.assertTrue(first.headers["etag"].startswith('W/"'))
        self.assertEqual(first.headers["cache-control"], "private, max-age=15")
        self.assertEqual(first.headers["vary"], "Authorization")

        unchanged = await self.client.get(
            DASHBOARD, headers={**auth(READ), "If-None-Match": first.headers["etag"]}
        )
        self.assertEqual(unchanged.status_code, 304)
        self.assertEqual(unchanged.content, b"")

        await self.client.post("/api/v1/sync-runs", headers=auth(OPERATE, key="b-2"), json={})
        await drain(self.container.worker)
        self._expire_the_dashboard()
        changed = await self.client.get(
            DASHBOARD, headers={**auth(READ), "If-None-Match": first.headers["etag"]}
        )
        self.assertEqual(changed.status_code, 200)
        self.assertNotEqual(changed.headers["etag"], first.headers["etag"])
        json.loads(changed.content)


class TestWebOverviewCache(ApiTestCase):
    async def test_polls_within_the_cache_time_share_one_set_of_reads(self):
        from ardoq_sync.api.service import bff

        path = "/api/v1/web/operations-overview"
        with patch.object(
            self.container.data, "environments", wraps=self.container.data.environments
        ) as environments:
            first = await self.client.get(path, headers=auth(READ))
            second = await self.client.get(path, headers=auth(READ, subject="someone-else"))
            self.assertEqual(first.status_code, 200)
            self.assertEqual(first.json()["data"], second.json()["data"])
            self.assertEqual(environments.call_count, 1)
            # Once it is older than the cache time it is built again.
            assert self.container.overview is not None
            built, data = self.container.overview
            self.container.overview = (built - bff.WEB_OVERVIEW_CACHE_SECONDS, data)
            await self.client.get(path, headers=auth(READ))
            self.assertEqual(environments.call_count, 2)

    async def test_concurrent_overview_failures_coalesce_and_short_circuit(self):
        from ardoq_sync.api.service import bff

        path = "/api/v1/web/operations-overview"
        attempts = {"n": 0}

        async def broken():
            attempts["n"] += 1
            await asyncio.sleep(0.01)
            raise RuntimeError("warehouse timeout")

        with (
            patch.object(self.container.data, "environments", broken),
            self.assertLogs("ardoq_sync.api.problems", "ERROR"),
        ):
            responses = await asyncio.gather(
                *(self.client.get(path, headers=auth(READ)) for _ in range(4))
            )
            follow_up = await self.client.get(path, headers=auth(READ))
        self.assertEqual([r.status_code for r in responses], [500, 500, 500, 500])
        self.assertEqual(follow_up.status_code, 500)
        self.assertEqual(attempts["n"], 1)

        assert self.container.overview_failure is not None
        failed_at, error = self.container.overview_failure
        self.container.overview_failure = (failed_at - bff.WEB_OVERVIEW_FAILURE_SECONDS, error)
        self.assertIsNone(self.container.overview_in_flight)
        recovered = await self.client.get(path, headers=auth(READ))
        self.assertEqual(recovered.status_code, 200)
