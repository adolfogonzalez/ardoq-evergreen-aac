"""Production wiring (ADR 0009): the engine lock, the start-up guard and the backends."""

from dataclasses import replace
from typing import Any, List, Tuple
from unittest.mock import patch

import fakeredis
from _api_support import ADMIN, OPERATE, READ, ApiTestCase, auth

from ardoq_sync.api.app import (
    REDIS_CONNECT_TIMEOUT_SECONDS,
    REDIS_SOCKET_TIMEOUT_SECONDS,
    Backends,
    _redis_client,
    create_app,
    production_backends,
)
from ardoq_sync.api.core.jobs import QUEUE_POLL_SECONDS
from ardoq_sync.api.core.redis_jobs import RedisJobQueue, RedisJobStore
from ardoq_sync.api.service.data import ServiceData
from ardoq_sync.api.service.handlers import JOB_SYNC_RUN, OPERATIONS
from ardoq_sync.api.service.unity_catalog_data import UnityCatalogData
from ardoq_sync.api.service.workspaces import WorkspacePolicy
from ardoq_sync.store.databricks_jobs import DatabricksJobsClient
from ardoq_sync.utils.exceptions import ConfigurationError

SYNC = "/api/v1/sync-runs"
PURGE = "/api/v1/workspaces/ws-architecture/purges"
PURGE_BODY = {"confirm": "ws-architecture", "reason": "Workspace decommissioned"}


class FakeEngine:
    def __init__(self, active: bool = False, single: bool = True):
        self.active = active
        self.single = single

    def has_active_run(self):
        return self.active

    def require_single_concurrency(self):
        if not self.single:
            raise ConfigurationError("max_concurrent_runs must be 1")


class TestEngineLock(ApiTestCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.engine = FakeEngine()
        self.container.engine = self.engine

    async def test_requests_are_accepted_while_the_job_is_idle(self):
        response = await self.client.post(SYNC, headers=auth(OPERATE, key="e-1"), json={})
        self.assertEqual(response.status_code, 202)

    async def test_a_scheduled_run_makes_syncs_409(self):
        self.engine.active = True
        response = await self.client.post(SYNC, headers=auth(OPERATE, key="e-2"), json={})
        self.assertEqual(response.status_code, 409)
        problem = response.json()
        self.assertEqual(problem["code"], "sync-already-running")
        self.assertNotIn("links", problem)

    async def test_an_active_api_job_is_linked(self):
        self.engine.active = True
        running = await self.container.jobs.create(JOB_SYNC_RUN, {"source_ids": []}, "user-9")
        # Found among the unfinished jobs, without reading every job the store keeps.
        with patch.object(self.container.jobs, "all", side_effect=AssertionError("read all")):
            response = await self.client.post(SYNC, headers=auth(OPERATE, key="e-3"), json={})
        self.assertEqual(response.json()["links"]["running_job"], f"/api/v1/jobs/{running.id}")

    async def test_purges_wait_for_the_engine_too(self):
        self.engine.active = True
        response = await self.client.post(PURGE, headers=auth(ADMIN, key="e-4"), json=PURGE_BODY)
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["code"], "engine-busy")


class TestReadModelContract(ApiTestCase):
    async def test_missing_exposure_data_is_null(self):
        self.container.data = replace(ServiceData.seeded(10), evidence_records=[])
        response = await self.client.get("/api/v1/mobile/dashboard", headers=auth(READ))
        self.assertIsNone(response.json()["data"]["attention"]["exploited_exposures"])

    async def test_first_seen_at_is_neither_sortable_nor_filterable(self):
        base = "/api/v1/sources/aws/catalog-items"
        for query in ("sort=first_seen_at", "first_seen_at[gte]=2026-01-01T00:00:00Z"):
            with self.subTest(query=query):
                response = await self.client.get(f"{base}?{query}", headers=auth(READ))
                self.assertEqual(response.status_code, 400)
        items = (await self.client.get(base, headers=auth(READ))).json()["data"]
        self.assertTrue(all("first_seen_at" not in item for item in items))


class TestStartupGuard(ApiTestCase):
    async def test_a_pod_without_settings_refuses_to_serve_seeded_data(self):
        # Create_app served seeded data and stand-in syncs unasked.
        with self.assertRaises(ConfigurationError) as raised:
            create_app(self.settings, key_resolver=lambda token: None)
        self.assertIn("ARDOQ_API_DEV_SEEDED", str(raised.exception))
        with self.assertLogs("ardoq_sync.api.app", "WARNING") as logs:
            app = create_app(replace(self.settings, dev_seeded=True), key_resolver=lambda t: None)
        self.assertTrue(any("Development mode" in line for line in logs.output))
        self.assertEqual(app.state.container.workspaces, WorkspacePolicy.seeded())

    async def test_a_job_that_is_not_its_own_lock_stops_start_up(self):
        app = create_app(
            self.settings,
            key_resolver=lambda token: None,
            idempotency_store=self.store,
            backends=Backends(engine=FakeEngine(single=False)),
        )
        with self.assertRaises(ConfigurationError):
            async with app.router.lifespan_context(app):
                pass

    async def test_a_single_run_job_starts_the_worker(self):
        app = create_app(
            self.settings,
            key_resolver=lambda token: None,
            idempotency_store=self.store,
            backends=Backends(engine=FakeEngine()),
        )
        async with app.router.lifespan_context(app):
            self.assertTrue(app.state.container.worker.is_running)
        self.assertFalse(app.state.container.worker.is_running)


class TestProductionBackends(ApiTestCase):
    def _production_settings(self):
        return replace(
            self.settings,
            redis_url="rediss://cache:6380/0",
            databricks_host="https://adb-1.2.azuredatabricks.net",
            sync_job_id=4242,
            sql_warehouse_id="abc123",
            unity_catalog_schema="main.ardoq_sync",
            purgeable_workspace_ids=("ws-1",),
        )

    async def test_production_uses_redis_databricks_and_unity_catalog(self):
        redis = fakeredis.FakeAsyncRedis()
        with patch("azure.identity.DefaultAzureCredential"):
            backends = production_backends(self._production_settings(), redis)
        self.assertIsInstance(backends.job_store, RedisJobStore)
        self.assertIsInstance(backends.job_queue, RedisJobQueue)
        assert isinstance(backends.engine, DatabricksJobsClient)
        self.assertEqual(backends.engine.job_id, 4242)
        self.assertIsInstance(backends.data, UnityCatalogData)
        self.assertEqual(set(backends.job_handlers or {}), set(OPERATIONS))
        await redis.aclose()

    def test_entra_redis_uses_a_token_credential_provider(self):
        settings = replace(self.settings, redis_url="rediss://cache:10000", redis_auth="entra")
        # The library's own provider and client, not doubles: a double of
        # ``from_url`` hid that the client it returns never hears of a renewed token.
        import redis_entraid.cred_provider

        # Any: the library ships no types.
        cred_provider: Any = redis_entraid.cred_provider
        made: List[Tuple[Tuple[str, ...], Any]] = []
        real: Any = cred_provider.create_from_default_azure_credential

        def factory(scopes: Tuple[str, ...]) -> Any:
            made.append((scopes, real(scopes)))
            return made[-1][1]

        with patch.object(cred_provider, "create_from_default_azure_credential", factory):
            client = _redis_client(settings)
        assert client is not None
        self.assertEqual(len(made), 1)
        scopes, provider = made[0]
        self.assertEqual(scopes, ("https://redis.azure.com/.default",))
        kwargs: Any = client.connection_pool.connection_kwargs
        self.assertEqual(
            (
                kwargs["host"],
                kwargs["port"],
                kwargs["credential_provider"],
                kwargs["socket_timeout"],
                kwargs["socket_connect_timeout"],
            ),
            (
                "cache",
                10000,
                provider,
                REDIS_SOCKET_TIMEOUT_SECONDS,
                REDIS_CONNECT_TIMEOUT_SECONDS,
            ),
        )
        # A renewed token reaches the open connections, and closing the client
        # closes the pool it made.
        self.assertIsNotNone(provider._listener.on_next)
        self.assertIsNotNone(provider._listener.on_error)
        self.assertTrue(client.auto_close_connection_pool)

    def test_password_redis_uses_the_url_alone(self):
        settings = replace(self.settings, redis_url="rediss://:key@cache:6380/0")
        with patch("redis.asyncio.from_url") as from_url:
            _redis_client(settings)
        from_url.assert_called_once_with(
            "rediss://:key@cache:6380/0",
            socket_timeout=REDIS_SOCKET_TIMEOUT_SECONDS,
            socket_connect_timeout=REDIS_CONNECT_TIMEOUT_SECONDS,
        )
        # A blocking read of the empty queue must return before the socket gives up.
        self.assertGreater(REDIS_SOCKET_TIMEOUT_SECONDS, QUEUE_POLL_SECONDS)
        self.assertIsNone(_redis_client(replace(self.settings, redis_url=None)))

    async def test_production_signs_in_as_a_configured_service_principal(self):
        settings = replace(
            self._production_settings(),
            databricks_host="https://dbc-1a2b3c4d-5e6f.cloud.databricks.com",
            databricks_client_id="client",
            databricks_client_secret="s" * 8,
        )
        with patch("ardoq_sync.utils.databricks_auth.workspace_credential") as chosen:
            production_backends(settings, fakeredis.FakeAsyncRedis())
        chosen.assert_called_once_with(settings.databricks_host, "client", "s" * 8)

    async def test_production_backends_need_the_settings(self):
        with self.assertRaises(ConfigurationError):
            production_backends(self.settings, None)

    async def test_create_app_wires_injected_backends(self):
        redis = fakeredis.FakeAsyncRedis()
        engine = FakeEngine()
        app = create_app(
            self.settings,
            key_resolver=lambda token: None,
            idempotency_store=self.store,
            backends=Backends(
                job_store=RedisJobStore(redis), job_queue=RedisJobQueue(redis), engine=engine
            ),
        )
        container = app.state.container
        self.assertIs(container.engine, engine)
        self.assertIsInstance(container.jobs, RedisJobStore)
        await redis.aclose()
