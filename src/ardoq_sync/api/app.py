"""Application factory: composes the gateway, core middleware and domain routers.

With ``ARDOQ_API_DATABRICKS_HOST`` set (production, ADR 0009) jobs live in Redis,
run as the Databricks sync job, and reads come from Unity Catalog. Otherwise the
in-memory store, stand-in handlers and seeded data serve development.
"""

import asyncio
import logging
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, AsyncGenerator, Callable, Dict, Mapping, Optional, Sequence, Tuple

from fastapi import APIRouter, Depends, FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.routing import Match
from starlette.types import Scope

from ardoq_sync.api.core.idempotency import (
    IdempotencyMiddleware,
    IdempotencyStore,
    InMemoryIdempotencyStore,
    RedisIdempotencyStore,
    RouteMatcher,
)
from ardoq_sync.api.core.jobs import (
    QUEUE_POLL_SECONDS,
    InMemoryJobStore,
    JobHandler,
    JobQueue,
    JobStore,
    JobWorker,
)
from ardoq_sync.api.core.querying import CursorCodec
from ardoq_sync.api.core.serving_switch import ServingSwitch
from ardoq_sync.api.core.store_pin import pin_store
from ardoq_sync.api.gateway.auth import GatewayAuthMiddleware, JwtVerifier, KeyResolver
from ardoq_sync.api.gateway.rate_limit import RateLimitMiddleware, TokenBucketLimiter
from ardoq_sync.api.gateway.request_context import RequestIdMiddleware
from ardoq_sync.api.gateway.security_headers import SecurityHeadersMiddleware
from ardoq_sync.api.problems import (
    ApiProblem,
    handle_api_problem,
    handle_http_exception,
    handle_unexpected_error,
    handle_validation_error,
)
from ardoq_sync.api.service import (
    ardoq_readiness,
    assessments,
    bff,
    health,
    jobs,
    operations,
    quality,
    records,
    review_pack_router,
    serving_status,
    site_rotations,
    sources,
)
from ardoq_sync.api.service.container import ServiceContainer, SyncEngine
from ardoq_sync.api.service.data import DataSource, ServiceData
from ardoq_sync.api.service.handlers import build_databricks_handlers, build_handlers
from ardoq_sync.api.service.serving_store import SwitchedData, lakebase_backend
from ardoq_sync.api.service.workspaces import WorkspacePolicy
from ardoq_sync.api.settings import ApiSettings
from ardoq_sync.mcp import http_transport as mcp_http
from ardoq_sync.mcp.gold_queries import GoldViews
from ardoq_sync.mcp.server import build_server
from ardoq_sync.publish_target import (
    API_PUBLISH_TARGET_SETTING,
    PUBLISH_TARGET_SETTING,
    PUBLISHING_OFF_CODE,
    publishing_off,
)
from ardoq_sync.utils.exceptions import ConfigurationError

logger = logging.getLogger(__name__)

PUBLIC_PATHS = frozenset({health.HEALTH_PATH, health.READY_PATH})
OPENAPI_PATH = "/api/v1/openapi.json"


ROUTERS: Sequence[APIRouter] = (
    health.router,
    serving_status.router,
    sources.router,
    jobs.router,
    operations.router,
    records.router,
    quality.router,
    site_rotations.router,
    ardoq_readiness.router,
    review_pack_router.router,
    assessments.router,
    bff.router,
)
# Mounted only when its setting is on; the contract documents it with the rest.
OPTIONAL_ROUTERS: Sequence[APIRouter] = (mcp_http.router,)


def route_matcher(routers: Sequence[APIRouter]) -> RouteMatcher:
    """True when the request fully matches a route (path and method).

    Built from the routers themselves: FastAPI's app-level route list wraps
    included routers in private types that this must not depend on.
    """
    routes = [r for router in routers for r in router.routes if isinstance(r, APIRoute)]

    def matches(scope: Scope) -> bool:
        return any(route.matches(scope)[0] is Match.FULL for route in routes)

    return matches


REDIS_ENTRA_SCOPE = "https://redis.azure.com/.default"
# Longer than the job queue's blocking read, so an empty queue is not a timeout.
REDIS_SOCKET_TIMEOUT_SECONDS = QUEUE_POLL_SECONDS + 10.0
REDIS_CONNECT_TIMEOUT_SECONDS = 10.0
API_WAREHOUSE_MAX_WAIT_SECONDS = 60


def _redis_client(settings: ApiSettings) -> Optional[Any]:
    if not settings.redis_url:
        return None
    import redis.asyncio as redis_asyncio

    # Stated here because the library's default differs by release: where it is
    # no longer than the queue's blocking read, every poll of an empty queue
    # ends as a read timeout.
    timeouts: Dict[str, Any] = {
        "socket_timeout": REDIS_SOCKET_TIMEOUT_SECONDS,
        "socket_connect_timeout": REDIS_CONNECT_TIMEOUT_SECONDS,
    }
    if settings.redis_auth != "entra":
        return redis_asyncio.from_url(settings.redis_url, **timeouts)
    from redis_entraid.cred_provider import create_from_default_azure_credential

    # Renews the token in the background and re-authenticates open connections.
    # The client is given the provider itself, beside the pool: ``from_url`` hands
    # it to the pool alone, the client then registers no callback for a renewed
    # token, and the library cancels the renewal.
    credential_provider = create_from_default_azure_credential((REDIS_ENTRA_SCOPE,))
    # Any: the library leaves the keyword arguments of the pool's ``from_url`` untyped.
    pools: Any = redis_asyncio.ConnectionPool
    pool = pools.from_url(settings.redis_url, credential_provider=credential_provider, **timeouts)
    client = redis_asyncio.Redis(connection_pool=pool, credential_provider=credential_provider)
    # A client given its pool leaves it open on close; this one made the pool.
    client.auto_close_connection_pool = True
    return client


def _idempotency_store(redis: Optional[Any]) -> IdempotencyStore:
    if redis is not None:
        return RedisIdempotencyStore(redis)
    logger.warning(
        "Using the in-memory idempotency store; it is only correct with a single replica."
    )
    return InMemoryIdempotencyStore()


@dataclass
class Backends:
    """What production mode replaces; any field left None falls back to development."""

    job_store: Optional[JobStore] = None
    job_queue: Optional[JobQueue] = None
    job_handlers: Optional[Mapping[str, JobHandler]] = None
    data: Optional[DataSource] = None
    engine: Optional[SyncEngine] = None
    # The canonical model's Gold views, for the MCP endpoint; None without a Gold schema.
    gold: Optional[GoldViews] = None
    # Chooses between the Lakebase copy and the SQL warehouse; None where the
    # warehouse alone serves (ADR 0057).
    serving: Optional[ServingSwitch] = None
    # Called when the application stops, to release what these backends hold open.
    closers: Tuple[Callable[[], None], ...] = ()


def production_backends(settings: ApiSettings, redis: Any) -> Backends:
    """Redis jobs, Databricks job handlers and Unity Catalog reads (ADR 0009)."""
    from ardoq_sync.api.core.redis_jobs import RedisJobQueue, RedisJobStore
    from ardoq_sync.api.service.unity_catalog_data import UnityCatalogData
    from ardoq_sync.store.databricks_jobs import DatabricksJobsClient
    from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
    from ardoq_sync.utils.databricks_auth import workspace_credential

    if not (
        settings.databricks_host
        and settings.sync_job_id
        and settings.sql_warehouse_id
        and settings.unity_catalog_schema
    ):
        raise ConfigurationError("Production backends need the Databricks settings.")
    credential = workspace_credential(
        settings.databricks_host,
        settings.databricks_client_id,
        settings.databricks_client_secret,
    )
    engine = DatabricksJobsClient(settings.databricks_host, settings.sync_job_id, credential)
    warehouse = SqlWarehouseClient(
        settings.databricks_host,
        settings.sql_warehouse_id,
        credential,
        max_wait_seconds=API_WAREHOUSE_MAX_WAIT_SECONDS,
    )
    gold_schema = settings.canonical_gold_schema
    warehouse_data = UnityCatalogData(warehouse, settings.unity_catalog_schema, gold_schema)
    data: DataSource = warehouse_data
    gold = GoldViews.over_warehouse(warehouse.execute, gold_schema) if gold_schema else None
    serving: Optional[ServingSwitch] = None
    closers: Tuple[Callable[[], None], ...] = (engine.close, warehouse.close)
    if settings.lakebase is not None:
        # The copy in Lakebase answers; the warehouse stays behind it (ADR 0057).
        # It is read with the same Databricks identity: no credential is added.
        copy = lakebase_backend(
            settings.databricks_host,
            credential,
            settings.lakebase,
            settings.unity_catalog_schema,
            gold_schema,
            settings.expose_mcp,
            warehouse_data,
        )
        serving = copy.switch
        data = SwitchedData(serving, copy.data, data)
        # The MCP tools' views are copied only where the tools are served.
        if gold is not None and gold_schema and settings.expose_mcp:
            gold = GoldViews.switched(
                serving,
                GoldViews.over_warehouse(copy.client.execute, gold_schema, copy.dialect),
                gold,
            )
        closers = (*copy.closers, *closers)
    return Backends(
        job_store=RedisJobStore(redis),
        job_queue=RedisJobQueue(redis),
        job_handlers=build_databricks_handlers(engine, settings.job_poll_seconds),
        data=data,
        engine=engine,
        gold=gold,
        serving=serving,
        closers=closers,
    )


def create_app(
    settings: ApiSettings,
    *,
    key_resolver: KeyResolver,
    idempotency_store: Optional[IdempotencyStore] = None,
    data: Optional[DataSource] = None,
    job_handlers: Optional[Mapping[str, JobHandler]] = None,
    rate_limiter: Optional[TokenBucketLimiter] = None,
    backends: Optional[Backends] = None,
) -> FastAPI:
    injected = data is not None or backends is not None
    if not (settings.production or settings.dev_seeded or injected):
        # A pod that lost its Databricks settings would otherwise serve fabricated
        # sources and pretend to run syncs.
        raise ConfigurationError(
            "ARDOQ_API_DATABRICKS_HOST is not set. Set it and the production settings, or "
            "set ARDOQ_API_DEV_SEEDED=true to serve seeded data for development."
        )
    redis = _redis_client(settings)
    if backends is None:
        backends = production_backends(settings, redis) if settings.production else Backends()
    if not settings.production:
        logger.warning(
            "Development mode: jobs use stand-in handlers and reads use seeded data. "
            "Set ARDOQ_API_DATABRICKS_HOST and the production settings for real runs."
        )
    if publishing_off(settings):
        # Said once, where an operator reads what the API was started with:
        # the sync reads its own setting, and the two must name one target.
        logger.warning(
            "%s is none: what is done in Ardoq is refused with 409 %s. The sync must be "
            "set the same (%s none).",
            API_PUBLISH_TARGET_SETTING,
            PUBLISHING_OFF_CODE,
            PUBLISH_TARGET_SETTING,
        )
    job_store: JobStore = backends.job_store or InMemoryJobStore()
    worker = JobWorker(
        job_store,
        job_handlers or backends.job_handlers or build_handlers(),
        queue=backends.job_queue,
    )
    store = idempotency_store or _idempotency_store(redis)
    container = ServiceContainer(
        settings=settings,
        codec=CursorCodec(settings.cursor_secret),
        jobs=job_store,
        worker=worker,
        data=data or backends.data or ServiceData.seeded(),
        idempotency=store,
        workspaces=(
            WorkspacePolicy.from_ids(settings.workspace_ids, settings.purgeable_workspace_ids)
            if settings.production
            else WorkspacePolicy.seeded()
        ),
        engine=backends.engine,
        serving=backends.serving,
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncGenerator[None, None]:
        if backends.engine is not None:
            # Refuse to start unless the job itself is the sync lock (ADR 0009).
            await asyncio.to_thread(backends.engine.require_single_concurrency)
        worker.start()
        if backends.serving is not None:
            # The copy's state is read behind the first requests, not under them.
            backends.serving.start()
        try:
            yield
        finally:
            await worker.stop()
            for close in backends.closers:
                await asyncio.to_thread(close)
            if redis is not None:
                # The client was made here, so its connection pool is closed here.
                await redis.aclose()

    async def one_store_a_request() -> None:
        # Every read of a request is answered by one store (ADR 0057). The task
        # that serves the request ends with it, and the pin with the task.
        pin_store()

    app = FastAPI(
        title="ardoq-sync API",
        version="1.0.0",
        lifespan=lifespan,
        dependencies=[Depends(one_store_a_request)],
        openapi_url=OPENAPI_PATH if settings.expose_docs else None,
        docs_url=None,
        redoc_url=None,
    )
    app.state.container = container

    for router in ROUTERS:
        app.include_router(router)
    if settings.expose_mcp:
        # Seeded Gold rows stand in only where seeded data does: in development.
        gold = backends.gold or (None if settings.production else GoldViews.seeded())
        app.state.mcp_server = build_server(
            container.data,
            gold,
            gold_schema=settings.canonical_gold_schema,
            read_schema=settings.unity_catalog_schema,
            publishing_off=publishing_off(settings),
            review_pack_seconds=settings.review_pack_seconds,
        )
        for router in OPTIONAL_ROUTERS:
            app.include_router(router)

    app.add_exception_handler(ApiProblem, handle_api_problem)
    app.add_exception_handler(StarletteHTTPException, handle_http_exception)
    app.add_exception_handler(RequestValidationError, handle_validation_error)
    app.add_exception_handler(Exception, handle_unexpected_error)

    # Starlette runs the last-added middleware first. Effective order, outermost in:
    # request ID -> security headers -> authentication -> rate limit -> idempotency.
    app.add_middleware(
        IdempotencyMiddleware,
        store=store,
        route_matcher=route_matcher(ROUTERS),
        ttl_seconds=settings.idempotency_ttl_seconds,
        lock_seconds=settings.idempotency_lock_seconds,
        max_body_bytes=settings.max_body_bytes,
    )
    if settings.enforce_rate_limit:
        limiter = rate_limiter or TokenBucketLimiter(settings.rate_limit_per_minute)
        # Also on the state: a route that carries several messages in one request
        # charges the rest of them itself.
        app.state.rate_limiter = limiter
        app.add_middleware(RateLimitMiddleware, limiter=limiter)
    app.add_middleware(
        GatewayAuthMiddleware,
        verifier=JwtVerifier(settings.jwt_issuer, settings.jwt_audience, key_resolver),
        public_paths=PUBLIC_PATHS,
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestIdMiddleware)
    return app
