"""Long-running operations: each creates a job and returns 202 Accepted."""

import asyncio
import weakref
from typing import Any, Dict, List, Literal, Optional

import anyio
from fastapi import APIRouter, Path
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.requests import Request

from ardoq_sync.api.core.expiring import ExpiringValues
from ardoq_sync.api.core.idempotency import (
    IDEMPOTENCY_COMMIT_SCOPE_KEY,
    POLICY_REQUIRED,
    StoredResponse,
)
from ardoq_sync.api.core.jobs import Job, JobConflict
from ardoq_sync.api.envelope import envelope
from ardoq_sync.api.gateway.principal import Principal
from ardoq_sync.api.problems import ApiProblem
from ardoq_sync.api.service import source_catalog
from ardoq_sync.api.service.authorization import AdminPrincipal, OperatePrincipal
from ardoq_sync.api.service.container import (
    ServiceContainer,
    SyncEngine,
    container_of,
    require_ardoq,
)
from ardoq_sync.api.service.handlers import (
    JOB_INTEL_ENRICHMENT,
    JOB_IRIUSRISK_MIGRATION,
    JOB_SOURCE_RESYNC,
    JOB_SYNC_RUN,
    JOB_WORKSPACE_ARCHIVE,
    JOB_WORKSPACE_BACKUP,
    JOB_WORKSPACE_DELETION,
    JOB_WORKSPACE_PURGE,
    JOB_WORKSPACE_RESTORE,
)
from ardoq_sync.api.service.views import job_location, job_record
from ardoq_sync.utils.logging import AuditLogger

router = APIRouter(prefix="/api/v1", tags=["operations"])

POLL_INTERVAL_SECONDS = 2
WORKSPACE_ID = Path(pattern=r"^[A-Za-z0-9_-]{1,128}$")
SOURCE_ID = Path(pattern=r"^[a-z0-9_]{1,64}$")
# Every operation here runs as the same Databricks job and changes the same
# unlocked state file, so each takes this key and only one may be active at a time,
# whatever its kind. The job store takes it in the step that creates the job; a
# check made before that could be passed by two requests at once.
ENGINE_CONCURRENCY_KEY = "engine"
SYNC_CONCURRENCY_KEY = "sync"
ENGINE_CHECK_THREADS = 4
ENGINE_STATUS_CACHE_SECONDS = 5.0
ENGINE_STATUS_FAILURE_SECONDS = 5.0
_engine_limiters: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, anyio.CapacityLimiter]" = (
    weakref.WeakKeyDictionary()
)
_engine_caches: "weakref.WeakKeyDictionary[Any, ExpiringValues]" = weakref.WeakKeyDictionary()
_audit = AuditLogger("OperationsApi")


class SyncRunCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_ids: Optional[List[str]] = Field(
        default=None,
        min_length=1,
        max_length=50,
        description="Sources to sync; omit to sync every enabled source.",
    )
    reason: Optional[str] = Field(default=None, max_length=500)


class WorkspacePurgeCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm: str = Field(max_length=128, description="Must equal the workspace ID.")
    reason: str = Field(min_length=10, max_length=500)


class ReasonOnly(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: Optional[str] = Field(default=None, max_length=500)


class BackupCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["auto", "full"] = "auto"


class RestoreCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm: str = Field(max_length=128, description="Must equal the workspace ID.")
    target: Optional[str] = Field(
        default=None,
        pattern=r"^([0-9]{8}T[0-9]{6}Z|latest)$",
        description="Backup stamp YYYYMMDDThhmmssZ, or latest (the default).",
    )
    environment: Optional[int] = Field(
        default=None,
        ge=1,
        le=10,
        description="Priority of the Ardoq environment to restore; omit for the highest priority.",
    )
    reason: str = Field(min_length=10, max_length=500)


class IntelEnrichmentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    providers: Optional[List[Literal["gti", "sentinel"]]] = Field(
        default=None,
        min_length=1,
        max_length=2,
        description="Providers to use; omit for every enabled provider.",
    )
    reason: Optional[str] = Field(default=None, max_length=500)


def _ignore_background_error(done: "asyncio.Future[Any]") -> None:
    if not done.cancelled():
        done.exception()


async def _has_active_run(engine: SyncEngine) -> bool:
    """Checks whether the sync job has an active run, on a dedicated thread pool and
    cached briefly so slow Databricks retries never starve token checks or workers."""
    loop = asyncio.get_running_loop()
    limiter = _engine_limiters.get(loop)
    if limiter is None:
        limiter = _engine_limiters[loop] = anyio.CapacityLimiter(ENGINE_CHECK_THREADS)

    async def load() -> bool:
        return await anyio.to_thread.run_sync(engine.has_active_run, limiter=limiter)

    try:
        cache = _engine_caches.get(engine)
        if cache is None:
            cache = _engine_caches[engine] = ExpiringValues(
                ENGINE_STATUS_CACHE_SECONDS, 1, failure_seconds=ENGINE_STATUS_FAILURE_SECONDS
            )
    except TypeError:
        return await load()
    active: bool = await cache.get("active", load)
    return active


async def _refuse_if_engine_busy(container: ServiceContainer, conflict_code: str) -> None:
    """409 while the sync job has an active run, scheduled or requested (ADR 0009)."""
    if container.engine is None or not await _has_active_run(container.engine):
        return
    # Only the jobs that are not finished: every job the store keeps was read and
    # validated here to find them.
    active = await container.jobs.active()
    links: Dict[str, str] = {}
    if active:
        links["running_job"] = job_location(max(active, key=lambda j: j.created_at).id)
    raise ApiProblem(
        409,
        conflict_code,
        "A conflicting operation is already running",
        detail="The sync job has an active run; retry after it finishes.",
        links=links or None,
    )


def _accepted(request: Request, job: Job) -> JSONResponse:
    return JSONResponse(
        jsonable_encoder(envelope(request, job_record(job))),
        status_code=202,
        headers={"Location": job_location(job.id), "Retry-After": str(POLL_INTERVAL_SECONDS)},
    )


async def _create(
    request: Request,
    container: ServiceContainer,
    job_type: str,
    request_body: Dict[str, Any],
    principal: Principal,
    concurrency_key: str,
    conflict_code: str,
    engine_busy_code: str = "engine-busy",
) -> Job:
    """Creates and queues the job, holding ``concurrency_key`` and the engine's key.

    409 ``conflict_code`` when a job of the same kind is active (``concurrency_key``
    is held), and 409 ``engine_busy_code`` when any other engine operation is.
    """

    job_committed = False

    async def _create_and_queue() -> Job:
        nonlocal job_committed
        created = await container.jobs.create(
            job_type,
            request_body,
            principal.subject,
            concurrency_keys=(concurrency_key, ENGINE_CONCURRENCY_KEY),
        )
        job_committed = True
        await container.worker.queue_created(created)
        return created

    commit = asyncio.ensure_future(_create_and_queue())
    commit.add_done_callback(_ignore_background_error)

    async def _recover_stored_response() -> Optional[StoredResponse]:
        if not commit.done():
            wait_budget = 2.0 if job_committed else 0.1
            try:
                await asyncio.wait_for(asyncio.shield(commit), timeout=wait_budget)
            except asyncio.TimeoutError:
                if not job_committed:
                    commit.cancel()
                return None
        committed_job = await commit
        accepted = _accepted(request, committed_job)
        raw_headers = tuple((bytes(k).lower(), bytes(v)) for k, v in accepted.raw_headers)
        return StoredResponse(accepted.status_code, raw_headers, bytes(accepted.body))

    request.scope[IDEMPOTENCY_COMMIT_SCOPE_KEY] = _recover_stored_response
    try:
        return await asyncio.shield(commit)
    except JobConflict as e:
        same_kind = e.key == concurrency_key
        raise ApiProblem(
            409,
            conflict_code if same_kind else engine_busy_code,
            "A conflicting operation is already running",
            detail="Poll the running job; retry after it finishes.",
            links={"running_job": job_location(e.existing_job_id)},
        ) from e


def _require_confirmation(workspace_id: str, confirm: str) -> None:
    if confirm != workspace_id:
        raise ApiProblem(
            422,
            "confirmation-mismatch",
            "Confirmation does not match",
            detail="Set 'confirm' to the workspace ID to authorise this destructive operation.",
        )


async def _workspace_job(
    request: Request,
    principal: Principal,
    job_type: str,
    workspace_id: str,
    request_body: Dict[str, Any],
    destructive: bool,
    action: str,
) -> JSONResponse:
    """One operation per workspace, and none while another engine operation is
    active or the sync job has a run."""
    container = container_of(request)
    await _refuse_if_engine_busy(container, "engine-busy")
    job = await _create(
        request,
        container,
        job_type,
        {"workspace_id": workspace_id, **request_body},
        principal,
        f"workspace:{workspace_id}",
        "workspace-operation-in-progress",
    )
    _audit.log(
        f"workspace.{action}.requested",
        job_id=job.id,
        workspace_id=workspace_id,
        client=principal.client_id,
        destructive=destructive,
    )
    return _accepted(request, job)


@router.post(
    "/sync-runs",
    status_code=202,
    summary="Start a sync run",
    openapi_extra={"x-idempotency": POLICY_REQUIRED},
)
async def create_sync_run(
    request: Request,
    body: SyncRunCreate,
    principal: OperatePrincipal,
) -> JSONResponse:
    container = container_of(request)
    known = {s["id"] for s in await container.data.source_records() if s.get("enabled")}
    # Omitted means every enabled source: the engine decides, so sources that publish
    # no catalog items and link reconciliation are included.
    requested = body.source_ids
    unknown = sorted(set(requested or ()) - known)
    if unknown:
        raise ApiProblem(
            422,
            "unknown-source",
            "Unknown or disabled source",
            detail=f"Not syncable: {', '.join(unknown)[:200]}.",
        )
    await _refuse_if_engine_busy(container, "sync-already-running")
    job = await _create(
        request,
        container,
        JOB_SYNC_RUN,
        {"source_ids": requested, "reason": body.reason},
        principal,
        SYNC_CONCURRENCY_KEY,
        "sync-already-running",
        "sync-already-running",
    )
    _audit.log(
        "sync_run.requested",
        job_id=job.id,
        client=principal.client_id,
        sources=len(requested) if requested else "all",
    )
    return _accepted(request, job)


@router.post(
    "/sources/{source_id}/resyncs",
    status_code=202,
    summary="Force a full catalog resync for a native-delta source",
    openapi_extra={"x-idempotency": POLICY_REQUIRED},
)
async def create_source_resync(
    request: Request,
    body: ReasonOnly,
    principal: OperatePrincipal,
    source_id: str = SOURCE_ID,
) -> JSONResponse:
    container = container_of(request)
    source = source_catalog.by_id(source_id)
    enabled = {s["id"] for s in await container.data.source_records() if s.get("enabled")}
    if source is None or source_id not in enabled:
        raise ApiProblem(
            404, "not-found", "source not found", detail=f"No enabled source '{source_id}'."
        )
    if source["sync_mode"] != "native_delta":
        raise ApiProblem(
            422,
            "source-not-resyncable",
            "Source cannot be resynced",
            detail="Only native-delta sources keep a change window to reset; "
            "sync other sources with POST /api/v1/sync-runs.",
        )
    await _refuse_if_engine_busy(container, "sync-already-running")
    job = await _create(
        request,
        container,
        JOB_SOURCE_RESYNC,
        {"source_ids": [source_id], "reason": body.reason},
        principal,
        SYNC_CONCURRENCY_KEY,
        "sync-already-running",
        "sync-already-running",
    )
    _audit.log(
        "source_resync.requested", job_id=job.id, source=source_id, client=principal.client_id
    )
    return _accepted(request, job)


@router.post(
    "/workspaces/{workspace_id}/purges",
    status_code=202,
    summary="Archive and purge a workspace",
    openapi_extra={"x-idempotency": POLICY_REQUIRED},
)
async def create_workspace_purge(
    request: Request,
    body: WorkspacePurgeCreate,
    principal: AdminPrincipal,
    workspace_id: str = WORKSPACE_ID,
) -> JSONResponse:
    container = container_of(request)
    require_ardoq(container, "A workspace purge")
    container.workspaces.require(workspace_id, destructive=True)
    _require_confirmation(workspace_id, body.confirm)
    return await _workspace_job(
        request,
        principal,
        JOB_WORKSPACE_PURGE,
        workspace_id,
        {"reason": body.reason},
        True,
        "purge",
    )


@router.post(
    "/workspaces/{workspace_id}/deletions",
    status_code=202,
    summary="Archive and delete a workspace",
    openapi_extra={"x-idempotency": POLICY_REQUIRED},
)
async def create_workspace_deletion(
    request: Request,
    body: WorkspacePurgeCreate,
    principal: AdminPrincipal,
    workspace_id: str = WORKSPACE_ID,
) -> JSONResponse:
    container = container_of(request)
    require_ardoq(container, "A workspace deletion")
    container.workspaces.require(workspace_id, destructive=True)
    _require_confirmation(workspace_id, body.confirm)
    return await _workspace_job(
        request,
        principal,
        JOB_WORKSPACE_DELETION,
        workspace_id,
        {"reason": body.reason},
        True,
        "deletion",
    )


@router.post(
    "/workspaces/{workspace_id}/restores",
    status_code=202,
    summary="Restore a workspace to a point in time",
    openapi_extra={"x-idempotency": POLICY_REQUIRED},
)
async def create_restore(
    request: Request,
    body: RestoreCreate,
    principal: AdminPrincipal,
    workspace_id: str = WORKSPACE_ID,
) -> JSONResponse:
    container = container_of(request)
    require_ardoq(container, "A workspace restore")
    container.workspaces.require(workspace_id, destructive=True)
    _require_confirmation(workspace_id, body.confirm)
    return await _workspace_job(
        request,
        principal,
        JOB_WORKSPACE_RESTORE,
        workspace_id,
        {"target": body.target or "latest", "environment": body.environment, "reason": body.reason},
        True,
        "restore",
    )


@router.post(
    "/workspaces/{workspace_id}/backups",
    status_code=202,
    summary="Back up a workspace",
    openapi_extra={"x-idempotency": POLICY_REQUIRED},
)
async def create_backup(
    request: Request,
    body: BackupCreate,
    principal: OperatePrincipal,
    workspace_id: str = WORKSPACE_ID,
) -> JSONResponse:
    container = container_of(request)
    require_ardoq(container, "A workspace backup")
    container.workspaces.require(workspace_id)
    return await _workspace_job(
        request,
        principal,
        JOB_WORKSPACE_BACKUP,
        workspace_id,
        {"kind": body.kind},
        False,
        "backup",
    )


@router.post(
    "/workspaces/{workspace_id}/archives",
    status_code=202,
    summary="Export a workspace to a legacy archive and HTML ledger",
    openapi_extra={"x-idempotency": POLICY_REQUIRED},
)
async def create_archive(
    request: Request,
    body: ReasonOnly,
    principal: OperatePrincipal,
    workspace_id: str = WORKSPACE_ID,
) -> JSONResponse:
    container = container_of(request)
    require_ardoq(container, "A workspace archive")
    container.workspaces.require(workspace_id)
    return await _workspace_job(
        request,
        principal,
        JOB_WORKSPACE_ARCHIVE,
        workspace_id,
        {"reason": body.reason},
        False,
        "archive",
    )


@router.post(
    "/iriusrisk-library-migrations",
    status_code=202,
    summary="Migrate the IriusRisk threat library into Ardoq",
    openapi_extra={"x-idempotency": POLICY_REQUIRED},
)
async def create_iriusrisk_library_migration(
    request: Request,
    body: ReasonOnly,
    principal: AdminPrincipal,
) -> JSONResponse:
    container = container_of(request)
    require_ardoq(container, "The IriusRisk threat library migration")
    await _refuse_if_engine_busy(container, "engine-busy")
    job = await _create(
        request,
        container,
        JOB_IRIUSRISK_MIGRATION,
        {"reason": body.reason},
        principal,
        JOB_IRIUSRISK_MIGRATION,
        "operation-in-progress",
    )
    _audit.log("iriusrisk_migration.requested", job_id=job.id, client=principal.client_id)
    return _accepted(request, job)


@router.post(
    "/intel-enrichments",
    status_code=202,
    summary="Run threat-intelligence enrichment",
    openapi_extra={"x-idempotency": POLICY_REQUIRED},
)
async def create_intel_enrichment(
    request: Request,
    body: IntelEnrichmentCreate,
    principal: OperatePrincipal,
) -> JSONResponse:
    container = container_of(request)
    await _refuse_if_engine_busy(container, "engine-busy")
    providers = sorted(set(body.providers)) if body.providers else None
    job = await _create(
        request,
        container,
        JOB_INTEL_ENRICHMENT,
        {"providers": providers, "reason": body.reason},
        principal,
        JOB_INTEL_ENRICHMENT,
        "operation-in-progress",
    )
    _audit.log(
        "intel_enrichment.requested",
        job_id=job.id,
        client=principal.client_id,
        providers=",".join(providers or ["all"]),
    )
    return _accepted(request, job)
