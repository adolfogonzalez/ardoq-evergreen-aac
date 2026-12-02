"""Backend-for-frontend aggregation.

One mobile request replaces five calls (latest sync, active jobs, failures,
sources, exposures) and returns only what the on-call screen shows.
"""

import asyncio
import hashlib
import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Sequence, Tuple

from fastapi import APIRouter, Response
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from starlette.requests import Request

from ardoq_sync.api.core.jobs import Job, JobStatus
from ardoq_sync.api.envelope import envelope, meta_for
from ardoq_sync.api.service.authorization import ReadPrincipal
from ardoq_sync.api.service.container import ServiceContainer, container_of
from ardoq_sync.api.service.evidence_summary import (
    ARCHITECTURE_POLICY_CATEGORY,
    THREAT_INTEL_CATEGORY,
    exploited_components,
    exposures_by_state,
    risk_policy,
)
from ardoq_sync.api.service.handlers import JOB_SYNC_RUN
from ardoq_sync.api.service.records import sync_run_record
from ardoq_sync.sync.unity_catalog import run_started_at

router = APIRouter(prefix="/api/v1", tags=["bff"])

MOBILE_ACTIVE_JOB_LIMIT = 3
MOBILE_CACHE_SECONDS = 15
WEB_RECENT_RUNS = 10
WEB_OVERVIEW_CACHE_SECONDS = 15.0
# How long a failed build of the overview is answered from memory. A console that
# polls a warehouse that is down gets the same error for this long, and one build
# is tried per window instead of one per poll.
WEB_OVERVIEW_FAILURE_SECONDS = 5.0


def _retrieved(load: "asyncio.Future[Any]") -> None:
    if not load.cancelled():
        load.exception()


def _latest_sync(jobs: Sequence[Job]) -> Dict[str, Any]:
    runs = [j for j in jobs if j.type == JOB_SYNC_RUN]
    runs.sort(key=lambda j: j.created_at, reverse=True)
    if not runs:
        return {"status": None, "job_id": None, "completed_at": None}
    latest = runs[0]
    return {"status": latest.status.value, "job_id": latest.id, "completed_at": latest.completed_at}


def _active_jobs(jobs: Sequence[Job]) -> List[Dict[str, Any]]:
    active: List[Job] = [j for j in jobs if not j.is_terminal]
    active.sort(key=lambda j: j.created_at, reverse=True)
    return [
        {"id": j.id, "type": j.type, "status": j.status.value, "percent": j.progress.percent}
        for j in active[:MOBILE_ACTIVE_JOB_LIMIT]
    ]


def _failed_last_24h(jobs: Sequence[Job]) -> int:
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    return sum(
        1
        for j in jobs
        if j.status is JobStatus.FAILED and j.completed_at and j.completed_at >= since
    )


async def _source_summary(container: ServiceContainer) -> Dict[str, int]:
    sources = await container.data.source_records()
    return {
        "enabled": sum(1 for s in sources if s.get("enabled")),
        "total": len(sources),
        "stale_items": sum(int(s.get("stale_item_count", 0)) for s in sources),
    }


async def _build_mobile_dashboard(container: ServiceContainer) -> Dict[str, Any]:
    # The job list is read once: each read is up to 1,000 records from Redis.
    jobs, sources, exposures = await asyncio.gather(
        container.jobs.all(),
        _source_summary(container),
        container.data.latest_evidence(THREAT_INTEL_CATEGORY),
    )
    latest, active, failed = _latest_sync(jobs), _active_jobs(jobs), _failed_last_24h(jobs)
    data: Dict[str, Any] = jsonable_encoder(
        {
            "sync": {**latest, "running": any(j["type"] == JOB_SYNC_RUN for j in active)},
            "active_jobs": active,
            "attention": {
                "failed_jobs_24h": failed,
                "stale_items": sources["stale_items"],
                "exploited_exposures": exploited_components(exposures),
            },
            "sources": {"enabled": sources["enabled"], "total": sources["total"]},
        }
    )
    return data


async def _mobile_dashboard(container: ServiceContainer) -> Dict[str, Any]:
    """The dashboard, built at most once every MOBILE_BUILD_SECONDS of the
    container. Every reader
    sees the same one, and it costs the whole job list and the newest threat
    intelligence envelope, so phones polling it share one build, and one that
    hangs up does not stop the build the others wait for."""
    data: Dict[str, Any] = await container.mobile.get(
        "dashboard", lambda: _build_mobile_dashboard(container)
    )
    return data


@router.get("/mobile/dashboard", summary="Mobile on-call dashboard (aggregated)")
async def mobile_dashboard(request: Request, _: ReadPrincipal) -> Response:
    data = await _mobile_dashboard(container_of(request))
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    etag = f'W/"{hashlib.sha256(canonical).hexdigest()[:20]}"'
    headers = {
        "ETag": etag,
        "Cache-Control": f"private, max-age={MOBILE_CACHE_SECONDS}",
        "Vary": "Authorization",
    }
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers=headers)
    return JSONResponse({"data": data, "meta": meta_for(request).model_dump()}, headers=headers)


async def _recent_sync_runs(container: ServiceContainer) -> List[Dict[str, Any]]:
    """The last runs, scheduled or requested; a requested run takes its job's status."""
    rows = await container.data.recent_run_results(WEB_RECENT_RUNS)
    by_run: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        by_run.setdefault(str(row["run_id"]), []).append(row)
    requested = {
        run_id: next((r.get("request_id") for r in run_rows if r.get("request_id")), None)
        for run_id, run_rows in by_run.items()
    }
    # Read together: one after another, each run waited for the one before it.
    asked = sorted({request_id for request_id in requested.values() if request_id})
    jobs = dict(
        zip(asked, await asyncio.gather(*(container.jobs.get(i) for i in asked)), strict=True)
    )
    runs: List[Tuple[datetime, Dict[str, Any]]] = []
    for run_id, run_rows in by_run.items():
        request_id = requested[run_id]
        job = jobs.get(request_id) if request_id else None
        status = job.status.value if job else JobStatus.COMPLETED.value
        newest = run_started_at(run_id) or max(
            r.get("published_at") or datetime.min.replace(tzinfo=timezone.utc) for r in run_rows
        )
        runs.append(
            (
                newest,
                sync_run_record(request_id or run_id, status, run_rows, job.id if job else None),
            )
        )
    runs.sort(key=lambda pair: pair[0], reverse=True)
    return [record for _, record in runs[:WEB_RECENT_RUNS]]


@router.get("/web/operations-overview", summary="Web console overview (aggregated)")
async def web_operations_overview(request: Request, _: ReadPrincipal) -> JSONResponse:
    container = container_of(request)
    data = await _overview(container)
    return JSONResponse(jsonable_encoder(envelope(request, data)))


async def _build_overview(container: ServiceContainer) -> Dict[str, Any]:
    try:
        environments, runs, policy, intel = await asyncio.gather(
            container.data.environments(),
            _recent_sync_runs(container),
            container.data.latest_evidence(ARCHITECTURE_POLICY_CATEGORY),
            container.data.latest_evidence(THREAT_INTEL_CATEGORY),
        )
        data: Dict[str, Any] = {"environments": environments, "recent_sync_runs": runs}
        # Omitted until the engine has published the evidence they come from.
        policy_summary = risk_policy(policy)
        if policy_summary is not None:
            data["risk_policy"] = policy_summary
        by_state = exposures_by_state(intel)
        if by_state is not None:
            data["exposures_by_state"] = by_state
        container.overview = (time.monotonic(), data)
        container.overview_failure = None
        return data
    except Exception as error:
        container.overview_failure = (time.monotonic(), error)
        raise
    finally:
        container.overview_in_flight = None


async def _overview(container: ServiceContainer) -> Dict[str, Any]:
    """The overview, built at most once every WEB_OVERVIEW_CACHE_SECONDS. Every
    reader sees the same one and it costs four warehouse reads, so a console
    polling it shares one result instead of each poll running all four. A build
    that failed is answered from memory for WEB_OVERVIEW_FAILURE_SECONDS."""
    held = container.overview
    if held is not None and time.monotonic() - held[0] < WEB_OVERVIEW_CACHE_SECONDS:
        return dict(held[1])
    failure = container.overview_failure
    if failure is not None:
        if time.monotonic() - failure[0] < WEB_OVERVIEW_FAILURE_SECONDS:
            raise failure[1]
        container.overview_failure = None
    if container.overview_in_flight is None:
        loading = asyncio.ensure_future(_build_overview(container))
        loading.add_done_callback(_retrieved)
        container.overview_in_flight = loading
    return dict(await asyncio.shield(container.overview_in_flight))
