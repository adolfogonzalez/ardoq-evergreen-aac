"""Jobs: status polling, listing and cancellation."""

from fastapi import APIRouter, Path
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from starlette.requests import Request

from ardoq_sync.api.core.idempotency import POLICY_REQUIRED
from ardoq_sync.api.core.jobs import InvalidTransition
from ardoq_sync.api.core.querying import (
    FieldSpec,
    FieldType,
    InMemoryRepository,
    ResourceQuerySpec,
    SortKey,
    paginate,
    parse_query,
)
from ardoq_sync.api.envelope import envelope, meta_for
from ardoq_sync.api.problems import ApiProblem
from ardoq_sync.api.service.authorization import SCOPE_ADMIN, OperatePrincipal, ReadPrincipal
from ardoq_sync.api.service.container import container_of
from ardoq_sync.api.service.views import job_location, job_record
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import JOB_ID_PATTERN

router = APIRouter(prefix="/api/v1", tags=["jobs"])

JOB_ID = Path(pattern=JOB_ID_PATTERN)
POLL_INTERVAL_SECONDS = 2
_audit = AuditLogger("JobsApi")

JOB_SPEC = ResourceQuerySpec(
    fields={
        "id": FieldSpec(FieldType.STRING, sortable=True),
        "type": FieldSpec(FieldType.STRING, sortable=True),
        "status": FieldSpec(FieldType.STRING, sortable=True),
        "requested_by": FieldSpec(FieldType.STRING),
        "request": FieldSpec(FieldType.STRING, filterable=False),
        "created_at": FieldSpec(FieldType.DATETIME, sortable=True),
        "updated_at": FieldSpec(FieldType.DATETIME, sortable=True),
        "started_at": FieldSpec(FieldType.DATETIME, sortable=True),
        "completed_at": FieldSpec(FieldType.DATETIME, sortable=True),
        "progress": FieldSpec(FieldType.STRING, filterable=False),
        "result": FieldSpec(FieldType.STRING, filterable=False),
        "error": FieldSpec(FieldType.STRING, filterable=False),
        "cancel_requested": FieldSpec(FieldType.BOOLEAN),
        "links": FieldSpec(FieldType.STRING, filterable=False),
    },
    default_sort=(SortKey("created_at", descending=True),),
)


def _job_not_found(job_id: str) -> ApiProblem:
    return ApiProblem(404, "not-found", "job not found", detail=f"No job '{job_id}'.")


@router.get("/jobs", summary="List jobs")
async def list_jobs(request: Request, principal: ReadPrincipal) -> JSONResponse:
    container = container_of(request)
    query = parse_query(request.query_params, JOB_SPEC, container.codec, request.url.path)
    # Withheld before filtering, so a filter on requested_by cannot find them either.
    jobs = [job_record(job, principal) for job in await container.jobs.all()]
    items, pagination = await paginate(InMemoryRepository(jobs), query, container.codec)
    return JSONResponse(
        jsonable_encoder(
            {
                "data": items,
                "meta": meta_for(request).model_dump(),
                "pagination": pagination.model_dump(),
            }
        )
    )


@router.get("/jobs/{job_id}", summary="Get a job's status")
async def get_job(
    request: Request,
    principal: ReadPrincipal,
    job_id: str = JOB_ID,
) -> JSONResponse:
    job = await container_of(request).jobs.get(job_id)
    if job is None:
        raise _job_not_found(job_id)
    headers = {"Cache-Control": "no-store"}
    if not job.is_terminal:
        headers["Retry-After"] = str(POLL_INTERVAL_SECONDS)
    return JSONResponse(
        jsonable_encoder(envelope(request, job_record(job, principal))), headers=headers
    )


@router.post(
    "/jobs/{job_id}/cancellation",
    status_code=202,
    summary="Request cancellation of a job",
    openapi_extra={"x-idempotency": POLICY_REQUIRED},
)
async def cancel_job(
    request: Request,
    principal: OperatePrincipal,
    job_id: str = JOB_ID,
) -> JSONResponse:
    container = container_of(request)
    job = await container.jobs.get(job_id)
    if job is None:
        raise _job_not_found(job_id)
    if job.requested_by != principal.subject and SCOPE_ADMIN not in principal.scopes:
        raise ApiProblem(403, "forbidden", "Only the requester or an admin can cancel this job")
    try:
        job = await container.jobs.request_cancel(job_id)
    except InvalidTransition as e:
        # The job ended after it was read above; report the state it ended in.
        finished = await container.jobs.get(job_id) or job
        raise ApiProblem(
            409,
            "job-not-cancellable",
            "The job has already finished",
            detail=f"Job is {finished.status.value}.",
        ) from e
    _audit.log("job.cancellation.requested", job_id=job_id, client=principal.client_id)
    return JSONResponse(
        jsonable_encoder(envelope(request, job_record(job))),
        status_code=202,
        headers={"Location": job_location(job_id), "Retry-After": str(POLL_INTERVAL_SECONDS)},
    )
