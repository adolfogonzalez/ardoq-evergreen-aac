"""Reads over the read model the engine publishes (ADR 0011): backups, sync runs
and evidence."""

import asyncio
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from fastapi import APIRouter, Path
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, Response
from starlette.requests import Request

from ardoq_sync.api import SCOPE_INTEL
from ardoq_sync.api.core.idempotency import POLICY_REQUIRED
from ardoq_sync.api.core.querying import (
    FieldSpec,
    FieldType,
    Repository,
    ResourceQuerySpec,
    SortKey,
    paginate,
    parse_query,
)
from ardoq_sync.api.envelope import envelope, meta_for
from ardoq_sync.api.gateway.principal import Principal
from ardoq_sync.api.problems import ApiProblem
from ardoq_sync.api.service import source_catalog
from ardoq_sync.api.service.authorization import (
    EvidencePrincipal,
    IntelPrincipal,
    ReadPrincipal,
    ensure_scopes,
)
from ardoq_sync.api.service.container import container_of
from ardoq_sync.api.service.handlers import JOB_SOURCE_RESYNC, JOB_SYNC_RUN
from ardoq_sync.api.service.views import job_location, sees_job_details
from ardoq_sync.read_surface import UNMASKABLE_EVIDENCE
from ardoq_sync.store.evidence import EvidenceError, verify_envelope
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import JOB_ID_PATTERN

router = APIRouter(prefix="/api/v1", tags=["records"])

WORKSPACE_ID = Path(pattern=r"^[A-Za-z0-9_-]{1,128}$")
BACKUP_ID_PATTERN = r"^[A-Za-z0-9_-]{1,128}$"
BACKUP_ID = Path(pattern=BACKUP_ID_PATTERN)
SYNC_RUN_ID = Path(pattern=JOB_ID_PATTERN)
EVIDENCE_ID = Path(pattern=r"^[0-9]{8}T[0-9]{12}Z_[0-9a-f]{12}$")
SYNC_JOB_TYPES = frozenset({JOB_SYNC_RUN, JOB_SOURCE_RESYNC})
COUNT_FIELDS = ("extracted", "upserts", "deletes", "stale")

BACKUP_SPEC = ResourceQuerySpec(
    fields={
        "id": FieldSpec(FieldType.STRING, sortable=True, filterable=False),
        "workspace_id": FieldSpec(FieldType.STRING, filterable=False),
        "kind": FieldSpec(FieldType.STRING, sortable=True),
        "created_at": FieldSpec(FieldType.DATETIME, sortable=True),
        "base_backup_id": FieldSpec(FieldType.STRING, filterable=False),
        "component_count": FieldSpec(FieldType.INTEGER, filterable=False),
        "reference_count": FieldSpec(FieldType.INTEGER, filterable=False),
    },
    default_sort=(SortKey("created_at", descending=True), SortKey("id")),
)

EVIDENCE_SPEC = ResourceQuerySpec(
    fields={
        "id": FieldSpec(FieldType.STRING, sortable=True, filterable=False),
        "category": FieldSpec(FieldType.STRING, sortable=True, filterable=False),
        "source": FieldSpec(FieldType.STRING, filterable=False),
        "created_at": FieldSpec(FieldType.DATETIME, sortable=True),
        "sha256": FieldSpec(FieldType.STRING, filterable=False),
        "signed": FieldSpec(FieldType.BOOLEAN, filterable=False),
    },
    default_sort=(SortKey("created_at", descending=True), SortKey("id")),
)


def _not_found(kind: str, identifier: str) -> ApiProblem:
    return ApiProblem(404, "not-found", f"{kind} not found", detail=f"No {kind} '{identifier}'.")


def served_evidence(
    found: Tuple[Dict[str, Any], str], evidence_id: str
) -> Tuple[Dict[str, Any], str]:
    """``found`` when the caller is served a form of the envelope. A masked read
    model serves a reader outside its unmasked group no content and no digest
    for an envelope whose masked form is not made yet, and no content for one
    that could not be masked. Neither is an envelope whose digest fails, so
    neither is answered as one: the envelope is not this reader's to have, yet
    or at all, and the answer says which."""
    record, content = found
    digest = record.get("sha256")
    if content or (digest is not None and digest != UNMASKABLE_EVIDENCE):
        return found
    if digest is None:
        detail = (
            f"Evidence '{evidence_id}' has no masked form yet; "
            "a later publication of the read model makes it."
        )
    else:
        detail = (
            f"Evidence '{evidence_id}' could not be masked; "
            "a masked read model serves none of its content."
        )
    raise ApiProblem(404, "evidence-not-available", "evidence not available", detail=detail)


async def _page(request: Request, repository: Repository, spec: ResourceQuerySpec) -> JSONResponse:
    container = container_of(request)
    query = parse_query(request.query_params, spec, container.codec, request.url.path)
    items, pagination = await paginate(repository, query, container.codec)
    return JSONResponse(
        jsonable_encoder(
            {
                "data": items,
                "meta": meta_for(request).model_dump(),
                "pagination": pagination.model_dump(),
            }
        )
    )


@router.get("/workspaces/{workspace_id}/backups", summary="List a workspace's backups")
async def list_backups(
    request: Request,
    _: ReadPrincipal,
    workspace_id: str = WORKSPACE_ID,
) -> JSONResponse:
    container = container_of(request)
    container.workspaces.require(workspace_id)
    return await _page(request, container.data.backups(workspace_id), BACKUP_SPEC)


@router.get("/workspaces/{workspace_id}/backups/{backup_id}", summary="Get a backup")
async def get_backup(
    request: Request,
    _: ReadPrincipal,
    workspace_id: str = WORKSPACE_ID,
    backup_id: str = BACKUP_ID,
) -> JSONResponse:
    container = container_of(request)
    container.workspaces.require(workspace_id)
    backup = await container.data.backup(workspace_id, backup_id)
    if backup is None:
        raise _not_found("backup", backup_id)
    return JSONResponse(jsonable_encoder(envelope(request, backup)))


def sync_run_record(
    run_id: str,
    status: str,
    rows: Sequence[Dict[str, Any]],
    job_id: Optional[str],
    source_ids: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """A SyncRun from its per-source results; counts appear once results are published."""
    if source_ids is None:
        names = (row.get("source_id") for row in rows)
        sources = (source_catalog.by_source_name(str(name)) for name in names)
        source_ids = sorted(source["id"] for source in sources if source is not None)
    record: Dict[str, Any] = {
        "id": run_id,
        "status": status,
        "source_ids": source_ids,
        "job": job_location(job_id) if job_id else None,
    }
    if rows:
        record["counts"] = {
            name: sum(int(row.get(name) or 0) for row in rows) for name in COUNT_FIELDS
        }
        tripped = (
            source_catalog.by_source_name(str(row.get("source_id")))
            for row in rows
            if row.get("breaker_tripped")
        )
        record["circuit_breaker_tripped"] = sorted(s["id"] for s in tripped if s is not None)
    return record


@router.get("/sync-runs/{sync_run_id}", summary="Get a sync run's results")
async def get_sync_run(
    request: Request,
    principal: ReadPrincipal,
    sync_run_id: str = SYNC_RUN_ID,
) -> JSONResponse:
    container = container_of(request)
    job = await container.jobs.get(sync_run_id)
    if job is None or job.type not in SYNC_JOB_TYPES:
        raise _not_found("sync run", sync_run_id)
    rows = await container.data.run_results(sync_run_id)
    # What a run was asked for is part of its request, which only its requester
    # and the platform's operators see (``sees_job_details``).
    requested = job.request.get("source_ids") if sees_job_details(job, principal) else None
    record = sync_run_record(
        job.id,
        job.status.value,
        rows,
        job.id,
        list(requested) if requested else None,
    )
    return JSONResponse(jsonable_encoder(envelope(request, record)))


# Envelopes that hold no threat intelligence and are read by ID with sync.read:
# the signed proof of a rotation the rotation collection names (ADR 0033).
READ_SCOPE_CATEGORIES = frozenset({"site_rotation"})


def _evidence_with_links(record: Dict[str, Any]) -> Dict[str, Any]:
    base = f"/api/v1/evidence/{record['id']}"
    return {
        **record,
        "links": {"content": f"{base}/content", "verifications": f"{base}/verifications"},
    }


class _LinkedEvidence:
    """Adds each record's links to a page of evidence."""

    def __init__(self, repository: Repository) -> None:
        self._repository = repository

    async def fetch(self, query: Any) -> List[Dict[str, Any]]:
        return [_evidence_with_links(r) for r in await self._repository.fetch(query)]


@router.get("/evidence", summary="List signed evidence envelopes")
async def list_evidence(request: Request, _: IntelPrincipal) -> JSONResponse:
    return await _page(
        request, _LinkedEvidence(container_of(request).data.evidence()), EVIDENCE_SPEC
    )


async def _evidence(
    request: Request, principal: Principal, evidence_id: str
) -> Tuple[Dict[str, Any], str]:
    """The envelope ``principal`` may read. Without ``intel.read`` that is a
    rotation envelope alone: the read keeps to that category, so no other envelope
    is read for it, and any other ID, held or not, is refused alike, so the answer
    does not say which IDs exist."""
    intel = SCOPE_INTEL in principal.scopes
    categories = None if intel else READ_SCOPE_CATEGORIES
    found = await container_of(request).data.evidence_record(evidence_id, categories)
    if not intel and found is None:
        ensure_scopes(request, principal, SCOPE_INTEL)
    if found is None:
        raise _not_found("evidence", evidence_id)
    return served_evidence(found, evidence_id)


@router.get("/evidence/{evidence_id}", summary="Get evidence metadata")
async def get_evidence(
    request: Request,
    principal: EvidencePrincipal,
    evidence_id: str = EVIDENCE_ID,
) -> JSONResponse:
    record, _content = await _evidence(request, principal, evidence_id)
    return JSONResponse(jsonable_encoder(envelope(request, _evidence_with_links(record))))


@router.get("/evidence/{evidence_id}/content", summary="Download the signed evidence envelope")
async def get_evidence_content(
    request: Request,
    principal: EvidencePrincipal,
    evidence_id: str = EVIDENCE_ID,
) -> Response:
    _record, content = await _evidence(request, principal, evidence_id)
    # Exactly as stored, so a client can verify the digest and signature itself.
    return Response(
        content, media_type="application/json", headers={"Cache-Control": "private, max-age=3600"}
    )


@router.post(
    "/evidence/{evidence_id}/verifications",
    summary="Verify an evidence envelope's digest server-side",
    openapi_extra={"x-idempotency": POLICY_REQUIRED},
)
async def create_evidence_verification(
    request: Request,
    principal: EvidencePrincipal,
    evidence_id: str = EVIDENCE_ID,
) -> JSONResponse:
    """The digest only: the HMAC key stays with the engine (ADR 0011), so
    ``signature_valid`` is null and signatures are checked offline (Runbook 9)."""
    record, content = await _evidence(request, principal, evidence_id)
    # Off the event loop: an envelope can be megabytes to parse and hash.
    digest_valid = await asyncio.to_thread(
        _digest_valid, content, record.get("category"), record.get("sha256")
    )
    result = {
        "digest_valid": digest_valid,
        "signature_valid": None,
        "verified_at": datetime.now(timezone.utc),
    }
    return JSONResponse(jsonable_encoder(envelope(request, result)))


def _digest_valid(
    content: str,
    category: Optional[str] = None,
    expected_sha256: Optional[str] = None,
) -> bool:
    try:
        parsed: object = json.loads(content)
        if not is_json_object(parsed):
            return False
        expected = (
            category if category and parsed.get("schema") != "ardoq-sync.evidence/v1" else None
        )
        verify_envelope(parsed, expected_category=expected)
        if category and parsed.get("category") != category:
            return False
        if expected_sha256 and parsed.get("sha256") != expected_sha256:
            return False
    except (EvidenceError, ValueError):
        return False
    return True
