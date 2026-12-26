"""Synchronous checks over a submitted manifest (ADR 0011): validation, and exposure
against a threat-intel evidence snapshot. Nothing is stored; a retry with the same
Idempotency-Key replays the stored response."""

import asyncio
import json
from typing import Any, Dict, Literal, Tuple

from fastapi import APIRouter
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.requests import Request

from ardoq_sync.api.core.idempotency import POLICY_REQUIRED
from ardoq_sync.api.envelope import envelope
from ardoq_sync.api.problems import ApiProblem
from ardoq_sync.api.service.authorization import IntelPrincipal, ReadPrincipal
from ardoq_sync.api.service.container import container_of
from ardoq_sync.api.service.evidence_summary import THREAT_INTEL_CATEGORY
from ardoq_sync.api.service.records import served_evidence
from ardoq_sync.architecture.manifest_parser import (
    ArchitectureManifestError,
    ParsedManifest,
    parse_manifest_document,
)
from ardoq_sync.intel.exposure_check import find_manifest_exposures, snapshot_age_days
from ardoq_sync.store.evidence import EvidenceError, verify_envelope
from ardoq_sync.utils.security import sanitize_for_log

router = APIRouter(prefix="/api/v1", tags=["assessments"])

EVIDENCE_ID_PATTERN = r"^[0-9]{8}T[0-9]{12}Z_[0-9a-f]{12}$"
MAX_ERROR_LENGTH = 500


class ManifestValidationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    manifest: Dict[str, Any]


class ExposureCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    manifest: Dict[str, Any]
    evidence_id: str = Field(pattern=EVIDENCE_ID_PATTERN)
    fail_on: Literal["none", "exploited"] = "none"


def _parse(manifest: Dict[str, Any]) -> ParsedManifest:
    """Schema and risk-policy validation, as the sync applies; interface spec paths and
    local file URIs are not resolved, because a submitted manifest has no repository
    around it."""
    return parse_manifest_document(manifest, allow_in_memory_calm=True)


@router.post(
    "/manifest-validations",
    summary="Validate a manifest without storing it",
    openapi_extra={"x-idempotency": POLICY_REQUIRED},
)
async def create_manifest_validation(
    request: Request,
    body: ManifestValidationRequest,
    _: ReadPrincipal,
) -> JSONResponse:
    try:
        parsed = await asyncio.to_thread(_parse, body.manifest)
    except ArchitectureManifestError as e:
        result: Dict[str, Any] = {
            "valid": False,
            "schema_version": None,
            "errors": [
                {
                    "field": "manifest",
                    "code": "invalid-manifest",
                    "message": sanitize_for_log(e, MAX_ERROR_LENGTH),
                }
            ],
        }
    else:
        result = {
            "valid": True,
            "schema_version": (
                f"CALM {parsed.calm.version}" if parsed.calm is not None else parsed.schema_version
            ),
            "component_count": len(parsed.records),
            "risk_count": len(parsed.risks),
            "errors": [],
        }
    return JSONResponse(jsonable_encoder(envelope(request, result)))


async def _snapshot(request: Request, evidence_id: str) -> Dict[str, Any]:
    """The threat-intel content of ``evidence_id``, its digest verified."""
    found = await container_of(request).data.evidence_record(evidence_id)
    if found is None:
        raise ApiProblem(
            404, "not-found", "evidence not found", detail=f"No evidence '{evidence_id}'."
        )
    if found[0].get("category") != THREAT_INTEL_CATEGORY:
        raise ApiProblem(
            422,
            "evidence-not-a-snapshot",
            "Evidence is not a threat-intel snapshot",
            detail=f"Choose evidence in the {THREAT_INTEL_CATEGORY} category.",
        )
    _record, text = served_evidence(found, evidence_id)
    try:
        # Off the event loop: a snapshot can be megabytes to parse and hash.
        envelope_data, content = await asyncio.to_thread(_verified_snapshot, text)
    except (EvidenceError, ValueError) as e:
        raise ApiProblem(
            422,
            "evidence-invalid",
            "Evidence failed verification",
            detail=sanitize_for_log(e, MAX_ERROR_LENGTH),
        ) from e
    return {**content, "_createdAt": envelope_data.get("createdAt")}


@router.post(
    "/exposure-checks",
    summary="Check a manifest against an evidence snapshot",
    openapi_extra={"x-idempotency": POLICY_REQUIRED},
)
async def create_exposure_check(
    request: Request,
    body: ExposureCheckRequest,
    _: IntelPrincipal,
) -> JSONResponse:
    snapshot = await _snapshot(request, body.evidence_id)
    try:
        parsed = await asyncio.to_thread(_parse, body.manifest)
    except ArchitectureManifestError as e:
        raise ApiProblem(
            422,
            "invalid-manifest",
            "Manifest is not valid",
            detail=sanitize_for_log(e, MAX_ERROR_LENGTH),
        ) from e
    findings = await asyncio.to_thread(find_manifest_exposures, parsed, snapshot)
    age = snapshot_age_days(snapshot)
    result: Dict[str, Any] = {
        "blocking": body.fail_on == "exploited" and any(f.exploited for f in findings),
        "findings": [
            {
                "component": f.component,
                "vulnerability": f.vulnerability,
                "match": f.match,
                "matched_on": f.matched_on,
                "exploitation_state": f.exploitation_state,
            }
            for f in findings
        ],
    }
    if age is not None:
        result["snapshot_age_days"] = round(age, 2)
    return JSONResponse(jsonable_encoder(envelope(request, result)))


def _verified_snapshot(text: str) -> Tuple[Any, Dict[str, Any]]:
    envelope_data = json.loads(text)
    return envelope_data, verify_envelope(envelope_data, expected_category=THREAT_INTEL_CATEGORY)
