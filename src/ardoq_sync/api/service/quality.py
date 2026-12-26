"""The canonical model's bad-data findings (ADR 0023): one record per row of
``vw_data_quality_exceptions``, read through the API's own identity. Without the
canonical Gold schema configured, the collection is empty. The two Vulnerability
Response findings say an entity has an exploitable weakness, so they are read only
with ``intel.read`` (ADR 0032)."""

from dataclasses import replace
from typing import Tuple, cast

from fastapi import APIRouter
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from starlette.requests import Request

from ardoq_sync.api import SCOPE_INTEL
from ardoq_sync.api.core.querying import (
    FieldSpec,
    FieldType,
    Filter,
    Op,
    Query,
    ResourceQuerySpec,
    SortKey,
    paginate,
    parse_query,
)
from ardoq_sync.api.envelope import meta_for
from ardoq_sync.api.gateway.principal import Principal
from ardoq_sync.api.service.authorization import ReadPrincipal, ensure_scopes
from ardoq_sync.api.service.container import container_of

router = APIRouter(prefix="/api/v1", tags=["governance"])
# The two findings of ardoq_sync.canonical.exposure_and_assets.VR_ANOMALY_CODES,
# named here because the API does not import the canonical package.
VR_ANOMALY_CODES: Tuple[str, ...] = (
    "OVERDUE_CRITICAL_VULNERABILITY",
    "EXPIRED_VULNERABILITY_DEFERRAL",
)

_TEXT = FieldSpec(FieldType.STRING, filterable=False)
EXCEPTION_SPEC = ResourceQuerySpec(
    fields={
        "id": FieldSpec(FieldType.STRING, sortable=True, filterable=False),
        "run_id": FieldSpec(FieldType.STRING, sortable=True),
        "dama_dimension": FieldSpec(FieldType.STRING, sortable=True),
        "severity": FieldSpec(FieldType.STRING, sortable=True),
        "anomaly_code": FieldSpec(FieldType.STRING, sortable=True),
        "source_system": FieldSpec(FieldType.STRING, sortable=True),
        "source_record_id": _TEXT,
        "enterprise_entity_id": FieldSpec(FieldType.STRING),
        "canonical_name": _TEXT,
        "dog_tag": FieldSpec(FieldType.STRING),
        "field_name": _TEXT,
        "issue_summary": _TEXT,
        "remediation_action": _TEXT,
        "subject_id": _TEXT,
        "subject_name": _TEXT,
    },
    default_sort=(SortKey("anomaly_code"), SortKey("id")),
)


def _names_a_restricted_code(condition: Filter) -> bool:
    if condition.field != "anomaly_code" or condition.op not in (Op.EQ, Op.IN):
        return False
    # parse_query gives an IN filter a tuple of strings and an EQ filter one string.
    given: object = condition.value
    values = cast(Tuple[object, ...], given) if isinstance(given, tuple) else (given,)
    # As typed in any case: the caller is told which scope the code needs.
    return any(str(value).strip().upper() in VR_ANOMALY_CODES for value in values)


def within_scope(request: Request, principal: Principal, query: Query) -> Query:
    """``query`` as ``principal`` may run it: without ``intel.read``, refused when it
    asks for a Vulnerability Response code by name, else kept from both codes."""
    if SCOPE_INTEL in principal.scopes:
        return query
    if any(_names_a_restricted_code(condition) for condition in query.filters):
        ensure_scopes(request, principal, SCOPE_INTEL)
    kept = Filter("anomaly_code", Op.NIN, VR_ANOMALY_CODES)
    return replace(query, filters=(*query.filters, kept))


@router.get("/data-quality-exceptions", summary="List data quality exceptions")
async def list_data_quality_exceptions(request: Request, principal: ReadPrincipal) -> JSONResponse:
    container = container_of(request)
    query = parse_query(request.query_params, EXCEPTION_SPEC, container.codec, request.url.path)
    query = within_scope(request, principal, query)
    items, pagination = await paginate(
        container.data.data_quality_exceptions(), query, container.codec
    )
    return JSONResponse(
        jsonable_encoder(
            {
                "data": items,
                "meta": meta_for(request).model_dump(),
                "pagination": pagination.model_dump(),
            }
        )
    )
