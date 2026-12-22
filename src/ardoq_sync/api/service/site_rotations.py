"""Where each application's workloads moved, and whether that is often enough
(ADR 0033): one record per row of ``vw_fact_app_site_rotations_current`` and of
``vw_app_site_rotation_compliance``, read through the API's own identity.

The canonical job keeps both views in the Gold schema. Their names, columns and
vocabularies are written here because the API does not import the canonical
package. Without the Gold schema configured, both collections are empty. A record
names sites, zones and hosts; none holds an address, a credential or a payload.
"""

from typing import Any, Dict, List, Sequence, Tuple, cast

from fastapi import APIRouter
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from starlette.requests import Request

from ardoq_sync.api.core.querying import (
    FieldSpec,
    FieldType,
    Op,
    Query,
    Repository,
    ResourceQuerySpec,
    SortKey,
    paginate,
    parse_query,
)
from ardoq_sync.api.envelope import meta_for
from ardoq_sync.api.problems import ApiProblem
from ardoq_sync.api.service.authorization import ReadPrincipal
from ardoq_sync.api.service.container import container_of
from ardoq_sync.utils.numbers import number_of

router = APIRouter(prefix="/api/v1", tags=["governance"])

VIEW_ROTATIONS = "vw_fact_app_site_rotations_current"
VIEW_COMPLIANCE = "vw_app_site_rotation_compliance"
# The four kinds of move ardoq_sync.canonical.site_rotation_views names.
ROTATION_TYPES: Tuple[str, ...] = (
    "REGION_FAILOVER",
    "DATACENTER_SWITCHOVER",
    "ZONE_ROTATION",
    "ESXI_HOST_ROTATION",
)
# ardoq_sync.canonical.site_rotation_views.COMPLIANCE_STATUSES, in precedence order.
COMPLIANCE_STATUSES: Tuple[str, ...] = (
    "NO_ACTIVE_WORKLOAD",
    "OVERDUE",
    "NEVER_ROTATED",
    "SOAK_INSUFFICIENT",
    "DUE_SOON",
    "COMPLIANT",
)

_TEXT = FieldSpec(FieldType.STRING, filterable=False)
_WHEN = FieldSpec(FieldType.DATETIME, filterable=False)
_COUNT = FieldSpec(FieldType.INTEGER, filterable=False)
_FLAG = FieldSpec(FieldType.BOOLEAN, filterable=False)
_SORTED_TEXT = FieldSpec(FieldType.STRING, sortable=True)
_ID = FieldSpec(FieldType.STRING, sortable=True, filterable=False)

ROTATION_SPEC = ResourceQuerySpec(
    fields={
        "id": _ID,
        "rotation_type": _SORTED_TEXT,
        "dog_tag_apm": _SORTED_TEXT,
        "enterprise_entity_id": FieldSpec(FieldType.STRING),
        "from_site": _TEXT,
        "to_site": _SORTED_TEXT,
        "from_unit": _TEXT,
        "to_unit": _TEXT,
        "site_kind": _TEXT,
        "batch_id": _TEXT,
        "prior_batch_id": _TEXT,
        "observed_at": FieldSpec(FieldType.DATETIME, sortable=True, filterable=False),
        "active_workload_count": _COUNT,
        "last_confirmed_at": _WHEN,
        "soak_duration_hours": _TEXT,
        "soak_batch_count": _COUNT,
        "soak_frozen_at": _WHEN,
        "min_soak_hours": _COUNT,
        "soak_met": _FLAG,
        "soak_open": _FLAG,
        "evidence_id": _TEXT,
        "evidence_sha256": _TEXT,
        "soak_evidence_id": _TEXT,
    },
    default_sort=(SortKey("observed_at", descending=True), SortKey("id")),
)
COMPLIANCE_SPEC = ResourceQuerySpec(
    fields={
        "id": _ID,
        "enterprise_entity_id": FieldSpec(FieldType.STRING),
        "canonical_name": _TEXT,
        "dog_tag_apm": _SORTED_TEXT,
        "owner_email": _TEXT,
        "application_criticality": _SORTED_TEXT,
        "active_sites": _TEXT,
        "active_hosts": _TEXT,
        "active_site_kind": _TEXT,
        "active_workload_count": _COUNT,
        "first_observed_at": _WHEN,
        "last_rotation_at": _WHEN,
        "last_rotation_type": _TEXT,
        "last_rotation_soak_hours": _TEXT,
        "days_since_last_rotation": FieldSpec(FieldType.INTEGER, sortable=True, filterable=False),
        "last_host_rotation_at": _WHEN,
        "days_since_last_host_rotation": _COUNT,
        "has_esxi_workload": _FLAG,
        "sla_days": _COUNT,
        "min_soak_hours": _COUNT,
        "in_rotation_scope": _FLAG,
        "rotation_compliance_status": _SORTED_TEXT,
    },
    default_sort=(SortKey("dog_tag_apm"), SortKey("id")),
)

ColumnMap = Dict[str, Tuple[str, FieldType]]


def _columns(spec: ResourceQuerySpec, renamed: Dict[str, str]) -> ColumnMap:
    """Each field of ``spec`` with the view column it reads, its own name unless
    ``renamed`` gives another."""
    return {name: (renamed.get(name, name), field.type) for name, field in spec.fields.items()}


ROTATION_COLUMNS = _columns(
    ROTATION_SPEC, {"id": "rotation_id", "enterprise_entity_id": "app_enterprise_entity_id"}
)
# An application has one row and one dog-tag, so the dog-tag is the record's ID.
COMPLIANCE_COLUMNS = _columns(COMPLIANCE_SPEC, {"id": "dog_tag_apm"})
# Hours are fractions; the query language has no such type, so the warehouse
# source reads them as text and ``WithHours`` makes numbers of them.
HOURS_FIELDS: Tuple[str, ...] = ("soak_duration_hours", "last_rotation_soak_hours")


class WithHours:
    """The records of ``rows`` with each field of ``HOURS_FIELDS`` as a number. A
    value that is no number is left out, as an empty column is."""

    def __init__(self, rows: Repository) -> None:
        self._rows = rows

    async def fetch(self, query: Query) -> List[Dict[str, Any]]:
        records = await self._rows.fetch(query)
        for record in records:
            for name in HOURS_FIELDS:
                if name not in record:
                    continue
                number = number_of(record[name])
                if number is None:
                    del record[name]
                else:
                    record[name] = number
        return records


def within_vocabulary(query: Query, name: str, known: Sequence[str]) -> Query:
    """``query``, refused with a 400 when an ``eq`` or ``in`` filter on ``name``
    gives a value outside ``known``: such a filter can match nothing, and a caller
    who mistyped a status would read an empty page as a clean estate."""
    for condition in query.filters:
        if condition.field != name or condition.op not in (Op.EQ, Op.IN):
            continue
        # parse_query gives an IN filter a tuple of strings and an EQ filter one string.
        given: object = condition.value
        values = cast(Tuple[object, ...], given) if isinstance(given, tuple) else (given,)
        if any(str(value) not in known for value in values):
            raise ApiProblem(
                400,
                "invalid-query",
                "Invalid query parameters",
                detail=f"'{name}' must be one of {', '.join(known)}.",
            )
    return query


def _page(request: Request, items: List[Dict[str, Any]], pagination: Any) -> JSONResponse:
    return JSONResponse(
        jsonable_encoder(
            {
                "data": items,
                "meta": meta_for(request).model_dump(),
                "pagination": pagination.model_dump(),
            }
        )
    )


@router.get("/site-rotations", summary="List site, zone and host rotations")
async def list_site_rotations(request: Request, principal: ReadPrincipal) -> JSONResponse:
    container = container_of(request)
    query = parse_query(request.query_params, ROTATION_SPEC, container.codec, request.url.path)
    query = within_vocabulary(query, "rotation_type", ROTATION_TYPES)
    items, pagination = await paginate(container.data.site_rotations(), query, container.codec)
    return _page(request, items, pagination)


@router.get("/site-rotation-compliance", summary="List the rotation compliance of each application")
async def list_site_rotation_compliance(request: Request, principal: ReadPrincipal) -> JSONResponse:
    container = container_of(request)
    query = parse_query(request.query_params, COMPLIANCE_SPEC, container.codec, request.url.path)
    query = within_vocabulary(query, "rotation_compliance_status", COMPLIANCE_STATUSES)
    items, pagination = await paginate(
        container.data.site_rotation_compliance(), query, container.codec
    )
    return _page(request, items, pagination)
