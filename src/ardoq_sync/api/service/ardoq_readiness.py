"""The latest Ardoq use-case readiness result (ADR 0031): the checks of the newest
``ardoq_readiness`` evidence envelope, read from ``v_evidence_ardoq_readiness``
through the API's own identity. The API never calls Ardoq; the engine's
``ardoq_readiness`` operation, or a sync with the readiness flag on, writes the
evidence."""

from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from starlette.datastructures import QueryParams
from starlette.requests import Request

from ardoq_sync.api.core.querying import (
    FieldSpec,
    FieldType,
    ResourceQuerySpec,
    SortKey,
    paginate,
    parse_query,
)
from ardoq_sync.api.envelope import CursorPagination, meta_for
from ardoq_sync.api.problems import ApiProblem
from ardoq_sync.api.service.authorization import ReadPrincipal
from ardoq_sync.api.service.container import container_of, require_ardoq
from ardoq_sync.architecture.ardoq_blueprint import environment_named
from ardoq_sync.architecture.ardoq_use_cases import USE_CASE_IDS

router = APIRouter(prefix="/api/v1", tags=["governance"])

USE_CASE_PARAMETER = "use_case"
# The environment filters whose values name environments whole.
_ENVIRONMENT_FILTERS = frozenset({"environment[eq]", "environment[ne]"})
_ENVIRONMENT_LIST_FILTERS = frozenset({"environment[in]", "environment[nin]"})
_TEXT = FieldSpec(FieldType.STRING, filterable=False)
READINESS_SPEC = ResourceQuerySpec(
    fields={
        "id": FieldSpec(FieldType.STRING, filterable=False, sortable=True),
        "environment": FieldSpec(FieldType.STRING, sortable=True),
        "workspace_role": FieldSpec(FieldType.STRING, sortable=True),
        "kind": FieldSpec(FieldType.STRING, sortable=True),
        "name": FieldSpec(FieldType.STRING, sortable=True),
        "status": FieldSpec(FieldType.STRING, sortable=True),
        "required": FieldSpec(FieldType.BOOLEAN),
        "use_cases": _TEXT,
        "message": _TEXT,
    },
    default_sort=(
        SortKey("environment"),
        SortKey("workspace_role"),
        SortKey("kind"),
        SortKey("name"),
    ),
)


def _use_case(params: QueryParams) -> Tuple[Optional[str], QueryParams]:
    """The use case asked for, as the catalogue names it, and the other parameters.
    A value the catalogue does not hold is refused, never matched loosely."""
    values = params.getlist(USE_CASE_PARAMETER)
    rest = QueryParams([(k, v) for k, v in params.multi_items() if k != USE_CASE_PARAMETER])
    if not values:
        return None, rest
    if len(values) > 1:
        raise ApiProblem(
            400, "invalid-query", "Invalid query parameters", detail="'use_case' is repeated."
        )
    known = next((case for case in USE_CASE_IDS if case == values[0]), None)
    if known is None:
        raise ApiProblem(
            400,
            "invalid-query",
            "Invalid query parameters",
            detail=f"'use_case' must be one of {USE_CASE_IDS[0]} to {USE_CASE_IDS[-1]}.",
        )
    return known, rest


def _environments_named(params: QueryParams) -> QueryParams:
    """The parameters with each environment a filter names whole given by its
    readiness name: a label of ``/api/v1/environments`` (PROD, UAT, QA, DEV,
    ENV-<n>) finds the same environment's checks as its name does."""
    named: List[Tuple[str, str]] = []
    for key, value in params.multi_items():
        if key in _ENVIRONMENT_FILTERS:
            value = environment_named(value)
        elif key in _ENVIRONMENT_LIST_FILTERS:
            value = ",".join(environment_named(part) for part in value.split(","))
        named.append((key, value))
    return QueryParams(named)


@router.get("/ardoq-readiness", summary="List the checks of the latest Ardoq readiness result")
async def list_ardoq_readiness_checks(request: Request, _: ReadPrincipal) -> JSONResponse:
    container = container_of(request)
    require_ardoq(container, "An Ardoq readiness result")
    use_case, params = _use_case(_environments_named(request.query_params))
    result = await container.data.ardoq_readiness()
    # A cursor belongs to one result and one use case: a newer result starts again.
    scope = "|".join(
        (request.url.path, use_case or "", str(result["evidence_id"]) if result else "")
    )
    query = parse_query(params, READINESS_SPEC, container.codec, scope)
    items: List[Dict[str, Any]] = []
    pagination = CursorPagination(limit=query.limit, has_more=False)
    if result is not None:
        checks = container.data.ardoq_readiness_checks(str(result["evidence_id"]), use_case)
        items, pagination = await paginate(checks, query, container.codec)
    return JSONResponse(
        jsonable_encoder(
            {
                "data": items,
                "result": result,
                "meta": meta_for(request).model_dump(),
                "pagination": pagination.model_dump(),
            }
        )
    )
