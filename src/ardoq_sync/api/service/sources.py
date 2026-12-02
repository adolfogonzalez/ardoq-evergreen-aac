"""Sources (offset pagination) and their catalog items (cursor pagination)."""

from typing import Any, Dict

from fastapi import APIRouter, Path
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from starlette.requests import Request

from ardoq_sync.api.core.querying import (
    FieldSpec,
    FieldType,
    PaginationMode,
    ResourceQuerySpec,
    SortKey,
    paginate,
    paginate_offset,
    parse_query,
)
from ardoq_sync.api.envelope import envelope, meta_for
from ardoq_sync.api.problems import ApiProblem
from ardoq_sync.api.service.authorization import ReadPrincipal
from ardoq_sync.api.service.container import container_of

router = APIRouter(prefix="/api/v1", tags=["sources"])

SOURCE_ID = Path(pattern=r"^[a-z0-9_]{1,64}$")

SOURCE_SPEC = ResourceQuerySpec(
    fields={
        "id": FieldSpec(FieldType.STRING, sortable=True),
        "display_name": FieldSpec(FieldType.STRING, sortable=True),
        "kind": FieldSpec(FieldType.STRING, sortable=True),
        "sync_mode": FieldSpec(FieldType.STRING),
        "feature_flag": FieldSpec(FieldType.STRING, filterable=False),
        "enabled": FieldSpec(FieldType.BOOLEAN),
        "catalog_item_count": FieldSpec(FieldType.INTEGER, sortable=True),
        "stale_item_count": FieldSpec(FieldType.INTEGER, sortable=True),
    },
    default_sort=(SortKey("id"),),
    max_limit=100,
    pagination=PaginationMode.OFFSET,
)

CATALOG_SPEC = ResourceQuerySpec(
    fields={
        "id": FieldSpec(FieldType.STRING, sortable=True),
        "source_id": FieldSpec(FieldType.STRING, filterable=False),
        "name": FieldSpec(FieldType.STRING, sortable=True),
        "type": FieldSpec(FieldType.STRING, sortable=True),
        "region": FieldSpec(FieldType.STRING, sortable=True),
        "content_hash": FieldSpec(FieldType.STRING, filterable=False),
        # Not in the Unity Catalog read model; kept so `fields=` stays valid. Never returned.
        "first_seen_at": FieldSpec(FieldType.DATETIME, filterable=False),
        "last_seen_at": FieldSpec(FieldType.DATETIME, sortable=True),
        "stale": FieldSpec(FieldType.BOOLEAN),
    },
    default_sort=(SortKey("name"),),
)


def _not_found(kind: str, identifier: str) -> ApiProblem:
    return ApiProblem(404, "not-found", f"{kind} not found", detail=f"No {kind} '{identifier}'.")


@router.get("/sources", summary="List sources")
async def list_sources(request: Request, _: ReadPrincipal) -> JSONResponse:
    container = container_of(request)
    query = parse_query(request.query_params, SOURCE_SPEC, container.codec, request.url.path)
    items, pagination = await paginate_offset(container.data.sources, query)
    body: Dict[str, Any] = {
        "data": items,
        "meta": meta_for(request).model_dump(),
        "pagination": pagination.model_dump(),
    }
    return JSONResponse(jsonable_encoder(body))


@router.get("/sources/{source_id}", summary="Get a source")
async def get_source(
    request: Request,
    _: ReadPrincipal,
    source_id: str = SOURCE_ID,
) -> JSONResponse:
    for record in await container_of(request).data.source_records():
        if record["id"] == source_id:
            return JSONResponse(jsonable_encoder(envelope(request, record)))
    raise _not_found("source", source_id)


@router.get("/sources/{source_id}/catalog-items", summary="List a source's catalog items")
async def list_catalog_items(
    request: Request,
    _: ReadPrincipal,
    source_id: str = SOURCE_ID,
) -> JSONResponse:
    container = container_of(request)
    repository = container.data.catalog(source_id)
    if repository is None:
        raise _not_found("source", source_id)
    query = parse_query(request.query_params, CATALOG_SPEC, container.codec, request.url.path)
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
