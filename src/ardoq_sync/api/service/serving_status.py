"""Which store the reads come from, and how old its data is (ADR 0057).

With the Lakebase copy configured, every other resource is answered from a copy
of the views the SQL warehouse holds. This one says so: where reads go at this
moment, when the oldest table of the copy last read its source, and, when the
warehouse answers instead, why.
"""

from fastapi import APIRouter
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from starlette.requests import Request

from ardoq_sync.api.core.serving_switch import ServingState, settle
from ardoq_sync.api.envelope import envelope
from ardoq_sync.api.service.authorization import ReadPrincipal
from ardoq_sync.api.service.container import container_of

router = APIRouter(prefix="/api/v1", tags=["health"])

# Seeded data, in development: neither store is read.
STORE_MEMORY = "memory"


@router.get("/serving-status", summary="Where reads are served from, and how fresh they are")
async def serving_status(request: Request, _: ReadPrincipal) -> JSONResponse:
    container = container_of(request)
    if container.settings.production:
        state = await settle(container.serving)
    else:
        state = ServingState(STORE_MEMORY, STORE_MEMORY)
    return JSONResponse(
        jsonable_encoder(envelope(request, state.as_record())),
        headers={"Cache-Control": "no-store"},
    )
