"""``GET /api/v1/applications/{application_key}/review-pack`` (ADR 0078): the
review pack of one application, read through the API's own identity.

The pack itself is built by ``ardoq_sync.api.service.review_pack``, which the
MCP tool calls too. Here the key is held to its form before anything is read,
the caller's scopes decide whether the restricted sections are read, and the
four ways a pack cannot be had are answered as problems.
"""

from typing import Annotated

from fastapi import APIRouter, Path, Query
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from starlette.requests import Request

from ardoq_sync.api.envelope import envelope
from ardoq_sync.api.problems import ApiProblem
from ardoq_sync.api.service.authorization import ReadPrincipal
from ardoq_sync.api.service.container import container_of
from ardoq_sync.api.service.review_pack import (
    APPLICATION_KEY_PATTERN,
    RESTRICTED_SCOPE,
    ApplicationNotFound,
    ReviewNotWritten,
    ReviewPackNotConfigured,
    ReviewPackTimedOut,
    build_pack,
)
from ardoq_sync.review_pack.rules import load_rules

router = APIRouter(prefix="/api/v1", tags=["governance"])

_RULES = load_rules()
ApplicationKey = Annotated[str, Path(pattern=APPLICATION_KEY_PATTERN)]
SectionLimit = Annotated[int, Query(ge=1, le=_RULES.max_rows)]


@router.get(
    "/applications/{application_key}/review-pack",
    summary="Get the review pack of one application",
)
async def get_application_review_pack(
    request: Request,
    principal: ReadPrincipal,
    application_key: ApplicationKey,
    section_limit: SectionLimit = _RULES.default_rows,
) -> JSONResponse:
    container = container_of(request)
    data = container.data
    try:
        pack = await build_pack(
            data.review_section,
            application_key,
            RESTRICTED_SCOPE in principal.scopes,
            section_limit,
            seconds=container.settings.review_pack_seconds,
        )
    except ApplicationNotFound as error:
        raise ApiProblem(
            404, "application-not-found", "Application not found", detail=str(error)
        ) from error
    except ReviewNotWritten as error:
        raise ApiProblem(
            404, "review-not-written", "The review is not written yet", detail=str(error)
        ) from error
    except ReviewPackNotConfigured as error:
        raise ApiProblem(
            404, "review-pack-not-configured", "No review pack is served", detail=str(error)
        ) from error
    except ReviewPackTimedOut as error:
        raise ApiProblem(
            504, "review-pack-timed-out", "The review pack was not read in time", detail=str(error)
        ) from error
    return JSONResponse(jsonable_encoder(envelope(request, pack)))
