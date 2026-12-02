"""RFC 9457 problem details (application/problem+json), which obsoletes RFC 7807."""

import logging
from typing import Any, Dict, List, Mapping, Optional, cast

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import Scope

from ardoq_sync.utils.security import sanitize_for_log

PROBLEM_MEDIA_TYPE = "application/problem+json"
PROBLEM_TYPE_PREFIX = "urn:problem:ardoq-sync:"

logger = logging.getLogger(__name__)

_STATUS_CODES = {
    400: "bad-request",
    401: "unauthenticated",
    403: "forbidden",
    404: "not-found",
    405: "method-not-allowed",
    409: "conflict",
    413: "payload-too-large",
    415: "unsupported-media-type",
    422: "unprocessable-content",
    429: "rate-limited",
    500: "internal-error",
    503: "service-unavailable",
}


class FieldError(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field: str
    code: str
    message: str


class Problem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str
    title: str
    status: int
    detail: Optional[str] = None
    instance: Optional[str] = None
    code: str
    request_id: Optional[str] = None
    errors: Optional[List[FieldError]] = None
    links: Optional[Dict[str, str]] = None


class ApiProblem(Exception):
    """Raised by handlers and middleware; rendered as a problem+json response."""

    def __init__(
        self,
        status: int,
        code: str,
        title: str,
        detail: Optional[str] = None,
        headers: Optional[Mapping[str, str]] = None,
        errors: Optional[List[FieldError]] = None,
        links: Optional[Dict[str, str]] = None,
    ) -> None:
        super().__init__(title)
        self.status = status
        self.code = code
        self.title = title
        self.detail = detail
        self.headers = dict(headers or {})
        self.errors = errors
        self.links = links


def request_id_of(scope: Scope) -> Optional[str]:
    state: Mapping[str, Any] = scope.get("state") or {}
    value = state.get("request_id")
    return value if isinstance(value, str) else None


def problem_response(problem: ApiProblem, scope: Scope) -> JSONResponse:
    body = Problem(
        type=f"{PROBLEM_TYPE_PREFIX}{problem.code}",
        title=problem.title,
        status=problem.status,
        detail=problem.detail,
        instance=scope.get("path"),
        code=problem.code,
        request_id=request_id_of(scope),
        errors=problem.errors,
        links=problem.links,
    )
    return JSONResponse(
        body.model_dump(exclude_none=True),
        status_code=problem.status,
        headers={"Cache-Control": "no-store", **problem.headers},
        media_type=PROBLEM_MEDIA_TYPE,
    )


async def handle_api_problem(request: Request, exc: Exception) -> JSONResponse:
    return problem_response(cast(ApiProblem, exc), request.scope)


async def handle_http_exception(request: Request, exc: Exception) -> JSONResponse:
    exc = cast(StarletteHTTPException, exc)
    code = _STATUS_CODES.get(exc.status_code, "http-error")
    title = code.replace("-", " ").capitalize()
    return problem_response(
        ApiProblem(exc.status_code, code, title, headers=getattr(exc, "headers", None)),
        request.scope,
    )


async def handle_validation_error(request: Request, exc: Exception) -> JSONResponse:
    exc = cast(RequestValidationError, exc)
    errors = [
        FieldError(
            field=".".join(str(part) for part in error.get("loc", ()) if part != "body"),
            code=str(error.get("type", "invalid")),
            message=sanitize_for_log(error.get("msg", "Invalid value."), 200),
        )
        for error in exc.errors()
    ]
    return problem_response(
        ApiProblem(422, "validation-failed", "Request validation failed", errors=errors),
        request.scope,
    )


async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
    # Never echo internals to clients; the request ID correlates with the log.
    logger.error(
        "Unhandled error on %s %s (request %s): %s",
        sanitize_for_log(request.method, 16),
        sanitize_for_log(request.url.path, 200),
        request_id_of(request.scope),
        sanitize_for_log(exc),
        exc_info=True,
    )
    return problem_response(
        ApiProblem(500, "internal-error", "Internal server error"), request.scope
    )
