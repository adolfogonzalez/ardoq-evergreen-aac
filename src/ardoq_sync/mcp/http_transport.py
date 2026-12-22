"""The MCP server on the API, as the Streamable HTTP transport: ``POST /api/v1/mcp``.

Off unless ``ARDOQ_API_EXPOSE_MCP`` is true; the route is then mounted behind the
gateway, so a request is authenticated and rate limited like any other. Every
call needs the ``sync.read`` scope, and the caller's scopes go with the request
into the tools, which decide what else it may read.

The server keeps no session and sends no stream of its own: a request is answered
in the response to its POST, as JSON. The path has no GET route, so a GET is
answered 405, as the transport allows a server without a stream to do.
"""

import json
import math
from typing import Dict, List, Optional, cast
from urllib.parse import urlsplit

from fastapi import APIRouter
from fastapi.responses import JSONResponse, Response
from starlette.requests import Request

from ardoq_sync.api.core.idempotency import POLICY_READ_ONLY
from ardoq_sync.api.gateway.principal import Principal
from ardoq_sync.api.gateway.rate_limit import (
    WINDOW_SECONDS,
    TokenBucketLimiter,
    limit_headers,
    rate_limited,
)
from ardoq_sync.api.problems import ApiProblem
from ardoq_sync.api.service.authorization import ReadPrincipal
from ardoq_sync.api.service.container import container_of
from ardoq_sync.mcp.protocol import MAX_BATCH_MESSAGES, Caller, McpServer
from ardoq_sync.utils.numbers import ascii_digits_exceed

# The route below in full, as the contract and its tests name it.
MCP_PATH = "/api/v1/mcp"

router = APIRouter(prefix="/api/v1", tags=["mcp"])


def server_of(request: Request) -> McpServer:
    server = getattr(request.app.state, "mcp_server", None)
    if not isinstance(server, McpServer):
        raise ApiProblem(404, "not-found", "Not found")
    return server


def refuse_foreign_origin(request: Request, production: bool) -> None:
    """A browser page of another origin is refused, whatever token it holds, as
    the transport requires. A client that is not a browser sends no Origin.

    An origin is the API's own when its host and port are the request's ``Host``
    and its scheme is the one the API is served on: https in production, where TLS
    ends at the gateway and the request arrives here over http, and the request's
    own scheme elsewhere. A request without a ``Host`` has nothing to match.

    This is not what stops DNS rebinding: a page whose name was rebound to the API
    sends that name as both. Such a page gains nothing here because a caller is
    known only by the bearer token it sends, never by a cookie or its address."""
    origin: Optional[str] = request.headers.get("origin")
    if origin is None:
        return
    host = request.headers.get("host", "").strip().lower()
    sent = urlsplit(origin.strip())
    scheme = "https" if production else request.url.scheme
    if not host or sent.netloc.lower() != host or sent.scheme.lower() != scheme:
        raise ApiProblem(
            403, "origin-not-allowed", "Origin not allowed", detail="Send no Origin header."
        )


async def _charge_batch(request: Request, principal: Principal, message: object) -> Dict[str, str]:
    """The gateway charged this request as one. A batch is as many requests as it
    holds messages, so the rest are charged here, all or none: a caller could
    otherwise make fifty calls for the price of one. Returns the rate limit
    fields of the response, which the gateway worked out before this charge."""
    limiter = getattr(request.app.state, "rate_limiter", None)
    if not isinstance(message, list) or not isinstance(limiter, TokenBucketLimiter):
        return {}
    # A batch past the protocol's bound is refused by the server, as one that size.
    rest = min(len(cast(List[object], message)), MAX_BATCH_MESSAGES) - 1
    if rest < 1:
        return {}
    allowed, remaining, wait = await limiter.take(principal.partition_key, rest)
    if allowed:
        return limit_headers(limiter, remaining, wait)
    if rest + 1 > limiter.quota:
        # A full bucket would not hold it: no wait makes this batch one to send again.
        raise rate_limited(
            limiter,
            principal,
            request.url.path,
            remaining,
            None,
            f"A batch costs one request for each message it holds, and the limit is "
            f"{limiter.quota} a minute. Send fewer messages in a batch.",
        )
    raise rate_limited(
        limiter,
        principal,
        request.url.path,
        remaining,
        # The gateway takes one more when the batch is sent again.
        wait + math.ceil(WINDOW_SECONDS / limiter.quota),
        "A batch costs one request for each message it holds.",
    )


async def _body(request: Request, limit: int) -> bytes:
    """The request body, refused as soon as it passes ``limit``."""
    # A header that is no number declares nothing: the body is counted as read.
    if ascii_digits_exceed(request.headers.get("content-length", ""), limit):
        raise ApiProblem(413, "payload-too-large", "Request body too large")
    received = bytearray()
    async for chunk in request.stream():
        received.extend(chunk)
        if len(received) > limit:
            raise ApiProblem(413, "payload-too-large", "Request body too large")
    return bytes(received)


@router.post(
    "/mcp",
    summary="Send a Model Context Protocol message",
    openapi_extra={"x-idempotency": POLICY_READ_ONLY},
)
async def post_mcp_message(request: Request, principal: ReadPrincipal) -> Response:
    server = server_of(request)
    settings = container_of(request).settings
    refuse_foreign_origin(request, settings.production)
    body = await _body(request, settings.max_body_bytes)
    try:
        message: object = json.loads(body)
    except (ValueError, RecursionError) as e:
        raise ApiProblem(
            400, "invalid-json", "Body is not JSON", detail="Send one JSON-RPC 2.0 message."
        ) from e
    limits = await _charge_batch(request, principal, message)
    answer = await server.handle(message, Caller(principal.partition_key, principal.scopes))
    if answer is None:
        # Only notifications or responses were sent: accepted, and nothing is owed.
        return Response(status_code=202, headers=limits)
    return JSONResponse(answer, headers=limits)
