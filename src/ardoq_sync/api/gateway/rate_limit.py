"""Per-caller token-bucket rate limiting with draft-ietf-httpapi-ratelimit-headers fields."""

import asyncio
import math
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable, Dict, Optional, Tuple

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ardoq_sync.api.gateway.principal import Principal, principal_of
from ardoq_sync.api.problems import ApiProblem, problem_response
from ardoq_sync.utils.logging import AuditLogger

POLICY_NAME = "default"
WINDOW_SECONDS = 60
MAX_BUCKETS = 100_000


@dataclass
class _Bucket:
    tokens: float
    updated: float


class TokenBucketLimiter:
    """Refills continuously up to `quota` tokens per window; one token per request,
    or one per message for a request that carries several.

    Buckets are counted in this process: with several replicas a caller's limit is
    the quota times the replicas that serve it, and the gateway's limit is the one
    they share.

    A bucket left alone for a whole window is full again, which is what a caller
    without a bucket gets, so it is dropped. Past ``max_buckets`` the bucket used
    least recently is dropped too. That hands its caller a full bucket early, and
    it is what keeps a stream of new callers from growing the limiter without bound.
    """

    def __init__(
        self,
        quota: int,
        clock: Callable[[], float] = time.monotonic,
        max_buckets: int = MAX_BUCKETS,
    ) -> None:
        self.quota = quota
        self._rate = quota / WINDOW_SECONDS
        self._clock = clock
        self._max_buckets = max_buckets
        # Least recently used first.
        self._buckets: "OrderedDict[str, _Bucket]" = OrderedDict()
        self._lock = asyncio.Lock()

    async def take(self, key: str, tokens: int = 1) -> Tuple[bool, int, int]:
        """Takes ``tokens`` at once or none of them. Returns (allowed, remaining,
        seconds until that many are available)."""
        async with self._lock:
            now = self._clock()
            self._drop_refilled(now)
            bucket = self._buckets.pop(key, None) or _Bucket(float(self.quota), now)
            bucket.tokens = min(self.quota, bucket.tokens + (now - bucket.updated) * self._rate)
            bucket.updated = now
            allowed = bucket.tokens >= tokens
            if allowed:
                bucket.tokens -= tokens
            self._buckets[key] = bucket
            if len(self._buckets) > self._max_buckets:
                self._buckets.popitem(last=False)
            wait = 0 if allowed else math.ceil((tokens - bucket.tokens) / self._rate)
            return allowed, int(bucket.tokens), wait

    def _drop_refilled(self, now: float) -> None:
        while self._buckets:
            key, bucket = next(iter(self._buckets.items()))
            if now - bucket.updated < WINDOW_SECONDS:
                return
            del self._buckets[key]


_audit = AuditLogger("RateLimitMiddleware")
RETRY_DETAIL = "Retry after the number of seconds in Retry-After."


def limit_headers(limiter: TokenBucketLimiter, remaining: int, wait: int) -> Dict[str, str]:
    return {
        "RateLimit-Policy": f'"{POLICY_NAME}";q={limiter.quota};w={WINDOW_SECONDS}',
        "RateLimit": f'"{POLICY_NAME}";r={remaining};t={max(wait, 1)}',
    }


def rate_limited(
    limiter: TokenBucketLimiter,
    principal: Principal,
    path: str,
    remaining: int,
    wait: Optional[int],
    detail: str = RETRY_DETAIL,
) -> ApiProblem:
    """The audited 429 for a caller past its limit. ``wait`` is None when waiting
    cannot help, and the answer then carries no ``Retry-After``."""
    _audit.log("gateway.rate_limit.exceeded", client=principal.client_id, path=path)
    headers = limit_headers(limiter, remaining, wait or 0)
    if wait is not None:
        headers["Retry-After"] = str(wait)
    return ApiProblem(429, "rate-limited", "Too many requests", detail=detail, headers=headers)


class RateLimitMiddleware:
    def __init__(self, app: ASGIApp, limiter: TokenBucketLimiter) -> None:
        self.app = app
        self._limiter = limiter

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        principal = principal_of(scope)
        if scope["type"] != "http" or principal is None:
            await self.app(scope, receive, send)
            return

        allowed, remaining, wait = await self._limiter.take(principal.partition_key)
        if not allowed:
            problem = rate_limited(self._limiter, principal, scope["path"], remaining, wait)
            await problem_response(problem, scope)(scope, receive, send)
            return
        headers = limit_headers(self._limiter, remaining, wait)

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                response_headers = MutableHeaders(scope=message)
                for name, value in headers.items():
                    # A route that charged more for the request has said what is left.
                    response_headers.setdefault(name, value)
            await send(message)

        await self.app(scope, receive, send_with_headers)
