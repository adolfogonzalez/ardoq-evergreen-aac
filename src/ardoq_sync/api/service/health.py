"""Unauthenticated probes for the platform and gateway health checks.

``/healthz`` is liveness: the process answers. ``/readyz`` is readiness: this
replica can accept writes, so its job worker is running and its idempotency
store answers within READY_TIMEOUT_SECONDS. Neither returns error details,
because both are public.
"""

import asyncio
import logging
import time
from typing import Any, Awaitable, Callable, Optional

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from ardoq_sync.api.problems import ApiProblem, problem_response
from ardoq_sync.api.service.container import container_of
from ardoq_sync.utils.security import sanitize_for_log

HEALTH_PATH = "/healthz"
READY_PATH = "/readyz"
READY_TIMEOUT_SECONDS = 2.0
# The probe is public: however often it is called, the store is pinged at most this
# often, so it cannot be used to load Redis.
READY_CACHE_SECONDS = 1.0

router = APIRouter(tags=["health"])
_NO_STORE = {"Cache-Control": "no-store"}


@router.get(HEALTH_PATH, include_in_schema=False)
async def health() -> JSONResponse:
    return JSONResponse({"status": "ok"}, headers=_NO_STORE)


class StoreProbe:
    """The idempotency store's last answer, reused for READY_CACHE_SECONDS; callers
    that arrive while a ping runs wait for it rather than send their own."""

    def __init__(self) -> None:
        self._log = logging.getLogger(f"{__name__}.StoreProbe")
        self._lock = asyncio.Lock()
        self._checked_at: Optional[float] = None
        self._ok = False

    async def ok(self, ping: Callable[[], Awaitable[Any]]) -> bool:
        async with self._lock:
            if (
                self._checked_at is not None
                and time.monotonic() - self._checked_at < READY_CACHE_SECONDS
            ):
                return self._ok
            try:
                await asyncio.wait_for(ping(), READY_TIMEOUT_SECONDS)
                self._ok = True
            except Exception as e:
                self._log.warning(
                    "Readiness: idempotency store unavailable: %s", sanitize_for_log(e)
                )
                self._ok = False
            self._checked_at = time.monotonic()
            return self._ok


def _probe(request: Request) -> StoreProbe:
    probe = getattr(request.app.state, "store_probe", None)
    if not isinstance(probe, StoreProbe):
        probe = StoreProbe()
        request.app.state.store_probe = probe
    return probe


@router.get(READY_PATH, include_in_schema=False)
async def ready(request: Request) -> JSONResponse:
    container = container_of(request)
    checks = {
        "jobWorker": container.worker.is_running,
        "idempotencyStore": await _probe(request).ok(container.idempotency.ping),
    }
    failing = sorted(name for name, ok in checks.items() if not ok)
    if failing:
        response = problem_response(
            ApiProblem(503, "not-ready", "Not ready", detail=f"Unavailable: {', '.join(failing)}"),
            request.scope,
        )
        response.headers.update(_NO_STORE)
        return response
    return JSONResponse({"status": "ready", "checks": checks}, headers=_NO_STORE)
