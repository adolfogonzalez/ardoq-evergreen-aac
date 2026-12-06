"""Shared fixtures for API tests: signed tokens, an app instance and an ASGI client."""

import time
import unittest
from typing import Any, Dict, Iterable, Mapping, Optional

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from ardoq_sync.api.app import create_app
from ardoq_sync.api.core.idempotency import InMemoryIdempotencyStore
from ardoq_sync.api.core.jobs import InMemoryJobQueue, JobHandler, JobWorker
from ardoq_sync.api.gateway.rate_limit import TokenBucketLimiter
from ardoq_sync.api.service.data import ServiceData
from ardoq_sync.api.service.handlers import build_handlers
from ardoq_sync.api.settings import ApiSettings

ISSUER = "https://login.example.test/tenant/v2.0"
AUDIENCE = "api://ardoq-sync"
SIGNING_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
READ, OPERATE, ADMIN = "sync.read", "sync.operate", "workspaces.admin"
INTEL = "intel.read"


async def drain(worker: JobWorker) -> None:
    """Waits until every job submitted to ``worker`` has been processed. Only the
    in-memory queue can be waited on."""
    queue = worker._queue
    if not isinstance(queue, InMemoryJobQueue):
        raise TypeError("drain() needs the in-memory queue.")
    await queue.join()


def make_token(
    scopes: Iterable[str] = (READ,),
    subject: str = "user-1",
    key: Any = SIGNING_KEY,
    algorithm: str = "RS256",
    **overrides: Any,
) -> str:
    now = int(time.time())
    claims: Dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": subject,
        "azp": f"client-{subject}",
        "iat": now,
        "exp": now + 600,
        "scp": " ".join(scopes),
    }
    claims.update(overrides)
    return jwt.encode({k: v for k, v in claims.items() if v is not None}, key, algorithm=algorithm)


def auth(*scopes: str, subject: str = "user-1", key: Optional[str] = None) -> Dict[str, str]:
    headers = {"Authorization": f"Bearer {make_token(scopes or (READ,), subject)}"}
    if key:
        headers["Idempotency-Key"] = key
    return headers


class ApiTestCase(unittest.IsolatedAsyncioTestCase):
    rate_limit = 1_000
    job_handlers: Optional[Mapping[str, JobHandler]] = None
    # The MCP endpoint is off unless a test class turns it on, as in production.
    expose_mcp = False
    max_body_bytes = 1_048_576

    async def asyncSetUp(self) -> None:
        self.settings = ApiSettings(
            jwt_issuer=ISSUER,
            jwt_audience=AUDIENCE,
            jwks_url="https://login.example.test/keys",
            cursor_secret=b"c" * 32,
            expose_mcp=self.expose_mcp,
            max_body_bytes=self.max_body_bytes,
        )
        self.store = InMemoryIdempotencyStore()
        self.app = create_app(
            self.settings,
            key_resolver=lambda token: SIGNING_KEY.public_key(),
            idempotency_store=self.store,
            data=ServiceData.seeded(catalog_items_per_source=250),
            job_handlers=self.job_handlers or build_handlers(step_seconds=0),
            rate_limiter=TokenBucketLimiter(self.rate_limit),
        )
        self.container = self.app.state.container
        self.container.worker.start()
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app, raise_app_exceptions=False),
            base_url="http://testserver",
        )

    async def asyncTearDown(self) -> None:
        await self.client.aclose()
        await self.container.worker.stop()
