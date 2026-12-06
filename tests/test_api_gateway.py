import base64
import hashlib
import hmac
import io
import json
import time
import unittest
import urllib.error
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import AsyncMock, MagicMock, patch

import jwt
from _api_support import (
    ADMIN,
    AUDIENCE,
    ISSUER,
    OTHER_KEY,
    READ,
    SIGNING_KEY,
    ApiTestCase,
    auth,
    make_token,
)
from cryptography.hazmat.primitives import serialization

from ardoq_sync.api.gateway import auth as auth_module
from ardoq_sync.api.gateway.auth import (
    JWKS_REFRESH_COOLDOWN_SECONDS,
    JWKS_TIMEOUT_SECONDS,
    GatewayAuthMiddleware,
    JwtVerifier,
    _scopes,
    jwks_key_resolver,
)
from ardoq_sync.api.gateway.rate_limit import WINDOW_SECONDS, TokenBucketLimiter

PROBLEM = "application/problem+json"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _hs256_signed_with_public_key() -> str:
    """Algorithm confusion: HS256 keyed with the server's RSA public key.

    Built by hand; PyJWT refuses to encode it.
    """
    public_pem = SIGNING_KEY.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    now = int(time.time())
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64(
        json.dumps(
            {
                "iss": ISSUER,
                "aud": AUDIENCE,
                "sub": "attacker",
                "iat": now,
                "exp": now + 600,
                "scp": "sync.read workspaces.admin",
            }
        ).encode()
    )
    signature = hmac.new(public_pem, f"{header}.{payload}".encode(), hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64(signature)}"


class TestAuthentication(ApiTestCase):
    async def test_health_probe_is_public(self):
        response = await self.client.get("/healthz")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})

    async def test_missing_token_is_401_problem_with_challenge(self):
        response = await self.client.get("/api/v1/sources")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.headers["content-type"], PROBLEM)
        self.assertIn("invalid_token", response.headers["www-authenticate"])
        body = response.json()
        self.assertEqual(body["code"], "unauthenticated")
        self.assertEqual(body["request_id"], response.headers["x-request-id"])

    async def test_bad_tokens_are_rejected(self):
        cases = {
            "expired": make_token(exp=1, iat=0),
            "wrong audience": make_token(aud="api://other"),
            "wrong issuer": make_token(iss="https://evil.example"),
            "missing subject": make_token(sub=None),
            "foreign key": make_token(key=OTHER_KEY),
            "algorithm confusion": _hs256_signed_with_public_key(),
        }
        for name, token in cases.items():
            with self.subTest(name):
                response = await self.client.get(
                    "/api/v1/sources", headers={"Authorization": f"Bearer {token}"}
                )
                self.assertEqual(response.status_code, 401)

    async def test_non_bearer_scheme_is_rejected(self):
        response = await self.client.get(
            "/api/v1/sources", headers={"Authorization": "Basic dXNlcjpwYXNz"}
        )
        self.assertEqual(response.status_code, 401)

    async def test_denials_are_audited_and_tokens_never_logged(self):
        token = make_token(key=OTHER_KEY)
        with self.assertLogs(level="DEBUG") as logs:
            await self.client.get("/api/v1/sources", headers={"Authorization": f"Bearer {token}"})
        text = "\n".join(record.getMessage() for record in logs.records)
        self.assertNotIn(token, text)
        self.assertNotIn(token.split(".")[2], text)
        self.assertIn("gateway.auth.denied", text)


class TestAuthorisationAndHeaders(ApiTestCase):
    async def test_missing_scope_is_403_and_audited(self):
        with self.assertLogs("ardoq_sync.audit", "INFO") as logs:
            response = await self.client.post(
                "/api/v1/workspaces/ws-architecture/purges",
                headers=auth(READ, key="k-403"),
                json={"confirm": "ws-architecture", "reason": "decommissioned"},
            )
        self.assertEqual(response.status_code, 403)
        self.assertIn("insufficient_scope", response.headers["www-authenticate"])
        events = [json.loads(r.getMessage())["event"] for r in logs.records]
        self.assertIn("api.authorization.denied", events)

    async def test_request_id_is_echoed_only_when_safe(self):
        ok = await self.client.get("/healthz", headers={"X-Request-Id": "req-12345678"})
        self.assertEqual(ok.headers["x-request-id"], "req-12345678")
        unsafe = await self.client.get("/healthz", headers={"X-Request-Id": "bad id;drop"})
        self.assertNotEqual(unsafe.headers["x-request-id"], "bad id;drop")
        self.assertRegex(unsafe.headers["x-request-id"], r"^[0-9a-f-]{36}$")

    async def test_security_headers_are_set(self):
        response = await self.client.get("/api/v1/sources", headers=auth(READ))
        self.assertEqual(response.headers["x-content-type-options"], "nosniff")
        self.assertEqual(response.headers["cache-control"], "no-store")


class TestTokenScopes(unittest.TestCase):
    """Scopes come only from the claim shapes Entra ID issues."""

    def test_delegated_and_application_scopes_are_combined(self) -> None:
        claims = {"scp": "sync.read workspaces.admin", "roles": ["Sync.Operate"]}
        self.assertEqual(
            _scopes(claims), frozenset({"sync.read", "workspaces.admin", "Sync.Operate"})
        )

    def test_claims_in_any_other_shape_grant_nothing(self) -> None:
        # A mapping used to grant its keys and a string each of its characters.
        malformed: Tuple[Dict[str, Any], ...] = (
            {"roles": {"Sync.Admin": True}},
            {"roles": "Sync.Admin"},
            {"roles": [1, None]},
            {"scp": ["sync.read"]},
            {"scp": 5},
            {},
        )
        for claims in malformed:
            with self.subTest(claims=claims):
                self.assertEqual(_scopes(claims), frozenset())


class TestRateLimiting(ApiTestCase):
    rate_limit = 2

    async def test_headers_then_429_with_retry_after(self):
        headers = auth(READ)
        first = await self.client.get("/api/v1/sources", headers=headers)
        self.assertEqual(first.headers["ratelimit-policy"], '"default";q=2;w=60')
        self.assertRegex(first.headers["ratelimit"], r'^"default";r=1;t=\d+$')
        await self.client.get("/api/v1/sources", headers=headers)
        with self.assertLogs("ardoq_sync.audit", "INFO") as logs:
            limited = await self.client.get("/api/v1/sources", headers=headers)
        self.assertEqual(limited.status_code, 429)
        self.assertEqual(limited.json()["code"], "rate-limited")
        self.assertGreaterEqual(int(limited.headers["retry-after"]), 1)
        self.assertIn("gateway.rate_limit.exceeded", logs.records[0].getMessage())

    async def test_limits_are_per_caller(self):
        for _ in range(2):
            await self.client.get("/api/v1/sources", headers=auth(READ, subject="a"))
        other = await self.client.get("/api/v1/sources", headers=auth(READ, subject="b"))
        self.assertEqual(other.status_code, 200)


class TestLimiterMemory(unittest.IsolatedAsyncioTestCase):
    """One bucket per caller, kept for good, grew until the pod ran out of memory."""

    def setUp(self):
        self.now = 0.0
        self.limiter = TokenBucketLimiter(quota=2, clock=lambda: self.now, max_buckets=3)

    async def test_a_bucket_idle_for_a_window_is_dropped_and_behaves_as_before(self):
        for _ in range(2):
            self.assertTrue((await self.limiter.take("a"))[0])
        self.assertFalse((await self.limiter.take("a"))[0])
        self.now += WINDOW_SECONDS
        await self.limiter.take("b")
        self.assertEqual(list(self.limiter._buckets), ["b"])
        # "a" has no bucket now, and gets the full one it would have refilled to.
        self.assertEqual(await self.limiter.take("a"), (True, 1, 0))

    async def test_a_bucket_still_in_use_is_kept(self):
        await self.limiter.take("a")
        self.now += WINDOW_SECONDS - 1
        await self.limiter.take("b")
        self.assertEqual(list(self.limiter._buckets), ["a", "b"])

    async def test_new_callers_cannot_grow_the_limiter_past_its_bound(self):
        for number in range(1_000):
            await self.limiter.take(f"caller-{number}")
        self.assertEqual(len(self.limiter._buckets), 3)
        self.assertEqual(list(self.limiter._buckets), ["caller-997", "caller-998", "caller-999"])

    async def test_the_least_recently_used_caller_is_the_one_dropped(self):
        for key in ("a", "b", "c", "a", "d"):
            await self.limiter.take(key)
        self.assertEqual(list(self.limiter._buckets), ["c", "a", "d"])


class TestJwksKeyResolver(unittest.TestCase):
    """Tokens are checked before the caller is known, so anyone can name any key ID."""

    def setUp(self) -> None:
        public = SIGNING_KEY.public_key().public_numbers()

        def number(value: int):
            return _b64(value.to_bytes((value.bit_length() + 7) // 8, "big"))

        self.jwks = json.dumps(
            {
                "keys": [
                    {
                        "kty": "RSA",
                        "use": "sig",
                        "kid": "current",
                        "n": number(public.n),
                        "e": number(public.e),
                    }
                ]
            }
        ).encode()
        self.fetches: List[Optional[int]] = []
        patcher = patch("urllib.request.OpenerDirector.open", self._open)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.resolve = jwks_key_resolver("https://login.example.test/keys")

    def _open(self, request: Any, data: Any = None, timeout: Optional[int] = None):
        self.fetches.append(timeout)
        return io.BytesIO(self.jwks)

    def _token(self, kid: str):
        return jwt.encode({"sub": "x"}, OTHER_KEY, algorithm="RS256", headers={"kid": kid})

    def test_a_known_key_is_resolved_with_a_bounded_fetch(self):
        self.assertIsNotNone(self.resolve(self._token("current")))
        self.assertEqual(self.fetches, [JWKS_TIMEOUT_SECONDS])

    def test_unknown_key_ids_cannot_make_every_request_fetch_the_key_set(self):
        self.resolve(self._token("current"))
        for number in range(50):
            with self.assertRaises(jwt.PyJWKClientError):
                self.resolve(self._token(f"forged-{number}"))
        # The one fetch that loaded the keys; the 50 unknown IDs are inside its cooldown.
        self.assertEqual(len(self.fetches), 1)

    def test_a_rotated_key_is_fetched_once_the_cooldown_has_passed(self):
        self.resolve(self._token("current"))
        self.assertGreater(JWKS_REFRESH_COOLDOWN_SECONDS, 0)
        with patch(
            "time.monotonic", return_value=time.monotonic() + JWKS_REFRESH_COOLDOWN_SECONDS + 1
        ):
            with self.assertRaises(jwt.PyJWKClientError):
                self.resolve(self._token("rotated"))
        self.assertEqual(len(self.fetches), 2)

    def test_a_key_set_past_the_bound_is_refused_without_being_parsed(self):
        self.jwks = b'{"keys": [' + b" " * (auth_module.MAX_JWKS_BYTES + 1) + b"]}"
        with self.assertRaisesRegex(jwt.PyJWKClientConnectionError, "more than"):
            self.resolve(self._token("current"))

    def test_a_resolved_key_is_held_and_a_failed_fetch_is_not_repeated_at_once(self):
        token = self._token("current")
        self.assertIsNone(self.resolve.cached(token))
        key = self.resolve(token)
        self.assertIs(self.resolve.cached(token), key)
        self.assertIsNone(self.resolve.cached(self._token("other")))
        self.assertIsNone(self.resolve.cached("not-a-token"))
        # Its lifespan over, it is resolved again.
        later = time.monotonic() + auth_module.KEY_LIFESPAN_SECONDS + 1
        with patch.object(self.resolve, "_clock", return_value=later):
            self.assertIsNone(self.resolve.cached(token))

        down = jwks_key_resolver("https://login.example.test/keys")
        fetches = len(self.fetches)
        with patch(
            "urllib.request.OpenerDirector.open", side_effect=urllib.error.URLError("down")
        ) as opened:
            for _ in range(5):
                with self.assertRaises(jwt.PyJWKClientConnectionError):
                    down(token)
        self.assertEqual(opened.call_count, 1)
        self.assertEqual(len(self.fetches), fetches)


class TestHeldKeyFastPath(unittest.IsolatedAsyncioTestCase):
    async def test_a_token_whose_key_is_held_is_verified_without_a_worker_thread(self):
        verifier = JwtVerifier("iss", "aud", MagicMock())
        principal = MagicMock()
        with patch.object(verifier, "verify_cached", return_value=principal) as cached:
            middleware = GatewayAuthMiddleware(AsyncMock(), verifier)
            scope: Dict[str, Any] = {
                "type": "http",
                "path": "/api/v1/sources",
                "headers": [(b"authorization", b"Bearer abc")],
            }
            with patch("anyio.to_thread.run_sync", side_effect=AssertionError("thread")):
                await middleware(scope, AsyncMock(), AsyncMock())
        cached.assert_called_once_with("abc")
        self.assertIs(scope["state"]["principal"], principal)


class TestErrors(ApiTestCase):
    async def test_unexpected_errors_hide_internals(self):
        async def broken(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("database password=hunter2 at 10.0.0.5")

        self.enterContext(patch.object(self.container.data.sources, "fetch_offset", broken))
        response = await self.client.get("/api/v1/sources", headers=auth(READ, ADMIN))
        self.assertEqual(response.status_code, 500)
        body = response.json()
        self.assertEqual(body["code"], "internal-error")
        self.assertNotIn("hunter2", response.text)
        self.assertIn("request_id", body)
