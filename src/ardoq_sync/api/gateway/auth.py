"""JWT bearer authentication (Microsoft Entra ID access tokens)."""

import http.client
import json
import logging
import threading
import time
import urllib.request
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Optional, Tuple
from urllib.error import HTTPError, URLError

import anyio
import jwt
from starlette.datastructures import Headers
from starlette.types import ASGIApp, Receive, Scope, Send

from ardoq_sync.api.gateway.principal import Principal
from ardoq_sync.api.problems import ApiProblem, problem_response
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log

ALLOWED_ALGORITHMS = ("RS256",)
REQUIRED_CLAIMS = ("exp", "iat", "iss", "aud", "sub")
CLOCK_SKEW_SECONDS = 30
MAX_TOKEN_LENGTH = 8_192
JWKS_TIMEOUT_SECONDS = 5
JWKS_REFRESH_COOLDOWN_SECONDS = 60
# After a fetch that failed: how long lookups are refused without another fetch.
JWKS_FAILURE_COOLDOWN_SECONDS = 5
# An issuer's key set is a few kilobytes.
MAX_JWKS_BYTES = 1024 * 1024
# How long a resolved key is used without asking PyJWT's cache, and how many.
KEY_LIFESPAN_SECONDS = 300
MAX_HELD_KEYS = 16

KeyResolver = Callable[[str], Any]


class BoundedJwkClient(jwt.PyJWKClient):
    """PyJWT's JWKS client, reading at most MAX_JWKS_BYTES of the key set. PyJWT
    parses the whole response, and the endpoint is fetched before a caller is known."""

    def fetch_data(self) -> Any:
        try:
            request = urllib.request.Request(url=self.uri, headers=self.headers)  # noqa: S310
            handlers: List[Any] = [_NoRedirects()]
            if self.ssl_context is not None:
                handlers.append(urllib.request.HTTPSHandler(context=self.ssl_context))
            opener = urllib.request.build_opener(*handlers)
            with opener.open(request, timeout=self.timeout) as response:
                body: bytes = response.read(MAX_JWKS_BYTES + 1)
        except (URLError, TimeoutError, http.client.HTTPException) as e:
            if isinstance(e, HTTPError):
                e.close()
            raise jwt.PyJWKClientConnectionError(
                f'Fail to fetch data from the url, err: "{e}"'
            ) from e
        if len(body) > MAX_JWKS_BYTES:
            raise jwt.PyJWKClientConnectionError(
                f"JWKS endpoint returned more than {MAX_JWKS_BYTES} bytes."
            )
        parsed: Any = json.loads(body)
        if not is_json_object(parsed):
            raise jwt.PyJWKClientError("The JWKS endpoint did not return a JSON object")
        jwk_set: Dict[str, Any] = dict(parsed)
        # Cached only after a fetch that succeeded, as PyJWT does.
        if self.jwk_set_cache is not None:
            self.jwk_set_cache.put(jwk_set)
        self._last_successful_fetch = time.monotonic()
        return jwk_set


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class JwksKeyResolver:
    """Resolves signing keys from the issuer's JWKS endpoint, with PyJWT's key cache.

    A token is checked before the caller is known, so anyone can send one that names
    a key ID the cache does not hold. PyJWT (2.14 and later, the minimum this package
    requires) takes a lock around the lookup and fetches the key set for an unknown
    ID at most once per cooldown after a fetch that succeeded; tokens with other
    unknown IDs are refused from the cache until then. The timeout bounds the fetch.

    A key already resolved is also kept here for KEY_LIFESPAN_SECONDS, by key ID,
    so ``cached`` answers without a lock or a fetch and a request with a known key
    never waits for a worker thread. After a fetch that failed, lookups are refused
    for JWKS_FAILURE_COOLDOWN_SECONDS instead of each waiting out the timeout.
    """

    def __init__(self, jwks_url: str, clock: Callable[[], float] = time.monotonic) -> None:
        self._client = BoundedJwkClient(
            jwks_url,
            cache_keys=True,
            timeout=JWKS_TIMEOUT_SECONDS,
            cooldown_duration=JWKS_REFRESH_COOLDOWN_SECONDS,
        )
        self._clock = clock
        self._lock = threading.Lock()
        self._keys: Dict[str, Tuple[Any, float]] = {}
        self._unavailable_until = 0.0

    @staticmethod
    def _key_id(token: str) -> Optional[str]:
        try:
            key_id = jwt.get_unverified_header(token).get("kid")
        except jwt.PyJWTError:
            return None
        return key_id if isinstance(key_id, str) and key_id else None

    def cached(self, token: str) -> Optional[Any]:
        """The key ``token`` names, when it was resolved within its lifespan."""
        key_id = self._key_id(token)
        with self._lock:
            held = self._keys.get(key_id) if key_id else None
        return held[0] if held is not None and held[1] > self._clock() else None

    def __call__(self, token: str) -> Any:
        with self._lock:
            if self._clock() < self._unavailable_until:
                raise jwt.PyJWKClientConnectionError("JWKS endpoint was unreachable moments ago.")
        try:
            key = self._client.get_signing_key_from_jwt(token).key
        except ValueError as error:
            raise jwt.PyJWKClientConnectionError(
                "JWKS endpoint returned a malformed key set."
            ) from error
        except jwt.PyJWKClientConnectionError:
            with self._lock:
                self._unavailable_until = self._clock() + JWKS_FAILURE_COOLDOWN_SECONDS
            raise
        key_id = self._key_id(token)
        if key_id:
            with self._lock:
                if len(self._keys) >= MAX_HELD_KEYS:
                    self._keys.clear()
                self._keys[key_id] = (key, self._clock() + KEY_LIFESPAN_SECONDS)
        return key


def jwks_key_resolver(jwks_url: str) -> JwksKeyResolver:
    """The production key resolver for ``jwks_url``."""
    return JwksKeyResolver(jwks_url)


class JwtVerifier:
    """Verifies signature, algorithm, issuer, audience and lifetime; returns a Principal."""

    def __init__(self, issuer: str, audience: str, key_resolver: KeyResolver) -> None:
        self._issuer = issuer
        self._audience = audience
        self._resolve_key = key_resolver

    def verify_cached(self, token: str) -> Optional[Principal]:
        """The principal of ``token`` when its signing key is already held, checked
        without any network or lock; None when the key must be resolved first."""
        cached: Optional[Callable[[str], Optional[Any]]] = getattr(
            self._resolve_key, "cached", None
        )
        key = cached(token) if cached is not None else None
        return None if key is None else self._decode(token, key)

    def verify(self, token: str) -> Principal:
        return self._decode(token, self._resolve_key(token))

    def _decode(self, token: str, key: Any) -> Principal:
        claims: Dict[str, Any] = jwt.decode(
            token,
            key,
            algorithms=list(ALLOWED_ALGORITHMS),
            audience=self._audience,
            issuer=self._issuer,
            leeway=CLOCK_SKEW_SECONDS,
            options={"require": list(REQUIRED_CLAIMS)},
        )
        return Principal(
            subject=str(claims["sub"]),
            client_id=str(claims.get("azp") or claims.get("appid") or claims["sub"]),
            scopes=_scopes(claims),
        )


def _scopes(claims: Dict[str, Any]) -> FrozenSet[str]:
    """Delegated tokens carry space-separated 'scp'; app-only tokens carry 'roles'."""
    scp = claims.get("scp")
    delegated = scp.split() if isinstance(scp, str) else []
    roles = claims.get("roles")
    granted = [role for role in roles if isinstance(role, str)] if is_json_array(roles) else []
    return frozenset(delegated) | frozenset(granted)


def _unauthenticated(reason: str) -> ApiProblem:
    return ApiProblem(
        401,
        "unauthenticated",
        "Authentication required",
        detail=reason,
        headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
    )


class GatewayAuthMiddleware:
    """Authenticates every request except the listed public paths."""

    def __init__(
        self, app: ASGIApp, verifier: JwtVerifier, public_paths: Iterable[str] = ()
    ) -> None:
        self.app = app
        self._verifier = verifier
        self._public_paths = frozenset(public_paths)
        self._log = logging.getLogger(f"{__name__}.GatewayAuthMiddleware")
        self._audit = AuditLogger("GatewayAuthMiddleware")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"] in self._public_paths:
            await self.app(scope, receive, send)
            return

        authorization = Headers(scope=scope).get("authorization", "")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token or len(token) > MAX_TOKEN_LENGTH:
            await self._deny(scope, receive, send, "missing_or_malformed_token")
            return

        try:
            # A token whose key is held is checked here: waiting for a worker thread,
            # all of them busy with slow reads, would stall every request. Resolving
            # a key may fetch the JWKS over the network, so that stays off the loop.
            principal = self._verifier.verify_cached(token.strip())
            if principal is None:
                principal = await anyio.to_thread.run_sync(self._verifier.verify, token.strip())
        except jwt.PyJWKClientConnectionError as e:
            self._log.error("JWKS lookup unavailable: %s", sanitize_for_log(e))
            problem = ApiProblem(
                503,
                "auth-unavailable",
                "Authentication service unavailable",
                detail="Signing keys could not be fetched.",
                headers={"Retry-After": "5"},
            )
            await problem_response(problem, scope)(scope, receive, send)
            return
        except jwt.PyJWTError as e:
            self._log.info("Rejected bearer token: %s", sanitize_for_log(type(e).__name__))
            await self._deny(scope, receive, send, "invalid_token")
            return

        scope.setdefault("state", {})["principal"] = principal
        await self.app(scope, receive, send)

    async def _deny(self, scope: Scope, receive: Receive, send: Send, reason: str) -> None:
        self._audit.log("gateway.auth.denied", path=scope["path"], reason=reason)
        detail = "A valid bearer token is required."
        await problem_response(_unauthenticated(detail), scope)(scope, receive, send)
