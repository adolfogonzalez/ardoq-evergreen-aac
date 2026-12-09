"""Idempotency-Key handling for unsafe requests (draft-ietf-httpapi-idempotency-key-header).

Every unsafe request to a known route must carry a key; there is no opt-out.
Per caller, method, path and key, the first request atomically claims the key
and executes; its final response (any status below 500) is stored and replayed
to later requests with the same key and payload. While the first request is in
flight, duplicates get 409. The same key with a different payload gets 422. A
5xx, an exception or a cancelled request (the client disconnected) releases the
claim so the client may retry.

This middleware sits outside the application's exception handlers, so a problem
the store raises while claiming a key is rendered here.
"""

import asyncio
import base64
import contextlib
import hashlib
import json
import logging
import re
import time
import uuid
from dataclasses import dataclass
from enum import Enum
from typing import Any, Awaitable, Callable, Dict, List, Optional, Protocol, Tuple, cast

import anyio
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ardoq_sync.api.gateway.principal import Principal, principal_of
from ardoq_sync.api.problems import ApiProblem, problem_response
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log

IDEMPOTENCY_HEADER = "Idempotency-Key"
REPLAYED_HEADER = "Idempotency-Replayed"
POLICY_REQUIRED = "required"
# A POST that only reads (JSON-RPC has no other verb): replaying it is harmless, so
# it takes no key, and the middleware does not match its route.
POLICY_READ_ONLY = "read-only"
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
MAX_STORED_RESPONSE_BYTES = 1_048_576
IDEMPOTENCY_COMMIT_SCOPE_KEY = "ardoq_sync.idempotency_commit"
# The least time between two renewals of a claim.
MIN_RENEW_INTERVAL_SECONDS = 0.05
IN_FLIGHT_RETRY_AFTER_SECONDS = 1
_KEY_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,255}$")
# Regenerated on replay by outer middleware; storing them would leak stale values.
_PER_RESPONSE_HEADERS = frozenset(
    {
        b"x-request-id",
        b"ratelimit",
        b"ratelimit-policy",
        b"date",
        b"server",
    }
)


class Outcome(Enum):
    ACQUIRED = "acquired"
    IN_FLIGHT = "in_flight"
    COMPLETED = "completed"


@dataclass(frozen=True)
class StoredResponse:
    status: int
    headers: Tuple[Tuple[bytes, bytes], ...]
    body: bytes

    def to_json(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "headers": [[k.decode("latin-1"), v.decode("latin-1")] for k, v in self.headers],
            "body": base64.b64encode(self.body).decode("ascii"),
        }

    @classmethod
    def from_json(cls, data: Dict[str, Any]) -> "StoredResponse":
        return cls(
            status=int(data["status"]),
            headers=tuple(
                (str(k).encode("latin-1"), str(v).encode("latin-1")) for k, v in data["headers"]
            ),
            body=base64.b64decode(data["body"]),
        )


@dataclass(frozen=True)
class Acquisition:
    outcome: Outcome
    fingerprint: str
    token: Optional[str] = None
    response: Optional[StoredResponse] = None


class IdempotencyStore(Protocol):
    async def acquire(self, key: str, fingerprint: str, lock_seconds: int) -> Acquisition:
        """Atomically claim `key`, or report the existing in-flight or completed record."""
        ...

    async def complete(
        self,
        key: str,
        token: str,
        fingerprint: str,
        response: StoredResponse,
        ttl_seconds: int,
    ) -> None:
        """Store the final response, only if `token` still owns the claim."""
        ...

    async def release(self, key: str, token: str) -> None:
        """Drop the claim, only if `token` still owns it."""
        ...

    async def renew(self, key: str, token: str, lock_seconds: int) -> bool:
        """Keep the claim for another `lock_seconds`, only if `token` still owns it
        and no response has been stored; returns whether it was kept."""
        ...

    async def ping(self) -> None:
        """Raise if the store cannot be reached; used by the readiness probe."""
        ...


@dataclass
class _Entry:
    fingerprint: str
    token: str
    expires_at: float
    response: Optional[StoredResponse] = None


class InMemoryIdempotencyStore:
    """Single-process store; use RedisIdempotencyStore when running more than one replica."""

    def __init__(
        self, max_entries: int = 100_000, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._entries: Dict[str, _Entry] = {}
        self._lock = asyncio.Lock()
        self._max_entries = max_entries
        self._clock = clock

    def _sweep(self, now: float) -> None:
        for key in [k for k, e in self._entries.items() if e.expires_at <= now]:
            del self._entries[key]

    async def acquire(self, key: str, fingerprint: str, lock_seconds: int) -> Acquisition:
        async with self._lock:
            now = self._clock()
            entry = self._entries.get(key)
            if entry is not None and entry.expires_at <= now:
                del self._entries[key]
                entry = None
            if entry is None:
                if len(self._entries) >= self._max_entries:
                    self._sweep(now)
                if len(self._entries) >= self._max_entries:
                    raise ApiProblem(
                        503,
                        "idempotency-store-full",
                        "Service busy",
                        headers={"Retry-After": str(lock_seconds)},
                    )
                token = uuid.uuid4().hex
                self._entries[key] = _Entry(fingerprint, token, now + lock_seconds)
                return Acquisition(Outcome.ACQUIRED, fingerprint, token=token)
            if entry.response is None:
                return Acquisition(Outcome.IN_FLIGHT, entry.fingerprint)
            return Acquisition(Outcome.COMPLETED, entry.fingerprint, response=entry.response)

    async def complete(
        self,
        key: str,
        token: str,
        fingerprint: str,
        response: StoredResponse,
        ttl_seconds: int,
    ) -> None:
        async with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry.token == token:
                entry.response = response
                entry.expires_at = self._clock() + ttl_seconds

    async def release(self, key: str, token: str) -> None:
        async with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry.token == token:
                del self._entries[key]

    async def renew(self, key: str, token: str, lock_seconds: int) -> bool:
        async with self._lock:
            entry = self._entries.get(key)
            now = self._clock()
            if entry is None or entry.token != token or entry.response is not None:
                return False
            if entry.expires_at <= now:
                return False
            entry.expires_at = now + lock_seconds
            return True

    async def ping(self) -> None:
        return None


# Compare-and-set on the claim token so a request whose lock expired cannot
# overwrite or delete a claim that a later request now owns.
_COMPLETE_SCRIPT = """
local current = redis.call('GET', KEYS[1])
if current and cjson.decode(current)['token'] == ARGV[1] then
  return redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3])
end
return nil
"""
_RELEASE_SCRIPT = """
local current = redis.call('GET', KEYS[1])
if current and cjson.decode(current)['token'] == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
"""


# Extends a claim that is still its owner's and holds no response yet; a stored
# response keeps the longer life it was stored with.
_RENEW_SCRIPT = """
local current = redis.call('GET', KEYS[1])
if current then
  local record = cjson.decode(current)
  if record['token'] == ARGV[1] and record['response'] == cjson.null then
    return redis.call('PEXPIRE', KEYS[1], ARGV[2])
  end
end
return 0
"""


class RedisIdempotencyStore:
    """Multi-replica store: SET NX PX claims the key atomically across all replicas."""

    PREFIX = "ardoq-sync:idempotency:"
    MAX_ACQUIRE_ATTEMPTS = 3

    def __init__(self, redis: Any) -> None:
        self._redis = redis

    async def acquire(self, key: str, fingerprint: str, lock_seconds: int) -> Acquisition:
        name = self.PREFIX + key
        for _ in range(self.MAX_ACQUIRE_ATTEMPTS):
            token = uuid.uuid4().hex
            claim = json.dumps({"fingerprint": fingerprint, "token": token, "response": None})
            if await self._redis.set(name, claim, nx=True, px=lock_seconds * 1000):
                return Acquisition(Outcome.ACQUIRED, fingerprint, token=token)
            raw = await self._redis.get(name)
            if raw is None:
                continue  # Expired between SET and GET; try to claim again.
            record = json.loads(raw)
            if record.get("response") is None:
                return Acquisition(Outcome.IN_FLIGHT, str(record["fingerprint"]))
            return Acquisition(
                Outcome.COMPLETED,
                str(record["fingerprint"]),
                response=StoredResponse.from_json(record["response"]),
            )
        raise ApiProblem(
            503, "idempotency-store-unavailable", "Service busy", headers={"Retry-After": "1"}
        )

    async def complete(
        self,
        key: str,
        token: str,
        fingerprint: str,
        response: StoredResponse,
        ttl_seconds: int,
    ) -> None:
        value = json.dumps(
            {"fingerprint": fingerprint, "token": token, "response": response.to_json()}
        )
        await self._redis.eval(
            _COMPLETE_SCRIPT, 1, self.PREFIX + key, token, value, ttl_seconds * 1000
        )

    async def release(self, key: str, token: str) -> None:
        await self._redis.eval(_RELEASE_SCRIPT, 1, self.PREFIX + key, token)

    async def renew(self, key: str, token: str, lock_seconds: int) -> bool:
        kept = await self._redis.eval(
            _RENEW_SCRIPT, 1, self.PREFIX + key, token, lock_seconds * 1000
        )
        return bool(kept)

    async def ping(self) -> None:
        await self._redis.ping()


RouteMatcher = Callable[[Scope], bool]


def _fingerprint(scope: Scope, body: bytes) -> str:
    digest = hashlib.sha256()
    for part in (
        scope["method"].encode(),
        scope["path"].encode(),
        scope.get("query_string", b""),
        (Headers(scope=scope).get("content-type") or "").encode(),
        body,
    ):
        digest.update(len(part).to_bytes(8, "big"))
        digest.update(part)
    return digest.hexdigest()


def _store_key(partition: str, scope: Scope, key: str) -> str:
    raw = "\x00".join((partition, scope["method"], scope["path"], key))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def caller_partition(principal: Principal) -> str:
    """The caller and the scopes it holds now: a replay answers only a caller that
    could make the request again, so one whose scope was revoked reaches the route
    and its scope check instead of the stored response."""
    scopes = hashlib.sha256(" ".join(sorted(principal.scopes)).encode("utf-8")).hexdigest()
    return f"{principal.partition_key}:{scopes[:16]}"


class IdempotencyMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        store: IdempotencyStore,
        route_matcher: RouteMatcher,
        ttl_seconds: int,
        lock_seconds: int,
        max_body_bytes: int,
    ) -> None:
        self.app = app
        self._store = store
        self._matches_route = route_matcher
        self._ttl = ttl_seconds
        self._lock_seconds = lock_seconds
        self._max_body = max_body_bytes
        self._log = logging.getLogger(f"{__name__}.IdempotencyMiddleware")
        self._audit = AuditLogger("IdempotencyMiddleware")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] not in UNSAFE_METHODS:
            await self.app(scope, receive, send)
            return
        principal = principal_of(scope)
        if principal is None or not self._matches_route(scope):
            await self.app(scope, receive, send)
            return
        key = Headers(scope=scope).get(IDEMPOTENCY_HEADER)
        if not key:
            await self._reject(
                scope,
                receive,
                send,
                ApiProblem(
                    400,
                    "idempotency-key-missing",
                    "Idempotency-Key header required",
                    detail="Send a unique Idempotency-Key (a UUID is recommended).",
                ),
            )
            return
        if not _KEY_PATTERN.fullmatch(key):
            await self._reject(
                scope,
                receive,
                send,
                ApiProblem(
                    400,
                    "idempotency-key-invalid",
                    "Invalid Idempotency-Key",
                    detail="Use 1-255 characters from A-Z, a-z, 0-9, '-' and '_'.",
                ),
            )
            return

        body = await self._read_body(receive)
        if body is None:
            await self._reject(
                scope,
                receive,
                send,
                ApiProblem(
                    413,
                    "payload-too-large",
                    "Request body too large",
                ),
            )
            return

        fingerprint = _fingerprint(scope, body)
        store_key = _store_key(caller_partition(principal), scope, key)
        try:
            acquisition = await self._store.acquire(store_key, fingerprint, self._lock_seconds)
        except ApiProblem as problem:
            # Raised from here it would pass every exception handler and reach the
            # client as a bare 500, without the problem's status or Retry-After.
            await self._reject(scope, receive, send, problem)
            return
        except Exception as e:
            # A store outage (a RedisError, a timeout) is the client's to retry, as a
            # 503 problem, never a bare 500 from outside every exception handler.
            self._log.error("Idempotency store unavailable: %s", sanitize_for_log(e))
            await self._reject(
                scope,
                receive,
                send,
                ApiProblem(
                    503,
                    "idempotency-store-unavailable",
                    "Service unavailable",
                    detail="Retry after the number of seconds in Retry-After.",
                    headers={"Retry-After": "1"},
                ),
            )
            return

        if acquisition.outcome is not Outcome.ACQUIRED and acquisition.fingerprint != fingerprint:
            self._audit.log(
                "idempotency.key.reused", client=principal.client_id, path=scope["path"]
            )
            await self._reject(
                scope,
                receive,
                send,
                ApiProblem(
                    422,
                    "idempotency-key-reused",
                    "Idempotency-Key reused with a different request",
                    detail="Each Idempotency-Key may be used for one request payload only.",
                ),
            )
            return
        if acquisition.outcome is Outcome.IN_FLIGHT:
            await self._reject(
                scope,
                receive,
                send,
                ApiProblem(
                    409,
                    "idempotency-request-in-progress",
                    "A request with this key is in progress",
                    detail="Retry after Retry-After seconds to receive the original response.",
                    headers={"Retry-After": str(IN_FLIGHT_RETRY_AFTER_SECONDS)},
                ),
            )
            return
        if acquisition.outcome is Outcome.COMPLETED and acquisition.response is not None:
            self._log.debug(
                "Replaying stored response for %s.", sanitize_for_log(scope["path"], 200)
            )
            await self._replay(acquisition.response, send)
            return

        if acquisition.token is None:
            raise RuntimeError("Idempotency store acquired a key without a claim token.")
        await self._execute(scope, receive, send, body, store_key, acquisition.token, fingerprint)

    async def _execute(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
        body: bytes,
        key: str,
        token: str,
        fingerprint: str,
    ) -> None:
        status = 500
        headers: List[Tuple[bytes, bytes]] = []
        chunks: List[bytes] = []
        size = 0
        body_sent = False
        completed = False
        attempted_complete = False

        async def replay_receive() -> Message:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        finishing: Optional["asyncio.Task[None]"] = None

        async def record(stored: StoredResponse) -> None:
            nonlocal completed
            await self._stop(keeper)
            try:
                await self._store.complete(key, token, fingerprint, stored, self._ttl)
            except Exception as e:
                self._log.warning(
                    "Could not record an idempotent response; a retry runs the request "
                    "again once the claim expires: %s",
                    sanitize_for_log(e),
                )
                return
            completed = True

        async def persist_completed() -> None:
            nonlocal attempted_complete, finishing
            attempted_complete = True
            stored = StoredResponse(
                status=status,
                headers=tuple(h for h in headers if h[0] not in _PER_RESPONSE_HEADERS),
                body=b"".join(chunks),
            )
            # One task, so a cancellation while the renewals are being stopped cannot
            # leave the claim neither completed nor released: the task goes on, and
            # the handler below waits for it.
            finishing = asyncio.create_task(record(stored))
            await asyncio.shield(finishing)

        async def capture_send(message: Message) -> None:
            nonlocal status, size
            if message["type"] == "http.response.start":
                status = int(message["status"])
                headers.extend((bytes(k).lower(), bytes(v)) for k, v in message.get("headers", []))
            elif message["type"] == "http.response.body":
                chunk = message.get("body", b"")
                size += len(chunk)
                if size <= MAX_STORED_RESPONSE_BYTES:
                    chunks.append(chunk)
                if (
                    not message.get("more_body", False)
                    and not attempted_complete
                    and status < 500
                    and size <= MAX_STORED_RESPONSE_BYTES
                ):
                    await persist_completed()
            await send(message)

        # A request that outlasts the lock, such as one waiting on a slow warehouse,
        # keeps its claim: expired, a retry with the same key would run it twice.
        keeper = asyncio.create_task(self._keep_claim(key, token))
        try:
            await self.app(scope, replay_receive, capture_send)
        except BaseException:
            # BaseException, to include the CancelledError a disconnecting client
            # causes: if an operation already committed its job via shield, persist
            # its 202 response before re-raising instead of releasing the key.
            if finishing is not None:
                await self._settled(finishing)
            commit_hook = scope.get(IDEMPOTENCY_COMMIT_SCOPE_KEY)
            if not attempted_complete and callable(commit_hook):
                typed_hook = cast(Callable[[], Awaitable[Optional[StoredResponse]]], commit_hook)

                async def _finalize_committed() -> None:
                    nonlocal attempted_complete
                    try:
                        recovered = await typed_hook()
                    except Exception as e:
                        # The request is failing already; its key is released below.
                        self._log.warning(
                            "Could not recover a committed response: %s", sanitize_for_log(e)
                        )
                        return
                    if (
                        not isinstance(recovered, StoredResponse)
                        or recovered.status >= 500
                        or len(recovered.body) > MAX_STORED_RESPONSE_BYTES
                    ):
                        return
                    attempted_complete = True
                    filtered = tuple(
                        h for h in recovered.headers if h[0] not in _PER_RESPONSE_HEADERS
                    )
                    await record(StoredResponse(recovered.status, filtered, recovered.body))

                # Waited for however often the request is cancelled again: released
                # before the hook answers, the key would run a committed job twice.
                await self._settled(asyncio.create_task(_finalize_committed()))
            await self._settled(asyncio.create_task(self._stop(keeper)))
            if not completed and not attempted_complete:
                await self._release_after_failure(key, token)
            raise
        if attempted_complete:
            return
        # Stopped before the response is stored, so no renewal can follow it.
        await self._stop(keeper)

        # A 5xx or oversized response releases its claim so a retry runs again.
        try:
            if status >= 500 or size > MAX_STORED_RESPONSE_BYTES:
                await self._store.release(key, token)
                return
            await persist_completed()
        except Exception as e:
            self._log.warning(
                "Could not release an idempotency claim; it expires with its lock: %s",
                sanitize_for_log(e),
            )

    async def _keep_claim(self, key: str, token: str) -> None:
        """Renews the claim every third of its lock until cancelled, or until it is
        no longer this request's. A renewal that fails is logged and tried again."""
        interval = max(self._lock_seconds / 3, MIN_RENEW_INTERVAL_SECONDS)
        while True:
            await asyncio.sleep(interval)
            try:
                if not await self._store.renew(key, token, self._lock_seconds):
                    return
            except Exception as e:
                self._log.warning("Could not renew an idempotency claim: %s", sanitize_for_log(e))

    @staticmethod
    async def _settled(task: "asyncio.Task[None]") -> None:
        """Waits until ``task`` has ended, through any cancellation of the waiter;
        the caller is already raising the failure that brought it here."""
        while not task.done():
            # A cancelled anyio scope cancels every wait made inside it, again and
            # again, which made this a loop that never slept; the shield holds one
            # wait through it. A task cancelled directly still goes round once.
            with contextlib.suppress(asyncio.CancelledError), anyio.CancelScope(shield=True):
                await asyncio.wait({task})

    @staticmethod
    async def _stop(keeper: "asyncio.Task[None]") -> None:
        keeper.cancel()
        await asyncio.gather(keeper, return_exceptions=True)

    async def _release_after_failure(self, key: str, token: str) -> None:
        """Releases the claim while the request's own failure is being raised.

        Shielded, so the release finishes even if the request is cancelled again
        meanwhile. A release that fails is logged and not raised: the failure that
        brought the request here is the one to report, and the claim still expires
        with its lock.
        """
        try:
            await asyncio.shield(self._store.release(key, token))
        except Exception as e:
            self._log.warning(
                "Could not release an idempotency claim; it expires with its lock: %s",
                sanitize_for_log(e),
            )

    async def _replay(self, response: StoredResponse, send: Send) -> None:
        message: Message = {
            "type": "http.response.start",
            "status": response.status,
            "headers": list(response.headers),
        }
        MutableHeaders(scope=message)[REPLAYED_HEADER] = "true"
        await send(message)
        await send({"type": "http.response.body", "body": response.body, "more_body": False})

    async def _read_body(self, receive: Receive) -> Optional[bytes]:
        chunks: List[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] != "http.request":
                break
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self._max_body:
                return None
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        return b"".join(chunks)

    async def _reject(
        self, scope: Scope, receive: Receive, send: Send, problem: ApiProblem
    ) -> None:
        self._log.info(
            "Idempotency rejection %s on %s.", problem.code, sanitize_for_log(scope["path"], 200)
        )
        await problem_response(problem, scope)(scope, receive, send)
