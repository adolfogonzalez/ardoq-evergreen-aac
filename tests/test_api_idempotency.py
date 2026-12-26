import asyncio
import re
import unittest
from typing import Any, MutableMapping, Union
from unittest.mock import patch

import fakeredis
from _api_support import ADMIN, OPERATE, READ, ApiTestCase, auth, drain
from fastapi.routing import APIRoute

from ardoq_sync.api.app import ROUTERS
from ardoq_sync.api.core.idempotency import (
    UNSAFE_METHODS,
    InMemoryIdempotencyStore,
    Outcome,
    RedisIdempotencyStore,
    StoredResponse,
)

SYNC = "/api/v1/sync-runs"


class TestKeyRules(ApiTestCase):
    async def test_missing_key_is_rejected_on_required_routes(self):
        response = await self.client.post(SYNC, headers=auth(OPERATE), json={})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["code"], "idempotency-key-missing")

    async def test_malformed_key_is_rejected(self):
        for key in ("has space", "x" * 256, "semi;colon"):
            with self.subTest(key=key[:20]):
                response = await self.client.post(SYNC, headers=auth(OPERATE, key=key), json={})
                self.assertEqual(response.json()["code"], "idempotency-key-invalid")

    async def test_oversized_body_is_rejected(self):
        response = await self.client.post(
            SYNC, headers=auth(OPERATE, key="k-big"), content=b"x" * 1_048_577
        )
        self.assertEqual(response.status_code, 413)


class TestMandatoryKeys(ApiTestCase):
    async def test_every_unsafe_route_rejects_a_missing_key(self):
        unsafe = [
            (method, re.sub(r"\{[^}]+\}", "x", route.path))
            for router in ROUTERS
            for route in router.routes
            if isinstance(route, APIRoute)
            for method in sorted((route.methods or set()) & UNSAFE_METHODS)
        ]
        self.assertTrue(unsafe)
        headers = auth(READ, OPERATE, ADMIN)
        for method, path in unsafe:
            with self.subTest(method=method, path=path):
                response = await self.client.request(method, path, headers=headers, json={})
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.json()["code"], "idempotency-key-missing")


class TestReplay(ApiTestCase):
    async def test_retry_replays_the_original_response(self):
        first = await self.client.post(SYNC, headers=auth(OPERATE, key="k-1"), json={})
        retry = await self.client.post(SYNC, headers=auth(OPERATE, key="k-1"), json={})

        self.assertEqual(first.status_code, 202)
        self.assertEqual(retry.status_code, 202)
        self.assertEqual(retry.json()["data"]["id"], first.json()["data"]["id"])
        self.assertEqual(retry.headers["location"], first.headers["location"])
        self.assertEqual(retry.headers["idempotency-replayed"], "true")
        self.assertNotIn("idempotency-replayed", first.headers)
        self.assertEqual(len(await self.container.jobs.all()), 1)

    async def test_same_key_with_a_different_body_is_422_and_audited(self):
        await self.client.post(SYNC, headers=auth(OPERATE, key="k-2"), json={})
        with self.assertLogs("ardoq_sync.audit", "INFO") as logs:
            reused = await self.client.post(
                SYNC, headers=auth(OPERATE, key="k-2"), json={"source_ids": ["aws"]}
            )
        self.assertEqual(reused.status_code, 422)
        self.assertEqual(reused.json()["code"], "idempotency-key-reused")
        # The first request's job may finish, and be audited, while this one is sent.
        self.assertTrue(
            any("idempotency.key.reused" in record.getMessage() for record in logs.records)
        )

    async def test_keys_are_scoped_per_caller(self):
        mine = await self.client.post(
            SYNC, headers=auth(OPERATE, subject="a", key="shared"), json={}
        )
        await drain(self.container.worker)
        other = await self.client.post(
            SYNC, headers=auth(OPERATE, subject="b", key="shared"), json={}
        )
        # Caller b's request executes on its own instead of receiving a's response.
        self.assertEqual(other.status_code, 202)
        self.assertNotIn("idempotency-replayed", other.headers)
        self.assertNotEqual(other.json()["data"]["id"], mine.json()["data"]["id"])

    async def test_a_caller_whose_scope_was_revoked_gets_no_replay(self):
        # The stored 202 answered a replay before the route
        # checked the caller's scopes.
        first = await self.client.post(SYNC, headers=auth(OPERATE, key="k-r"), json={})
        self.assertEqual(first.status_code, 202)
        revoked = await self.client.post(SYNC, headers=auth(READ, key="k-r"), json={})
        self.assertEqual(revoked.status_code, 403)
        self.assertNotIn("idempotency-replayed", revoked.headers)

    async def test_server_errors_release_the_key_for_a_retry(self):
        original = self.container.jobs.create
        calls = {"n": 0}

        async def flaky(*args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("transient")
            return await original(*args, **kwargs)

        self.enterContext(patch.object(self.container.jobs, "create", flaky))
        failed = await self.client.post(SYNC, headers=auth(OPERATE, key="k-5xx"), json={})
        retried = await self.client.post(SYNC, headers=auth(OPERATE, key="k-5xx"), json={})
        self.assertEqual(failed.status_code, 500)
        self.assertEqual(retried.status_code, 202)
        self.assertNotIn("idempotency-replayed", retried.headers)


class TestStoreProblems(ApiTestCase):
    """The middleware sits outside the exception handlers, so it renders these itself."""

    async def test_a_store_that_cannot_claim_the_key_answers_503_not_500(self):
        from ardoq_sync.api.problems import ApiProblem

        async def full(*args: Any, **kwargs: Any) -> Any:
            raise ApiProblem(
                503, "idempotency-store-full", "Service busy", headers={"Retry-After": "60"}
            )

        self.enterContext(patch.object(self.store, "acquire", full))
        response = await self.client.post(SYNC, headers=auth(OPERATE, key="k-full"), json={})
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["code"], "idempotency-store-full")
        self.assertEqual(response.headers["retry-after"], "60")
        self.assertEqual(response.headers["content-type"], "application/problem+json")
        # Rendered inside the outer middleware, so their headers are still added.
        self.assertIn("x-request-id", response.headers)
        self.assertEqual(response.headers["x-content-type-options"], "nosniff")
        self.assertEqual(response.json()["request_id"], response.headers["x-request-id"])

    async def test_a_store_outage_answers_503_and_a_late_one_never_hides_the_response(self):
        # A RedisError escaped the middleware as a bare 500, and a
        # failure to record the response after sending it raised too.
        with (
            patch.object(self.store, "acquire", side_effect=ConnectionError("redis down")),
            self.assertLogs("ardoq_sync.api.core.idempotency", "ERROR"),
        ):
            down = await self.client.post(SYNC, headers=auth(OPERATE, key="k-down"), json={})
        self.assertEqual(down.status_code, 503)
        self.assertEqual(down.json()["code"], "idempotency-store-unavailable")
        self.assertEqual(down.headers["retry-after"], "1")
        with (
            patch.object(self.store, "complete", side_effect=ConnectionError("redis down")),
            self.assertLogs("ardoq_sync.api.core.idempotency", "WARNING"),
        ):
            late = await self.client.post(SYNC, headers=auth(OPERATE, key="k-late"), json={})
        self.assertEqual(late.status_code, 202)

    async def test_a_full_in_memory_store_is_reported_the_same_way(self):
        self.store._max_entries = 0
        response = await self.client.post(SYNC, headers=auth(OPERATE, key="k-0"), json={})
        self.assertEqual(
            (response.status_code, response.json()["code"]), (503, "idempotency-store-full")
        )


class TestCancelledRequests(ApiTestCase):
    """A client that disconnects cancels the request; its key must not stay claimed."""

    async def _cancel_mid_request(self, key: str) -> None:
        entered = asyncio.Event()

        async def never_returns(*args: Any, **kwargs: Any) -> Any:
            entered.set()
            await asyncio.Event().wait()

        with patch.object(self.container.jobs, "create", never_returns):
            request = asyncio.create_task(
                self.client.post(SYNC, headers=auth(OPERATE, key=key), json={})
            )
            await asyncio.wait_for(entered.wait(), 2)
            request.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await request

    async def test_a_cancelled_request_releases_its_key(self):
        # CancelledError is not an Exception, so the claim used to stay in flight
        # until its lock expired, and every retry in that time got 409.
        await self._cancel_mid_request("k-cancel")
        self.assertEqual(self.store._entries, {})
        retried = await self.client.post(SYNC, headers=auth(OPERATE, key="k-cancel"), json={})
        self.assertEqual(retried.status_code, 202)
        self.assertNotIn("idempotency-replayed", retried.headers)

    async def test_a_release_that_fails_does_not_hide_the_cancellation(self):
        async def broken(*args: Any, **kwargs: Any) -> Any:
            raise ConnectionError("redis down")

        self.enterContext(patch.object(self.store, "release", broken))
        with self.assertLogs(
            "ardoq_sync.api.core.idempotency.IdempotencyMiddleware", "WARNING"
        ) as logs:
            await self._cancel_mid_request("k-cancel-2")
        self.assertIn("expires with its lock", logs.output[0])

    async def test_disconnect_on_final_response_body_persists_claim_and_replays_job(self):
        import json

        purge_path = "/api/v1/workspaces/ws-architecture/purges"
        body_dict = {"confirm": "ws-architecture", "reason": "Workspace decommissioned"}
        payload = json.dumps(body_dict).encode("utf-8")
        headers = auth(ADMIN, key="k-disconnect-purge")
        raw_headers = [
            (b"content-type", b"application/json"),
            *(
                (name.lower().encode("ascii"), value.encode("ascii"))
                for name, value in headers.items()
            ),
        ]
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": purge_path,
            "raw_path": purge_path.encode("ascii"),
            "query_string": b"",
            "headers": raw_headers,
            "client": ("127.0.0.1", 50000),
            "server": ("testserver", 80),
        }
        received = False

        async def receive() -> dict[str, Any]:
            nonlocal received
            if not received:
                received = True
                return {"type": "http.request", "body": payload, "more_body": False}
            return {"type": "http.disconnect"}

        async def disconnect_on_final_body(message: MutableMapping[str, Any]) -> None:
            if message["type"] == "http.response.body" and not message.get("more_body", False):
                raise asyncio.CancelledError()

        with self.assertRaises(asyncio.CancelledError):
            await self.app(scope, receive, disconnect_on_final_body)

        jobs = await self.container.jobs.all()
        self.assertEqual(len(jobs), 1)
        original_job_id = jobs[0].id

        retry = await self.client.post(
            purge_path,
            headers={**headers, "Content-Type": "application/json"},
            content=payload,
        )
        self.assertEqual(retry.status_code, 202)
        self.assertEqual(retry.headers.get("idempotency-replayed"), "true")
        self.assertEqual(retry.json()["data"]["id"], original_job_id)
        self.assertEqual(len(await self.container.jobs.all()), 1)

    async def test_disconnect_during_shielded_job_commit_persists_claim_and_replays_job(self):
        import json

        purge_path = "/api/v1/workspaces/ws-architecture/purges"
        body_dict = {"confirm": "ws-architecture", "reason": "Shielded commit race"}
        payload = json.dumps(body_dict).encode("utf-8")
        headers = auth(ADMIN, key="k-mid-shield-purge")
        raw_headers = [
            (b"content-type", b"application/json"),
            *(
                (name.lower().encode("ascii"), value.encode("ascii"))
                for name, value in headers.items()
            ),
        ]
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": purge_path,
            "raw_path": purge_path.encode("ascii"),
            "query_string": b"",
            "headers": raw_headers,
            "client": ("127.0.0.1", 50001),
            "server": ("testserver", 80),
        }
        original_create = self.container.jobs.create
        entered = asyncio.Event()

        async def slow_create(*args: Any, **kwargs: Any) -> Any:
            entered.set()
            await asyncio.sleep(0.03)
            return await original_create(*args, **kwargs)

        received = False

        async def receive() -> dict[str, Any]:
            nonlocal received
            if not received:
                received = True
                return {"type": "http.request", "body": payload, "more_body": False}
            return {"type": "http.disconnect"}

        async def noop_send(message: MutableMapping[str, Any]) -> None:
            _ = message

        with patch.object(self.container.jobs, "create", side_effect=slow_create):
            req_task = asyncio.create_task(self.app(scope, receive, noop_send))
            await entered.wait()
            req_task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await req_task

        jobs = await self.container.jobs.all()
        self.assertEqual(len(jobs), 1)
        original_job_id = jobs[0].id

        retry = await self.client.post(
            purge_path,
            headers={**headers, "Content-Type": "application/json"},
            content=payload,
        )
        self.assertEqual(retry.status_code, 202)
        self.assertEqual(retry.headers.get("idempotency-replayed"), "true")
        self.assertEqual(retry.json()["data"]["id"], original_job_id)
        self.assertEqual(len(await self.container.jobs.all()), 1)


class TestDoubleSubmitRace(ApiTestCase):
    async def test_two_identical_requests_10ms_apart_execute_once(self):
        """docs/api/README.md, "Double-submit race": one executes, one is told to wait."""
        original = self.container.jobs.create
        entered, release = asyncio.Event(), asyncio.Event()
        calls = {"n": 0}

        async def slow_create(*args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            entered.set()
            await release.wait()
            return await original(*args, **kwargs)

        self.enterContext(patch.object(self.container.jobs, "create", slow_create))
        headers = auth(OPERATE, key="double-submit")

        first = asyncio.create_task(self.client.post(SYNC, headers=headers, json={}))
        await entered.wait()
        await asyncio.sleep(0.010)
        second = await self.client.post(SYNC, headers=headers, json={})

        self.assertEqual(second.status_code, 409)
        self.assertEqual(second.json()["code"], "idempotency-request-in-progress")
        self.assertEqual(second.headers["retry-after"], "1")

        release.set()
        first_response = await first
        self.assertEqual(first_response.status_code, 202)

        third = await self.client.post(SYNC, headers=headers, json={})
        self.assertEqual(third.status_code, 202)
        self.assertEqual(third.headers["idempotency-replayed"], "true")
        self.assertEqual(third.json()["data"]["id"], first_response.json()["data"]["id"])
        self.assertEqual(calls["n"], 1)


class TestStores(unittest.IsolatedAsyncioTestCase):
    response = StoredResponse(202, ((b"location", b"/api/v1/jobs/x"),), b'{"ok":true}')

    async def _exercise(self, store: Union[InMemoryIdempotencyStore, RedisIdempotencyStore]):
        first = await store.acquire("k", "fp", 60)
        self.assertIs(first.outcome, Outcome.ACQUIRED)
        in_flight = await store.acquire("k", "fp", 60)
        self.assertIs(in_flight.outcome, Outcome.IN_FLIGHT)

        await store.complete("k", "not-the-owner", "fp", self.response, 3600)
        self.assertIs((await store.acquire("k", "fp", 60)).outcome, Outcome.IN_FLIGHT)

        assert first.token is not None
        await store.complete("k", first.token, "fp", self.response, 3600)
        done = await store.acquire("k", "fp", 60)
        self.assertIs(done.outcome, Outcome.COMPLETED)
        self.assertEqual(done.response, self.response)
        self.assertEqual(done.fingerprint, "fp")

        other = await store.acquire("k2", "fp", 60)
        assert other.token is not None
        await store.release("k2", other.token)
        self.assertIs((await store.acquire("k2", "fp", 60)).outcome, Outcome.ACQUIRED)

    async def test_in_memory_store(self):
        await self._exercise(InMemoryIdempotencyStore())

    async def test_redis_store(self):
        # The stub matched "DEL" in the script text instead of running
        # it; fakeredis runs the store's Lua, cjson included, through lupa.
        await self._exercise(RedisIdempotencyStore(fakeredis.FakeAsyncRedis()))

    async def test_redis_claims_and_responses_expire_as_set(self):
        redis = fakeredis.FakeAsyncRedis()
        store = RedisIdempotencyStore(redis)
        name = RedisIdempotencyStore.PREFIX + "ttl"
        claim = await store.acquire("ttl", "fp", 60)
        self.assertTrue(0 < await redis.pttl(name) <= 60_000)
        assert claim.token is not None
        await store.complete("ttl", claim.token, "fp", self.response, 3600)
        self.assertTrue(60_000 < await redis.pttl(name) <= 3_600_000)

    async def test_only_the_claim_owner_releases_it(self):
        redis = fakeredis.FakeAsyncRedis()
        store = RedisIdempotencyStore(redis)
        claim = await store.acquire("owned", "fp", 60)
        await store.release("owned", "someone-else")
        self.assertIs((await store.acquire("owned", "fp", 60)).outcome, Outcome.IN_FLIGHT)
        assert claim.token is not None
        await store.release("owned", claim.token)
        self.assertIsNone(await redis.get(RedisIdempotencyStore.PREFIX + "owned"))

    async def test_a_lapsed_claim_is_not_overwritten_by_its_old_owner(self):
        redis = fakeredis.FakeAsyncRedis()
        store = RedisIdempotencyStore(redis)
        stale = await store.acquire("lapsed", "fp", 60)
        await redis.delete(RedisIdempotencyStore.PREFIX + "lapsed")
        fresh = await store.acquire("lapsed", "fp", 60)
        assert stale.token is not None and fresh.token is not None
        await store.complete("lapsed", stale.token, "fp", self.response, 3600)
        self.assertIs((await store.acquire("lapsed", "fp", 60)).outcome, Outcome.IN_FLIGHT)

    async def _renewing(self, store: Union[InMemoryIdempotencyStore, RedisIdempotencyStore]):
        claim = await store.acquire("slow", "fp", 60)
        assert claim.token is not None
        self.assertFalse(await store.renew("slow", "someone-else", 60))
        self.assertFalse(await store.renew("gone", claim.token, 60))
        self.assertTrue(await store.renew("slow", claim.token, 120))
        # Once the response is stored it keeps the life it was stored with.
        await store.complete("slow", claim.token, "fp", self.response, 3600)
        self.assertFalse(await store.renew("slow", claim.token, 1))
        self.assertIs((await store.acquire("slow", "fp", 60)).outcome, Outcome.COMPLETED)

    async def test_a_claim_is_renewed_only_by_its_owner_and_only_while_in_flight(self):
        await self._renewing(InMemoryIdempotencyStore())
        redis = fakeredis.FakeAsyncRedis()
        await self._renewing(RedisIdempotencyStore(redis))
        self.assertTrue(60_000 < await redis.pttl(RedisIdempotencyStore.PREFIX + "slow"))

    async def test_a_renewed_redis_claim_takes_the_new_life(self):
        redis = fakeredis.FakeAsyncRedis()
        store = RedisIdempotencyStore(redis)
        claim = await store.acquire("k", "fp", 1)
        assert claim.token is not None
        self.assertTrue(await store.renew("k", claim.token, 60))
        self.assertTrue(1_000 < await redis.pttl(RedisIdempotencyStore.PREFIX + "k") <= 60_000)

    async def test_expired_claims_can_be_reacquired(self):
        now = {"t": 0.0}
        store = InMemoryIdempotencyStore(clock=lambda: now["t"])
        await store.acquire("k", "fp", 5)
        now["t"] = 6.0
        self.assertIs((await store.acquire("k", "fp", 5)).outcome, Outcome.ACQUIRED)

    async def test_concurrent_acquires_have_exactly_one_winner(self):
        store = InMemoryIdempotencyStore()
        results = await asyncio.gather(*(store.acquire("race", "fp", 60) for _ in range(50)))
        self.assertEqual(sum(r.outcome is Outcome.ACQUIRED for r in results), 1)


class TestRequestsThatOutlastTheirLock(unittest.IsolatedAsyncioTestCase):
    async def test_a_slow_request_keeps_its_key_claimed_until_it_answers(self):
        from ardoq_sync.api.core import idempotency
        from ardoq_sync.api.core.idempotency import IdempotencyMiddleware

        # The store's clock and the renewal's wait are one hand-moved clock, so a
        # busy machine cannot let the lock lapse between two renewals.
        now = [0.0]
        waits = 0
        real_sleep = asyncio.sleep

        async def wait(seconds: float) -> None:
            nonlocal waits
            now[0] += seconds
            waits += 1
            await real_sleep(0)

        store = InMemoryIdempotencyStore(clock=lambda: now[0])
        claim = await store.acquire("k", "fp", 1)
        assert claim.token is not None
        middleware = IdempotencyMiddleware.__new__(IdempotencyMiddleware)
        middleware._store = store
        middleware._lock_seconds = 1
        middleware._log = __import__("logging").getLogger("test.idempotency")
        with (
            patch.object(idempotency, "MIN_RENEW_INTERVAL_SECONDS", 0.01),
            patch.object(middleware, "_lock_seconds", 0.03),
            patch("ardoq_sync.api.core.idempotency.asyncio.sleep", wait),
        ):
            keeper = asyncio.create_task(middleware._keep_claim("k", claim.token))
            while waits < 150:
                await real_sleep(0)
            # Its first lock of 1 s and its lock of 0.03 s have both lapsed, the
            # second many times over.
            self.assertGreater(now[0], 1.0)
            self.assertIs((await store.acquire("k", "fp", 60)).outcome, Outcome.IN_FLIGHT)
            self.assertFalse(keeper.done())
            await IdempotencyMiddleware._stop(keeper)
            self.assertTrue(keeper.cancelled())
            # A claim that is no longer the request's ends the renewal by itself.
            await store.release("k", claim.token)
            await asyncio.wait_for(middleware._keep_claim("k", claim.token), 1)


class TestCancellationWhileAClaimIsSettled(unittest.IsolatedAsyncioTestCase):
    """A claim ends completed or released, however the request is cancelled."""

    @staticmethod
    def scope() -> MutableMapping[str, Any]:
        from ardoq_sync.api.gateway.principal import Principal

        return {
            "type": "http",
            "method": "POST",
            "path": SYNC,
            "query_string": b"",
            "headers": [(b"idempotency-key", b"k1"), (b"content-type", b"application/json")],
            "state": {"principal": Principal("s", "c", frozenset({"operate"}))},
        }

    @staticmethod
    async def receive() -> MutableMapping[str, Any]:
        return {"type": "http.request", "body": b"{}", "more_body": False}

    @staticmethod
    async def sink(message: MutableMapping[str, Any]) -> None:
        return None

    def middleware(self, app: Any, store: InMemoryIdempotencyStore) -> Any:
        from ardoq_sync.api.core.idempotency import IdempotencyMiddleware

        return IdempotencyMiddleware(app, store, lambda scope: True, 86400, 60, 1 << 20)

    async def test_waiting_out_a_cancelled_scope_does_not_spin(self):
        import anyio

        from ardoq_sync.api.core.idempotency import IdempotencyMiddleware

        waits = 0
        real_wait = asyncio.wait

        async def counted(tasks: Any) -> Any:
            nonlocal waits
            waits += 1
            return await real_wait(tasks)

        async def slow() -> None:
            await asyncio.sleep(0.2)

        task = asyncio.ensure_future(slow())
        with patch("ardoq_sync.api.core.idempotency.asyncio.wait", counted):
            with anyio.CancelScope() as scope:
                scope.cancel()
                await IdempotencyMiddleware._settled(task)
        self.assertTrue(task.done())
        self.assertLessEqual(waits, 2)

    async def test_a_cancellation_while_the_response_is_stored_leaves_it_completed(self):
        store = InMemoryIdempotencyStore()
        request: "asyncio.Task[None]"

        async def app(scope: Any, receive: Any, send: Any) -> None:
            await send({"type": "http.response.start", "status": 202, "headers": []})
            # Lands while the renewals are being stopped, before the response is stored.
            asyncio.get_running_loop().call_soon(request.cancel)
            await send({"type": "http.response.body", "body": b"{}", "more_body": False})

        request = asyncio.ensure_future(
            self.middleware(app, store)(self.scope(), self.receive, self.sink)
        )
        with self.assertRaises(asyncio.CancelledError):
            await request
        (entry,) = store._entries.values()
        assert entry.response is not None
        self.assertEqual((entry.response.status, entry.response.body), (202, b"{}"))

    async def test_a_second_cancellation_does_not_release_a_committed_job(self):
        from ardoq_sync.api.core.idempotency import IDEMPOTENCY_COMMIT_SCOPE_KEY

        store = InMemoryIdempotencyStore()
        created: list[str] = []

        async def app(scope: Any, receive: Any, send: Any) -> None:
            async def commit() -> str:
                await asyncio.sleep(0.05)
                created.append("job_1")
                return "job_1"

            committing = asyncio.ensure_future(commit())

            async def recover() -> StoredResponse:
                await asyncio.shield(committing)
                return StoredResponse(202, (), b'{"id":"job_1"}')

            scope[IDEMPOTENCY_COMMIT_SCOPE_KEY] = recover
            await asyncio.shield(committing)

        request = asyncio.ensure_future(
            self.middleware(app, store)(self.scope(), self.receive, self.sink)
        )
        await asyncio.sleep(0.01)
        request.cancel()
        await asyncio.sleep(0.01)
        request.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await request
        self.assertEqual(created, ["job_1"])
        (entry,) = store._entries.values()
        assert entry.response is not None
        self.assertEqual(entry.response.body, b'{"id":"job_1"}')

    async def test_a_commit_that_cannot_be_recovered_is_logged_and_releases_its_key(self):
        from ardoq_sync.api.core.idempotency import IDEMPOTENCY_COMMIT_SCOPE_KEY

        store = InMemoryIdempotencyStore()

        async def app(scope: Any, receive: Any, send: Any) -> None:
            async def recover() -> StoredResponse:
                raise RuntimeError("the job store went away\nforged line")

            scope[IDEMPOTENCY_COMMIT_SCOPE_KEY] = recover
            raise ValueError("the handler failed")

        with self.assertLogs("ardoq_sync.api.core.idempotency", "WARNING") as logs:
            with self.assertRaises(ValueError):
                await self.middleware(app, store)(self.scope(), self.receive, self.sink)
        (line,) = logs.output
        self.assertIn("the job store went away", line)
        self.assertNotIn("\n", line)
        self.assertEqual(len(store._entries), 0)

    async def test_a_request_cancelled_before_it_commits_releases_its_key(self):
        store = InMemoryIdempotencyStore()

        async def app(scope: Any, receive: Any, send: Any) -> None:
            await asyncio.sleep(5)

        request = asyncio.ensure_future(
            self.middleware(app, store)(self.scope(), self.receive, self.sink)
        )
        await asyncio.sleep(0.01)
        request.cancel()
        await asyncio.sleep(0)
        request.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await request
        self.assertEqual(len(store._entries), 0)
