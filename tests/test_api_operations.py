"""The EA-806 operations: resyncs, backups, restores, deletions, archives, the
IriusRisk migration and threat-intel enrichment (ADR 0011)."""

import asyncio
import json
import unittest
from typing import Any, Dict, List, Tuple

from _api_support import ADMIN, OPERATE, READ, ApiTestCase, auth, drain

from ardoq_sync.api.problems import ApiProblem
from ardoq_sync.api.service.handlers import (
    JOB_INTEL_ENRICHMENT,
    JOB_IRIUSRISK_MIGRATION,
    JOB_SOURCE_RESYNC,
    JOB_WORKSPACE_ARCHIVE,
    JOB_WORKSPACE_BACKUP,
    JOB_WORKSPACE_DELETION,
    JOB_WORKSPACE_RESTORE,
)
from ardoq_sync.api.service.workspaces import WorkspacePolicy

WS = "ws-architecture"
DESTRUCTIVE_BODY = {"confirm": WS, "reason": "Workspace decommissioned"}

# (path, scope, body) of an operation request; a refused one adds the expected error code.
OperationRequest = Tuple[str, str, Dict[str, Any]]
RefusedRequest = Tuple[str, str, Dict[str, Any], str]


_KINDS = (
    ("/sync-runs", "/resyncs"),
    ("/workspaces/",),
    ("/intel-enrichments",),
    ("/iriusrisk-library-migrations",),
)


def _kind(path: str) -> int:
    return next(i for i, parts in enumerate(_KINDS) if any(part in path for part in parts))


def _same_kind(first: Tuple[Any, ...], second: Tuple[Any, ...]) -> bool:
    """True when two operation paths take the same specific lock."""
    return _kind(first[0]) == _kind(second[0])


class BusyEngine:
    def has_active_run(self):
        return True

    def require_single_concurrency(self):
        return None


class TestOperationsComplete(ApiTestCase):
    async def _run(self, path: str, scope: str, body: Dict[str, Any], key: str):
        accepted = await self.client.post(path, headers=auth(scope, key=key), json=body)
        self.assertEqual(accepted.status_code, 202, accepted.text)
        await drain(self.container.worker)
        job = await self.client.get(accepted.headers["location"], headers=auth(READ))
        return job.json()["data"]

    async def test_each_operation_runs_its_job_type_and_echoes_its_request(self) -> None:
        cases: List[Tuple[str, str, Dict[str, Any], str, Dict[str, Any]]] = [
            (
                "/api/v1/sources/entrio/resyncs",
                OPERATE,
                {},
                JOB_SOURCE_RESYNC,
                {"sources": ["entrio"]},
            ),
            (
                f"/api/v1/workspaces/{WS}/backups",
                OPERATE,
                {"kind": "full"},
                JOB_WORKSPACE_BACKUP,
                {"workspace_id": WS, "kind": "full"},
            ),
            (
                f"/api/v1/workspaces/{WS}/backups",
                OPERATE,
                {},
                JOB_WORKSPACE_BACKUP,
                {"workspace_id": WS, "kind": "auto"},
            ),
            (
                f"/api/v1/workspaces/{WS}/archives",
                OPERATE,
                {},
                JOB_WORKSPACE_ARCHIVE,
                {"workspace_id": WS},
            ),
            (
                f"/api/v1/workspaces/{WS}/restores",
                ADMIN,
                DESTRUCTIVE_BODY,
                JOB_WORKSPACE_RESTORE,
                {"workspace_id": WS, "target": "latest"},
            ),
            (
                f"/api/v1/workspaces/{WS}/restores",
                ADMIN,
                {**DESTRUCTIVE_BODY, "target": "20261101T000000Z"},
                JOB_WORKSPACE_RESTORE,
                {"workspace_id": WS, "target": "20261101T000000Z"},
            ),
            (
                f"/api/v1/workspaces/{WS}/restores",
                ADMIN,
                {**DESTRUCTIVE_BODY, "environment": 3},
                JOB_WORKSPACE_RESTORE,
                {"workspace_id": WS, "target": "latest", "environment": 3},
            ),
            (
                f"/api/v1/workspaces/{WS}/deletions",
                ADMIN,
                DESTRUCTIVE_BODY,
                JOB_WORKSPACE_DELETION,
                {"workspace_id": WS},
            ),
            ("/api/v1/iriusrisk-library-migrations", ADMIN, {}, JOB_IRIUSRISK_MIGRATION, {}),
            (
                "/api/v1/intel-enrichments",
                OPERATE,
                {"providers": ["sentinel", "gti"]},
                JOB_INTEL_ENRICHMENT,
                {"providers": ["gti", "sentinel"]},
            ),
            ("/api/v1/intel-enrichments", OPERATE, {}, JOB_INTEL_ENRICHMENT, {}),
        ]
        for index, (path, scope, body, job_type, result) in enumerate(cases):
            with self.subTest(path=path, body=body):
                job = await self._run(path, scope, body, f"op-{index}")
                self.assertEqual((job["type"], job["status"]), (job_type, "completed"))
                self.assertEqual(job["result"], {"databricks_run_id": 1, **result})

    async def test_requests_are_audited(self):
        with self.assertLogs("ardoq_sync.audit", "INFO") as logs:
            await self._run(f"/api/v1/workspaces/{WS}/deletions", ADMIN, DESTRUCTIVE_BODY, "a-1")
        events = [json.loads(r.getMessage()) for r in logs.records]
        requested = next(e for e in events if e["event"] == "workspace.deletion.requested")
        self.assertEqual((requested["workspace_id"], requested["destructive"]), (WS, "True"))


class TestOperationGuards(ApiTestCase):
    async def _post(self, path: str, scope: str, body: Dict[str, Any], key: str):
        return await self.client.post(path, headers=auth(scope, key=key), json=body)

    async def test_scopes(self) -> None:
        cases: List[OperationRequest] = [
            (f"/api/v1/workspaces/{WS}/restores", OPERATE, DESTRUCTIVE_BODY),
            (f"/api/v1/workspaces/{WS}/deletions", OPERATE, DESTRUCTIVE_BODY),
            ("/api/v1/iriusrisk-library-migrations", OPERATE, {}),
            (f"/api/v1/workspaces/{WS}/backups", READ, {}),
            ("/api/v1/intel-enrichments", READ, {}),
            ("/api/v1/sources/entrio/resyncs", READ, {}),
        ]
        for index, (path, scope, body) in enumerate(cases):
            with self.subTest(path=path):
                response = await self._post(path, scope, body, f"s-{index}")
                self.assertEqual(response.status_code, 403)

    async def test_invalid_requests_are_refused(self) -> None:
        cases: List[Tuple[str, str, Dict[str, Any], int, str]] = [
            (
                f"/api/v1/workspaces/{WS}/restores",
                ADMIN,
                {**DESTRUCTIVE_BODY, "confirm": "ws-cloud-inventory"},
                422,
                "confirmation-mismatch",
            ),
            (
                f"/api/v1/workspaces/{WS}/deletions",
                ADMIN,
                {**DESTRUCTIVE_BODY, "confirm": "other"},
                422,
                "confirmation-mismatch",
            ),
            (
                f"/api/v1/workspaces/{WS}/restores",
                ADMIN,
                {**DESTRUCTIVE_BODY, "target": "yesterday"},
                422,
                "validation-failed",
            ),
            (
                f"/api/v1/workspaces/{WS}/restores",
                ADMIN,
                {**DESTRUCTIVE_BODY, "environment": 0},
                422,
                "validation-failed",
            ),
            (
                f"/api/v1/workspaces/{WS}/restores",
                ADMIN,
                {**DESTRUCTIVE_BODY, "environment": 11},
                422,
                "validation-failed",
            ),
            (
                f"/api/v1/workspaces/{WS}/backups",
                OPERATE,
                {"kind": "weekly"},
                422,
                "validation-failed",
            ),
            (
                "/api/v1/intel-enrichments",
                OPERATE,
                {"providers": ["shodan"]},
                422,
                "validation-failed",
            ),
            ("/api/v1/intel-enrichments", OPERATE, {"providers": []}, 422, "validation-failed"),
            ("/api/v1/sources/azure/resyncs", OPERATE, {}, 422, "source-not-resyncable"),
            ("/api/v1/sources/oci/resyncs", OPERATE, {}, 404, "not-found"),
            ("/api/v1/sources/nope/resyncs", OPERATE, {}, 404, "not-found"),
            ("/api/v1/workspaces/ws-missing/backups", OPERATE, {}, 404, "not-found"),
        ]
        for index, (path, scope, body, status, code) in enumerate(cases):
            with self.subTest(path=path, body=body):
                response = await self._post(path, scope, body, f"v-{index}")
                self.assertEqual(response.status_code, status, response.text)
                self.assertEqual(response.json()["code"], code)

    async def test_destructive_operations_need_the_purgeable_list(self):
        self.container.workspaces = WorkspacePolicy.from_ids(["ws-backup-only"], [WS])
        backup = await self._post("/api/v1/workspaces/ws-backup-only/backups", OPERATE, {}, "w-1")
        self.assertEqual(backup.status_code, 202)
        restore = await self._post(
            "/api/v1/workspaces/ws-backup-only/restores",
            ADMIN,
            {"confirm": "ws-backup-only", "reason": "Roll back a bad import"},
            "w-2",
        )
        self.assertEqual(restore.status_code, 404)
        archive = await self._post(f"/api/v1/workspaces/{WS}/archives", OPERATE, {}, "w-3")
        self.assertEqual(archive.status_code, 202)

    async def _active_job(self, path: str, scope: str, body: Dict[str, Any], key: str):
        """Starts an operation that stays active: the worker is stopped."""
        response = await self._post(path, scope, body, key)
        self.assertEqual(response.status_code, 202, response.text)
        return response.json()["data"]["id"]

    async def _expect_conflict(
        self, cases: List[RefusedRequest], running_job: str, prefix: str
    ) -> None:
        for index, (path, scope, body, code) in enumerate(cases):
            with self.subTest(path=path):
                response = await self._post(path, scope, body, f"{prefix}-{index}")
                self.assertEqual(response.status_code, 409, response.text)
                self.assertEqual(response.json()["code"], code)
                self.assertEqual(
                    response.json()["links"]["running_job"], f"/api/v1/jobs/{running_job}"
                )

    async def test_a_second_operation_of_the_same_kind_gets_409(self) -> None:
        await self.container.worker.stop()
        same_kind: List[Tuple[OperationRequest, List[RefusedRequest]]] = [
            (
                (f"/api/v1/workspaces/{WS}/backups", OPERATE, {}),
                [
                    (
                        f"/api/v1/workspaces/{WS}/archives",
                        OPERATE,
                        {},
                        "workspace-operation-in-progress",
                    ),
                    (
                        f"/api/v1/workspaces/{WS}/restores",
                        ADMIN,
                        DESTRUCTIVE_BODY,
                        "workspace-operation-in-progress",
                    ),
                ],
            ),
            (
                ("/api/v1/sync-runs", OPERATE, {}),
                [
                    ("/api/v1/sync-runs", OPERATE, {"reason": "again"}, "sync-already-running"),
                    ("/api/v1/sources/entrio/resyncs", OPERATE, {}, "sync-already-running"),
                ],
            ),
            (
                ("/api/v1/intel-enrichments", OPERATE, {}),
                [
                    (
                        "/api/v1/intel-enrichments",
                        OPERATE,
                        {"providers": ["gti"]},
                        "operation-in-progress",
                    ),
                ],
            ),
            (
                ("/api/v1/iriusrisk-library-migrations", ADMIN, {}),
                [
                    (
                        "/api/v1/iriusrisk-library-migrations",
                        ADMIN,
                        {"reason": "again"},
                        "operation-in-progress",
                    ),
                ],
            ),
        ]
        for index, (first, cases) in enumerate(same_kind):
            running = await self._active_job(*first, f"same-{index}")
            await self._expect_conflict(cases, running, f"same-{index}")
            await self.container.jobs.request_cancel(running)

    async def test_one_engine_operation_at_a_time_whatever_its_kind(self) -> None:
        # A sync, a purge of some workspace and an enrichment took three different
        # locks, so all three were accepted and queued on the one engine.
        await self.container.worker.stop()
        every_operation: List[RefusedRequest] = [
            ("/api/v1/sync-runs", OPERATE, {}, "sync-already-running"),
            ("/api/v1/sources/entrio/resyncs", OPERATE, {}, "sync-already-running"),
            (f"/api/v1/workspaces/{WS}/backups", OPERATE, {}, "engine-busy"),
            (f"/api/v1/workspaces/{WS}/archives", OPERATE, {}, "engine-busy"),
            (f"/api/v1/workspaces/{WS}/purges", ADMIN, DESTRUCTIVE_BODY, "engine-busy"),
            (f"/api/v1/workspaces/{WS}/deletions", ADMIN, DESTRUCTIVE_BODY, "engine-busy"),
            (f"/api/v1/workspaces/{WS}/restores", ADMIN, DESTRUCTIVE_BODY, "engine-busy"),
            ("/api/v1/intel-enrichments", OPERATE, {}, "engine-busy"),
            ("/api/v1/iriusrisk-library-migrations", ADMIN, {}, "engine-busy"),
        ]
        starters: List[OperationRequest] = [
            ("/api/v1/sync-runs", OPERATE, {}),
            (f"/api/v1/workspaces/{WS}/purges", ADMIN, DESTRUCTIVE_BODY),
            ("/api/v1/intel-enrichments", OPERATE, {}),
        ]
        for index, starter in enumerate(starters):
            running = await self._active_job(*starter, f"any-{index}")
            other_kinds = [case for case in every_operation if not _same_kind(starter, case)]
            self.assertGreaterEqual(len(other_kinds), 4)
            await self._expect_conflict(other_kinds, running, f"any-{index}")
            await self.container.jobs.request_cancel(running)

    async def test_requests_racing_for_the_engine_admit_exactly_one(self):
        await self.container.worker.stop()
        responses = await asyncio.gather(
            self._post("/api/v1/sync-runs", OPERATE, {}, "race-1"),
            self._post(f"/api/v1/workspaces/{WS}/purges", ADMIN, DESTRUCTIVE_BODY, "race-2"),
            self._post("/api/v1/intel-enrichments", OPERATE, {}, "race-3"),
            self._post("/api/v1/iriusrisk-library-migrations", ADMIN, {}, "race-4"),
        )
        self.assertEqual(sorted(r.status_code for r in responses), [202, 409, 409, 409])

    async def test_nothing_starts_while_the_sync_job_runs(self) -> None:
        self.container.engine = BusyEngine()
        cases: List[RefusedRequest] = [
            (f"/api/v1/workspaces/{WS}/backups", OPERATE, {}, "engine-busy"),
            (f"/api/v1/workspaces/{WS}/deletions", ADMIN, DESTRUCTIVE_BODY, "engine-busy"),
            ("/api/v1/sources/entrio/resyncs", OPERATE, {}, "sync-already-running"),
            ("/api/v1/intel-enrichments", OPERATE, {}, "engine-busy"),
            ("/api/v1/iriusrisk-library-migrations", ADMIN, {}, "engine-busy"),
        ]
        for index, (path, scope, body, code) in enumerate(cases):
            with self.subTest(path=path):
                response = await self._post(path, scope, body, f"e-{index}")
                self.assertEqual(response.status_code, 409)
                self.assertEqual(response.json()["code"], code)
        self.assertEqual(await self.container.jobs.all(), [])

    async def test_engine_busy_check_is_cached_and_bounded_on_its_own_limiter(self) -> None:
        import threading
        from unittest.mock import patch

        from ardoq_sync.api.service import operations

        started = threading.Semaphore(0)
        release = threading.Event()
        calls: List[int] = []

        class SlowBusyEngine:
            def has_active_run(self) -> bool:
                calls.append(1)
                started.release()
                release.wait(5)
                return True

            def require_single_concurrency(self) -> None:
                return None

        self.container.engine = SlowBusyEngine()
        with patch.object(operations, "ENGINE_CHECK_THREADS", 2):
            operations._engine_limiters.clear()
            operations._engine_caches.clear()
            pending = [
                asyncio.create_task(
                    self._post("/api/v1/intel-enrichments", OPERATE, {}, f"b-{index}")
                )
                for index in range(4)
            ]
            await asyncio.to_thread(started.acquire)
            self.assertEqual(
                await asyncio.to_thread(lambda: "default pool free"), "default pool free"
            )
            release.set()
            responses = await asyncio.gather(*pending)
            self.assertEqual([r.status_code for r in responses], [409, 409, 409, 409])
            # Coalesced and cached across concurrent and immediate follow-up checks.
            follow_up = await self._post("/api/v1/intel-enrichments", OPERATE, {}, "b-follow")
            self.assertEqual(follow_up.status_code, 409)
            self.assertEqual(len(calls), 1)
        operations._engine_limiters.clear()
        operations._engine_caches.clear()


class TestWorkspacePolicy(unittest.TestCase):
    def test_purgeable_workspaces_are_also_operable(self):
        policy = WorkspacePolicy.from_ids(["ws-a"], ["ws-b"])
        self.assertTrue(policy.allows("ws-a"))
        self.assertFalse(policy.allows("ws-a", destructive=True))
        self.assertTrue(policy.allows("ws-b"))
        self.assertTrue(policy.allows("ws-b", destructive=True))
        self.assertFalse(policy.allows("ws-c"))

    def test_require_raises_404(self):
        with self.assertRaises(ApiProblem) as raised:
            WorkspacePolicy.from_ids([], []).require("ws-a")
        self.assertEqual(raised.exception.status, 404)

    def test_seeded_allows_the_development_workspaces(self):
        self.assertTrue(WorkspacePolicy.seeded().allows("ws-architecture", destructive=True))


if __name__ == "__main__":
    unittest.main()
