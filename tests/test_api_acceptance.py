"""The DEV acceptance check (Runbook 15) against a scripted API."""

import json
import unittest
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest.mock import patch

import requests
from requests.structures import CaseInsensitiveDict

from ardoq_sync.api import acceptance
from ardoq_sync.api.acceptance import AcceptanceCheck, AcceptanceFailure
from ardoq_sync.utils.exceptions import ConfigurationError

BASE = "https://api.example.com/ardoq-sync"
JOB_ID = "job_" + "a" * 32


class FakeResponse(requests.Response):
    def __init__(
        self,
        status: int,
        body: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        content_type: str = "application/json",
    ) -> None:
        super().__init__()
        self.status_code = status
        self._body = body
        self.headers = CaseInsensitiveDict({"Content-Type": content_type, **(headers or {})})

    def json(self, **kwargs: Any) -> Any:
        if self._body is None:
            raise ValueError("no body")
        return json.loads(json.dumps(self._body))


def job(
    status: str,
    percent: int = 0,
    result: Optional[Dict[str, Any]] = None,
    error: Optional[Dict[str, str]] = None,
):
    return FakeResponse(
        200,
        {
            "data": {
                "id": JOB_ID,
                "status": status,
                "progress": {"percent": percent, "message": "m"},
                "result": result,
                "error": error,
            }
        },
        headers={} if status in ("completed", "failed") else {"Retry-After": "2"},
    )


def problem(status: int, code: str):
    return FakeResponse(
        status, {"code": code, "status": status}, content_type="application/problem+json"
    )


class FakeSession(requests.Session):
    """Answers each method from its own script and records every request."""

    def __init__(
        self, gets: Sequence[requests.Response], posts: Sequence[requests.Response]
    ) -> None:
        super().__init__()
        self.gets = list(gets)
        self.posts = list(posts)
        self.requests: List[Tuple[str, str, Dict[str, str], Any]] = []

    # Both read "timeout" so a request sent without one fails the test.
    def get(self, url: Any, params: Any = None, **kwargs: Any) -> requests.Response:
        assert kwargs["timeout"]
        self.requests.append(("GET", str(url), kwargs["headers"], None))
        return self.gets.pop(0)

    def post(
        self, url: Any, data: Any = None, json: Any = None, **kwargs: Any
    ) -> requests.Response:
        assert kwargs["timeout"]
        self.requests.append(("POST", str(url), kwargs["headers"], json))
        return self.posts.pop(0)


HEALTHY: List[requests.Response] = [
    FakeResponse(200, {"status": "ok"}),
    FakeResponse(200, {"status": "ready"}),
    problem(401, "invalid-token"),
]
ACCEPTED = FakeResponse(202, {"data": {"id": JOB_ID, "status": "pending"}})


class TestAcceptanceCheck(unittest.TestCase):
    def _check(
        self, gets: Sequence[requests.Response], posts: Sequence[requests.Response]
    ) -> AcceptanceCheck:
        self.session = FakeSession(gets, posts)
        self.slept: List[float] = []
        return AcceptanceCheck(
            BASE, lambda: "secret-token", self.session, sleep=self.slept.append, clock=lambda: 0.0
        )

    def test_a_full_pass(self):
        check = self._check(
            HEALTHY
            + [
                job("pending"),
                job("in_progress", 50),
                job("completed", 100, {"databricks_run_id": 77}),
            ],
            [ACCEPTED, problem(409, "sync-already-running")],
        )
        outcome = check.run(["azure"], 600)
        self.assertEqual(
            (outcome.job_id, outcome.databricks_run_id, outcome.overlap_refused), (JOB_ID, 77, True)
        )
        self.assertEqual(self.slept, [5.0, 5.0])
        first_post = [r for r in self.session.requests if r[0] == "POST"][0]
        self.assertEqual(first_post[3], {"reason": acceptance.REASON, "source_ids": ["azure"]})
        self.assertIn("Idempotency-Key", first_post[2])
        unauthenticated = [r for r in self.session.requests[:3]]
        self.assertTrue(all("Authorization" not in r[2] for r in unauthenticated))

    def test_each_failure_names_its_cause(self) -> None:
        cases: Dict[str, Tuple[Sequence[requests.Response], Sequence[requests.Response], str]] = {
            "unhealthy": ([FakeResponse(503, None)], [], "GET /healthz returned 503"),
            "open api": (HEALTHY[:2] + [FakeResponse(200, {})], [], "without a token returned 200"),
            "busy": (HEALTHY, [problem(409, "sync-already-running")], "already running"),
            "no lock": (HEALTHY, [ACCEPTED, ACCEPTED], "must get 409"),
            "failed": (
                HEALTHY
                + [job("failed", error={"code": "databricks-run-failed", "detail": "task failed"})],
                [ACCEPTED, problem(409, "sync-already-running")],
                "ended failed: databricks-run-failed task failed",
            ),
            "bad job id": (
                HEALTHY,
                [FakeResponse(202, {"data": {"id": "job_../../admin"}})],
                "no valid job ID",
            ),
            "no run id": (
                HEALTHY + [job("completed", result={})],
                [ACCEPTED, problem(409, "sync-already-running")],
                "without a Databricks run ID",
            ),
        }
        for name, (gets, posts, message) in cases.items():
            with self.subTest(name), self.assertRaises(AcceptanceFailure) as raised:
                self._check(gets, posts).run(None, 600)
            self.assertIn(message, str(raised.exception))

    def test_times_out_while_the_job_runs(self):
        check = self._check(
            HEALTHY + [job("in_progress", 50)], [ACCEPTED, problem(409, "sync-already-running")]
        )
        with self.assertRaises(AcceptanceFailure) as raised:
            check.run(None, 0)
        self.assertIn("still in_progress", str(raised.exception))

    def test_the_overlap_check_can_be_skipped(self):
        check = self._check(HEALTHY + [job("completed", 100, {"databricks_run_id": 9})], [ACCEPTED])
        self.assertFalse(check.run(None, 600, check_overlap=False).overlap_refused)

    def test_poll_interval_is_bounded(self):
        for header, expected in (("1", 5.0), ("30", 30.0), ("900", 60.0), ("soon", 5.0)):
            with self.subTest(header):
                self.assertEqual(
                    AcceptanceCheck._poll_seconds(FakeResponse(200, {}, {"Retry-After": header})),
                    expected,
                )


class TestAcceptanceCli(unittest.TestCase):
    def test_rejects_plain_http_and_bad_scopes(self):
        with self.assertRaises(ConfigurationError):
            acceptance.validate_base_url("http://api.example.com/ardoq-sync")
        with self.assertRaises(ConfigurationError):
            acceptance.entra_token("api://ardoq-sync/sync.read")

    def test_main_reports_failure_without_the_token(self):
        with (
            patch.object(acceptance, "setup_root_logger"),
            patch.object(acceptance, "entra_token", return_value=lambda: "secret-token"),
            patch.object(
                AcceptanceCheck, "run", side_effect=AcceptanceFailure("GET /healthz returned 503")
            ),
            self.assertLogs("ardoq_sync.api.acceptance", "ERROR") as logs,
        ):
            code = acceptance.main(["--base-url", BASE, "--scope", "api://ardoq-sync/.default"])
        self.assertEqual(code, acceptance.EXIT_FAILED)
        self.assertNotIn("secret-token", "\n".join(logs.output))

    def test_main_passes(self):
        outcome = acceptance.Outcome(JOB_ID, 77, True)
        with (
            patch.object(acceptance, "setup_root_logger"),
            patch.object(acceptance, "entra_token", return_value=lambda: "t"),
            patch.object(AcceptanceCheck, "run", return_value=outcome) as run,
        ):
            code = acceptance.main(
                [
                    "--base-url",
                    BASE,
                    "--scope",
                    "api://ardoq-sync/.default",
                    "--sources",
                    "azure, github",
                    "--timeout-minutes",
                    "5",
                ]
            )
        self.assertEqual(code, acceptance.EXIT_OK)
        run.assert_called_once_with(["azure", "github"], 300, True)

    def test_timeout_bounds(self):
        with patch.object(acceptance, "setup_root_logger"), self.assertRaises(SystemExit):
            acceptance.main(
                ["--base-url", BASE, "--scope", "api://x/.default", "--timeout-minutes", "0"]
            )


if __name__ == "__main__":
    unittest.main()
