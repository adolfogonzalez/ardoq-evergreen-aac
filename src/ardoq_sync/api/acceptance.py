"""`ardoq-sync-acceptance`: the DEV acceptance check for API-requested syncs (Runbook 15).

Against a deployed API, through API Management, it checks that:

1. ``/healthz`` and ``/readyz`` answer, and a request without a token gets 401;
2. ``POST /api/v1/sync-runs`` is accepted (202) and returns a job;
3. a second sync requested while the first is active gets 409
   ``sync-already-running`` (the lock of ADR 0009);
4. the job completes and names the Databricks run that did the work.

It starts a real, non-destructive sync. The caller signs in with Azure CLI or
any credential DefaultAzureCredential finds; the token is never logged.
"""

import argparse
import logging
import re
import sys
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

import requests

from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.json_types import EMPTY_OBJECT, is_json_object
from ardoq_sync.utils.logging import setup_root_logger
from ardoq_sync.utils.numbers import ascii_number
from ardoq_sync.utils.security import (
    JOB_ID_PATTERN,
    create_session_with_retries,
    sanitize_for_log,
    validate_url,
)

logger = logging.getLogger(__name__)

HTTP_TIMEOUT = 30
DEFAULT_TIMEOUT_MINUTES = 120
MAX_TIMEOUT_MINUTES = 720
MIN_POLL_SECONDS = 5.0
MAX_POLL_SECONDS = 60.0
TERMINAL_STATUSES = frozenset({"completed", "failed", "cancelled"})
REASON = "DEV acceptance check (Runbook 15)"

EXIT_OK = 0
EXIT_FAILED = 1


class AcceptanceFailure(Exception):
    """A check did not pass; the message says which and why."""


@dataclass(frozen=True)
class Outcome:
    job_id: str
    databricks_run_id: int
    overlap_refused: bool


class AcceptanceCheck:
    def __init__(
        self,
        base_url: str,
        token: Callable[[], str],
        session: Optional[requests.Session] = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._log = logging.getLogger(f"{__name__}.AcceptanceCheck")
        self._base = base_url.rstrip("/")
        self._token = token
        self._session = session or create_session_with_retries()
        self._sleep = sleep
        self._clock = clock

    def run(
        self,
        source_ids: Optional[List[str]],
        timeout_seconds: float,
        check_overlap: bool = True,
    ) -> Outcome:
        self.check_health()
        job_id = self.start_sync(source_ids)
        overlap_refused = self.check_overlap_refused() if check_overlap else False
        run_id = self.wait_for_completion(job_id, timeout_seconds)
        return Outcome(job_id, run_id, overlap_refused)

    def check_health(self) -> None:
        self._expect(self._get("/healthz", authenticated=False), 200, "GET /healthz")
        self._expect(self._get("/readyz", authenticated=False), 200, "GET /readyz")
        # API Management answers this one itself, so only the status is checked.
        self._expect(
            self._get("/api/v1/sources", authenticated=False),
            401,
            "GET /api/v1/sources without a token",
        )
        self._log.info("PASS: health, readiness and token enforcement.")

    def start_sync(self, source_ids: Optional[List[str]]) -> str:
        response = self._post_sync(source_ids)
        if response.status_code == 409:
            raise AcceptanceFailure(
                "A sync is already running (409 "
                f"{self._problem_code(response)}); retry after it finishes."
            )
        self._expect(response, 202, "POST /api/v1/sync-runs")
        job_id = self._job(response).get("id")
        if not isinstance(job_id, str) or not re.fullmatch(JOB_ID_PATTERN, job_id):
            raise AcceptanceFailure("The 202 response carries no valid job ID.")
        self._log.info("PASS: sync accepted as job %s.", job_id)
        return job_id

    def check_overlap_refused(self) -> bool:
        response = self._post_sync(None)
        code = self._problem_code(response)
        if response.status_code != 409 or code != "sync-already-running":
            raise AcceptanceFailure(
                "A second sync while one is active must get 409 sync-already-running; "
                f"got {response.status_code} {code}."
            )
        self._log.info("PASS: a concurrent sync was refused (409 sync-already-running).")
        return True

    def wait_for_completion(self, job_id: str, timeout_seconds: float) -> int:
        deadline = self._clock() + timeout_seconds
        while True:
            response = self._get(f"/api/v1/jobs/{job_id}")
            self._expect(response, 200, f"GET /api/v1/jobs/{job_id}")
            job = self._job(response)
            status = job.get("status")
            if status in TERMINAL_STATUSES:
                return self._completed_run_id(job_id, job)
            if self._clock() >= deadline:
                raise AcceptanceFailure(
                    f"Job {job_id} was still {status} after {int(timeout_seconds)} seconds."
                )
            progress: Dict[str, Any] = job.get("progress") or {}
            self._log.info(
                "Job %s is %s (%s%%): %s",
                job_id,
                sanitize_for_log(status, 32),
                sanitize_for_log(progress.get("percent"), 8),
                sanitize_for_log(progress.get("message") or "", 200),
            )
            self._sleep(self._poll_seconds(response))

    def _completed_run_id(self, job_id: str, job: Dict[str, Any]) -> int:
        if job.get("status") != "completed":
            error: Dict[str, Any] = job.get("error") or {}
            raise AcceptanceFailure(
                f"Job {job_id} ended {job.get('status')}: "
                f"{sanitize_for_log(error.get('code') or '-', 64)} "
                f"{sanitize_for_log(error.get('detail') or '', 300)}".rstrip()
            )
        run_id = (job.get("result") or EMPTY_OBJECT).get("databricks_run_id")
        if isinstance(run_id, bool) or not isinstance(run_id, int) or run_id <= 0:
            raise AcceptanceFailure(f"Job {job_id} completed without a Databricks run ID.")
        self._log.info("PASS: job %s completed as Databricks run %d.", job_id, run_id)
        return run_id

    def _post_sync(self, source_ids: Optional[List[str]]) -> requests.Response:
        body: Dict[str, Any] = {"reason": REASON}
        if source_ids:
            body["source_ids"] = source_ids
        # The session never retries a POST; a failed check is run again instead.
        return self._session.post(
            self._base + "/api/v1/sync-runs",
            json=body,
            headers={**self._auth(), "Idempotency-Key": str(uuid.uuid4())},
            timeout=HTTP_TIMEOUT,
        )

    def _get(self, path: str, authenticated: bool = True) -> requests.Response:
        headers = self._auth() if authenticated else {}
        return self._session.get(self._base + path, headers=headers, timeout=HTTP_TIMEOUT)

    def _auth(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self._token()}"}

    @staticmethod
    def _expect(response: requests.Response, status: int, what: str) -> None:
        if response.status_code != status:
            raise AcceptanceFailure(
                f"{what} returned {response.status_code} "
                f"({AcceptanceCheck._problem_code(response) or 'no problem code'}); "
                f"expected {status}."
            )

    @staticmethod
    def _problem_code(response: requests.Response) -> str:
        try:
            body = response.json()
        except ValueError:
            return ""
        code = body.get("code") if is_json_object(body) else None
        return sanitize_for_log(code, 64) if isinstance(code, str) else ""

    @staticmethod
    def _job(response: requests.Response) -> Dict[str, Any]:
        try:
            body = response.json()
        except ValueError as e:
            raise AcceptanceFailure("The API returned invalid JSON.") from e
        data = body.get("data") if is_json_object(body) else None
        if not is_json_object(data):
            raise AcceptanceFailure("The API response has no job in 'data'.")
        return data

    @staticmethod
    def _poll_seconds(response: requests.Response) -> float:
        requested = ascii_number(response.headers.get("Retry-After", ""))
        if requested is None:
            return MIN_POLL_SECONDS
        return min(max(requested, MIN_POLL_SECONDS), MAX_POLL_SECONDS)


def validate_base_url(url: str) -> str:
    return validate_url(url, "--base-url", allow_query=False)


def entra_token(scope: str) -> Callable[[], str]:
    """A token source for ``scope``; azure-identity caches and refreshes the token."""
    if not scope.endswith("/.default"):
        raise ConfigurationError("--scope must be the API's '<application ID URI>/.default'.")
    from azure.identity import DefaultAzureCredential

    credential = DefaultAzureCredential()
    return lambda: credential.get_token(scope).token


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ardoq-sync-acceptance",
        description="DEV acceptance check: an API-requested sync runs as the Databricks job.",
    )
    parser.add_argument(
        "--base-url",
        required=True,
        help="The API through API Management, for example https://api.example.com/ardoq-sync.",
    )
    parser.add_argument(
        "--scope",
        required=True,
        help="Token scope, for example api://ardoq-sync/.default.",
    )
    parser.add_argument(
        "--sources",
        default="",
        help="Comma-separated API source IDs; empty syncs all.",
    )
    parser.add_argument(
        "--timeout-minutes",
        type=int,
        default=DEFAULT_TIMEOUT_MINUTES,
        help=f"How long to wait for the run (1-{MAX_TIMEOUT_MINUTES}).",
    )
    parser.add_argument(
        "--skip-overlap-check",
        action="store_true",
        help="Do not request a second sync while the first is active.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    setup_root_logger()
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not 1 <= args.timeout_minutes <= MAX_TIMEOUT_MINUTES:
        parser.error(f"--timeout-minutes must be between 1 and {MAX_TIMEOUT_MINUTES}.")
    source_ids = [s.strip() for s in args.sources.split(",") if s.strip()] or None
    try:
        check = AcceptanceCheck(validate_base_url(args.base_url), entra_token(args.scope))
        outcome = check.run(source_ids, args.timeout_minutes * 60, not args.skip_overlap_check)
    except (AcceptanceFailure, ConfigurationError) as e:
        logger.error("FAIL: %s", sanitize_for_log(e, 500))
        return EXIT_FAILED
    except requests.RequestException as e:
        logger.error("FAIL: the API could not be reached: %s", sanitize_for_log(e))
        return EXIT_FAILED
    logger.info(
        "Acceptance passed: job %s ran as Databricks run %d. Compare the Ardoq result with "
        "the last scheduled run (Runbook 15, step 7).",
        outcome.job_id,
        outcome.databricks_run_id,
    )
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
