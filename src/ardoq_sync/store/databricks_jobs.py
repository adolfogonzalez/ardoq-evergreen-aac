"""Databricks Jobs API client for the job that runs the sync engine (ADR 0009).

The API triggers one existing job with ``run-now`` and follows the run. The
job is configured with ``max_concurrent_runs`` = 1, so the scheduled runs and
API-requested runs can never overlap; ``require_single_concurrency`` refuses
to work with a job configured otherwise. Each request carries an idempotency
token, and Databricks launches exactly one run per token, so a replica that
resumes a job reattaches to the same run instead of starting another.
"""

import logging
import re
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional

import requests

from ardoq_sync.store.sql_warehouse import AZURE_DATABRICKS_SCOPE, validate_workspace_url
from ardoq_sync.utils.azure_auth import EntraTokenCache, TokenCredential
from ardoq_sync.utils.exceptions import APIError, ConfigurationError, ValidationError
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import (
    PerThreadSession,
    PostRetry,
    http_status,
    sanitize_for_log,
)

JOBS_API = "/api/2.2/jobs"
HTTP_TIMEOUT = 30
MAX_IDEMPOTENCY_TOKEN_LENGTH = 64
MAX_JOB_ID = 2**63 - 1
MAX_PARAMETER_LENGTH = 4_096

# Life-cycle states in which the run has not started executing yet.
NOT_STARTED_STATES = frozenset({"QUEUED", "PENDING", "BLOCKED", "WAITING_FOR_RETRY"})
TERMINAL_STATES = frozenset({"TERMINATED", "SKIPPED", "INTERNAL_ERROR"})

_TOKEN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_PARAMETER_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
# Lakeflow pipeline IDs are UUIDs.
_PIPELINE_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def validate_pipeline_id(pipeline_id: str, context: str = "DATABRICKS_DLT_PIPELINE_ID") -> str:
    """Returns a lower-case Lakeflow pipeline ID, or raises."""
    normalised = pipeline_id.strip().lower() if type(pipeline_id) is str else ""
    if not _PIPELINE_ID.fullmatch(normalised):
        raise ConfigurationError(f"{context} must be a Lakeflow pipeline ID (a UUID).")
    return normalised


@dataclass(frozen=True)
class RunState:
    run_id: int
    life_cycle_state: str
    result_state: Optional[str]
    state_message: str

    @property
    def is_terminal(self) -> bool:
        return self.life_cycle_state in TERMINAL_STATES

    @property
    def has_started(self) -> bool:
        return self.life_cycle_state not in NOT_STARTED_STATES


def _positive_int(value: Any, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= MAX_JOB_ID:
        raise APIError(f"Databricks returned an invalid {what}.")
    return value


class DatabricksJobsClient:
    def __init__(
        self,
        workspace_url: str,
        job_id: int,
        credential: TokenCredential,
        session: Optional[requests.Session] = None,
    ) -> None:
        if type(job_id) is not int or not 0 < job_id <= MAX_JOB_ID:
            raise ValidationError("Databricks job ID must be a positive integer.")
        self._log = logging.getLogger(f"{__name__}.DatabricksJobsClient")
        self._base = validate_workspace_url(workspace_url) + JOBS_API
        self.job_id = job_id
        self._tokens = EntraTokenCache(credential, AZURE_DATABRICKS_SCOPE, "Azure Databricks")
        # Job handlers and request handlers call this client from worker threads.
        # run-now carries an idempotency token and cancel is idempotent, so their
        # POSTs are retried as reads are.
        self._sessions = PerThreadSession(session, PostRetry.IDEMPOTENT)

    def close(self) -> None:
        """Releases the connections of the sessions this client created."""
        self._sessions.close()

    def require_single_concurrency(self) -> None:
        """Raises unless the job allows exactly one active run, which is the sync lock."""
        payload = self._send("get", "/get", params={"job_id": str(self.job_id)})
        settings: Dict[str, Any] = payload.get("settings") or {}
        if settings.get("max_concurrent_runs") != 1:
            raise ConfigurationError(
                f"Databricks job {self.job_id} must set max_concurrent_runs to 1; it is the "
                "lock that keeps scheduled and API-requested runs from overlapping."
            )

    def has_active_run(self) -> bool:
        payload = self._send(
            "get",
            "/runs/list",
            params={
                "job_id": str(self.job_id),
                "active_only": "true",
                "limit": "1",
            },
        )
        return bool(payload.get("runs"))

    def run_now(self, parameters: Mapping[str, str], idempotency_token: str) -> int:
        if not _TOKEN.fullmatch(idempotency_token):
            raise ValidationError(
                f"Idempotency tokens are 1-{MAX_IDEMPOTENCY_TOKEN_LENGTH} letters, digits, "
                "'-' or '_'."
            )
        for name, value in parameters.items():
            if (
                not _PARAMETER_NAME.fullmatch(name)
                or type(value) is not str
                or (len(value) > MAX_PARAMETER_LENGTH)
            ):
                raise ValidationError("Job parameters must be short strings with lowercase names.")
        payload = self._send(
            "post",
            "/run-now",
            body={
                "job_id": self.job_id,
                "job_parameters": dict(parameters),
                "idempotency_token": idempotency_token,
            },
        )
        return _positive_int(payload.get("run_id"), "run ID")

    def get_run(self, run_id: int) -> RunState:
        payload = self._send("get", "/runs/get", params={"run_id": str(run_id)})
        state: Dict[str, Any] = payload.get("state") or {}
        life_cycle = state.get("life_cycle_state")
        if not isinstance(life_cycle, str) or not life_cycle:
            raise APIError("Databricks returned a run without a life-cycle state.")
        result = state.get("result_state")
        return RunState(
            run_id=_positive_int(payload.get("run_id"), "run ID"),
            life_cycle_state=sanitize_for_log(life_cycle, 64),
            result_state=sanitize_for_log(result, 64) if isinstance(result, str) else None,
            state_message=sanitize_for_log(state.get("state_message") or "", 300),
        )

    def cancel_run(self, run_id: int) -> None:
        self._send("post", "/runs/cancel", body={"run_id": run_id})

    def _send(
        self,
        method: str,
        path: str,
        params: Optional[Dict[str, str]] = None,
        body: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        headers = {"Authorization": f"Bearer {self._tokens.bearer_token()}"}
        url = self._base + path
        session = self._sessions.get()
        try:
            if method == "post":
                response = session.post(url, json=body, headers=headers, timeout=HTTP_TIMEOUT)
            else:
                response = session.get(url, params=params, headers=headers, timeout=HTTP_TIMEOUT)
            response.raise_for_status()
            payload = response.json()
        except requests.RequestException as error:
            status = http_status(error)
            self._log.error(
                "Databricks Jobs request %s failed (status %s): %s",
                path,
                status,
                sanitize_for_log(error),
            )
            raise APIError(f"Databricks Jobs request failed with status {status}.") from error
        except ValueError as error:
            self._log.error("Databricks Jobs returned invalid JSON: %s", sanitize_for_log(error))
            raise APIError("Databricks Jobs returned invalid JSON.") from error
        if not is_json_object(payload):
            raise APIError("Databricks Jobs returned an unexpected response.")
        return payload
