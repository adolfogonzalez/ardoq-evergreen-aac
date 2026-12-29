"""One bounded query of BigQuery, read as rows of text.

The query text is the caller's and a constant: the dataset it runs in is a field
of the request (``defaultDataset``) and is never written into it. The service is
told how long the query may take and how much it may scan, and a query nobody
waits for any longer is cancelled.
"""

import functools
import logging
import re
import uuid
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple

import requests

from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.optional_imports import optional
from ardoq_sync.utils.security import http_status, sanitize_for_log

google_transport = optional("google.auth.transport.requests")

BIGQUERY_API = "https://bigquery.googleapis.com/bigquery/v2"
# Reading a linked dataset needs no wider scope than this one.
BIGQUERY_SCOPE = "https://www.googleapis.com/auth/bigquery"
CONNECT_TIMEOUT = 10
# What one try to sign in may take; the library's own bound is 120 seconds.
SIGN_IN_SECONDS = 20
# What a query given a number of seconds may take beside them.
ANSWER_SECONDS = 30
CANCEL_SECONDS = 10
# The service answers a query it waits for after about 200 seconds at most.
MAX_WAIT_SECONDS = 180
# A query that would scan more is refused by the service, without a charge.
MAX_BYTES_BILLED = 200 * 1024**3


class BigQueryError(APIError):
    """A query that gave no result. ``status`` is the HTTP status of a refusal,
    "N/A" where no response arrived and empty where the answer was none the API
    describes; ``reason`` the service's own code for it, never its message."""

    def __init__(self, message: str, status: str = "", reason: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.reason = reason


class SignInFailed(BigQueryError):
    """The credential gave no token, so nothing was asked."""


class QueryTimedOut(BigQueryError):
    """The query was not finished in the time it had, and was cancelled."""


@dataclass(frozen=True)
class QueryRows:
    """The rows of the first page, and whether there are more."""

    rows: Tuple[Dict[str, str], ...]
    more: bool


def _reason(response: Any) -> str:
    try:
        body: object = response.json()
    except ValueError:
        return ""
    error = body.get("error") if is_json_object(body) else None
    listed = error.get("errors") if is_json_object(error) else None
    first = listed[0] if is_json_array(listed) and listed else None
    reason = first.get("reason") if is_json_object(first) else None
    return reason if isinstance(reason, str) else ""


def _rows(body: Dict[str, Any]) -> Tuple[Dict[str, str], ...]:
    """The rows of an answer: each is a list of cells, named by the schema."""
    schema: object = body.get("schema")
    fields = schema.get("fields") if is_json_object(schema) else None
    names = [
        str(field.get("name"))
        for field in (fields if is_json_array(fields) else ())
        if is_json_object(field)
    ]
    rows: List[Dict[str, str]] = []
    listed: object = body.get("rows")
    for row in listed if is_json_array(listed) else ():
        cells = row.get("f") if is_json_object(row) else None
        if not is_json_array(cells) or len(cells) != len(names):
            raise BigQueryError("BigQuery answered a row that does not fit its schema.")
        values = [cell.get("v") if is_json_object(cell) else None for cell in cells]
        rows.append(
            {
                name: value
                for name, value in zip(names, values, strict=True)
                if isinstance(value, str)
            }
        )
    return tuple(rows)


class BigQueryClient:
    """Runs queries in ``project``, a validated project ID, as the identity of
    ``credentials``."""

    def __init__(
        self,
        project: str,
        credentials: Any,
        session: requests.Session,
        log: Optional[logging.Logger] = None,
    ) -> None:
        self._project = project
        self._credentials = credentials
        self._session = session
        self._log = log or logging.getLogger(f"{__name__}.BigQueryClient")
        self._headers: Dict[str, str] = {}

    def close(self) -> None:
        self._session.close()

    def sign_in(self) -> None:
        """Gets the token every query then carries. It holds for an hour, which is
        longer than a caller may read. Raises SignInFailed."""
        if self._credentials is None or google_transport is None:
            raise SignInFailed("No Google credential is available.")
        try:
            scoped = self._credentials.with_scopes([BIGQUERY_SCOPE])
            scoped.refresh(
                functools.partial(
                    google_transport.Request(session=self._session), timeout=SIGN_IN_SECONDS
                )
            )
        except Exception as error:
            self._log.error("The Google sign-in failed: %s", sanitize_for_log(type(error).__name__))
            raise SignInFailed("The Google credential gave no token.") from error
        self._headers = {"Authorization": f"Bearer {scoped.token}", "Accept": "application/json"}

    def query(
        self,
        sql: str,
        dataset: Tuple[str, str],
        numbers: Mapping[str, int],
        max_rows: int,
        wait_seconds: int,
    ) -> QueryRows:
        """The first ``max_rows`` rows of ``sql``. ``dataset``, a project and its
        dataset, holds the names the query leaves unqualified, and ``numbers`` are
        its parameters. A failure raises BigQueryError."""
        waited = max(1, min(wait_seconds, MAX_WAIT_SECONDS))
        if not self._headers:
            self.sign_in()
        try:
            response = self._session.post(
                f"{BIGQUERY_API}/projects/{self._project}/queries",
                json={
                    "query": sql,
                    "useLegacySql": False,
                    "defaultDataset": {"projectId": dataset[0], "datasetId": dataset[1]},
                    "parameterMode": "NAMED",
                    "queryParameters": [
                        {
                            "name": name,
                            "parameterType": {"type": "INT64"},
                            "parameterValue": {"value": str(value)},
                        }
                        for name, value in numbers.items()
                    ],
                    "maxResults": max_rows,
                    "timeoutMs": waited * 1000,
                    "jobTimeoutMs": str(waited * 1000),
                    "maximumBytesBilled": str(MAX_BYTES_BILLED),
                    # A repeat after a lost answer is then the same query, billed once.
                    "requestId": str(uuid.uuid4()),
                },
                headers=self._headers,
                timeout=(CONNECT_TIMEOUT, waited + ANSWER_SECONDS),
                allow_redirects=False,
            )
            response.raise_for_status()
        except requests.RequestException as error:
            status = http_status(error)
            answer = error.response
            reason = _reason(answer) if answer is not None else ""
            self._log.error(
                "A BigQuery query failed (status %s, %s): %s",
                status,
                sanitize_for_log(reason),
                sanitize_for_log(type(error).__name__),
            )
            raise BigQueryError("A BigQuery query failed.", status, reason) from error
        try:
            body: object = response.json()
        except ValueError as error:
            raise BigQueryError("BigQuery returned a malformed response.") from error
        if not is_json_object(body):
            raise BigQueryError("BigQuery returned a malformed response.")
        if body.get("jobComplete") is not True:
            self._cancel(body.get("jobReference"))
            raise QueryTimedOut("A BigQuery query was not finished in its time.")
        return QueryRows(_rows(body), bool(body.get("pageToken")))

    def _cancel(self, job: object) -> None:
        """Ends a job nobody waits for. One that cannot be ended runs out by its
        own time, so a refusal costs nothing."""
        job_id = job.get("jobId") if is_json_object(job) else None
        location = job.get("location") if is_json_object(job) else None
        if not isinstance(job_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,1024}", job_id):
            return
        try:
            self._session.post(
                f"{BIGQUERY_API}/projects/{self._project}/jobs/{job_id}/cancel",
                params={"location": location} if isinstance(location, str) else {},
                headers=self._headers,
                timeout=(CONNECT_TIMEOUT, CANCEL_SECONDS),
                allow_redirects=False,
            )
        except requests.RequestException as error:
            self._log.warning(
                "A BigQuery job could not be cancelled: %s",
                sanitize_for_log(type(error).__name__),
            )
