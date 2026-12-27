"""The Log Analytics query API: one KQL query of one workspace, read as rows.

Shared by the readers that ask a workspace something, the threat intelligence
of Microsoft Sentinel (ADR 0003) and the observed connections of Azure
workloads (ADR 0080), so that the sign-in, the repeats and what counts as a
failure are the same for both. The query text is the caller's: nothing here
builds one.
"""

import logging
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import requests

from ardoq_sync.utils.azure_auth import EntraTokenCache, TokenCredential
from ardoq_sync.utils.exceptions import APIError, ValidationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import (
    PostRetry,
    create_session_with_retries,
    http_status,
    sanitize_for_log,
)

LOG_ANALYTICS_API = "https://api.loganalytics.io/v1"
LOG_ANALYTICS_SCOPE = "https://api.loganalytics.io/.default"
HTTP_TIMEOUT = 60
CONNECT_TIMEOUT = 10
# What a query given a number of seconds may take beside them.
SECONDS_BESIDE_THE_WAIT = CONNECT_TIMEOUT + HTTP_TIMEOUT
NO_CONTENT = 204
# The longest the service lets one query run.
MAX_WAIT_SECONDS = 600
# The code of an answer that holds a part of the result: its tables are there.
PARTIAL_ERROR = "PartialError"

_WORKSPACE_ID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def is_workspace_id(value: object) -> bool:
    """Whether ``value`` is the GUID of a workspace, the only text of a setting
    that reaches the address of a query."""
    return type(value) is str and _WORKSPACE_ID_PATTERN.fullmatch(value) is not None


class LogAnalyticsError(APIError):
    """A query that gave no result. ``status`` is the HTTP status of the
    refusal, "N/A" where no response arrived and empty where the response was
    no result the API describes. The response's own text is in neither."""

    def __init__(self, message: str, status: str = "") -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class QueryAnswer:
    """The rows of a query's first table, and whether the service said that
    they are a part of the result."""

    rows: Tuple[Dict[str, Any], ...]
    partial: bool


def _rows(payload: Dict[str, Any]) -> Tuple[Dict[str, Any], ...]:
    tables: object = payload.get("tables")
    if not is_json_array(tables) or not tables or not is_json_object(tables[0]):
        raise LogAnalyticsError("Log Analytics response has no result table.")
    table = tables[0]
    raw_columns: object = table.get("columns", [])
    if not is_json_array(raw_columns):
        raise LogAnalyticsError("Log Analytics result table has malformed columns.")
    columns: List[str] = [
        str(c["name"]) for c in raw_columns if is_json_object(c) and isinstance(c.get("name"), str)
    ]
    if len(columns) != len(raw_columns):
        raise LogAnalyticsError("Log Analytics result table has malformed columns.")
    rows: object = table.get("rows", [])
    if not is_json_array(rows):
        raise LogAnalyticsError("Log Analytics result table has no rows list.")
    return tuple(
        dict(zip(columns, row, strict=True))
        for row in rows
        if is_json_array(row) and len(row) == len(columns)
    )


class LogAnalyticsClient:
    """Asks one workspace, as the identity of ``credential``."""

    def __init__(
        self,
        workspace_id: str,
        credential: TokenCredential,
        session: Optional[requests.Session] = None,
        log: Optional[logging.Logger] = None,
    ) -> None:
        if not is_workspace_id(workspace_id):
            raise ValidationError("The workspace ID must be a Log Analytics workspace GUID.")
        self._log = log or logging.getLogger(f"{__name__}.LogAnalyticsClient")
        self.workspace_id = workspace_id
        self._tokens = EntraTokenCache(credential, LOG_ANALYTICS_SCOPE, "Log Analytics")
        # A KQL query only reads, so its POST is retried as a read is.
        self._owns_session = session is None
        self.session = session or create_session_with_retries(post_retry=PostRetry.IDEMPOTENT)

    def close(self, credential: bool = True) -> None:
        """Releases the connections of the session this client created; a session
        it was given is the caller's to close. With ``credential`` the
        credential is closed too, and without it, left to its owner."""
        try:
            if self._owns_session:
                self.session.close()
        finally:
            if credential:
                self._tokens.close()

    def query(self, kql: str, timespan: str, wait_seconds: Optional[int] = None) -> QueryAnswer:
        """Runs ``kql`` over ``timespan``, an ISO 8601 duration back from now, and
        returns its first table. With ``wait_seconds`` the service gives the
        query up after them. A failure raises LogAnalyticsError; an answer the
        service says is a part is returned as one."""
        url = f"{LOG_ANALYTICS_API}/workspaces/{self.workspace_id}/query"
        headers = {"Authorization": f"Bearer {self._tokens.bearer_token()}"}
        timeout = (CONNECT_TIMEOUT, HTTP_TIMEOUT)
        if wait_seconds is not None:
            waited = max(1, min(wait_seconds, MAX_WAIT_SECONDS))
            headers["Prefer"] = f"wait={waited}"
            # The answer that says the query was given up is waited for too.
            timeout = (CONNECT_TIMEOUT, waited + HTTP_TIMEOUT)
        try:
            response = self.session.post(
                url, json={"query": kql, "timespan": timespan}, headers=headers, timeout=timeout
            )
            response.raise_for_status()
        except requests.RequestException as error:
            status = http_status(error)
            self._log.error(
                "Log Analytics query failed (status %s): %s", status, sanitize_for_log(error)
            )
            raise LogAnalyticsError(
                f"Log Analytics query failed with status {status}.", status
            ) from error
        if response.status_code == NO_CONTENT:
            raise LogAnalyticsError("Log Analytics gave an empty answer.", str(NO_CONTENT))
        try:
            payload: object = response.json()
        except ValueError as error:
            raise LogAnalyticsError("Log Analytics returned a malformed response.") from error

        if not is_json_object(payload):
            raise LogAnalyticsError("Log Analytics returned a malformed response.")
        reported: object = payload.get("error")
        if not reported:
            return QueryAnswer(_rows(payload), False)
        code: object = reported.get("code") if is_json_object(reported) else None
        if code != PARTIAL_ERROR or not payload.get("tables"):
            raise LogAnalyticsError("Log Analytics reported a query error or partial result.")
        return QueryAnswer(_rows(payload), True)
