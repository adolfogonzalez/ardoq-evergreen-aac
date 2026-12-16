"""Databricks SQL Statement Execution API client.

Statements run on a SQL warehouse as the caller's own identity, an Entra ID
identity or a workspace service principal (ADR 0035), so Unity Catalog privileges
apply. Values are always sent as named parameters.
"""

import logging
import re
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional
from urllib.parse import urlsplit

import requests

from ardoq_sync.utils.azure_auth import EntraTokenCache, TokenCredential
from ardoq_sync.utils.databricks_auth import AZURE_DATABRICKS_DOMAIN as AZURE_DATABRICKS_DOMAIN
from ardoq_sync.utils.databricks_auth import is_databricks_host
from ardoq_sync.utils.exceptions import (
    APIError,
    ConfigurationError,
    StatementRefusedError,
    ValidationError,
)
from ardoq_sync.utils.json_types import EMPTY_OBJECT, is_json_object
from ardoq_sync.utils.security import (
    PerThreadSession,
    PostRetry,
    http_status,
    sanitize_for_log,
    validate_url,
)

# The Azure Databricks first-party application ID, identical in every tenant.
AZURE_DATABRICKS_SCOPE = "2ff814a6-3304-4ab8-85cb-cd0e6f879c1d/.default"
STATEMENTS_PATH = "/api/2.0/sql/statements"
HTTP_TIMEOUT = 60
WAIT_TIMEOUT = "30s"
POLL_INTERVAL_SECONDS = 2.0
DEFAULT_MAX_WAIT_SECONDS = 900
# Hard stop for a chunked result, so a server that keeps naming a next chunk cannot
# spin the read forever.
MAX_RESULT_CHUNKS = 10_000

_PENDING_STATES = frozenset({"PENDING", "RUNNING"})
_WAREHOUSE_ID = re.compile(r"^[A-Za-z0-9]{1,64}$")
_STATEMENT_ID = re.compile(r"^[A-Za-z0-9-]{1,128}$")
_PARAMETER_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,63}$")
_SCHEMA_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,254}\.[a-z_][a-z0-9_]{0,254}$")


def validate_workspace_url(url: str, context: str = "DATABRICKS_HOST") -> str:
    """Returns ``https://<host>`` for a Databricks workspace URL on Azure, AWS or
    Google Cloud, or raises."""
    validated = validate_url(url, context)
    parts = urlsplit(validated)
    host = (parts.hostname or "").lower()
    if not is_databricks_host(host):
        raise ConfigurationError(f"{context} must be the https:// URL of a Databricks workspace.")
    if parts.path not in ("", "/") or parts.query or parts.port:
        raise ConfigurationError(f"{context} must be the workspace URL without a path.")
    return f"https://{host}"


def validate_warehouse_id(warehouse_id: str, context: str = "SQL warehouse ID") -> str:
    if type(warehouse_id) is not str or not _WAREHOUSE_ID.fullmatch(warehouse_id):
        raise ConfigurationError(f"{context} must be 1-64 letters or digits.")
    return warehouse_id


def validate_schema_name(name: str, context: str = "Unity Catalog schema") -> str:
    """Returns a lowercase ``<catalog>.<schema>`` name, or raises."""
    if type(name) is not str or not _SCHEMA_NAME.fullmatch(name):
        raise ConfigurationError(f"{context} must be <catalog>.<schema> in lowercase.")
    return name


# The warehouse answered and turned the request down for what it holds (its
# text, parameters or size): sending it again unchanged fails again, while a
# smaller one may succeed. Sign-in, permission and throttling statuses are not
# among them.
_REFUSED_STATUSES = frozenset({"400", "413", "422"})


class SqlWarehouseClient:
    """Runs one SQL statement at a time and waits for its result."""

    def __init__(
        self,
        workspace_url: str,
        warehouse_id: str,
        credential: TokenCredential,
        session: Optional[requests.Session] = None,
        max_wait_seconds: int = DEFAULT_MAX_WAIT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if type(warehouse_id) is not str or not _WAREHOUSE_ID.fullmatch(warehouse_id):
            raise ValidationError("SQL warehouse ID must be 1-64 letters or digits.")
        self._log = logging.getLogger(f"{__name__}.SqlWarehouseClient")
        self._endpoint = validate_workspace_url(workspace_url) + STATEMENTS_PATH
        self._warehouse_id = warehouse_id
        self._tokens = EntraTokenCache(credential, AZURE_DATABRICKS_SCOPE, "Databricks")
        # The API runs statements from several worker threads at once. A statement
        # may append rows, so it is sent again only when the warehouse refused it.
        self._sessions = PerThreadSession(session, PostRetry.UNPROCESSED)
        self._max_wait = max_wait_seconds
        self._clock = clock
        self._sleep = sleep

    def close(self) -> None:
        """Releases the connections of the sessions and credential this client holds."""
        try:
            self._sessions.close()
        finally:
            self._tokens.close()

    def execute(
        self,
        statement: str,
        parameters: Optional[Mapping[str, str]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> List[List[Any]]:
        """Runs ``statement`` with STRING ``parameters``; returns every row of its result.

        A result the warehouse split into chunks is read to the last chunk, and one it
        truncated is an error: a caller must never take part of a result for all of it.
        """
        if cancel_event is not None and cancel_event.is_set():
            raise APIError("SQL statement cancelled.")
        body = {
            "warehouse_id": self._warehouse_id,
            "statement": statement,
            "parameters": [
                {"name": self._parameter_name(name), "value": value, "type": "STRING"}
                for name, value in (parameters or {}).items()
            ],
            "wait_timeout": WAIT_TIMEOUT,
            "on_wait_timeout": "CONTINUE",
            "format": "JSON_ARRAY",
            "disposition": "INLINE",
        }
        payload = self._send("post", self._endpoint, body)
        statement_id = self._statement_id(payload)
        deadline = self._clock() + self._max_wait
        try:
            if cancel_event is not None and cancel_event.is_set():
                raise APIError("SQL statement cancelled.")
            while self._state(payload) in _PENDING_STATES:
                if self._clock() >= deadline:
                    raise APIError(f"SQL statement did not finish within {self._max_wait} s.")
                self._wait_poll(cancel_event)
                payload = self._send("get", f"{self._endpoint}/{statement_id}")
                if cancel_event is not None and cancel_event.is_set():
                    raise APIError("SQL statement cancelled.")
        except BaseException:
            # However the wait ends, a statement left running would go on reading
            # files its caller is about to remove, or write after the caller gave up.
            self._cancel(statement_id)
            raise

        state = self._state(payload)
        if state != "SUCCEEDED":
            error: Mapping[str, Any] = payload.get("status", EMPTY_OBJECT).get("error") or {}
            error_code = sanitize_for_log(error.get("error_code", "UNKNOWN"), 64)
            self._log.error(
                "SQL statement %s ended %s (%s): %s",
                statement_id,
                sanitize_for_log(state, 32),
                error_code,
                sanitize_for_log(error.get("message", "")),
            )
            if state == "FAILED":
                raise StatementRefusedError(f"SQL statement ended {state} ({error_code}).")
            raise APIError(f"SQL statement ended {state} ({error_code}).")
        if (payload.get("manifest") or EMPTY_OBJECT).get("truncated"):
            raise APIError("SQL statement result was truncated by the warehouse.")
        return self._all_rows(statement_id, payload.get("result") or {}, cancel_event)

    def _wait_poll(self, cancel_event: Optional[threading.Event]) -> None:
        if cancel_event is not None and self._sleep is time.sleep:
            if cancel_event.wait(POLL_INTERVAL_SECONDS):
                raise APIError("SQL statement cancelled.")
            return
        self._sleep(POLL_INTERVAL_SECONDS)
        if cancel_event is not None and cancel_event.is_set():
            raise APIError("SQL statement cancelled.")

    def _all_rows(
        self,
        statement_id: str,
        chunk: Dict[str, Any],
        cancel_event: Optional[threading.Event] = None,
    ) -> List[List[Any]]:
        """The rows of ``chunk`` and of every chunk after it.

        Later chunks are requested by index. The index is checked and the URL built
        here, so the link the server also returns is never followed.
        """
        rows: List[List[Any]] = [list(row) for row in chunk.get("data_array") or ()]
        index = 0
        for _ in range(MAX_RESULT_CHUNKS):
            if cancel_event is not None and cancel_event.is_set():
                raise APIError("SQL statement cancelled.")
            next_index = chunk.get("next_chunk_index")
            if next_index is None:
                return rows
            if (
                isinstance(next_index, bool)
                or not isinstance(next_index, int)
                or (next_index <= index)
            ):
                raise APIError("SQL warehouse returned an invalid result chunk index.")
            index = next_index
            chunk = self._send("get", f"{self._endpoint}/{statement_id}/result/chunks/{index}")
            rows.extend(list(row) for row in chunk.get("data_array") or ())
        raise APIError(f"SQL statement result has more than {MAX_RESULT_CHUNKS} chunks.")

    @staticmethod
    def _parameter_name(name: str) -> str:
        if not _PARAMETER_NAME.fullmatch(name):
            raise ValidationError("SQL parameter names must be lowercase identifiers.")
        return name

    @staticmethod
    def _state(payload: Dict[str, Any]) -> str:
        return str((payload.get("status") or EMPTY_OBJECT).get("state", ""))

    @staticmethod
    def _statement_id(payload: Dict[str, Any]) -> str:
        statement_id = payload.get("statement_id")
        if not isinstance(statement_id, str) or not _STATEMENT_ID.fullmatch(statement_id):
            raise APIError("SQL warehouse returned no valid statement ID.")
        return statement_id

    def _send(self, method: str, url: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        headers = {"Authorization": f"Bearer {self._tokens.bearer_token()}"}
        session = self._sessions.get()
        try:
            if method == "post":
                response = session.post(url, json=body, headers=headers, timeout=HTTP_TIMEOUT)
            else:
                response = session.get(url, headers=headers, timeout=HTTP_TIMEOUT)
            response.raise_for_status()
            payload = response.json()
        except requests.RequestException as error:
            status = http_status(error)
            self._log.error(
                "SQL warehouse request failed (status %s): %s", status, sanitize_for_log(error)
            )
            if method == "post" and status in _REFUSED_STATUSES:
                raise StatementRefusedError(
                    f"SQL warehouse refused the request with status {status}."
                ) from error
            raise APIError(f"SQL warehouse request failed with status {status}.") from error
        except ValueError as error:
            self._log.error("SQL warehouse returned invalid JSON: %s", sanitize_for_log(error))
            raise APIError("SQL warehouse returned invalid JSON.") from error
        if not is_json_object(payload):
            raise APIError("SQL warehouse returned an unexpected response.")
        return payload

    def _cancel(self, statement_id: str) -> None:
        try:
            self._send("post", f"{self._endpoint}/{statement_id}/cancel", {})
        except APIError:
            self._log.warning("Could not cancel SQL statement %s.", statement_id)
