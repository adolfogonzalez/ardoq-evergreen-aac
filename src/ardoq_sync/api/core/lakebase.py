"""Reading the API's data from Lakebase Postgres (ADR 0057).

The views the API reads are copied to Lakebase as synced tables. This module
connects to that copy without a stored password: ``LakebaseWorkspace`` asks the
workspace for a database credential that lasts an hour, with the identity the
API already signs in to Databricks with, and ``LakebaseClient`` hands it to a
bounded connection pool as the password of each new connection.

The credential is asked for only where nothing waits for it, in the reading of
the copy's state; a statement uses the one held and fails at once without one.

Nothing here writes: the session is read-only, every statement has a time
limit, and a result past ``MAX_RESULT_ROWS`` is an error, never a part served
as the whole, and is never held in memory. Whatever goes wrong is a
``LakebaseUnavailableError``, which the caller answers by reading the SQL
warehouse instead; a ``LakebaseStatementRefusedError`` is the kind that says
nothing of the copy's health. No token is ever part of a log line, an error
message or a ``repr``.
"""

import importlib.metadata
import json
import logging
import os
import re
import ssl
import threading
import time
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Any, Callable, Dict, List, Mapping, Optional, Protocol, Sequence, Tuple

import requests

from ardoq_sync.store.sql_warehouse import AZURE_DATABRICKS_SCOPE, validate_workspace_url
from ardoq_sync.utils.azure_auth import EntraTokenCache, TokenCredential
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import (
    PerThreadSession,
    PostRetry,
    http_status,
    sanitize_for_log,
)

CREDENTIALS_PATH = "/api/2.0/postgres/credentials"
SYNCED_TABLES_PATH = "/api/2.0/postgres/synced_tables"
# Both workspace calls answer in a fraction of a second; a reading of the copy's
# state must not hold its thread for long when they do not.
HTTP_TIMEOUT = 10
# How many synced tables are asked about at once: all the served ones, so a
# reading takes as long as one call and not as long as several in a row.
STATUS_WORKERS = 24
# A database credential lasts one hour. It is asked for again this long before
# it ends, so a connection never starts with one about to expire.
CREDENTIAL_REFRESH_MARGIN_SECONDS = 300.0
# A statement uses the credential held until this long before it ends. Shorter
# than the margin above: the reading of the copy's state renews it first.
CREDENTIAL_USE_MARGIN_SECONDS = 60.0
MAX_CREDENTIAL_LIFETIME_SECONDS = 86_400.0
POSTGRES_PORT = 5432
# Connections held open at most. An endpoint of half a compute unit takes about
# a hundred, and every replica of the API holds a pool of its own.
POOL_MAX_CONNECTIONS = 8
# How long a statement waits for a connection: long enough for an endpoint that
# scaled to zero to wake, which takes under a second, and short enough to fall
# back to the warehouse instead.
POOL_WAIT_SECONDS = 5.0
# An idle connection is closed after this long, so the pool does not keep an
# endpoint awake that could scale to zero.
POOL_MAX_IDLE_SECONDS = 60.0
# A connection is replaced after this long; its credential was valid when it
# started, and Lakebase checks it only then.
POOL_MAX_LIFETIME_SECONDS = 1_800.0
CONNECT_TIMEOUT_SECONDS = 5
# A connection that has gone silent must not hold a reader. Data sent and not
# acknowledged for this long closes it (milliseconds, where the system has
# TCP_USER_TIMEOUT), and one that is idle is probed after KEEPALIVE_IDLE_SECONDS,
# then every KEEPALIVE_INTERVAL_SECONDS, and is dead after KEEPALIVE_COUNT
# probes unanswered: 25 seconds in all.
TCP_USER_TIMEOUT_MILLISECONDS = 20_000
KEEPALIVE_IDLE_SECONDS = 10
KEEPALIVE_INTERVAL_SECONDS = 5
KEEPALIVE_COUNT = 3
STATEMENT_TIMEOUT_MILLISECONDS = 15_000
IDLE_IN_TRANSACTION_TIMEOUT_MILLISECONDS = 30_000
# A statement is tried again once when the connection failed under it: an
# endpoint that scaled to zero drops its connections, and every statement reads.
STATEMENT_ATTEMPTS = 2
RETRY_PAUSE_SECONDS = 0.5
MAX_RESULT_ROWS = 100_000
# Rows the server hands over at a time, so a result is never held whole by the
# driver before the limit above is applied.
STREAM_CHUNK_ROWS = 1_000
APPLICATION_NAME = "ardoq-sync-api"
NO_CREDENTIAL = "No fresh Lakebase credential is held."
# Where Debian, Red Hat and Alpine keep the certificate authorities as one file.
SYSTEM_CA_BUNDLES = (
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
)
# The first pool that takes its connection arguments from a function.
MINIMUM_POOL_VERSION = (3, 3)
# The states of a synced table whose copy is whole and at rest: online, with no
# refresh under way. During a refresh the tables of one pipeline are replaced
# one after another, so until it ends they are of different moments.
SETTLED_STATES = frozenset({"SYNCED_TABLE_ONLINE", "SYNCED_TABLE_ONLINE_NO_PENDING_UPDATE"})
# The states of a table that is online while its pipeline is refreshing it.
UPDATING_STATES = frozenset(
    {
        "SYNCED_TABLE_ONLINE_TRIGGERED_UPDATE",
        "SYNCED_TABLE_ONLINE_CONTINUOUS_UPDATE",
        "SYNCED_TABLE_ONLINE_UPDATING_PIPELINE_RESOURCES",
    }
)

# The SQLSTATE of a statement the server stopped at its time limit.
STATEMENT_TIMEOUT_STATE = "57014"
# SQLSTATEs that say the role may not read, or cannot find, what it was sent
# for: a privilege, a table or the schema is missing. Every table a statement
# names comes from the allow-list, so no caller can bring these about.
MISSING_ACCESS_STATES = frozenset({"42501", "42P01", "3F000"})
# SQLSTATEs with which a server ends a session it is shutting down.
_SERVER_CLOSED_STATES = frozenset({"57P01", "57P02", "57P03"})
# An endpoint host as Lakebase names it on Azure and on AWS.
_ENDPOINT_HOST = re.compile(
    r"^[a-z0-9][a-z0-9-]{0,62}\.database\.[a-z0-9-]{1,32}\."
    r"(?:azuredatabricks\.net|cloud\.databricks\.com)$"
)
_RESOURCE_ID = r"[a-z][a-z0-9-]{0,62}"
_ENDPOINT_NAME = re.compile(
    rf"^projects/{_RESOURCE_ID}/branches/{_RESOURCE_ID}/endpoints/{_RESOURCE_ID}$"
)
# A Postgres role backed by a Databricks identity is named after it: a service
# principal's application ID, or a user's or a group's name.
_ROLE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$")
_SYNCED_SCHEMA = re.compile(r"^[a-z_][a-z0-9_]{0,254}\.[a-z_][a-z0-9_]{0,62}$")
_IDENTIFIER = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


class LakebaseUnavailableError(APIError):
    """Lakebase could not answer: its credential, its connection or a statement
    failed. The warehouse still can, so a caller reads there instead.
    ``sqlstate`` is the server's code for it, when the server gave one."""

    def __init__(self, message: str, sqlstate: Optional[str] = None) -> None:
        super().__init__(message)
        self.sqlstate = sqlstate


class LakebaseStatementRefusedError(LakebaseUnavailableError):
    """Lakebase answered, and refused this statement or its result: a value it
    cannot take, a table it will not show, a result past the limit. The warehouse
    answers this read, and the copy stays in service for the others."""


class _SanitizedRecords(logging.Filter):
    """Makes each record of the pool's logger one sanitised line: the pool logs a
    failed connection attempt with the server's or the resolver's words as they
    came, which are not this process's own."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = sanitize_for_log(record.getMessage())
        record.args = None
        if record.exc_info:
            error = record.exc_info[1]
            record.msg = f"{record.msg} ({type(error).__name__}: {sanitize_for_log(error)})"
            record.exc_info = None
            record.exc_text = None
        return True


_SANITIZED_RECORDS = _SanitizedRecords()


def sanitize_records(logger: logging.Logger) -> None:
    """Puts the filter above on ``logger``, once."""
    if _SANITIZED_RECORDS not in logger.filters:
        logger.addFilter(_SANITIZED_RECORDS)


def validate_postgres_identifier(name: str, context: str) -> str:
    """Returns a lowercase Postgres identifier of letters, digits and underscores,
    or raises. Such a name needs no escaping inside double quotes."""
    if type(name) is not str or not _IDENTIFIER.fullmatch(name):
        raise ConfigurationError(
            f"{context} must be a lowercase name of letters, digits and underscores."
        )
    return name


def validate_endpoint_host(host: str, context: str = "The Lakebase host") -> str:
    """Returns the lowercase host of a Lakebase endpoint, or raises."""
    if type(host) is not str or not _ENDPOINT_HOST.fullmatch(host):
        raise ConfigurationError(f"{context} must be the host name of a Lakebase endpoint.")
    return host


def validate_endpoint_name(name: str, context: str = "The Lakebase endpoint") -> str:
    """Returns ``projects/<id>/branches/<id>/endpoints/<id>``, or raises."""
    if type(name) is not str or not _ENDPOINT_NAME.fullmatch(name):
        raise ConfigurationError(
            f"{context} must be projects/<project>/branches/<branch>/endpoints/<endpoint>."
        )
    return name


def validate_role(role: str, context: str = "The Lakebase role") -> str:
    """Returns the Postgres role the API connects as, or raises."""
    if type(role) is not str or not _ROLE.fullmatch(role):
        raise ConfigurationError(
            f"{context} must be the application ID or name of the API's Databricks identity."
        )
    return role


def validate_synced_schema(name: str, context: str = "The Lakebase schema") -> str:
    """Returns the ``<catalog>.<schema>`` the synced tables are registered in, or
    raises. Its schema part is also the Postgres schema, so it holds no digit
    first and no more than Postgres allows."""
    if type(name) is not str or not _SYNCED_SCHEMA.fullmatch(name):
        raise ConfigurationError(f"{context} must be <catalog>.<schema> in lowercase.")
    return name


@dataclass(frozen=True)
class LakebaseTarget:
    """Where the copy is and who reads it. Holds no credential."""

    host: str
    endpoint: str
    database: str
    role: str
    # <catalog>.<schema> of the synced tables in Unity Catalog; the Postgres
    # schema is its second part.
    synced_schema: str

    def __post_init__(self) -> None:
        validate_endpoint_host(self.host)
        validate_endpoint_name(self.endpoint)
        validate_postgres_identifier(self.database, "The Lakebase database")
        validate_role(self.role)
        validate_synced_schema(self.synced_schema)

    @property
    def postgres_schema(self) -> str:
        return self.synced_schema.split(".")[1]


@dataclass(frozen=True)
class SyncedTableState:
    """One synced table as the workspace reports it."""

    table: str
    online: bool
    # When the copy last started reading its source; None before its first sync.
    synced_at: Optional[datetime]
    # Online and being refreshed: whole, but soon of another moment.
    updating: bool = False


def _parse_time(value: object) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


class LakebaseWorkspace:
    """The two workspace calls the Lakebase path makes, as the API's own
    Databricks identity: a database credential, and the state of a synced table."""

    def __init__(
        self,
        workspace_url: str,
        target: LakebaseTarget,
        credential: TokenCredential,
        session: Optional[requests.Session] = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._log = logging.getLogger(f"{__name__}.LakebaseWorkspace")
        self._workspace = validate_workspace_url(workspace_url)
        self._target = target
        self._tokens = EntraTokenCache(credential, AZURE_DATABRICKS_SCOPE, "Databricks")
        # Both calls only read, so a refused or lost one is sent again.
        self._sessions = PerThreadSession(session, PostRetry.IDEMPOTENT)
        self._clock = clock
        # (token, expires at) as one value, replaced together.
        self._cached: Optional[Tuple[str, float]] = None
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return f"LakebaseWorkspace(endpoint={self._target.endpoint!r})"

    def close(self) -> None:
        try:
            self._sessions.close()
        finally:
            self._tokens.close()

    def database_token(self) -> str:
        """The credential a new connection signs in with, asked for again shortly
        before it expires. It may wait on the workspace: for the reading of the
        copy's state, which no read waits for."""
        token = self._fresh(CREDENTIAL_REFRESH_MARGIN_SECONDS)
        if token is None:
            with self._lock:
                token = self._fresh(CREDENTIAL_REFRESH_MARGIN_SECONDS) or self._mint()
        return token

    def cached_token(self) -> Optional[str]:
        """The credential held, or None when none is held or it is about to end.
        Never asks the workspace, so a read never waits for one."""
        return self._fresh(CREDENTIAL_USE_MARGIN_SECONDS)

    def _fresh(self, margin: float) -> Optional[str]:
        cached = self._cached
        if cached is None or self._clock() >= cached[1] - margin:
            return None
        return cached[0]

    def _mint(self) -> str:
        asked_at = self._clock()
        payload = self._request(
            "post", self._workspace + CREDENTIALS_PATH, {"endpoint": self._target.endpoint}
        )
        token: object = payload.get("token")
        expires = _parse_time(payload.get("expire_time"))
        if not isinstance(token, str) or not token:
            raise LakebaseUnavailableError("Databricks returned no database credential.")
        lifetime = expires.timestamp() - asked_at if expires else 0.0
        if not 0 < lifetime <= MAX_CREDENTIAL_LIFETIME_SECONDS:
            raise LakebaseUnavailableError(
                "Databricks returned a database credential without a usable lifetime."
            )
        self._cached = (token, asked_at + lifetime)
        self._log.info("Obtained a Lakebase database credential valid for %d s.", int(lifetime))
        return token

    def synced_table(self, table: str) -> SyncedTableState:
        """The state of the synced table ``table`` of the target's schema."""
        name = f"{self._target.synced_schema}.{validate_postgres_identifier(table, 'A table')}"
        payload = self._request("get", f"{self._workspace}{SYNCED_TABLES_PATH}/{name}", None)
        status: object = payload.get("status")
        if not is_json_object(status):
            return SyncedTableState(table, False, None)
        last_sync: object = status.get("last_sync")
        started: object = last_sync.get("sync_start_time") if is_json_object(last_sync) else None
        state: object = status.get("detailed_state")
        updating = state in UPDATING_STATES
        online = updating or state in SETTLED_STATES
        return SyncedTableState(table, online, _parse_time(started), updating)

    def synced_tables(self, tables: Sequence[str]) -> List[SyncedTableState]:
        """The state of each of ``tables``, in their order, read STATUS_WORKERS at
        a time: one after another they would take several seconds, and the read
        that waits for a reading after a pause waits little."""
        return self._sessions.map(self.synced_table, tables, STATUS_WORKERS, "lakebase-status")

    def _request(self, method: str, url: str, body: Optional[Dict[str, str]]) -> Dict[str, Any]:
        try:
            headers = {"Authorization": f"Bearer {self._tokens.bearer_token()}"}
            session = self._sessions.get()
            if method == "post":
                response = session.post(
                    url, json=body, headers=headers, timeout=HTTP_TIMEOUT, allow_redirects=False
                )
            else:
                response = session.get(
                    url, headers=headers, timeout=HTTP_TIMEOUT, allow_redirects=False
                )
            response.raise_for_status()
            payload: object = response.json()
        except APIError as error:
            raise LakebaseUnavailableError("Could not sign in to Databricks.") from error
        except requests.RequestException as error:
            status = http_status(error)
            self._log.error(
                "Lakebase workspace request failed (status %s): %s",
                status,
                sanitize_for_log(error),
            )
            raise LakebaseUnavailableError(
                f"Lakebase workspace request failed with status {status}."
            ) from error
        except ValueError as error:
            raise LakebaseUnavailableError("Databricks returned invalid JSON.") from error
        if not is_json_object(payload):
            raise LakebaseUnavailableError("Databricks returned an unexpected response.")
        return payload


class TokenSource(Protocol):
    def cached_token(self) -> Optional[str]: ...


class ConnectionPool(Protocol):
    """The part of ``psycopg_pool.ConnectionPool`` the client uses."""

    def connection(self, timeout: Optional[float] = None) -> AbstractContextManager[Any]: ...

    def close(self) -> None: ...


def _as_text(value: Any) -> Optional[str]:
    """A Postgres value as the text a SQL warehouse returns it as, so one reader
    parses the rows of either store."""
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return format(value, "f")
    if isinstance(value, float):
        # As the warehouse writes a DOUBLE between a thousandth and ten million:
        # the shortest digits that give the number back, never without a fraction.
        return repr(value)
    if isinstance(value, (dict, list)):
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    return str(value)


def connection_options() -> str:
    """The session settings of every connection: read-only, with time limits."""
    return (
        f"-c statement_timeout={STATEMENT_TIMEOUT_MILLISECONDS} "
        f"-c idle_in_transaction_session_timeout={IDLE_IN_TRANSACTION_TIMEOUT_MILLISECONDS} "
        "-c default_transaction_read_only=on -c timezone=UTC"
    )


def require_driver() -> None:
    """Raises unless the Postgres driver of the ``api`` extra is installed, with a
    pool recent enough to ask for the credential at each connection."""
    try:
        found = importlib.metadata.version("psycopg-pool")
        importlib.metadata.version("psycopg")
    except importlib.metadata.PackageNotFoundError as error:
        raise ConfigurationError(
            "Serving from Lakebase needs the Postgres driver: install the api extra."
        ) from error
    numbers = re.match(r"([0-9]+)\.([0-9]+)", found)
    if not numbers or (int(numbers.group(1)), int(numbers.group(2))) < MINIMUM_POOL_VERSION:
        raise ConfigurationError("Serving from Lakebase needs psycopg-pool 3.3 or later.")


def ca_bundle() -> str:
    """The file of certificate authorities a connection verifies the server
    against: the one Python's own TLS uses, which ``SSL_CERT_FILE`` names, or
    else the operating system's bundle where its distributions keep it. Raises
    when there is none.

    The driver is never left to find one itself (``sslrootcert=system``): the
    OpenSSL built into its Linux wheel looks in a directory of its own that no
    image has, and would then trust nothing."""
    named = ssl.get_default_verify_paths().cafile
    for path in (named, *SYSTEM_CA_BUNDLES):
        if path and os.path.isfile(path):
            return path
    raise ConfigurationError(
        "Serving from Lakebase needs a file of certificate authorities: install the "
        "operating system's, or set SSL_CERT_FILE to one."
    )


def open_pool(target: LakebaseTarget, tokens: TokenSource) -> ConnectionPool:
    """A pool of at most POOL_MAX_CONNECTIONS connections to ``target``. It opens
    none until one is asked for, and each new one takes the credential current
    at that moment. The server's certificate and name are verified against the
    certificate authorities of ``ca_bundle``."""
    import psycopg_pool
    from psycopg_pool import pool as pool_module

    sanitize_records(pool_module.logger)
    from psycopg.conninfo import make_conninfo

    conninfo = make_conninfo(
        host=target.host,
        port=POSTGRES_PORT,
        dbname=target.database,
        user=target.role,
        sslmode="verify-full",
        sslrootcert=ca_bundle(),
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        tcp_user_timeout=TCP_USER_TIMEOUT_MILLISECONDS,
        keepalives=1,
        keepalives_idle=KEEPALIVE_IDLE_SECONDS,
        keepalives_interval=KEEPALIVE_INTERVAL_SECONDS,
        keepalives_count=KEEPALIVE_COUNT,
        application_name=APPLICATION_NAME,
        options=connection_options(),
    )

    def connect_arguments() -> Dict[str, Any]:
        # The credential is never part of the connection string, which the pool
        # keeps and shows; it is handed over at each connection attempt. Only one
        # that is held: the pool's threads never wait on the workspace.
        token = tokens.cached_token()
        if token is None:
            raise LakebaseUnavailableError(NO_CREDENTIAL)
        return {"password": token, "autocommit": True}

    pool: Any = psycopg_pool.ConnectionPool(
        conninfo,
        kwargs=connect_arguments,
        min_size=0,
        max_size=POOL_MAX_CONNECTIONS,
        open=False,
        check=psycopg_pool.ConnectionPool.check_connection,
        name="ardoq-sync-lakebase",
        timeout=POOL_WAIT_SECONDS,
        max_idle=POOL_MAX_IDLE_SECONDS,
        max_lifetime=POOL_MAX_LIFETIME_SECONDS,
        reconnect_timeout=POOL_WAIT_SECONDS,
    )
    pool.open(wait=False)
    opened: ConnectionPool = pool
    return opened


def _statement_errors() -> Tuple[type[BaseException], ...]:
    """What the driver and its pool raise; imported where a statement runs, so the
    module loads without the driver."""
    import psycopg

    # A value the driver cannot encode, a lone surrogate for one, fails before
    # anything is sent.
    return (psycopg.Error, UnicodeError)


def _is_refusal(error: BaseException) -> bool:
    """Whether Lakebase, or the driver before it, refused the statement itself.
    Anything else the driver raises is the connection, the pool or a time limit,
    and is a failure of the copy."""
    import psycopg

    return not isinstance(error, psycopg.OperationalError)


def _is_connection_failure(error: BaseException) -> bool:
    """Whether the connection failed, as against the statement on it: a connection
    lost to an endpoint that scaled to zero is worth one more attempt."""
    import psycopg
    import psycopg_pool

    if not isinstance(error, psycopg.OperationalError):
        return False
    if isinstance(error, psycopg_pool.PoolTimeout):
        # The wait for a connection already covered an endpoint waking up.
        return False
    state = getattr(error, "sqlstate", None)
    return not state or state.startswith("08") or state in _SERVER_CLOSED_STATES


class LakebaseClient:
    """Runs one read at a time on a pooled connection and returns every row.

    It has the shape of the SQL warehouse client the readers were written for:
    ``execute(statement, parameters)`` with text parameters by name, and rows
    whose values are text. The statement is Postgres, with ``%(name)s`` for each
    parameter; nothing a caller sends is ever part of its text.
    """

    def __init__(
        self,
        target: LakebaseTarget,
        tokens: TokenSource,
        pool: Optional[ConnectionPool] = None,
        sleep: Callable[[float], None] = time.sleep,
        errors: Optional[Tuple[type[BaseException], ...]] = None,
        is_connection_failure: Callable[[BaseException], bool] = _is_connection_failure,
        is_refusal: Callable[[BaseException], bool] = _is_refusal,
    ) -> None:
        self._log = logging.getLogger(f"{__name__}.LakebaseClient")
        self._target = target
        self._tokens = tokens
        self._pool = pool
        self._pool_lock = threading.Lock()
        self._closed = False
        self._is_refusal = is_refusal
        self._sleep = sleep
        self._errors = errors
        self._is_connection_failure = is_connection_failure

    def __repr__(self) -> str:
        return f"LakebaseClient(host={self._target.host!r}, role={self._target.role!r})"

    def close(self) -> None:
        with self._pool_lock:
            self._closed = True
            pool, self._pool = self._pool, None
        if pool is not None:
            pool.close()

    def _open_pool(self) -> ConnectionPool:
        with self._pool_lock:
            if self._closed:
                # A pool opened now would have no one to close it.
                raise LakebaseUnavailableError("The Lakebase client is closed.")
            if self._pool is None:
                try:
                    self._pool = open_pool(self._target, self._tokens)
                except ModuleNotFoundError as error:
                    raise LakebaseUnavailableError(
                        "The Postgres driver of the api extra is not installed."
                    ) from error
            return self._pool

    def execute(
        self,
        statement: str,
        parameters: Optional[Mapping[str, str]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> List[List[Any]]:
        """Runs ``statement`` with text ``parameters``; returns every row of its
        result, each value as text or None.

        A statement the server stops at its time limit, a connection that cannot
        be had and a result past MAX_RESULT_ROWS all raise: a caller must never
        take part of a result for all of it. What Lakebase refused of this one
        statement raises LakebaseStatementRefusedError.
        """
        if cancel_event is not None and cancel_event.is_set():
            raise LakebaseStatementRefusedError("Lakebase statement cancelled.")
        # Never asked for here: a read would wait on the workspace, in a thread
        # the warehouse needs. Without one the statement fails at once and the
        # warehouse answers; the next reading of the copy's state asks.
        if self._tokens.cached_token() is None:
            raise LakebaseUnavailableError(NO_CREDENTIAL)
        pool = self._open_pool()
        errors = self._errors or _statement_errors()
        for attempt in range(1, STATEMENT_ATTEMPTS + 1):
            try:
                rows = self._run(pool, statement, parameters)
            except errors as error:
                refused = self._is_refusal(error)
                again = (
                    not refused
                    and attempt < STATEMENT_ATTEMPTS
                    and self._is_connection_failure(error)
                )
                state = sanitize_for_log(getattr(error, "sqlstate", None) or "no SQLSTATE", 16)
                self._log.warning(
                    "Lakebase statement %s (%s, %s)%s: %s",
                    "refused" if refused else "failed",
                    type(error).__name__,
                    state,
                    "; trying once more" if again else "",
                    sanitize_for_log(error),
                )
                code: object = getattr(error, "sqlstate", None)
                sqlstate = code if isinstance(code, str) else None
                if refused:
                    raise LakebaseStatementRefusedError(
                        f"Lakebase refused the statement ({type(error).__name__}, {state}).",
                        sqlstate,
                    ) from error
                if not again:
                    raise LakebaseUnavailableError(
                        f"Lakebase statement failed ({type(error).__name__}, {state}).", sqlstate
                    ) from error
                self._sleep(RETRY_PAUSE_SECONDS)
            else:
                if rows is None:
                    raise LakebaseStatementRefusedError(
                        f"Lakebase statement returned more than {MAX_RESULT_ROWS} rows."
                    )
                return [[_as_text(value) for value in row] for row in rows]
        raise LakebaseUnavailableError("Lakebase statement failed.")  # pragma: no cover

    @staticmethod
    def _run(
        pool: ConnectionPool, statement: str, parameters: Optional[Mapping[str, str]]
    ) -> Optional[List[Sequence[Any]]]:
        """Every row of the result, or None when it has more than MAX_RESULT_ROWS.
        The rows arrive STREAM_CHUNK_ROWS at a time, so no more than the limit is
        ever held here, whatever the statement selects."""
        with pool.connection(timeout=POOL_WAIT_SECONDS) as connection:
            with connection.cursor() as cursor:
                rows: List[Sequence[Any]] = []
                # Bytes: the text was assembled from this package's own clauses,
                # and every value travels beside it as a parameter.
                for row in cursor.stream(
                    statement.encode("utf-8"), dict(parameters or {}), size=STREAM_CHUNK_ROWS
                ):
                    if len(rows) == MAX_RESULT_ROWS:
                        # The rest is left unread: the connection cannot be used
                        # again, and the pool replaces one that was closed.
                        connection.close()
                        return None
                    rows.append(row)
                return rows
