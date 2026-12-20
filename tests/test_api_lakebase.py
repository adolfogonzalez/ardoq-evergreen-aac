"""The Lakebase client and the two workspace calls behind it (ADR 0057).

The fakes answer as the live workspace and endpoint answered on 2026-12-20: a
credential with a token and an ``expire_time`` one hour ahead, a synced table
with ``status.detailed_state`` and ``status.last_sync.sync_start_time``, and
rows of the driver's own types.
"""

import json
import logging
import threading
import unittest
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from typing import (
    Any,
    Callable,
    Dict,
    Generator,
    Iterator,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
)
from unittest.mock import patch

import psycopg
import psycopg_pool
import requests
from psycopg.conninfo import conninfo_to_dict

from ardoq_sync.api.core import lakebase
from ardoq_sync.api.core.lakebase import (
    LakebaseClient,
    LakebaseStatementRefusedError,
    LakebaseTarget,
    LakebaseUnavailableError,
    LakebaseWorkspace,
    ca_bundle,
    connection_options,
    open_pool,
    require_driver,
    validate_endpoint_host,
    validate_endpoint_name,
    validate_postgres_identifier,
    validate_role,
    validate_synced_schema,
)
from ardoq_sync.utils.exceptions import ConfigurationError

WORKSPACE = "https://adb-1234567890123456.7.azuredatabricks.net"
HOST = "ep-quiet-meadow-a1b2c3d4.database.centralus.azuredatabricks.net"
ENDPOINT = "projects/ardoq-sync/branches/production/endpoints/primary"
ROLE = "0f1e2d3c-4b5a-6978-8695-a4b3c2d1e0f9"
TARGET = LakebaseTarget(HOST, ENDPOINT, "databricks_postgres", ROLE, "arch.ardoq_serving")
NOW = datetime(2026, 12, 20, 14, 0, tzinfo=timezone.utc)
# Shaped like a database credential, and never one: the tests look for it
# wherever a credential must not appear.
DATABASE_TOKEN = "eyJ.database-credential.sig"  # noqa: S105
WORKSPACE_TOKEN = "eyJ.workspace-token.sig"  # noqa: S105


class Credential:
    """The API's Databricks identity, as azure-identity presents it."""

    def __init__(self) -> None:
        self.asked = 0

    def get_token(self, *scopes: str) -> Any:
        self.asked += 1
        return type("Token", (), {"token": WORKSPACE_TOKEN, "expires_on": 4_102_444_800})()


def response(status: int, body: object) -> requests.Response:
    answer = requests.Response()
    answer.status_code = status
    answer._content = body if isinstance(body, bytes) else json.dumps(body).encode()
    answer.url = WORKSPACE
    return answer


class Workspace:
    """Stands in for the HTTP session: answers the two paths the client asks."""

    def __init__(self, clock: "Clock") -> None:
        self.clock = clock
        self.calls: List[Tuple[str, str, Dict[str, Any]]] = []
        self.credential: Any = None
        self.tables: Dict[str, Any] = {}
        self.minted = 0
        self.lock = threading.Lock()

    def post(self, url: str, **kwargs: Any) -> requests.Response:
        with self.lock:
            self.calls.append(("post", url, kwargs))
            self.minted += 1
        if self.credential is not None:
            return response(*self.credential)
        expires = datetime.fromtimestamp(self.clock.now, timezone.utc) + timedelta(hours=1)
        return response(
            200,
            {
                "token": f"{DATABASE_TOKEN}.{self.minted}",
                "expire_time": expires.isoformat().replace("+00:00", "Z"),
            },
        )

    def get(self, url: str, **kwargs: Any) -> requests.Response:
        with self.lock:
            self.calls.append(("get", url, kwargs))
        name = url.rsplit("/", 1)[-1]
        found = self.tables.get(name)
        if found is None:
            return response(404, {"error_code": "NOT_FOUND", "message": f"{name} not found"})
        return response(200, found)


class Clock:
    def __init__(self) -> None:
        self.now = NOW.timestamp()

    def __call__(self) -> float:
        return self.now


def synced(state: str, started: Optional[str]) -> Dict[str, Any]:
    status: Dict[str, Any] = {"detailed_state": state, "pipeline_id": "0a1b2c3d"}
    if started:
        status["last_sync"] = {"sync_start_time": started, "sync_end_time": started}
    return {"name": "synced_tables/x", "status": status}


class WorkspaceCase(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = Clock()
        self.http = Workspace(self.clock)
        self.credential = Credential()
        self.workspace = LakebaseWorkspace(
            WORKSPACE,
            TARGET,
            self.credential,
            session=self.http,  # type: ignore[arg-type]
            clock=self.clock,
        )
        self.addCleanup(self.workspace.close)


class TestDatabaseCredential(WorkspaceCase):
    def test_it_is_asked_for_as_the_apis_own_identity_for_this_endpoint(self) -> None:
        token = self.workspace.database_token()
        self.assertEqual(token, f"{DATABASE_TOKEN}.1")
        method, url, sent = self.http.calls[0]
        self.assertEqual((method, url), ("post", f"{WORKSPACE}/api/2.0/postgres/credentials"))
        self.assertEqual(sent["json"], {"endpoint": ENDPOINT})
        self.assertEqual(sent["headers"], {"Authorization": f"Bearer {WORKSPACE_TOKEN}"})
        self.assertIs(sent["allow_redirects"], False)
        self.assertEqual(sent["timeout"], lakebase.HTTP_TIMEOUT)

    def test_a_statement_is_handed_the_one_held_and_none_is_asked_for(self) -> None:
        self.assertIsNone(self.workspace.cached_token())
        self.assertEqual(self.http.calls, [])
        token = self.workspace.database_token()
        self.assertEqual(self.workspace.cached_token(), token)
        # Past the moment the reading would renew it, a statement still has it;
        # a minute before its end it has none, and still asks for none.
        self.clock.now += 3_600 - lakebase.CREDENTIAL_USE_MARGIN_SECONDS - 1
        self.assertEqual(self.workspace.cached_token(), token)
        self.clock.now += 2
        self.assertIsNone(self.workspace.cached_token())
        self.assertEqual(self.http.minted, 1)
        self.assertLess(
            lakebase.CREDENTIAL_USE_MARGIN_SECONDS, lakebase.CREDENTIAL_REFRESH_MARGIN_SECONDS
        )

    def test_it_is_kept_until_shortly_before_it_expires(self) -> None:
        first = self.workspace.database_token()
        self.clock.now += 3_600 - lakebase.CREDENTIAL_REFRESH_MARGIN_SECONDS - 1
        self.assertEqual(self.workspace.database_token(), first)
        self.assertEqual(self.http.minted, 1)
        self.clock.now += 2
        second = self.workspace.database_token()
        self.assertNotEqual(second, first)
        self.assertEqual(self.http.minted, 2)

    def test_threads_that_ask_at_once_mint_one(self) -> None:
        found: List[str] = []
        threads = [
            threading.Thread(target=lambda: found.append(self.workspace.database_token()))
            for _ in range(8)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(set(found)), 1)
        self.assertEqual(self.http.minted, 1)

    def test_an_answer_without_a_usable_credential_is_a_failure(self) -> None:
        past = (NOW - timedelta(minutes=1)).isoformat()
        far = (NOW + timedelta(days=2)).isoformat()
        soon = (NOW + timedelta(hours=1)).isoformat()
        for name, body in {
            "no token": {"expire_time": soon},
            "empty token": {"token": "", "expire_time": soon},
            "token not text": {"token": 7, "expire_time": soon},
            "no expiry": {"token": DATABASE_TOKEN},
            "expiry not a time": {"token": DATABASE_TOKEN, "expire_time": "soon"},
            "already expired": {"token": DATABASE_TOKEN, "expire_time": past},
            "lives too long": {"token": DATABASE_TOKEN, "expire_time": far},
            "a list": [DATABASE_TOKEN],
        }.items():
            with self.subTest(case=name):
                self.http.credential = (200, body)
                with self.assertRaises(LakebaseUnavailableError) as raised:
                    self.workspace.database_token()
                self.assertNotIn(DATABASE_TOKEN, str(raised.exception))

    def test_a_refusal_names_its_status_and_nothing_the_workspace_said(self) -> None:
        self.http.credential = (403, {"message": f"denied for {DATABASE_TOKEN}"})
        with (
            self.assertLogs("ardoq_sync.api.core.lakebase", logging.ERROR) as logs,
            self.assertRaises(LakebaseUnavailableError) as raised,
        ):
            self.workspace.database_token()
        self.assertIn("403", str(raised.exception))
        for text in (str(raised.exception), *logs.output):
            self.assertNotIn(DATABASE_TOKEN, text)
            self.assertNotIn(WORKSPACE_TOKEN, text)

    def test_a_redirect_or_a_page_that_is_not_json_is_a_failure(self) -> None:
        for answer in ((302, b""), (200, b"<html>sign in</html>")):
            with self.subTest(status=answer[0]):
                self.http.credential = answer
                with self.assertRaises(LakebaseUnavailableError):
                    self.workspace.database_token()

    def test_a_failed_sign_in_to_databricks_is_a_failure_of_the_copy(self) -> None:
        with patch.object(self.credential, "get_token", side_effect=RuntimeError("no identity")):
            with self.assertRaises(LakebaseUnavailableError):
                self.workspace.database_token()
        self.assertEqual(self.http.calls, [])

    def test_no_log_line_and_no_repr_holds_a_credential(self) -> None:
        with self.assertLogs("ardoq_sync.api.core.lakebase", logging.INFO) as logs:
            token = self.workspace.database_token()
        for text in (*logs.output, repr(self.workspace), str(self.workspace), repr(TARGET)):
            self.assertNotIn(token, text)
            self.assertNotIn(DATABASE_TOKEN, text)
            self.assertNotIn(WORKSPACE_TOKEN, text)
        self.assertIn("3600", "".join(logs.output))


class TestSyncedTableState(WorkspaceCase):
    def test_an_online_table_says_when_it_last_read_its_source(self) -> None:
        self.http.tables["arch.ardoq_serving.v_sources"] = synced(
            "SYNCED_TABLE_ONLINE_NO_PENDING_UPDATE", "2026-12-20T14:40:11.334466Z"
        )
        state = self.workspace.synced_table("v_sources")
        self.assertTrue(state.online)
        self.assertEqual(
            state.synced_at, datetime(2026, 12, 20, 14, 40, 11, 334466, tzinfo=timezone.utc)
        )
        method, url, sent = self.http.calls[-1]
        self.assertEqual(
            (method, url),
            ("get", f"{WORKSPACE}/api/2.0/postgres/synced_tables/arch.ardoq_serving.v_sources"),
        )
        self.assertIs(sent["allow_redirects"], False)

    def test_a_table_being_refreshed_is_online_and_updating(self) -> None:
        for state in (
            "SYNCED_TABLE_ONLINE_TRIGGERED_UPDATE",
            "SYNCED_TABLE_ONLINE_CONTINUOUS_UPDATE",
            "SYNCED_TABLE_ONLINE_UPDATING_PIPELINE_RESOURCES",
        ):
            with self.subTest(state=state):
                self.http.tables["arch.ardoq_serving.v_sources"] = synced(
                    state, "2026-12-20T14:40:11Z"
                )
                found = self.workspace.synced_table("v_sources")
                self.assertEqual((found.online, found.updating), (True, True))
        for state in ("SYNCED_TABLE_ONLINE", "SYNCED_TABLE_ONLINE_NO_PENDING_UPDATE"):
            with self.subTest(state=state):
                self.http.tables["arch.ardoq_serving.v_sources"] = synced(
                    state, "2026-12-20T14:40:11Z"
                )
                found = self.workspace.synced_table("v_sources")
                self.assertEqual((found.online, found.updating), (True, False))

    def test_a_state_this_code_does_not_know_is_not_online(self) -> None:
        for state in ("SYNCED_TABLE_ONLINE_PIPELINE_FAILED", "SYNCED_TABLE_ONLINE_SOMETHING_NEW"):
            with self.subTest(state=state):
                self.http.tables["arch.ardoq_serving.v_sources"] = synced(
                    state, "2026-12-20T14:40:11Z"
                )
                found = self.workspace.synced_table("v_sources")
                self.assertEqual((found.online, found.updating), (False, False))

    def test_a_table_that_is_not_online_or_never_synced_says_so(self) -> None:
        cases = {
            "offline": (synced("SYNCED_TABLE_OFFLINE", None), False, False),
            "failed": (synced("SYNCED_TABLE_OFFLINE_FAILED", "2026-12-20T14:40:11Z"), False, True),
            "provisioning": (synced("SYNCED_TABLE_PROVISIONING", None), False, False),
            "online, never synced": (synced("SYNCED_TABLE_ONLINE", None), True, False),
            "no status": ({"name": "x"}, False, False),
            "state not text": ({"status": {"detailed_state": 3}}, False, False),
            "time not a time": (synced("SYNCED_TABLE_ONLINE", "yesterday"), True, False),
        }
        for name, (body, online, has_time) in cases.items():
            with self.subTest(case=name):
                self.http.tables["arch.ardoq_serving.v_sources"] = body
                state = self.workspace.synced_table("v_sources")
                self.assertEqual((state.online, state.synced_at is not None), (online, has_time))

    def test_a_table_the_workspace_does_not_know_is_a_failure(self) -> None:
        with (
            self.assertLogs("ardoq_sync.api.core.lakebase", logging.ERROR),
            self.assertRaises(LakebaseUnavailableError) as raised,
        ):
            self.workspace.synced_table("v_sources")
        self.assertIn("404", str(raised.exception))

    def test_a_name_that_is_not_an_identifier_is_never_put_in_a_url(self) -> None:
        for name in ("../credentials", "v_sources?x=1", "V_Sources", ""):
            with self.subTest(name=name), self.assertRaises(ConfigurationError):
                self.workspace.synced_table(name)
        self.assertEqual(self.http.calls, [])

    def test_many_tables_are_read_at_once_and_returned_in_order(self) -> None:
        names = [f"v_{index:02d}" for index in range(17)]
        for index, name in enumerate(names):
            self.http.tables[f"arch.ardoq_serving.{name}"] = synced(
                "SYNCED_TABLE_ONLINE_NO_PENDING_UPDATE", f"2026-12-20T14:{index:02d}:00Z"
            )
        states = self.workspace.synced_tables(names)
        self.assertEqual([state.table for state in states], names)
        self.assertEqual(
            [state.synced_at.minute for state in states if state.synced_at], [*range(17)]
        )

    def test_one_table_that_cannot_be_read_fails_the_reading(self) -> None:
        self.http.tables["arch.ardoq_serving.v_a"] = synced(
            "SYNCED_TABLE_ONLINE", "2026-12-20T14:00:00Z"
        )
        with self.assertLogs("ardoq_sync.api.core.lakebase", logging.ERROR):
            with self.assertRaises(LakebaseUnavailableError):
                self.workspace.synced_tables(["v_a", "v_missing"])


class StatementError(Exception):
    """Stands in for a driver error, with the SQLSTATE the server sent."""

    def __init__(self, message: str, sqlstate: Optional[str] = None) -> None:
        super().__init__(message)
        self.sqlstate = sqlstate


class Cursor:
    def __init__(self, pool: "Pool") -> None:
        self.pool = pool

    def __enter__(self) -> "Cursor":
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def stream(
        self, statement: bytes, parameters: Mapping[str, str], *, size: int = 1
    ) -> Iterator[Sequence[Any]]:
        self.pool.statements.append((statement, dict(parameters)))
        self.pool.chunk_sizes.append(size)
        if self.pool.failures:
            raise self.pool.failures.pop(0)
        for row in self.pool.rows:
            # Counted as the server hands them over: a row the client never asks
            # for is never counted.
            self.pool.handed_over += 1
            yield row


class Connection:
    def __init__(self, pool: "Pool") -> None:
        self.pool = pool

    def cursor(self) -> Cursor:
        return Cursor(self.pool)

    def close(self) -> None:
        self.pool.connections_closed += 1


class Pool:
    def __init__(self, rows: Sequence[Sequence[Any]] = ()) -> None:
        self.rows = list(rows)
        self.statements: List[Tuple[bytes, Dict[str, str]]] = []
        self.failures: List[BaseException] = []
        self.chunk_sizes: List[int] = []
        self.handed_over = 0
        self.connections_closed = 0
        self.timeouts: List[Optional[float]] = []
        self.closed = 0

    @contextmanager
    def connection(self, timeout: Optional[float] = None) -> Generator[Any, None, None]:
        self.timeouts.append(timeout)
        yield Connection(self)

    def close(self) -> None:
        self.closed += 1


class Tokens:
    """A credential that is held, or none: a statement never asks for one."""

    def __init__(self, token: Optional[str] = f"{DATABASE_TOKEN}.1") -> None:
        self.token = token
        self.asked = 0

    def cached_token(self) -> Optional[str]:
        self.asked += 1
        return self.token


def is_lost_connection(error: BaseException) -> bool:
    return getattr(error, "sqlstate", None) is None


# Invalid text, and a table the role may not read: the statement's own fault.
REFUSED_STATES = frozenset({"22021", "42501"})


def is_refused(error: BaseException) -> bool:
    return getattr(error, "sqlstate", None) in REFUSED_STATES


class ClientCase(unittest.TestCase):
    def client(self, pool: Pool, tokens: Optional[Tokens] = None) -> LakebaseClient:
        self.pauses: List[float] = []
        return LakebaseClient(
            TARGET,
            tokens or Tokens(),
            pool=pool,
            sleep=self.pauses.append,
            errors=(StatementError,),
            is_connection_failure=is_lost_connection,
            is_refusal=is_refused,
        )


class TestStatements(ClientCase):
    def test_rows_come_back_as_the_text_the_warehouse_would_send(self) -> None:
        observed = datetime(2026, 12, 20, 14, 40, 11, 334466, tzinfo=timezone.utc)
        pool = Pool(
            [
                ["aws", True, False, None, 12, 95.0, 0.5, Decimal("12.3400"), observed],
                [date(2026, 12, 20), ["a", "b"], {"k": "caf\u00e9"}, 1e-05, 1e21, "x", 0, 3.0, ""],
            ]
        )
        rows = self.client(pool).execute("SELECT 1")
        self.assertEqual(
            rows[0],
            [
                "aws",
                "true",
                "false",
                None,
                "12",
                "95.0",
                "0.5",
                "12.3400",
                "2026-12-20T14:40:11.334466+00:00",
            ],
        )
        self.assertEqual(
            rows[1],
            ["2026-12-20", '["a","b"]', '{"k":"caf\u00e9"}', "1e-05", "1e+21", "x", "0", "3.0", ""],
        )

    def test_the_statement_travels_as_bytes_with_its_values_beside_it(self) -> None:
        pool = Pool()
        hostile = "x'; DROP TABLE t; --"
        self.client(pool).execute("SELECT a FROM t WHERE b = CAST(%(p0)s AS TEXT)", {"p0": hostile})
        statement, parameters = pool.statements[0]
        self.assertEqual(statement, b"SELECT a FROM t WHERE b = CAST(%(p0)s AS TEXT)")
        self.assertEqual(parameters, {"p0": hostile})
        self.assertEqual(pool.timeouts, [lakebase.POOL_WAIT_SECONDS])
        self.assertEqual(pool.chunk_sizes, [lakebase.STREAM_CHUNK_ROWS])

    def test_a_lost_connection_is_tried_once_more_after_a_pause(self) -> None:
        pool = Pool([["1"]])
        pool.failures = [StatementError("server closed the connection unexpectedly")]
        with self.assertLogs("ardoq_sync.api.core.lakebase", logging.WARNING) as logs:
            rows = self.client(pool).execute("SELECT 1")
        self.assertEqual(rows, [["1"]])
        self.assertEqual(len(pool.statements), 2)
        self.assertEqual(self.pauses, [lakebase.RETRY_PAUSE_SECONDS])
        self.assertIn("trying once more", logs.output[0])

    def test_a_connection_lost_twice_is_a_failure(self) -> None:
        pool = Pool()
        pool.failures = [StatementError("gone"), StatementError("gone again")]
        with self.assertLogs("ardoq_sync.api.core.lakebase", logging.WARNING):
            with self.assertRaises(LakebaseUnavailableError):
                self.client(pool).execute("SELECT 1")
        self.assertEqual(len(pool.statements), lakebase.STATEMENT_ATTEMPTS)

    def test_a_statement_stopped_at_its_time_limit_is_a_failure_not_sent_again(self) -> None:
        pool = Pool()
        secret_row = "duplicate key value (owner_email)=(someone@example.test)"
        pool.failures = [StatementError(secret_row, "57014")]
        with self.assertLogs("ardoq_sync.api.core.lakebase", logging.WARNING):
            with self.assertRaises(LakebaseUnavailableError) as raised:
                self.client(pool).execute("SELECT 1")
        self.assertNotIsInstance(raised.exception, LakebaseStatementRefusedError)
        self.assertEqual(len(pool.statements), 1)
        self.assertEqual(self.pauses, [])
        # The class and the SQLSTATE, never the server's own words: they can
        # quote a row.
        self.assertEqual(
            str(raised.exception), "Lakebase statement failed (StatementError, 57014)."
        )

    def test_a_statement_lakebase_refuses_is_a_refusal_and_not_sent_again(self) -> None:
        pool = Pool()
        pool.failures = [StatementError("invalid byte sequence for encoding", "22021")]
        with self.assertLogs("ardoq_sync.api.core.lakebase", logging.WARNING) as logs:
            with self.assertRaises(LakebaseStatementRefusedError) as raised:
                self.client(pool).execute("SELECT 1")
        self.assertEqual(len(pool.statements), 1)
        self.assertEqual(self.pauses, [])
        self.assertIn("refused", logs.output[0])
        self.assertEqual(
            str(raised.exception), "Lakebase refused the statement (StatementError, 22021)."
        )

    def test_a_result_past_the_limit_is_an_error_and_never_a_part(self) -> None:
        pool = Pool([[str(index)] for index in range(50)])
        with patch.object(lakebase, "MAX_RESULT_ROWS", 5):
            with self.assertRaises(LakebaseStatementRefusedError) as raised:
                self.client(pool).execute("SELECT 1")
            self.assertIn("more than 5 rows", str(raised.exception))
            # One row past the limit is asked for, never the forty-four after it,
            # and the connection with the rest unread is not used again.
            self.assertEqual(pool.handed_over, 6)
            self.assertEqual(pool.connections_closed, 1)
            pool.rows = pool.rows[:5]
            self.assertEqual(len(self.client(pool).execute("SELECT 1")), 5)
            self.assertEqual(pool.connections_closed, 1)

    def test_without_a_credential_held_nothing_is_sent_and_nothing_is_asked_for(self) -> None:
        pool = Pool()
        with self.assertRaises(LakebaseUnavailableError) as raised:
            self.client(pool, Tokens(None)).execute("SELECT 1")
        # A failure of the copy, at once: the warehouse answers, and the next
        # reading of the copy's state asks the workspace.
        self.assertNotIsInstance(raised.exception, LakebaseStatementRefusedError)
        self.assertEqual(str(raised.exception), lakebase.NO_CREDENTIAL)
        self.assertEqual((pool.statements, pool.timeouts), ([], []))

    def test_a_statement_never_asks_the_workspace_for_a_credential(self) -> None:
        clock = Clock()
        http = Workspace(clock)
        workspace = LakebaseWorkspace(
            WORKSPACE,
            TARGET,
            Credential(),
            session=http,  # type: ignore[arg-type]
            clock=clock,
        )
        self.addCleanup(workspace.close)
        pool = Pool([["1"]])
        client = LakebaseClient(TARGET, workspace, pool=pool)
        with self.assertRaises(LakebaseUnavailableError):
            client.execute("SELECT 1")
        self.assertEqual((http.calls, pool.statements), ([], []))
        # Once the reading of the copy's state has asked, statements run.
        workspace.database_token()
        self.assertEqual(client.execute("SELECT 1"), [["1"]])
        self.assertEqual(http.minted, 1)

    def test_an_error_carries_the_servers_code(self) -> None:
        for state, kind in (
            ("57014", LakebaseUnavailableError),
            ("42501", LakebaseStatementRefusedError),
        ):
            pool = Pool()
            pool.failures = [StatementError("no", state)]
            with self.assertLogs("ardoq_sync.api.core.lakebase", logging.WARNING):
                with self.assertRaises(kind) as raised:
                    self.client(pool).execute("SELECT 1")
            self.assertEqual(raised.exception.sqlstate, state)
        self.assertIsNone(LakebaseUnavailableError("down").sqlstate)

    def test_a_cancelled_read_is_not_started(self) -> None:
        pool = Pool()
        cancelled = threading.Event()
        cancelled.set()
        with self.assertRaises(LakebaseStatementRefusedError):
            self.client(pool).execute("SELECT 1", cancel_event=cancelled)
        self.assertEqual(pool.statements, [])
        self.assertEqual(self.client(pool).execute("SELECT 1", None, threading.Event()), [])

    def test_closing_closes_the_pool_once(self) -> None:
        pool = Pool()
        client = self.client(pool)
        client.close()
        client.close()
        self.assertEqual(pool.closed, 1)

    def test_a_closed_client_runs_nothing_and_opens_no_pool(self) -> None:
        client = LakebaseClient(TARGET, Tokens())
        client.close()
        with patch.object(lakebase, "open_pool") as opened:
            with self.assertRaises(LakebaseUnavailableError) as raised:
                client.execute("SELECT 1")
        opened.assert_not_called()
        self.assertEqual(str(raised.exception), "The Lakebase client is closed.")
        self.assertNotIsInstance(raised.exception, LakebaseStatementRefusedError)

    def test_the_repr_names_the_host_and_the_role_only(self) -> None:
        client = self.client(Pool())
        self.assertEqual(repr(client), f"LakebaseClient(host={HOST!r}, role={ROLE!r})")


class TestDriverErrors(unittest.TestCase):
    """What the real driver raises, sorted as the client sorts it."""

    def test_only_a_failed_connection_is_worth_another_attempt(self) -> None:
        cases: Dict[str, Tuple[BaseException, bool]] = {
            "connection refused or dropped": (psycopg.OperationalError("closed"), True),
            "server shutting down": (psycopg.errors.AdminShutdown("stopping"), True),
            "cannot connect now": (psycopg.errors.CannotConnectNow("starting"), True),
            "connection exception": (psycopg.errors.ConnectionFailure("lost"), True),
            "no connection in time": (psycopg_pool.PoolTimeout("waited"), False),
            "statement timed out": (psycopg.errors.QueryCanceled("timeout"), False),
            "read-only session": (psycopg.errors.ReadOnlySqlTransaction("no"), False),
            "bad statement": (psycopg.errors.UndefinedTable("no such table"), False),
            "not the driver's": (ValueError("x"), False),
        }
        for name, (error, again) in cases.items():
            with self.subTest(case=name):
                self.assertIs(lakebase._is_connection_failure(error), again)

    def test_every_driver_and_pool_error_is_one_the_client_catches(self) -> None:
        errors = lakebase._statement_errors()
        for error in (
            psycopg_pool.PoolTimeout("x"),
            psycopg_pool.PoolClosed("x"),
            psycopg.errors.QueryCanceled("x"),
            psycopg.InterfaceError("x"),
        ):
            self.assertIsInstance(error, errors)

    def test_a_real_driver_error_becomes_a_refusal_with_its_sqlstate(self) -> None:
        pool = Pool()
        pool.failures = [psycopg.errors.ReadOnlySqlTransaction("cannot execute CREATE TABLE")]
        client = LakebaseClient(TARGET, Tokens(), pool=pool)
        with self.assertLogs("ardoq_sync.api.core.lakebase", logging.WARNING):
            with self.assertRaises(LakebaseStatementRefusedError) as raised:
                client.execute("CREATE TABLE x (a int)")
        self.assertEqual(
            str(raised.exception),
            "Lakebase refused the statement (ReadOnlySqlTransaction, 25006).",
        )

    def test_only_the_connection_the_pool_or_a_time_limit_is_a_failure_of_the_copy(self) -> None:
        cases: Dict[str, Tuple[BaseException, bool]] = {
            "a value Postgres cannot store": (psycopg.DataError("NUL in a string"), True),
            "invalid text": (psycopg.errors.CharacterNotInRepertoire("0x00"), True),
            "a table the role may not read": (psycopg.errors.InsufficientPrivilege("no"), True),
            "no such table": (psycopg.errors.UndefinedTable("no"), True),
            "a value the driver cannot encode": (
                UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed"),
                True,
            ),
            "the driver misused": (psycopg.InterfaceError("closed"), True),
            "connection refused or dropped": (psycopg.OperationalError("closed"), False),
            "no connection in time": (psycopg_pool.PoolTimeout("waited"), False),
            "the pool is closed": (psycopg_pool.PoolClosed("closed"), False),
            "statement timed out": (psycopg.errors.QueryCanceled("timeout"), False),
            "server shutting down": (psycopg.errors.AdminShutdown("stopping"), False),
            "too many connections": (psycopg.errors.TooManyConnections("full"), False),
        }
        for name, (error, refused) in cases.items():
            with self.subTest(case=name):
                self.assertIs(lakebase._is_refusal(error), refused)
                self.assertIsInstance(error, lakebase._statement_errors())

    def test_a_value_the_driver_cannot_encode_is_a_refusal_and_never_escapes(self) -> None:
        pool = Pool()
        pool.failures = [UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed")]
        client = LakebaseClient(TARGET, Tokens(), pool=pool)
        with self.assertLogs("ardoq_sync.api.core.lakebase", logging.WARNING):
            with self.assertRaises(LakebaseStatementRefusedError) as raised:
                client.execute("SELECT %(p0)s", {"p0": "\ud800"})
        self.assertEqual(
            str(raised.exception),
            "Lakebase refused the statement (UnicodeEncodeError, no SQLSTATE).",
        )
        self.assertEqual(len(pool.statements), 1)


class TestThePoolsOwnLogLines(unittest.TestCase):
    """The pool logs a failed connection attempt itself, in the server's words."""

    def record(self, logger: logging.Logger, *args: Any, **kwargs: Any) -> logging.LogRecord:
        with self.assertLogs(logger, logging.WARNING) as logs:
            logger.warning(*args, **kwargs)
        return logs.records[0]

    def test_a_record_becomes_one_sanitised_line(self) -> None:
        logger = logging.Logger("a-pool")
        lakebase.sanitize_records(logger)
        lakebase.sanitize_records(logger)
        self.assertEqual(len(logger.filters), 1)
        record = self.record(
            logger,
            "error connecting in %r: %s",
            "ardoq-sync-lakebase",
            'connection failed:\nFATAL: password "x" refused\n2026 forged line \x1b[31m',
        )
        text = record.getMessage()
        self.assertNotIn("\n", text)
        self.assertNotIn("\x1b", text)
        self.assertIn("ardoq-sync-lakebase", text)
        self.assertIsNone(record.args)

    def test_a_traceback_is_reduced_to_the_errors_class_and_its_sanitised_text(self) -> None:
        logger = logging.Logger("a-pool")
        lakebase.sanitize_records(logger)
        try:
            raise psycopg.OperationalError("connection failed:\nserver said: \x07 no")
        except psycopg.OperationalError:
            record = self.record(logger, "error in pool", exc_info=True)
        text = record.getMessage()
        self.assertIsNone(record.exc_info)
        self.assertIsNone(record.exc_text)
        self.assertIn("OperationalError", text)
        self.assertNotIn("\n", text)
        self.assertNotIn("\x07", text)
        self.assertNotIn("Traceback", logging.Formatter().format(record))

    def test_opening_a_pool_puts_the_filter_on_the_pools_own_logger(self) -> None:
        from psycopg_pool import pool as pool_module

        with patch.object(psycopg_pool, "ConnectionPool", RecordedPool):
            open_pool(TARGET, Tokens())
        self.assertEqual(pool_module.logger.name, "psycopg.pool")
        self.assertIn(lakebase._SANITIZED_RECORDS, pool_module.logger.filters)


class TestTheCertificateAuthorities(unittest.TestCase):
    def found(self, named: Optional[str], present: Sequence[str]) -> str:
        import os
        import ssl

        def is_present(path: str) -> bool:
            return path in present

        with (
            patch.object(ssl, "get_default_verify_paths") as paths,
            patch.object(os.path, "isfile", is_present),
        ):
            paths.return_value.cafile = named
            return ca_bundle()

    def test_the_file_is_the_one_pythons_own_tls_uses(self) -> None:
        debian = lakebase.SYSTEM_CA_BUNDLES[0]
        self.assertEqual(self.found("/run/ca.pem", ["/run/ca.pem", debian]), "/run/ca.pem")

    def test_or_else_the_operating_systems_own_bundle(self) -> None:
        debian, red_hat, alpine = lakebase.SYSTEM_CA_BUNDLES
        # The image of the API is Debian's, where Python names no file itself.
        self.assertEqual(debian, "/etc/ssl/certs/ca-certificates.crt")
        self.assertEqual(self.found(None, [debian, alpine]), debian)
        self.assertEqual(self.found("/gone/ca.pem", [red_hat]), red_hat)

    def test_without_one_serving_from_lakebase_is_refused_and_says_what_to_set(self) -> None:
        with self.assertRaises(ConfigurationError) as raised:
            self.found(None, [])
        self.assertIn("SSL_CERT_FILE", str(raised.exception))


class RecordedPool:
    """Stands in for ``psycopg_pool.ConnectionPool``: keeps what it was built with."""

    built: List["RecordedPool"] = []

    @staticmethod
    def check_connection(connection: Any) -> None:
        return None

    def __init__(self, conninfo: str, **options: Any) -> None:
        self.conninfo = conninfo
        self.options = options
        self.opened: List[bool] = []
        RecordedPool.built.append(self)

    def open(self, wait: bool = True) -> None:
        self.opened.append(wait)

    def close(self) -> None:
        return None


class TestThePool(unittest.TestCase):
    def setUp(self) -> None:
        RecordedPool.built = []
        patcher = patch.object(psycopg_pool, "ConnectionPool", RecordedPool)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_connection_is_verified_read_only_and_bounded_in_time(self) -> None:
        open_pool(TARGET, Tokens())
        pool = RecordedPool.built[0]
        info = conninfo_to_dict(pool.conninfo)
        self.assertEqual(
            (info["host"], info["dbname"], info["user"], str(info["port"])),
            (HOST, "databricks_postgres", ROLE, "5432"),
        )
        # Stronger than encryption alone: the certificate and the name are checked.
        # The authorities are a named file, never the driver's own search: the
        # OpenSSL built into its Linux wheel looks where no image keeps them.
        self.assertEqual((info["sslmode"], info["sslrootcert"]), ("verify-full", ca_bundle()))
        self.assertNotEqual(info["sslrootcert"], "system")
        self.assertEqual(str(info["connect_timeout"]), "5")
        options = str(info["options"])
        for setting in (
            "statement_timeout=15000",
            "idle_in_transaction_session_timeout=30000",
            "default_transaction_read_only=on",
            "timezone=UTC",
        ):
            self.assertIn(f"-c {setting}", options)
        self.assertEqual(options, connection_options())

    def test_the_pool_is_bounded_and_lets_the_endpoint_sleep(self) -> None:
        open_pool(TARGET, Tokens())
        pool = RecordedPool.built[0]
        options = pool.options
        self.assertEqual((options["min_size"], options["max_size"]), (0, 8))
        # A connection that cannot be had costs a read five seconds, no more.
        self.assertEqual((options["timeout"], options["reconnect_timeout"]), (5.0, 5.0))
        self.assertLessEqual(options["max_idle"], 60.0)
        self.assertLess(options["max_lifetime"], 3_600)
        self.assertIs(options["open"], False)
        self.assertIs(options["check"], RecordedPool.check_connection)
        # Opened without waiting: no connection is made until a statement asks.
        self.assertEqual(pool.opened, [False])

    def test_each_connection_takes_the_credential_current_then(self) -> None:
        tokens = Tokens()
        open_pool(TARGET, tokens)
        pool = RecordedPool.built[0]
        self.assertNotIn("password", conninfo_to_dict(pool.conninfo))
        self.assertNotIn(DATABASE_TOKEN, pool.conninfo)
        self.assertEqual(tokens.asked, 0)
        arguments = pool.options["kwargs"]
        self.assertEqual(arguments(), {"password": f"{DATABASE_TOKEN}.1", "autocommit": True})
        tokens.token = f"{DATABASE_TOKEN}.2"
        self.assertEqual(arguments()["password"], f"{DATABASE_TOKEN}.2")
        # The pool's own threads never wait on the workspace: without a
        # credential held the attempt to connect fails at once.
        tokens.token = None
        with self.assertRaises(LakebaseUnavailableError):
            arguments()

    def test_a_silent_connection_is_found_dead(self) -> None:
        open_pool(TARGET, Tokens())
        info = conninfo_to_dict(RecordedPool.built[0].conninfo)
        # libpq's own names and units: milliseconds for the first, seconds and
        # a count for the others.
        self.assertEqual(
            {name: str(info[name]) for name in info if "keepalive" in name or "tcp" in name},
            {
                "tcp_user_timeout": "20000",
                "keepalives": "1",
                "keepalives_idle": "10",
                "keepalives_interval": "5",
                "keepalives_count": "3",
            },
        )
        from psycopg import pq

        known = {option.keyword.decode() for option in pq.Conninfo.get_defaults()}
        self.assertLessEqual(
            {"tcp_user_timeout", "keepalives_idle", "keepalives_interval", "keepalives_count"},
            known,
        )

    def test_the_client_opens_its_pool_at_the_first_statement_only(self) -> None:
        client = LakebaseClient(TARGET, Tokens())
        self.assertEqual(RecordedPool.built, [])
        with self.assertRaises((LakebaseUnavailableError, AttributeError)):
            # The recorded pool hands out no connection; building it is the point.
            client.execute("SELECT 1")
        self.assertEqual(len(RecordedPool.built), 1)
        client.close()


class TestTheDriverIsRequired(unittest.TestCase):
    def test_the_installed_driver_is_recent_enough(self) -> None:
        require_driver()

    def test_a_missing_or_old_driver_is_refused_at_start(self) -> None:
        import importlib.metadata

        def missing(name: str) -> str:
            raise importlib.metadata.PackageNotFoundError(name)

        def old(name: str) -> str:
            return "3.2.6"

        def odd(name: str) -> str:
            return "x"

        versions: Dict[str, Callable[[str], str]] = {"missing": missing, "old": old, "odd": odd}
        for name, version in versions.items():
            with self.subTest(case=name):
                with patch.object(importlib.metadata, "version", version):
                    with self.assertRaises(ConfigurationError):
                        require_driver()


class TestTargets(unittest.TestCase):
    def test_a_target_holds_where_and_who_and_no_credential(self) -> None:
        self.assertEqual(TARGET.postgres_schema, "ardoq_serving")
        self.assertEqual(
            set(vars(TARGET)), {"host", "endpoint", "database", "role", "synced_schema"}
        )

    def test_only_a_lakebase_endpoint_host_is_taken(self) -> None:
        for host in (
            HOST,
            "ep-misty-brook-a1b2c3d4-pooler.database.centralus.azuredatabricks.net",
            "ep-a-b.database.us-east-1.cloud.databricks.com",
        ):
            self.assertEqual(validate_endpoint_host(host), host)
        for host in (
            "evil.example",
            "169.254.169.254",
            f"{HOST}:5432",
            f"{HOST}/x",
            f"user@{HOST}",
            HOST.upper(),
            "x.database.centralus.azuredatabricks.net.evil.example",
            "adb-1234567890123456.7.azuredatabricks.net",
            f"{HOST} sslmode=disable",
            "",
        ):
            with self.subTest(host=host), self.assertRaises(ConfigurationError):
                validate_endpoint_host(host)

    def test_the_other_names_are_checked_before_they_are_used(self) -> None:
        def identifier(value: str) -> str:
            return validate_postgres_identifier(value, "A name")

        refused: Tuple[Tuple[Callable[[str], str], Tuple[str, ...]], ...] = (
            (validate_endpoint_name, ("projects/p", "projects/p/branches/b/endpoints/e/x", "../x")),
            (validate_role, ("", "a b", "x' OR 1=1", "-x", "a" * 129, "role;drop")),
            (validate_synced_schema, ("schema", "a.b.c", "A.b", "a.1b", "a.b c", "a." + "b" * 64)),
            (identifier, ('a"b', "A", "1a", "", "a-b")),
        )
        for validate, values in refused:
            for value in values:
                with self.subTest(value=value), self.assertRaises(ConfigurationError):
                    validate(value)
        self.assertEqual(validate_endpoint_name(ENDPOINT), ENDPOINT)
        for role in (ROLE, "someone@example.test", "admins", "data-readers"):
            self.assertEqual(validate_role(role), role)
        self.assertEqual(validate_synced_schema("arch.ardoq_serving"), "arch.ardoq_serving")

    def test_a_value_that_is_not_text_is_refused(self) -> None:
        for validate in (validate_endpoint_host, validate_endpoint_name, validate_role):
            with self.assertRaises(ConfigurationError):
                validate(None)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
