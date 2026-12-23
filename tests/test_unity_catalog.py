import json
import os
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set, Tuple, cast
from unittest.mock import MagicMock, patch

import requests
from _testsupport import ConfigSandbox, FakeFlags, FakeResponse, as_mock

from ardoq_sync.catalog_identity import catalog_content_hash
from ardoq_sync.config import Config
from ardoq_sync.read_surface import MAX_FIELD_LENGTH, MAX_PAYLOAD_BYTES, run_started_at
from ardoq_sync.store.catalog_files import PUBLISH_DIRNAME
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import (
    AZURE_DATABRICKS_SCOPE,
    STATEMENTS_PATH,
    SqlWarehouseClient,
    validate_workspace_url,
)
from ardoq_sync.sync.unity_catalog import (
    CATALOG_VIEW_SEMANTICS,
    UnityCatalogPublisher,
    bounded_item_id,
    build_publisher,
    catalog_rows,
    configured_warehouse_client,
    new_run_id,
)
from ardoq_sync.utils.databricks_auth import DatabricksOAuthCredential
from ardoq_sync.utils.exceptions import (
    APIError,
    ConfigurationError,
    StatementRefusedError,
    ValidationError,
)
from ardoq_sync.utils.flag_keys import FF_FEATURE_UNITY_CATALOG_PUBLISH
from ardoq_sync.utils.security import REDACTED

HOST = "https://adb-1234567890123456.7.azuredatabricks.net"
WAREHOUSE = "abcdef0123456789"
NOW = datetime(2026, 10, 6, 12, 0, tzinfo=timezone.utc)
VOLUME = "/Volumes/arch/inventory/sync"


class FakeCredential:
    def __init__(self) -> None:
        self.scopes: List[Any] = []

    def get_token(self, *scopes: str) -> Any:
        self.scopes.append(scopes)
        return SimpleNamespace(token="tok", expires_on=time.time() + 3600)


def succeeded(
    rows: Optional[List[List[Any]]] = None, statement_id: str = "01ef-aa"
) -> Dict[str, Any]:
    return {
        "statement_id": statement_id,
        "status": {"state": "SUCCEEDED"},
        "result": {"data_array": rows or []},
    }


class TestRunIds(unittest.TestCase):
    def test_a_run_id_gives_back_its_start(self):
        self.assertEqual(run_started_at(new_run_id(NOW)), NOW)

    def test_an_id_in_another_form_has_no_start(self):
        for run_id in ("run-1", "", "2026-11-01", "20261301T000000Z-aaaa0001"):
            with self.subTest(run_id=run_id):
                self.assertIsNone(run_started_at(run_id))


class TestWorkspaceUrl(unittest.TestCase):
    def test_accepts_an_azure_databricks_workspace_url(self):
        self.assertEqual(validate_workspace_url(HOST + "/"), HOST)

    def test_accepts_a_workspace_on_aws_and_on_google_cloud(self):
        for url in (
            "https://dbc-1a2b3c4d-5e6f.cloud.databricks.com",
            "https://1.2.gcp.databricks.com",
        ):
            with self.subTest(url=url):
                self.assertEqual(validate_workspace_url(url + "/"), url)

    def test_the_configured_client_signs_in_as_the_service_principal(self):
        host = "https://dbc-1a2b3c4d-5e6f.cloud.databricks.com"
        settings = SimpleNamespace(
            databricks_host=host,
            databricks_sql_warehouse_id="abcdef0123456789",
            databricks_client_id="client",
            databricks_client_secret="s" * 8,
        )
        with patch("ardoq_sync.sync.unity_catalog.SqlWarehouseClient") as client:
            configured_warehouse_client(cast(Any, settings))
        called_host, warehouse, credential = client.call_args.args
        self.assertEqual((called_host, warehouse), (host, "abcdef0123456789"))
        self.assertIsInstance(credential, DatabricksOAuthCredential)
        credential.close()
        settings.databricks_client_id = settings.databricks_client_secret = None
        with self.assertRaises(ConfigurationError):
            configured_warehouse_client(cast(Any, settings))

    def test_rejects_other_hosts_schemes_and_paths(self):
        for url in (
            "http://adb-1.2.azuredatabricks.net",
            "https://cloud.databricks.com",
            "https://databricks.com.evil.example",
            "https://evil.example.com",
            "https://azuredatabricks.net.evil.com",
            HOST + "/api/2.0",
            HOST + "?x=1",
            "https://127.0.0.1",
        ):
            with self.subTest(url=url), self.assertRaises(ConfigurationError):
                validate_workspace_url(url)


class TestSqlWarehouseClient(unittest.TestCase):
    def setUp(self):
        self.session = MagicMock()
        self.credential = FakeCredential()
        self.now = [0.0]
        self.client = SqlWarehouseClient(
            HOST,
            WAREHOUSE,
            self.credential,
            session=self.session,
            max_wait_seconds=10,
            clock=lambda: self.now[0],
            sleep=self._advance,
        )

    def _advance(self, seconds: float) -> None:
        self.now[0] += seconds

    def test_posts_parameters_with_the_databricks_scope(self):
        self.session.post.return_value = FakeResponse(payload=succeeded([["1"]]))
        rows = self.client.execute("SELECT :a", {"a": "x"})

        self.assertEqual(rows, [["1"]])
        call = self.session.post.call_args
        self.assertEqual(call.args[0], HOST + STATEMENTS_PATH)
        body = call.kwargs["json"]
        self.assertEqual(body["warehouse_id"], WAREHOUSE)
        self.assertEqual(body["parameters"], [{"name": "a", "value": "x", "type": "STRING"}])
        self.assertEqual(body["disposition"], "INLINE")
        self.assertEqual(call.kwargs["headers"]["Authorization"], "Bearer tok")
        self.assertIn("timeout", call.kwargs)
        self.assertEqual(self.credential.scopes, [(AZURE_DATABRICKS_SCOPE,)])

    def test_polls_until_the_statement_finishes(self):
        self.session.post.return_value = FakeResponse(
            payload={"statement_id": "01ef-aa", "status": {"state": "PENDING"}}
        )
        self.session.get.side_effect = [
            FakeResponse(payload={"statement_id": "01ef-aa", "status": {"state": "RUNNING"}}),
            FakeResponse(payload=succeeded([["2"]])),
        ]
        self.assertEqual(self.client.execute("SELECT 2"), [["2"]])
        self.assertEqual(self.session.get.call_args.args[0], f"{HOST}{STATEMENTS_PATH}/01ef-aa")

    def test_failed_statements_raise_without_echoing_the_message(self):
        self.session.post.return_value = FakeResponse(
            payload={
                "statement_id": "01ef-aa",
                "status": {
                    "state": "FAILED",
                    "error": {
                        "error_code": "BAD_REQUEST",
                        "message": "secret\nforged line",
                    },
                },
            }
        )
        with self.assertLogs("ardoq_sync.store.sql_warehouse", "ERROR") as logs:
            with self.assertRaisesRegex(APIError, "FAILED") as raised:
                self.client.execute("SELECT 1")
        self.assertNotIn("secret", str(raised.exception))
        self.assertNotIn("\n", logs.output[0].split(" - ", 2)[-1])

    def test_timeout_cancels_the_statement(self):
        pending = {"statement_id": "01ef-aa", "status": {"state": "PENDING"}}
        self.session.post.side_effect = [FakeResponse(payload=pending), FakeResponse(payload={})]
        self.session.get.return_value = FakeResponse(payload=pending)
        with self.assertRaisesRegex(APIError, "did not finish"):
            self.client.execute("SELECT 1")
        self.assertTrue(self.session.post.call_args.args[0].endswith("/01ef-aa/cancel"))

    def test_a_poll_that_fails_cancels_the_statement(self):
        # Left running, it went on reading publish files its caller then removed.
        pending = {"statement_id": "01ef-aa", "status": {"state": "PENDING"}}
        self.session.post.side_effect = [FakeResponse(payload=pending), FakeResponse(payload={})]
        self.session.get.side_effect = requests.ConnectionError("reset")
        with self.assertLogs("ardoq_sync.store.sql_warehouse", "ERROR"):
            with self.assertRaises(APIError):
                self.client.execute("SELECT 1")
        self.assertTrue(self.session.post.call_args.args[0].endswith("/01ef-aa/cancel"))

    def test_an_interrupted_wait_cancels_the_statement(self):
        pending = {"statement_id": "01ef-aa", "status": {"state": "PENDING"}}
        self.session.post.side_effect = [FakeResponse(payload=pending), FakeResponse(payload={})]

        def interrupted(seconds: float) -> None:
            raise KeyboardInterrupt

        self.client._sleep = interrupted
        with self.assertRaises(KeyboardInterrupt):
            self.client.execute("SELECT 1")
        self.assertTrue(self.session.post.call_args.args[0].endswith("/01ef-aa/cancel"))

    def test_a_signal_set_while_the_statement_was_submitted_cancels_it_before_any_poll(self):
        pending = {"statement_id": "01ef-aa", "status": {"state": "PENDING"}}
        cancel = threading.Event()

        def post(url: str, **kwargs: Any) -> FakeResponse:
            # The caller gives up while the submit call, which cannot be interrupted, waits.
            cancel.set()
            return FakeResponse(payload={} if url.endswith("/cancel") else pending)

        self.session.post.side_effect = post
        with self.assertRaisesRegex(APIError, "cancelled"):
            self.client.execute("SELECT 1", cancel_event=cancel)
        self.session.get.assert_not_called()
        self.assertTrue(self.session.post.call_args.args[0].endswith("/01ef-aa/cancel"))

    def test_a_failed_statement_is_a_refusal_and_a_cancelled_one_is_not(self):
        for state, refused in (("FAILED", True), ("CANCELED", False), ("CLOSED", False)):
            self.session.post.return_value = FakeResponse(
                payload={"statement_id": "01ef-aa", "status": {"state": state}}
            )
            with (
                self.subTest(state=state),
                self.assertLogs("ardoq_sync.store.sql_warehouse", "ERROR"),
                self.assertRaises(APIError) as raised,
            ):
                self.client.execute("SELECT 1")
            self.assertEqual(isinstance(raised.exception, StatementRefusedError), refused)

    def test_http_errors_and_bad_responses_raise_api_error(self):
        error = requests.HTTPError("403", response=MagicMock(status_code=403))
        self.session.post.return_value = FakeResponse(403, {}, raise_for_status=error)
        with self.assertRaisesRegex(APIError, "status 403"):
            self.client.execute("SELECT 1")

        for status in (400, 413, 422):
            error = requests.HTTPError(str(status), response=MagicMock(status_code=status))
            self.session.post.return_value = FakeResponse(status, {}, raise_for_status=error)
            with self.subTest(status=status), self.assertRaises(StatementRefusedError):
                self.client.execute("SELECT 1")
        for status in (401, 403, 429, 503):
            error = requests.HTTPError(str(status), response=MagicMock(status_code=status))
            self.session.post.return_value = FakeResponse(status, {}, raise_for_status=error)
            with self.subTest(status=status), self.assertRaises(APIError) as raised:
                self.client.execute("SELECT 1")
            self.assertNotIsInstance(raised.exception, StatementRefusedError)

        self.session.post.return_value = FakeResponse(payload={"statement_id": "../../x"})
        with self.assertRaisesRegex(APIError, "statement ID"):
            self.client.execute("SELECT 1")

        self.session.post.return_value = FakeResponse(payload=["not", "an", "object"])
        with self.assertRaisesRegex(APIError, "unexpected"):
            self.client.execute("SELECT 1")

    def test_every_chunk_of_a_large_result_is_read(self):
        # Only the first chunk used to be returned; the rest was dropped without a word.
        first = succeeded([["a"], ["b"]])
        first["result"]["next_chunk_index"] = 1
        first["result"]["next_chunk_internal_link"] = "/api/2.0/sql/statements/x/chunks/1"
        self.session.post.return_value = FakeResponse(payload=first)
        self.session.get.side_effect = [
            FakeResponse(payload={"chunk_index": 1, "data_array": [["c"]], "next_chunk_index": 2}),
            FakeResponse(payload={"chunk_index": 2, "data_array": [["d"], ["e"]]}),
        ]
        self.assertEqual(
            self.client.execute("SELECT backup_id FROM IDENTIFIER(:t)", {"t": "a.b.c"}),
            [["a"], ["b"], ["c"], ["d"], ["e"]],
        )
        self.assertEqual(
            [call.args[0] for call in self.session.get.call_args_list],
            [f"{HOST}{STATEMENTS_PATH}/01ef-aa/result/chunks/{index}" for index in (1, 2)],
        )

    def test_a_truncated_result_is_an_error_not_a_short_answer(self):
        truncated = succeeded([["a"]])
        truncated["manifest"] = {"truncated": True, "total_row_count": 1}
        self.session.post.return_value = FakeResponse(payload=truncated)
        with self.assertRaisesRegex(APIError, "truncated"):
            self.client.execute("SELECT 1")

    def test_a_chunk_index_that_does_not_advance_stops_the_read(self):
        for bad_index in (0, "1", True, -3):
            with self.subTest(next_chunk_index=bad_index):
                looping = succeeded([["a"]])
                looping["result"]["next_chunk_index"] = bad_index
                self.session.post.return_value = FakeResponse(payload=looping)
                with self.assertRaisesRegex(APIError, "chunk index"):
                    self.client.execute("SELECT 1")
        self.session.get.assert_not_called()

    def test_statements_on_different_threads_use_different_sessions(self) -> None:
        # requests.Session is not thread-safe, and the API queries from worker threads.
        both_posting = threading.Barrier(2)
        used_by: Dict[int, Set[int]] = {}

        def new_session(**options: Any) -> MagicMock:
            session = MagicMock()

            def post(*args: Any, **kwargs: Any) -> FakeResponse:
                used_by.setdefault(id(session), set()).add(threading.get_ident())
                both_posting.wait(timeout=5)
                return FakeResponse(payload=succeeded([["1"]]))

            session.post.side_effect = post
            return session

        with patch("ardoq_sync.utils.security.create_session_with_retries", new_session):
            client = SqlWarehouseClient(HOST, WAREHOUSE, self.credential)
            threads = [
                threading.Thread(target=client.execute, args=("SELECT 1",)) for _ in range(2)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=5)
        self.assertEqual(len(used_by), 2)
        self.assertTrue(all(len(threads) == 1 for threads in used_by.values()))

    def test_rejects_unsafe_warehouse_ids_and_parameter_names(self):
        with self.assertRaises(ValidationError):
            SqlWarehouseClient(HOST, "abc/../x", self.credential, session=self.session)
        with self.assertRaises(ValidationError):
            self.client.execute("SELECT 1", {"a; DROP": "x"})


class TestCatalogRows(unittest.TestCase):
    def rows(self, items: List[Dict[str, Any]], stale: Optional[Dict[str, str]] = None):
        return list(catalog_rows("azure", items, stale or {}, "run-1", NOW))

    def test_normalises_items(self):
        row = self.rows([{"id": "vm-1", "name": "web", "type": "vm", "location": "westeurope"}])[0]
        self.assertEqual(
            {k: row[k] for k in ("source_id", "item_id", "name", "item_type", "region", "stale")},
            {
                "source_id": "azure",
                "item_id": "vm-1",
                "name": "web",
                "item_type": "vm",
                "region": "westeurope",
                "stale": False,
            },
        )
        self.assertEqual(json.loads(row["payload"])["name"], "web")
        self.assertEqual(row["published_at"], NOW.isoformat())

    def test_identity_falls_back_like_the_diff(self):
        row = self.rows([{"Identifier": "abc", "flag": True}])[0]
        self.assertEqual(row["item_id"], "abc")
        hashed = self.rows([{"other": 1}])[0]
        self.assertEqual(len(hashed["item_id"]), 16)

    def test_booleans_and_structures_are_not_used_as_text(self):
        row = self.rows([{"id": "a", "name": True, "type": {"x": 1}}])[0]
        self.assertIsNone(row["name"])
        self.assertIsNone(row["item_type"])

    def test_credentials_are_redacted_from_the_payload_but_not_the_hash(self):
        item = {"id": "a", "settings": {"admin_password": "hunter2"}}
        row = self.rows([item])[0]
        self.assertNotIn("hunter2", row["payload"])
        self.assertEqual(json.loads(row["payload"])["settings"]["admin_password"], REDACTED)
        # Change detection still sees the value change.
        self.assertEqual(row["content_hash"], catalog_content_hash(item))

    def test_oversized_payloads_are_dropped(self):
        row = self.rows([{"id": "a", "blob": "x" * (MAX_PAYLOAD_BYTES + 1)}])[0]
        self.assertIsNone(row["payload"])

    def test_a_payload_of_64_kib_is_kept_and_one_byte_more_dropped(self):
        def payload(blob_length: int) -> Optional[str]:
            return self.rows([{"id": "a", "blob": "x" * blob_length}])[0]["payload"]

        without_blob = payload(0)
        assert without_blob is not None
        room = 65_536 - len(without_blob.encode("utf-8"))
        kept = payload(room)
        assert kept is not None
        self.assertEqual(len(kept.encode("utf-8")), 65_536)
        self.assertIsNone(payload(room + 1))

    def test_a_marked_item_is_stale_whether_or_not_the_catalogue_keeps_it(self):
        # The catalogue keeps a missing item through its grace
        # period, so every stale item was published as current and none counted.
        markers = {"a": "2026-10-01T00:00:00+00:00", "b": "2026-10-02T00:00:00+00:00"}
        rows = self.rows([{"id": "a", "name": "kept"}, {"id": "c"}], markers)
        by_id = {r["item_id"]: r for r in rows}
        self.assertEqual(sorted(i for i, r in by_id.items() if r["stale"]), ["a", "b"])
        self.assertEqual(
            (by_id["a"]["name"], by_id["a"]["stale_since"]), ("kept", "2026-10-01T00:00:00+00:00")
        )
        self.assertEqual(by_id["b"]["stale_since"], "2026-10-02T00:00:00+00:00")
        self.assertFalse(by_id["c"]["stale"])
        self.assertEqual(len(rows), 3)

    def test_long_ids_that_share_a_start_stay_two_rows(self):
        # Both were cut to one 512-character key, and the MERGE
        # failed on the duplicate.
        first, second = "x" * 600 + "1", "x" * 600 + "2"
        rows = self.rows([{"id": first}, {"id": second}, {"id": first}], {second: "2026-10-01"})
        ids = [r["item_id"] for r in rows]
        self.assertEqual(len(ids), 2)
        self.assertEqual(len(set(ids)), 2)
        self.assertTrue(all(len(i) == MAX_FIELD_LENGTH for i in ids))
        self.assertEqual([r["stale"] for r in rows], [False, True])
        self.assertEqual(bounded_item_id("short"), "short")


class FakeStore(DatabricksStore):
    """Serves catalogs from memory and records what the publisher writes."""

    def __init__(self, catalogs: Dict[str, List[Dict[str, Any]]], base: str = VOLUME) -> None:
        self.dbfs_base_path = base
        self.catalogs = catalogs
        self.written: Dict[str, List[Dict[str, Any]]] = {}
        self.removed: List[str] = []

    def stream_catalog(self, source_name: str = "master") -> Iterator[Dict[str, Any]]:
        return iter(self.catalogs.get(source_name, []))

    def write_publish_batch(
        self, run_id: str, source_name: str, rows: Iterable[Dict[str, Any]]
    ) -> str:
        self.written[source_name] = list(rows)
        return f"{self.dbfs_base_path}/{PUBLISH_DIRNAME}/{run_id}/{source_name}.jsonl"

    def remove_publish_batch(self, run_id: str) -> None:
        self.removed.append(run_id)


class TestPublisher(unittest.TestCase):
    def setUp(self):
        self.client = MagicMock()
        self.store = FakeStore({"azure": [{"id": "vm-1"}, {"id": "vm-2"}], "github": []})
        self.publisher = UnityCatalogPublisher(
            self.client, self.store, "arch", "inventory", clock=lambda: NOW
        )
        self.publisher._audit = MagicMock()

    def statements(self) -> List[Tuple[str, Dict[str, str]]]:
        return [
            (c.args[0], c.args[1] if len(c.args) > 1 else {})
            for c in self.client.execute.call_args_list
        ]

    def test_rejects_unsafe_names_and_non_volume_storage(self):
        for catalog, schema in (("arch`; DROP", "s"), ("Arch", "s"), ("a", "s.t"), ("", "s")):
            with self.subTest(catalog=catalog, schema=schema), self.assertRaises(ValidationError):
                UnityCatalogPublisher(self.client, self.store, catalog, schema)
        with self.assertRaisesRegex(ValidationError, "volume"):
            UnityCatalogPublisher(self.client, FakeStore({}, "/dbfs/ardoq"), "arch", "inventory")

    def test_creates_tables_and_keeps_view_grants(self):
        self.publisher.ensure_objects()
        statements = self.statements()
        tables = [p["table"] for s, p in statements if s.startswith("CREATE TABLE")]
        self.assertEqual(tables, ["arch.inventory.catalog_items", "arch.inventory.sync_runs"])
        altered = [
            p["view"] for s, p in statements if s.startswith("ALTER VIEW IDENTIFIER(:view) AS")
        ]
        self.assertEqual(
            altered,
            [
                "`arch`.`inventory`.`v_catalog_items`",
                "`arch`.`inventory`.`v_sources`",
                "`arch`.`inventory`.`v_sync_runs`",
            ],
        )
        self.assertFalse(any("CREATE OR REPLACE" in s for s, _ in statements))
        view_bodies = [s for s, _ in statements if s.startswith("ALTER VIEW IDENTIFIER(:view) AS")]
        self.assertTrue(view_bodies)
        self.assertTrue(all("payload" not in body for body in view_bodies))

    def test_every_view_column_is_described(self):
        self.publisher.ensure_objects()
        comments = [s for s, _ in self.statements() if s.startswith("COMMENT ON COLUMN")]
        for view, semantics in CATALOG_VIEW_SEMANTICS.items():
            for column, _ in semantics.columns:
                with self.subTest(view=view, column=column):
                    prefix = f"COMMENT ON COLUMN `arch`.`inventory`.`{view}`.`{column}` IS "
                    self.assertTrue(any(s.startswith(prefix) for s in comments))

    def test_publishes_each_source_atomically_and_records_the_run(self):
        result = self.publisher.publish(
            ["azure", "github"],
            {"azure": {"vm-9": "2026-10-01T00:00:00+00:00"}},
            NOW,
            {"github": 4},
        )
        self.assertEqual(result.published, ["azure", "github"])
        self.assertEqual((result.item_count, result.stale_count), (2, 1))

        loads = [(s, p) for s, p in self.statements() if "REPLACE WHERE" in s]
        self.assertEqual(len(loads), 1)
        statement, params = loads[0]
        self.assertEqual(params["source_id"], "azure")
        self.assertEqual(params["table"], "arch.inventory.catalog_items")
        self.assertTrue(params["path"].startswith(VOLUME + "/publish/"))
        self.assertNotIn("azure", statement)

        deletes = [p for s, p in self.statements() if s.startswith("DELETE")]
        self.assertEqual([p["source_id"] for p in deletes], ["github"])
        runs = [
            (s, p)
            for s, p in self.statements()
            if "sync_runs" in p.get("table", "") and s.startswith("MERGE")
        ]
        self.assertEqual(len(runs), 1)
        run_sql, run_params = runs[0]
        self.assertIn("UNION ALL", run_sql)
        self.assertEqual(
            [
                (
                    run_params[f"source_id_{i}"],
                    run_params[f"item_count_{i}"],
                    run_params[f"stale_count_{i}"],
                    run_params[f"ardoq_pending_{i}"],
                )
                for i in range(2)
            ],
            [("azure", "2", "1", "0"), ("github", "0", "0", "4")],
        )
        self.assertIn(
            "INSERT INTO IDENTIFIER(:table) BY NAME REPLACE WHERE source_id = ", statement
        )
        self.assertEqual(self.store.removed, [result.run_id])
        as_mock(self.publisher._audit.log).assert_called_with(
            "unity_catalog.publish.success",
            run_id=result.run_id,
            sources=2,
            failed=0,
            items=2,
            stale=1,
        )

    def test_values_never_enter_statement_text(self):
        hostile = "x' OR 1=1 --"
        self.store.catalogs[hostile] = [{"id": "a"}]
        self.publisher.publish([hostile], {}, NOW)
        self.assertTrue(all(hostile not in s for s, _ in self.statements()))

    def test_one_failing_source_does_not_stop_the_others(self):
        self.publisher.ensure_objects()
        self.client.execute.reset_mock()

        def execute(statement: str, params: Optional[Dict[str, str]] = None) -> List[List[Any]]:
            if params and params.get("source_id") == "azure":
                raise APIError("SQL statement ended FAILED (X).")
            return []

        self.client.execute.side_effect = execute
        result = self.publisher.publish(["azure", "github"], {}, NOW)
        self.assertEqual((result.published, result.failed), (["github"], ["azure"]))
        as_mock(self.publisher._audit.log).assert_any_call(
            "unity_catalog.publish.failure",
            run_id=result.run_id,
            source="azure",
            stage="load",
            reason="APIError",
        )
        self.assertEqual(self.store.removed, [result.run_id])

    def test_a_run_row_that_cannot_be_written_is_reported_as_its_own_stage(self):
        self.publisher.ensure_objects()
        self.client.execute.reset_mock()
        self.store.catalogs["azure"] = [{"id": "a"}]

        def execute(statement: str, params: Optional[Dict[str, str]] = None) -> List[List[Any]]:
            if statement.startswith("MERGE") and params and "azure" in params.values():
                raise StatementRefusedError("SQL statement ended FAILED (X).")
            return []

        self.client.execute.side_effect = execute
        with self.assertLogs("ardoq_sync.sync.unity_catalog.UnityCatalogPublisher", "ERROR"):
            result = self.publisher.publish(["azure", "github"], {}, NOW)
        self.assertEqual((result.published, result.failed), (["github"], ["azure"]))
        as_mock(self.publisher._audit.log).assert_any_call(
            "unity_catalog.publish.run_records_batch_failure",
            run_id=result.run_id,
            sources=2,
            reason="StatementRefusedError",
            retried_each=True,
        )
        as_mock(self.publisher._audit.log).assert_any_call(
            "unity_catalog.publish.failure",
            run_id=result.run_id,
            source="azure",
            stage="run_record",
            reason="StatementRefusedError",
        )
        # The items were loaded before the row that attests them was attempted.
        order = [s.split(" ", 1)[0] for s, p in self.statements() if p.get("source_id") == "azure"]
        self.assertEqual(order, ["INSERT", "MERGE"])

    def test_an_unanswered_batch_of_run_rows_is_not_tried_again_source_by_source(self):
        self.publisher.ensure_objects()
        self.client.execute.reset_mock()

        def execute(statement: str, params: Optional[Dict[str, str]] = None) -> List[List[Any]]:
            if statement.startswith("MERGE"):
                raise APIError("SQL warehouse request failed with status 503.")
            return []

        self.client.execute.side_effect = execute
        with self.assertLogs("ardoq_sync.sync.unity_catalog.UnityCatalogPublisher", "ERROR"):
            result = self.publisher.publish(["azure", "github"], {}, NOW)
        self.assertEqual((result.published, sorted(result.failed)), ([], ["azure", "github"]))
        self.assertEqual(len([s for s, _ in self.statements() if s.startswith("MERGE")]), 1)
        as_mock(self.publisher._audit.log).assert_any_call(
            "unity_catalog.publish.run_records_batch_failure",
            run_id=result.run_id,
            sources=2,
            reason="APIError",
            retried_each=False,
        )

    def test_the_run_row_is_one_a_run_and_source_however_often_it_is_written(self):
        from ardoq_sync.sync.unity_catalog import _RECORD_SYNC_RUN

        self.assertIn("ON t.run_id = s.run_id AND t.source_id = s.source_id", _RECORD_SYNC_RUN)
        self.assertIn("WHEN MATCHED THEN UPDATE SET started_at = s.started_at", _RECORD_SYNC_RUN)
        self.assertIn("WHEN NOT MATCHED THEN INSERT (run_id, source_id, ", _RECORD_SYNC_RUN)

    def test_setup_failure_is_audited_and_skips_loading(self):
        self.client.execute.side_effect = APIError("denied")
        result = self.publisher.publish(["azure"], {}, NOW)
        self.assertEqual(result.failed, ["azure"])
        self.assertEqual(self.store.written, {})
        as_mock(self.publisher._audit.log).assert_called_once_with(
            "unity_catalog.publish.failure",
            run_id=result.run_id,
            stage="setup",
            reason="APIError",
        )

    def test_ensure_objects_evolves_missing_table_columns(self):
        def execute(statement: str, params: Optional[Dict[str, str]] = None) -> List[List[Any]]:
            if statement.startswith("SELECT column_name FROM"):
                return (
                    [["source_id"], ["item_id"]]
                    if params and params.get("table_name") == "catalog_items"
                    else [["run_id"], ["source_id"]]
                )
            return []

        self.client.execute.side_effect = execute
        self.publisher.ensure_objects()
        alters = [
            (s, p["table"])
            for s, p in self.statements()
            if s.startswith("ALTER TABLE IDENTIFIER(:table) ADD COLUMNS")
        ]
        self.assertEqual(
            [table for _, table in alters],
            ["`arch`.`inventory`.`catalog_items`", "`arch`.`inventory`.`sync_runs`"],
        )


class TestStorePublishBatch(unittest.TestCase):
    def test_writes_inside_the_base_and_removes_the_batch(self):
        with tempfile.TemporaryDirectory() as base:
            store = DatabricksStore(base, os.path.join(base, "state.json"))
            path = store.write_publish_batch("run/../1", "azure", [{"a": 1}, {"a": 2}])
            self.assertTrue(path.startswith(os.path.join(base, PUBLISH_DIRNAME)))
            with open(path, encoding="utf-8") as handle:
                self.assertEqual([json.loads(line) for line in handle], [{"a": 1}, {"a": 2}])
            store.remove_publish_batch("run/../1")
            self.assertFalse(os.path.exists(path))


class TestBuildPublisher(ConfigSandbox):
    def configure(self, **overrides: Any):
        values = {
            "DATABRICKS_HOST": HOST,
            "DATABRICKS_SQL_WAREHOUSE_ID": WAREHOUSE,
            "UNITY_CATALOG_CATALOG": "arch",
            "UNITY_CATALOG_SCHEMA": "inventory",
        }
        values.update(overrides)
        for key, value in values.items():
            setattr(Config, key, value)

    def test_disabled_flag_returns_none(self):
        self.configure()
        self.assertIsNone(build_publisher(FakeFlags(), FakeStore({})))

    def test_missing_settings_warn_and_return_none(self):
        self.configure(DATABRICKS_SQL_WAREHOUSE_ID=None)
        flags = FakeFlags(**{FF_FEATURE_UNITY_CATALOG_PUBLISH: True})
        with self.assertLogs("ardoq_sync.sync.unity_catalog", "WARNING") as logs:
            self.assertIsNone(build_publisher(flags, FakeStore({})))
        self.assertIn("DATABRICKS_SQL_WAREHOUSE_ID", logs.output[0])

    def test_configured_flag_builds_a_publisher(self):
        self.configure()
        flags = FakeFlags(**{FF_FEATURE_UNITY_CATALOG_PUBLISH: True})
        with patch("azure.identity.DefaultAzureCredential", return_value=FakeCredential()):
            publisher = build_publisher(flags, FakeStore({}))
        self.assertIsNotNone(publisher)
        assert publisher is not None
        self.assertEqual(publisher.schema_name, "arch.inventory")

    def test_a_shared_client_is_used_and_built_only_when_needed(self):
        self.configure()
        flags = FakeFlags(**{FF_FEATURE_UNITY_CATALOG_PUBLISH: True})
        shared = MagicMock()
        factory = MagicMock(return_value=shared)
        publisher = build_publisher(flags, FakeStore({}), factory)
        assert publisher is not None
        self.assertIs(publisher._client, shared)
        self.assertIsNone(build_publisher(FakeFlags(), FakeStore({}), factory))
        factory.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
