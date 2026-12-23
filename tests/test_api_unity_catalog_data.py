"""The Unity Catalog adapter must page exactly like InMemoryRepository.

The generated Databricks SQL is translated to SQLite (null-safe equality, the
parameter casts and the two string functions) and run against the same rows
the in-memory repository holds, so filters, null ordering and keyset
pagination are compared end to end.
"""

import asyncio
import json
import re
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union
from unittest.mock import patch

from starlette.datastructures import QueryParams

from ardoq_sync.api.core.expiring import ExpiringValues
from ardoq_sync.api.core.querying import (
    CursorCodec,
    InMemoryRepository,
    paginate,
    parse_query,
)
from ardoq_sync.api.service import unity_catalog_data
from ardoq_sync.api.service.records import BACKUP_SPEC
from ardoq_sync.api.service.source_catalog import SOURCES
from ardoq_sync.api.service.sources import CATALOG_SPEC
from ardoq_sync.api.service.unity_catalog_data import (
    CATALOG_COLUMNS,
    UnityCatalogData,
    UnityCatalogRepository,
)
from ardoq_sync.mcp.findings import evidence_reference
from ardoq_sync.read_surface import TABLE_RUN_RESULTS, VIEW_RUN_RESULTS
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.evidence import build_envelope
from ardoq_sync.store.read_model_tables import TABLES
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient, validate_schema_name
from ardoq_sync.utils.exceptions import APIError, ConfigurationError

CODEC = CursorCodec(b"k" * 32)
NOW = datetime(2026, 11, 1, tzinfo=timezone.utc)
COLUMNS = (
    "source_id",
    "item_id",
    "name",
    "item_type",
    "region",
    "content_hash",
    "stale",
    "stale_since",
    "last_published_at",
)


def _rows() -> List[Tuple[Any, ...]]:
    rows: List[Tuple[Any, ...]] = []
    for index in range(90):
        stale = index % 7 == 0
        published = (NOW - timedelta(hours=index % 11)).isoformat()
        rows.append(
            (
                "AWS",
                f"item-{index:03d}",
                None if stale else f"svc-{index % 13}",
                None if stale else ("ec2", "s3", "rds")[index % 3],
                None if stale or index % 5 == 0 else ("eastus", "westeurope")[index % 2],
                None if stale else f"{index:016x}",
                1 if stale else 0,
                (NOW - timedelta(days=index % 4)).isoformat() if stale else None,
                published,
            )
        )
    rows.append(
        ("Azure", "other-source", "svc-1", "vm", "eastus", "f" * 16, 0, None, NOW.isoformat())
    )
    return rows


def _api_records(rows: List[Tuple[Any, ...]]) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for row in rows:
        value = dict(zip(COLUMNS, row, strict=True))
        if value["source_id"] != "AWS":
            continue
        stale = bool(value["stale"])
        record = {
            "source_id": "aws",
            "id": value["item_id"],
            "name": value["name"],
            "type": value["item_type"],
            "region": value["region"],
            "content_hash": value["content_hash"],
            "stale": stale,
            "last_seen_at": datetime.fromisoformat(
                value["stale_since"]
                if stale and value["stale_since"]
                else value["last_published_at"]
            ),
        }
        records.append({k: v for k, v in record.items() if v is not None})
    return records


def _to_sqlite(sql: str):
    sql = re.sub(r"IDENTIFIER\(:p\d+\)", "items", sql)
    sql = re.sub(r"CAST\((:p\d+) AS BOOLEAN\)", r"(\1 = 'true')", sql)
    sql = re.sub(r"CAST\((:p\d+) AS TIMESTAMP\)", r"\1", sql)
    return sql.replace("<=>", "IS")


def _sql_startswith(text: Optional[str], prefix: Optional[str]) -> Optional[bool]:
    return None if text is None or prefix is None else text.startswith(prefix)


def _sql_contains(text: Optional[str], part: Optional[str]) -> Optional[bool]:
    return None if text is None or part is None else part in text


class SqliteWarehouse:
    def __init__(self, rows: List[Tuple[Any, ...]]):
        self.connection = sqlite3.connect(":memory:", check_same_thread=False)
        self.connection.create_function("startswith", 2, _sql_startswith)
        self.connection.create_function("contains", 2, _sql_contains)
        self.connection.execute(
            "CREATE TABLE items (source_id, item_id, name, item_type, region, content_hash, "
            "stale, stale_since, last_published_at)"
        )
        self.connection.executemany("INSERT INTO items VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        self.statements: List[Tuple[str, Dict[str, str]]] = []

    def execute(self, sql: str, parameters: Dict[str, str]) -> List[List[Any]]:
        self.statements.append((sql, parameters))
        cursor = self.connection.execute(_to_sqlite(sql), parameters)
        result: List[List[Any]] = []
        for row in cursor.fetchall():
            # Databricks JSON_ARRAY results are strings; booleans are "true"/"false".
            result.append(
                [
                    None
                    if value is None
                    else ("true" if value else "false")
                    if index == 5
                    else str(value)
                    for index, value in enumerate(row)
                ]
            )
        return result


async def _all_pages(
    repository: Union[InMemoryRepository, UnityCatalogRepository], raw_query: str
) -> List[str]:
    ids: List[str] = []
    cursor = None
    while True:
        query_string = raw_query + (f"&cursor={cursor}" if cursor else "")
        query = parse_query(QueryParams(query_string), CATALOG_SPEC, CODEC, "/catalog")
        items, pagination = await paginate(repository, query, CODEC)
        ids += [item["id"] for item in items]
        if not pagination.has_more:
            return ids
        cursor = pagination.next_cursor


QUERIES = [
    "limit=7",
    "limit=7&sort=-name",
    "limit=7&sort=region,-last_seen_at",
    "limit=5&sort=-region,type",
    "limit=9&sort=type,name",
    "limit=7&sort=-last_seen_at",
    "limit=7&stale[eq]=true",
    "limit=7&stale[eq]=false&sort=-region",
    "limit=7&region[in]=eastus,westeurope",
    "limit=7&region[nin]=eastus&sort=region",
    "limit=7&region[ne]=eastus",
    "limit=7&name[prefix]=svc-1&sort=-name",
    "limit=7&name[contains]=VC-2",
    "limit=7&type[eq]=s3&sort=-region,name",
    "limit=7&last_seen_at[gte]=2026-10-31T20:00:00Z&sort=last_seen_at",
    "limit=7&last_seen_at[lt]=2026-10-31T20:00:00Z&sort=-last_seen_at,-name",
    "limit=200",
]


class TestKeysetParity(unittest.TestCase):
    def setUp(self):
        rows = _rows()
        self.warehouse = SqliteWarehouse(rows)
        self.addCleanup(self.warehouse.connection.close)
        self.sql_repository = UnityCatalogRepository(
            self.warehouse.execute,
            "c.s.v_catalog_items",
            CATALOG_COLUMNS,
            scope={"source_id": "AWS"},
            constants={"source_id": "aws"},
        )
        self.memory_repository = InMemoryRepository(_api_records(rows))

    def test_every_query_pages_identically(self):
        for raw in QUERIES:
            with self.subTest(query=raw):
                expected = asyncio.run(_all_pages(self.memory_repository, raw))
                actual = asyncio.run(_all_pages(self.sql_repository, raw))
                self.assertEqual(actual, expected)
                self.assertEqual(len(actual), len(set(actual)))

    def test_rows_map_to_the_api_shape(self):
        query = parse_query(QueryParams("limit=200"), CATALOG_SPEC, CODEC, "/catalog")
        records = asyncio.run(self.sql_repository.fetch(query))
        stale = next(r for r in records if r["stale"])
        self.assertEqual(set(stale), {"source_id", "id", "stale", "last_seen_at"})
        current = next(r for r in records if not r["stale"] and "region" in r)
        self.assertIsInstance(current["last_seen_at"], datetime)
        self.assertEqual(current["source_id"], "aws")
        self.assertNotIn("first_seen_at", current)

    def test_values_reach_sql_only_as_parameters(self):
        hostile = "x') OR 1=1 --"
        query = parse_query(QueryParams({"name[eq]": hostile}), CATALOG_SPEC, CODEC, "/catalog")
        sql, parameters = self.sql_repository.build(query)
        self.assertNotIn(hostile, sql)
        self.assertIn(hostile, parameters.values())
        self.assertIn("c.s.v_catalog_items", parameters.values())
        self.assertNotIn("v_catalog_items", sql)
        self.assertTrue(all(re.fullmatch(r"p\d+", name) for name in parameters))


class FakeWarehouse(SqlWarehouseClient):
    """Answers with ``rows``, or with ``rows[view]`` when given a mapping by view name."""

    def __init__(self, rows: Union[Dict[str, List[List[Any]]], List[List[Any]]]) -> None:
        self.rows = rows
        self.calls: List[Tuple[str, Dict[str, str]]] = []

    def execute(
        self,
        statement: str,
        parameters: Optional[Mapping[str, str]] = None,
        cancel_event: Any = None,
    ) -> List[List[Any]]:
        bound = dict(parameters or {})
        self.calls.append((statement, bound))
        if isinstance(self.rows, dict):
            return self.rows.get(bound.get("view", "").rsplit(".", 1)[-1], [])
        return self.rows


class TestUnityCatalogData(unittest.IsolatedAsyncioTestCase):
    async def test_sources_join_the_view_with_the_catalogue(self):
        warehouse = FakeWarehouse(
            {
                "v_enabled_sources": [["AWS"], ["Azure"], ["GitHub"]],
                "v_sources": [["AWS", "12", "3"], ["Azure", None, None]],
            }
        )
        data = UnityCatalogData(warehouse, "main.ardoq")
        records = {r["id"]: r for r in await data.source_records()}
        self.assertEqual(len(records), len(SOURCES))
        self.assertEqual(
            (records["lucidchart"]["kind"], records["lucidchart"]["feature_flag"]),
            ("diagramming", "connector.lucidchart.enabled"),
        )
        self.assertFalse(records["lucidchart"]["enabled"])
        self.assertEqual(
            (
                records["aws"]["enabled"],
                records["aws"]["catalog_item_count"],
                records["aws"]["stale_item_count"],
            ),
            (True, 12, 3),
        )
        self.assertEqual(records["azure"]["catalog_item_count"], 0)
        self.assertFalse(records["gcp"]["enabled"])
        self.assertNotIn("source_name", records["aws"])
        self.assertEqual(
            [c[1] for c in warehouse.calls],
            [
                {"view": "main.ardoq.v_enabled_sources"},
                {"view": "main.ardoq.v_sources"},
            ],
        )

    async def test_a_tree_only_source_is_enabled_without_catalog_items(self):
        warehouse = FakeWarehouse({"v_enabled_sources": [["GitHub"]], "v_sources": []})
        records = {
            r["id"]: r for r in await UnityCatalogData(warehouse, "main.ardoq").source_records()
        }
        self.assertTrue(records["github"]["enabled"])
        self.assertEqual(records["github"]["catalog_item_count"], 0)
        # A source with catalog rows but absent from the newest run is not enabled.
        warehouse = FakeWarehouse(
            {"v_enabled_sources": [["GitHub"]], "v_sources": [["AWS", "5", "0"]]}
        )
        records = {
            r["id"]: r for r in await UnityCatalogData(warehouse, "main.ardoq").source_records()
        }
        self.assertFalse(records["aws"]["enabled"])

    async def test_before_any_run_publishes_them_catalog_rows_mark_sources_enabled(self):
        warehouse = FakeWarehouse({"v_enabled_sources": [], "v_sources": [["AWS", "5", "0"]]})
        records = {
            r["id"]: r for r in await UnityCatalogData(warehouse, "main.ardoq").source_records()
        }
        self.assertTrue(records["aws"]["enabled"])
        self.assertFalse(records["github"]["enabled"])

    async def test_sources_are_cached_between_requests(self):
        warehouse = FakeWarehouse([["AWS", "1", "0"]])
        data = UnityCatalogData(warehouse, "main.ardoq")
        await data.source_records()
        rows, total = await data.sources.fetch_offset(
            parse_query(QueryParams("limit=5"), _source_spec(), CODEC, "/sources")
        )
        self.assertEqual(total, len(SOURCES))
        self.assertEqual(len(rows), 5)
        # One load reads the enabled-sources and source views; the cache serves the rest.
        self.assertEqual(len(warehouse.calls), 2)

    async def test_catalog_and_exposures(self):
        data = UnityCatalogData(FakeWarehouse([]), "main.ardoq")
        self.assertIsNone(data.catalog("nope"))
        self.assertIsNotNone(data.catalog("ibm_b2bi"))
        self.assertIsNone(await data.latest_evidence("threat_intel"))

    async def test_timestamps_without_an_offset_are_read_as_utc(self):
        # A naive value could not be compared with the aware datetimes of cursors,
        # filters and jobs, and the web overview failed on it.
        warehouse = FakeWarehouse(
            [
                ["ws_backup_full_20261101T000000Z", "full", "2026-11-01T00:00:00", None, "1", "2"],
                ["ws_backup_full_20261102T000000Z", "full", "2026-11-02T00:00:00Z", None, "1", "2"],
                [
                    "ws_backup_full_20261103T000000Z",
                    "full",
                    "2026-11-03T02:00:00+02:00",
                    None,
                    "1",
                    "2",
                ],
            ]
        )
        data = UnityCatalogData(warehouse, "main.ardoq")
        rows = await data.backups("ws").fetch(
            parse_query(QueryParams("limit=5"), BACKUP_SPEC, CODEC, "/backups")
        )
        created = [row["created_at"] for row in rows]
        self.assertTrue(all(value.tzinfo is not None for value in created))
        self.assertEqual(created[0], datetime(2026, 11, 1, tzinfo=timezone.utc))
        self.assertEqual(sorted(created), created)

    async def test_backups_are_keyed_like_the_engine_names_their_files(self):
        warehouse = FakeWarehouse(
            [
                [
                    "ws_backup_full_20261101T000000Z",
                    "full",
                    "2026-11-01T00:00:00Z",
                    None,
                    "240",
                    "310",
                ]
            ]
        )
        data = UnityCatalogData(warehouse, "main.ardoq")
        backup = await data.backup("WS-Mixed", "ws_backup_full_20261101T000000Z")
        sql, parameters = warehouse.calls[-1]
        # The store's key for the exact ID, so "WS-Mixed" never reads "ws-mixed"'s backups.
        key = DatabricksStore.workspace_key("WS-Mixed")
        self.assertNotEqual(key, DatabricksStore.workspace_key("ws-mixed"))
        self.assertEqual(parameters["key"], key)
        self.assertEqual(parameters["view"], "main.ardoq.v_backups")
        self.assertNotIn("WS-Mixed", sql)
        assert backup is not None
        self.assertEqual((backup["workspace_id"], backup["component_count"]), ("WS-Mixed", 240))
        self.assertNotIn("base_backup_id", backup)
        repository = data.backups("WS-Mixed")
        assert isinstance(repository, UnityCatalogRepository)
        sql, parameters = repository.build(
            parse_query(QueryParams("limit=5"), BACKUP_SPEC, CODEC, "/backups")
        )
        self.assertIn("workspace_key = :p1", sql)
        self.assertEqual(parameters["p1"], key)

    async def test_an_hmac_the_read_model_did_not_verify_is_no_signature(self) -> None:
        created = datetime(2026, 12, 1, tzinfo=timezone.utc)
        built = build_envelope("threat_intel", "src", {"objects": []}, created, "k" * 32)
        for signed, kept in (("true", True), ("false", False), (None, False)):
            with self.subTest(signed=signed):
                data = UnityCatalogData(FakeWarehouse([[json.dumps(built), signed]]), "main.ardoq")
                found = await data.latest_evidence("threat_intel")
                assert found is not None
                self.assertEqual("hmacSha256" in found, kept)
                reference = evidence_reference(found)
                assert reference is not None
                self.assertEqual(reference["signed"], kept)
                self.assertEqual(found["sha256"], built["sha256"])

        from ardoq_sync.api.service.data import ServiceData

        seeded = ServiceData.seeded(catalog_items_per_source=5)
        later = datetime(2099, 1, 1, tzinfo=timezone.utc)
        for verified in (True, False):
            with self.subTest(in_memory=verified):
                record = {"id": f"e-{verified}", "category": "threat_intel", "created_at": later}
                seeded.evidence_records.append(({**record, "signed": verified}, json.dumps(built)))
                found = await seeded.latest_evidence("threat_intel")
                assert found is not None
                self.assertEqual("hmacSha256" in found, verified)
                later += timedelta(days=1)

    async def test_evidence_content_latest_and_run_results(self):
        built = build_envelope(
            "threat_intel", "src", {"objects": []}, datetime(2026, 11, 1, tzinfo=timezone.utc)
        )
        envelope = json.dumps(built)
        warehouse = FakeWarehouse(
            [["id-1", "threat_intel", "src", "2026-11-01T00:00:00Z", "a" * 64, "true", envelope]]
        )
        data = UnityCatalogData(warehouse, "main.ardoq")
        found = await data.evidence_record("id-1")
        assert found is not None
        record, content = found
        self.assertEqual((record["signed"], content), (True, envelope))
        self.assertNotIn("content", record)
        self.assertEqual(warehouse.calls[-1][1]["id"], "id-1")
        self.assertNotIn("category IN", warehouse.calls[-1][0])
        # Kept to some categories, the query itself keeps to them.
        await data.evidence_record("id-1", frozenset({"site_rotation", "drift"}))
        sql, parameters = warehouse.calls[-1]
        self.assertIn("evidence_id = :id AND category IN (:c0, :c1)", sql)
        self.assertEqual((parameters["c0"], parameters["c1"]), ("drift", "site_rotation"))
        # Kept to none, nothing is read.
        reads = len(warehouse.calls)
        self.assertIsNone(await data.evidence_record("id-1", frozenset()))
        self.assertEqual(len(warehouse.calls), reads)
        from ardoq_sync.api.service.data import ServiceData

        seeded = ServiceData.seeded()
        held = next(r for r, _ in seeded.evidence_records if r["category"] == "site_rotation")
        self.assertIsNone(await seeded.evidence_record(str(held["id"]), frozenset()))
        self.assertIsNotNone(
            await seeded.evidence_record(str(held["id"]), frozenset({"site_rotation"}))
        )

        warehouse.rows = [[envelope, "true"]]
        self.assertEqual(await data.latest_evidence("threat_intel"), built)
        self.assertIn("ORDER BY created_at DESC NULLS LAST LIMIT 1", warehouse.calls[-1][0])
        # Asked again within the cache's time, the warehouse is not: the envelope
        # may be megabytes, and a dashboard and several tools ask for the same one.
        reads = len(warehouse.calls)
        warehouse.rows = [["not json", "true"]]
        self.assertEqual(await data.latest_evidence("threat_intel"), built)
        self.assertEqual(len(warehouse.calls), reads)
        data.evidence_cache.clear()
        self.assertIsNone(await data.latest_evidence("threat_intel"))
        # An envelope whose digest does not match is not served.
        data.evidence_cache.clear()
        warehouse.rows = [
            [json.dumps({**built, "content": {"objects": [{"id": "forged"}]}}), "true"]
        ]
        self.assertIsNone(await data.latest_evidence("threat_intel"))
        # A v1 envelope whose top-level category was spoofed is rejected too.
        data.evidence_cache.clear()
        drift_v1 = {
            **build_envelope(
                "architecture_drift",
                "src",
                {"objects": []},
                datetime(2026, 11, 2, tzinfo=timezone.utc),
            ),
            "schema": "ardoq-sync.evidence/v1",
            "category": "threat_intel",
        }
        warehouse.rows = [[json.dumps(drift_v1), "true"]]
        self.assertIsNone(await data.latest_evidence("threat_intel"))
        from ardoq_sync.api.service.data import ServiceData

        seeded = ServiceData.seeded(catalog_items_per_source=5)
        spoofed_record = {
            "id": "v1-spoof",
            "category": "threat_intel",
            "created_at": datetime(2099, 1, 1, tzinfo=timezone.utc),
        }
        seeded.evidence_records.append((spoofed_record, json.dumps(drift_v1)))
        self.assertIsNone(await seeded.latest_evidence("threat_intel"))

        warehouse.rows = [["run-1", "job_1", "AWS", "5", "1", "0", "2", "false"]]
        rows = await data.run_results("job_1")
        self.assertEqual(rows[0]["extracted"], 5)
        self.assertFalse(rows[0]["breaker_tripped"])
        self.assertEqual(warehouse.calls[-1][1]["request"], "job_1")
        warehouse.rows = [["run-1", None, "AWS", "5", "1", "0", "2", "true"]]
        recent = await data.recent_run_results(10)
        self.assertIn("LIMIT 10)", warehouse.calls[-1][0])
        self.assertNotIn("request_id", recent[0])
        warehouse.rows = [["4", "PROD", "primary", "prod", "in_sync", None]]
        environments = await data.environments()
        self.assertEqual(
            environments,
            [
                {
                    "id": 4,
                    "label": "PROD",
                    "role": "primary",
                    "host": "prod",
                    "drift_status": "in_sync",
                }
            ],
        )

    async def test_recent_runs_read_only_the_columns_the_view_has(self):
        # The view leaves out published_at, so a query that names it
        # fails on the warehouse and the web overview answers 500.
        columns = [n for n, _ in TABLES[TABLE_RUN_RESULTS][0] if n != "published_at"]
        connection = sqlite3.connect(":memory:", check_same_thread=False)
        self.addCleanup(connection.close)
        connection.execute(f"CREATE TABLE {VIEW_RUN_RESULTS} ({', '.join(columns)})")
        runs = ("20261101T000000Z-aaaa0001", "20261102T000000Z-aaaa0002")
        connection.executemany(
            f"INSERT INTO {VIEW_RUN_RESULTS} VALUES (?, ?, ?, 1, 0, 0, 0, 0)",  # noqa: S608
            [(runs[0], None, "AWS"), (runs[1], "job_1", "AWS"), (runs[1], "job_1", "GCP")],
        )

        class ViewWarehouse(FakeWarehouse):
            def execute(
                self,
                statement: str,
                parameters: Optional[Mapping[str, str]] = None,
                cancel_event: Any = None,
            ) -> List[List[Any]]:
                bound = dict(parameters or {})
                sql = statement.replace("IDENTIFIER(:view)", bound.pop("view").split(".")[-1])
                return [list(r) for r in connection.execute(sql, bound).fetchall()]

        recent = await UnityCatalogData(ViewWarehouse([]), "main.ardoq").recent_run_results(1)
        self.assertEqual(
            {(r["run_id"], r["source_id"]) for r in recent},
            {
                (runs[1], "AWS"),
                (runs[1], "GCP"),
            },
        )

    def test_schema_names_are_validated(self):
        self.assertEqual(validate_schema_name("main.ardoq_sync"), "main.ardoq_sync")
        for name in ("main", "Main.x", "a.b.c", "a.b;drop", "a .b"):
            with self.subTest(name=name), self.assertRaises(ConfigurationError):
                validate_schema_name(name)


def _source_spec():
    from ardoq_sync.api.service.sources import SOURCE_SPEC

    return SOURCE_SPEC


if __name__ == "__main__":
    unittest.main()


class TestWarehouseThreadsAndFailures(unittest.IsolatedAsyncioTestCase):
    async def test_a_failed_load_of_the_sources_is_not_run_again_at_once(self) -> None:
        loads: List[int] = []

        def failing() -> List[Dict[str, Any]]:
            loads.append(1)
            raise APIError("warehouse down")

        cached = unity_catalog_data._CachedSources(failing)
        for _ in range(4):
            with self.assertRaises(APIError):
                await cached.records()
        self.assertEqual(len(loads), 1)
        # Once the back-off is over the load is tried again, and a good one is kept.
        cached._failed_at -= unity_catalog_data.SOURCE_FAILURE_SECONDS
        cached._load = lambda: [{"id": "aws"}]
        self.assertEqual(await cached.records(), [{"id": "aws"}])
        self.assertEqual(await cached.records(), [{"id": "aws"}])

    async def test_warehouse_calls_wait_on_a_limit_of_their_own(self) -> None:
        import threading

        started = threading.Semaphore(0)
        release = threading.Event()
        running: List[int] = []

        def slow(number: int) -> int:
            running.append(number)
            started.release()
            release.wait(5)
            return number

        with patch.object(unity_catalog_data, "WAREHOUSE_THREADS", 2):
            unity_catalog_data._limiters.clear()
            calls = [
                asyncio.create_task(unity_catalog_data.in_warehouse_thread(slow, number))
                for number in range(5)
            ]
            for _ in range(2):
                await asyncio.to_thread(started.acquire)
            await asyncio.sleep(0.05)
            # Two run; the other three wait without taking a thread of the default pool.
            self.assertEqual(len(running), 2)
            self.assertEqual(
                await asyncio.to_thread(lambda: "default pool is free"), "default pool is free"
            )
            release.set()
            self.assertEqual(sorted(await asyncio.gather(*calls)), [0, 1, 2, 3, 4])
        unity_catalog_data._limiters.clear()

    async def test_a_cancel_scope_signals_the_statement_while_it_runs(self) -> None:
        import threading
        import time

        import anyio

        seen: Dict[str, Any] = {}

        def statement(cancel_event: Optional[threading.Event] = None) -> int:
            assert cancel_event is not None
            began = time.monotonic()
            seen["signalled"] = cancel_event.wait(5.0)
            seen["ran_for"] = time.monotonic() - began
            return 1

        began = time.monotonic()
        with anyio.move_on_after(0.1) as scope:
            await unity_catalog_data.in_warehouse_thread(statement)
        self.assertTrue(scope.cancelled_caught)
        # The caller leaves at once, not when the statement ends.
        self.assertLess(time.monotonic() - began, 2.0)
        for _ in range(100):
            if "signalled" in seen:
                break
            await asyncio.sleep(0.02)
        self.assertTrue(seen["signalled"])
        self.assertLess(seen["ran_for"], 2.0)

    async def test_an_abandoned_statement_keeps_its_place_until_it_ends(self) -> None:
        import threading

        running: List[int] = []
        peak: List[int] = []
        release = threading.Event()

        def deaf(number: int) -> int:
            running.append(number)
            peak.append(len(running))
            release.wait(5)
            running.remove(number)
            return number

        with patch.object(unity_catalog_data, "WAREHOUSE_THREADS", 1):
            unity_catalog_data._limiters.clear()
            tasks: List["asyncio.Task[int]"] = []
            for number in range(4):
                task = asyncio.create_task(unity_catalog_data.in_warehouse_thread(deaf, number))
                tasks.append(task)
                await asyncio.sleep(0.05)
                task.cancel()
                await asyncio.sleep(0.05)
            # The first still runs; the three cancelled while waiting never start.
            self.assertEqual(running, [0])
            release.set()
            await asyncio.gather(*tasks, return_exceptions=True)
            for _ in range(100):
                if not running:
                    break
                await asyncio.sleep(0.02)
            # Its place came back when it ended: the next call runs.
            self.assertEqual(await unity_catalog_data.in_warehouse_thread(deaf, 9), 9)
            self.assertEqual(max(peak), 1)
        unity_catalog_data._limiters.clear()

    async def test_cancelling_in_warehouse_thread_cancels_the_in_flight_statement(self) -> None:
        import threading
        import time
        from typing import cast

        submitted = threading.Event()
        cancelled_statements: List[str] = []

        class FakeCredential:
            def get_token(self, *scopes: str, **kwargs: Any) -> Any:
                return type("_Tok", (), {"token": "tok", "expires_on": int(time.time()) + 3600})()

        class PollingSession:
            def post(self, url: str, **kwargs: Any) -> Any:
                if url.endswith("/cancel"):
                    cancelled_statements.append(url)
                    return _JsonResponse(200, {})
                submitted.set()
                return _JsonResponse(
                    200,
                    {"statement_id": "stmt-99", "status": {"state": "RUNNING"}},
                )

            def get(self, url: str, **kwargs: Any) -> Any:
                return _JsonResponse(
                    200,
                    {"statement_id": "stmt-99", "status": {"state": "RUNNING"}},
                )

            def close(self) -> None:
                return None

        client = SqlWarehouseClient(
            "https://adb-1234567890123456.7.azuredatabricks.net",
            "abcdef0123456789",
            credential=cast(Any, FakeCredential()),
            session=cast(Any, PollingSession()),
        )
        task = asyncio.create_task(
            unity_catalog_data.in_warehouse_thread(client.execute, "SELECT 1")
        )
        self.assertTrue(await asyncio.to_thread(submitted.wait, 2.0))
        await asyncio.sleep(0.02)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        for _ in range(40):
            if cancelled_statements:
                break
            await asyncio.sleep(0.02)
        self.assertEqual(
            cancelled_statements,
            [
                "https://adb-1234567890123456.7.azuredatabricks.net"
                "/api/2.0/sql/statements/stmt-99/cancel"
            ],
        )


class _JsonResponse:
    def __init__(self, status_code: int, body: Dict[str, Any]) -> None:
        self.status_code = status_code
        self._body = body
        self.text = json.dumps(body)

    def raise_for_status(self) -> None:
        return None

    def json(self) -> Dict[str, Any]:
        return self._body


class TestExpiringValues(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.now = 100.0
        self.loads: List[str] = []
        self.values = ExpiringValues(10.0, 2, clock=lambda: self.now)

    async def load(self, key: str) -> str:
        self.loads.append(key)
        await asyncio.sleep(0)
        return f"{key}-{len(self.loads)}"

    async def get(self, key: str) -> Any:
        return await self.values.get(key, lambda: self.load(key))

    async def test_a_value_is_kept_until_it_expires(self) -> None:
        self.assertEqual(await self.get("a"), "a-1")
        self.now += 9.9
        self.assertEqual(await self.get("a"), "a-1")
        self.now += 0.1
        self.assertEqual(await self.get("a"), "a-2")
        self.assertEqual(self.loads, ["a", "a"])

    async def test_requests_that_arrive_together_share_one_load(self) -> None:
        answers = await asyncio.gather(*(self.get("a") for _ in range(5)))
        self.assertEqual((set(answers), self.loads), ({"a-1"}, ["a"]))

    async def test_only_the_entries_loaded_last_are_kept(self) -> None:
        for key in ("a", "b", "c"):
            await self.get(key)
        await self.get("b")
        await self.get("c")
        self.assertEqual(self.loads, ["a", "b", "c"])
        await self.get("a")
        self.assertEqual(self.loads, ["a", "b", "c", "a"])

    async def test_a_load_that_fails_is_not_kept_and_none_is_a_value(self) -> None:
        async def fail() -> None:
            raise RuntimeError("warehouse down")

        with self.assertRaises(RuntimeError):
            await self.values.get("a", fail)
        self.assertEqual(await self.get("a"), "a-1")

        async def nothing() -> None:
            self.loads.append("none")

        self.assertIsNone(await self.values.get("n", nothing))
        self.assertIsNone(await self.values.get("n", nothing))
        self.assertEqual(self.loads.count("none"), 1)
        self.values.clear()
        self.assertEqual(await self.get("a"), "a-3")

    async def test_requests_that_arrive_together_share_one_failure(self) -> None:
        # Behind a lock each waiter loaded again in its turn: five timeouts in a row.
        attempts: List[int] = []

        async def fail() -> None:
            attempts.append(1)
            await asyncio.sleep(0)
            raise RuntimeError("warehouse down")

        answers = await asyncio.gather(
            *(self.values.get("a", fail) for _ in range(5)), return_exceptions=True
        )
        self.assertEqual([str(answer) for answer in answers], ["warehouse down"] * 5)
        self.assertEqual(len(attempts), 1)

    async def test_a_failure_is_raised_again_for_its_own_time_only(self) -> None:
        values = ExpiringValues(10.0, 2, clock=lambda: self.now, failure_seconds=5.0)
        attempts: List[int] = []

        async def fail() -> None:
            attempts.append(1)
            raise RuntimeError("warehouse down")

        for _ in range(3):
            with self.assertRaises(RuntimeError):
                await values.get("a", fail)
        self.assertEqual(len(attempts), 1)
        # Another key is another load, and the failure is forgotten when it is old.
        self.assertEqual(await values.get("b", lambda: self.load("b")), "b-1")
        self.now += 5.0
        self.assertEqual(await values.get("a", lambda: self.load("a")), "a-2")

    async def test_a_reader_that_is_cancelled_leaves_the_load_to_the_others(self) -> None:
        release = asyncio.Event()

        async def slow() -> str:
            self.loads.append("a")
            await release.wait()
            return "loaded"

        first = asyncio.ensure_future(self.values.get("a", slow))
        second = asyncio.ensure_future(self.values.get("a", slow))
        await asyncio.sleep(0)
        first.cancel()
        release.set()
        self.assertEqual(await second, "loaded")
        self.assertTrue(first.cancelled())
        self.assertEqual((await self.values.get("a", slow), self.loads), ("loaded", ["a"]))

    async def test_an_expired_value_is_dropped_not_held_until_it_is_asked_for(self) -> None:
        await self.get("a")
        self.now += 10.0
        await self.get("b")
        self.assertEqual(list(self.values._values), ["b"])

    async def test_a_load_that_was_running_when_the_values_were_cleared_keeps_nothing(self) -> None:
        release = asyncio.Event()

        async def slow() -> str:
            await release.wait()
            return "old"

        waiting = asyncio.ensure_future(self.values.get("a", slow))
        await asyncio.sleep(0)
        self.values.clear()
        release.set()
        self.assertEqual(await waiting, "old")
        self.assertEqual(await self.get("a"), "a-1")

    def test_an_envelope_is_kept_for_seconds_and_few_are_kept(self) -> None:
        self.assertEqual(unity_catalog_data.EVIDENCE_CACHE_SECONDS, 15.0)
        self.assertEqual(unity_catalog_data.EVIDENCE_CACHE_ENTRIES, 8)
        self.assertLessEqual(
            unity_catalog_data.SOURCE_FAILURE_SECONDS, unity_catalog_data.EVIDENCE_CACHE_SECONDS
        )
