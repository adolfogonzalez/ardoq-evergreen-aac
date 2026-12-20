"""GET /api/v1/ardoq-readiness (ADR 0031): the checks of the newest readiness
envelope, from the in-memory data and from ``v_evidence_ardoq_readiness`` run on
DuckDB as the warehouse would run it."""

import ast
import json
import re
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

import duckdb
from _api_support import INTEL, READ, ApiTestCase, auth
from _fakewarehouse import for_duckdb

from ardoq_sync.api.core.querying import (
    CursorCodec,
    InMemoryRepository,
    Query,
    SortKey,
    paginate,
)
from ardoq_sync.api.service.ardoq_readiness import READINESS_SPEC
from ardoq_sync.api.service.data import (
    READINESS_CATEGORY,
    ServiceData,
    readiness_check_id,
    readiness_record,
)
from ardoq_sync.api.service.unity_catalog_data import UnityCatalogData
from ardoq_sync.architecture.ardoq_blueprint import requirement_for
from ardoq_sync.architecture.ardoq_judgement import (
    EVIDENCE_SOURCE,
    ReadinessCheck,
    judge_reports,
    unconfigured_workspace,
    unreachable_workspace,
)
from ardoq_sync.architecture.ardoq_use_cases import EXPECTED_REPORT_NAMES, USE_CASE_IDS
from ardoq_sync.store.evidence import build_envelope
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.sync.evidence_views import ARDOQ_READINESS_VIEW

PATH = "/api/v1/ardoq-readiness"
SRC = Path(__file__).resolve().parent.parent / "src" / "ardoq_sync"
# Imports that would put the engine, its configuration or an Ardoq client in the API.
# The secrets manager is tests/test_api_server.py's to refuse; the server's own
# environment reader is allowed.
FORBIDDEN_PREFIXES = (
    "ardoq_sync.sync.ardoq_readiness",
    "ardoq_sync.sync.ardoq_reports",
    "ardoq_sync.sync.client",
    "ardoq_sync.sync.multi_client",
    "ardoq_sync.sync.manager",
    "ardoq_sync.config",
    "ardoq_sync.main",
)


def readiness_evidence(
    checks: List[ReadinessCheck], created_at: datetime, evidence_id: str
) -> tuple[Dict[str, Any], str]:
    content = {"runId": "r", "checks": [check.as_dict() for check in checks]}
    envelope = build_envelope(READINESS_CATEGORY, EVIDENCE_SOURCE, content, created_at)
    record = {
        "id": evidence_id,
        "category": READINESS_CATEGORY,
        "source": EVIDENCE_SOURCE,
        "created_at": created_at,
        "sha256": envelope["sha256"],
        "signed": True,
    }
    return record, json.dumps(envelope)


class TestRoute(ApiTestCase):
    async def get(self, scope: str = READ, **params: Any) -> Any:
        return await self.client.get(PATH, headers=auth(scope), params=params)

    def seeded_checks(self) -> List[Dict[str, Any]]:
        data: ServiceData = self.container.data
        latest = data._latest_readiness()
        assert latest is not None
        return latest[1]

    async def test_the_read_scope_is_needed(self) -> None:
        self.assertEqual((await self.client.get(PATH)).status_code, 401)
        self.assertEqual((await self.get(INTEL)).status_code, 403)
        self.assertEqual((await self.get()).status_code, 200)

    async def test_the_latest_result_and_its_checks_are_served(self) -> None:
        body = (await self.get(limit="200")).json()
        result = body["result"]
        self.assertEqual(
            result["summary"],
            {"present": 15, "missing": 1, "ambiguous": 0, "unreachable": 0, "not_configured": 1},
        )
        self.assertFalse(result["signed"])
        rows: List[Dict[str, Any]] = body["data"]
        self.assertEqual(len(rows), 17)
        keys = [(r["environment"], r["workspace_role"], r["kind"], r["name"]) for r in rows]
        self.assertEqual(keys, sorted(keys))
        for row in rows:
            self.assertRegex(row["id"], r"^[0-9a-f]{64}$")
            self.assertTrue(all(re.fullmatch(r"UC-\d{2}", case) for case in row["use_cases"]))
        missing = [row for row in rows if row["status"] == "missing"]
        self.assertEqual([row["name"] for row in missing], [EXPECTED_REPORT_NAMES[-1]])
        self.assertTrue(missing[0]["required"])

    async def test_each_filter_narrows_the_checks(self) -> None:
        cases = (
            ({"status[eq]": "missing"}, 1),
            ({"environment[eq]": "uat"}, 1),
            ({"kind[eq]": "report"}, 16),
            ({"status[in]": "missing,not_configured"}, 2),
            ({"required[eq]": "true", "environment[eq]": "production"}, 16),
            ({"name[prefix]": "Application"}, 1),
            ({"workspace_role[eq]": "oci"}, 1),
            # A label of /api/v1/environments finds its environment's checks.
            ({"environment[eq]": "UAT"}, 1),
            ({"environment[in]": "PROD,UAT"}, 17),
            ({"environment[ne]": "PROD"}, 1),
        )
        for params, count in cases:
            with self.subTest(params=params):
                page = await self.get(limit="200", **params)
                self.assertEqual(page.status_code, 200, page.text)
                self.assertEqual(len(page.json()["data"]), count)

    async def test_a_use_case_keeps_the_checks_it_needs(self) -> None:
        every = self.seeded_checks()
        for use_case in USE_CASE_IDS:
            with self.subTest(use_case=use_case):
                page = await self.get(use_case=use_case, limit="200")
                self.assertEqual(page.status_code, 200)
                expected = sorted(r["id"] for r in every if use_case in r["use_cases"])
                self.assertEqual(sorted(r["id"] for r in page.json()["data"]), expected)

    async def test_an_unknown_or_repeated_use_case_is_refused(self) -> None:
        for value in ("UC-99", "uc-01", "UC-1", "UC-01 ", ""):
            with self.subTest(value=value):
                self.assertEqual((await self.get(use_case=value)).status_code, 400)
        repeated = await self.client.get(
            f"{PATH}?use_case=UC-01&use_case=UC-02", headers=auth(READ)
        )
        self.assertEqual(repeated.status_code, 400)
        self.assertEqual((await self.get(**{"use_cases[eq]": "UC-01"})).status_code, 400)

    async def test_pages_follow_one_another_and_a_cursor_keeps_to_its_result(self) -> None:
        first = (await self.get(limit="4")).json()
        seen = [row["id"] for row in first["data"]]
        cursor = first["pagination"]["next_cursor"]
        while cursor:
            page = (await self.get(limit="4", cursor=cursor)).json()
            seen += [row["id"] for row in page["data"]]
            cursor = page["pagination"]["next_cursor"]
        self.assertEqual(len(seen), 17)
        self.assertEqual(len(set(seen)), 17)
        stale = first["pagination"]["next_cursor"]
        self.assertEqual((await self.get(cursor=stale, use_case="UC-01")).status_code, 400)
        data: ServiceData = self.container.data
        later = datetime.now(timezone.utc) + timedelta(minutes=1)
        data.evidence_records.append(
            readiness_evidence([unconfigured_workspace("qa", requirement_for("aws"))], later, "n")
        )
        self.assertEqual((await self.get(cursor=stale)).status_code, 400)
        newest = (await self.get()).json()
        self.assertEqual(newest["result"]["evidence_id"], "n")
        self.assertEqual([row["environment"] for row in newest["data"]], ["qa"])

    async def test_before_any_result_the_collection_is_empty(self) -> None:
        data: ServiceData = self.container.data
        data.evidence_records = [
            item for item in data.evidence_records if item[0]["category"] != READINESS_CATEGORY
        ]
        body = (await self.get()).json()
        self.assertEqual((body["data"], body["result"]), ([], None))
        self.assertFalse(body["pagination"]["has_more"])
        self.assertEqual((await self.get(**{"bogus[eq]": "x"})).status_code, 400)

    async def test_fields_select_what_is_returned(self) -> None:
        rows = (await self.get(fields="status,use_cases")).json()["data"]
        self.assertEqual(set(rows[0]), {"id", "status", "use_cases"})


class TestRecords(unittest.TestCase):
    def test_a_check_s_id_is_the_digest_of_its_key(self) -> None:
        check = judge_reports("production", ["Runtime Drift"], ["Runtime Drift"])[0].as_dict()
        record = readiness_record(check)
        self.assertEqual(record["id"], readiness_check_id(check))
        other = readiness_record({**check, "environment": "uat"})
        self.assertNotEqual(record["id"], other["id"])
        self.assertEqual(readiness_record({**check, "message": None}).get("message"), None)
        self.assertEqual(readiness_record({**check, "use_cases": "UC-01"})["use_cases"], [])

    def test_the_api_package_reaches_neither_the_engine_nor_ardoq(self) -> None:
        for path in sorted((SRC / "api").rglob("*.py")):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.ImportFrom) and node.module:
                    modules = [node.module]
                elif isinstance(node, ast.Import):
                    modules = [alias.name for alias in node.names]
                else:
                    continue
                with self.subTest(path=path.name, line=node.lineno):
                    self.assertFalse([m for m in modules if m.startswith(FORBIDDEN_PREFIXES)])


class DuckDbWarehouse(SqlWarehouseClient):
    """The read model's evidence table and the two views the API reads, on DuckDB;
    each statement is transpiled from the Databricks dialect it was written in."""

    def __init__(self) -> None:
        self.connection = duckdb.connect()
        self.connection.execute(
            "CREATE TABLE evidence (evidence_id VARCHAR, category VARCHAR, source VARCHAR, "
            "created_at TIMESTAMP, sha256 VARCHAR, signed BOOLEAN, content VARCHAR)"
        )
        self.connection.execute("CREATE VIEW v_evidence AS SELECT * FROM evidence")
        body = for_duckdb(ARDOQ_READINESS_VIEW.body("evidence"))
        self.connection.execute(f"CREATE VIEW {ARDOQ_READINESS_VIEW.name} AS {body}")
        self.statements: List[tuple[str, Dict[str, str]]] = []
        # The data source runs each statement in a worker thread, and a reader may
        # send two at once; one DuckDB connection must not be used by two threads
        # at the same time, so statements take turns, as they would on a queue.
        self._turn = threading.Lock()

    def add(
        self, evidence_id: str, category: str, at: datetime, checks: List[Any], text: str = ""
    ) -> None:
        """Stores an envelope of ``checks`` as the read model publishes one, or
        ``text`` as it is."""
        if not text:
            envelope = build_envelope(
                category, EVIDENCE_SOURCE, {"runId": "r", "checks": checks}, at
            )
            text = json.dumps(envelope)
        self.connection.execute(
            "INSERT INTO evidence VALUES (?, ?, 'Ardoq', ?, 'sha', true, ?)",
            [evidence_id, category, at.replace(tzinfo=None), text],
        )

    def execute(
        self,
        statement: str,
        parameters: Optional[Mapping[str, str]] = None,
        cancel_event: Any = None,
    ) -> List[List[Any]]:
        bound = dict(parameters or {})
        self.statements.append((statement, dict(bound)))

        def relation(match: "re.Match[str]") -> str:
            return bound.pop(match.group(1)).rsplit(".", 1)[-1]

        sql = for_duckdb(re.sub(r"IDENTIFIER\(:(\w+)\)", relation, statement))
        with self._turn:
            rows = self.connection.execute(sql, bound).fetchall()
        # Databricks answers every cell as text, booleans as true or false.
        return [
            [
                None if v is None else ("true" if v else "false") if isinstance(v, bool) else str(v)
                for v in row
            ]
            for row in rows
        ]


class TestWarehouse(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.warehouse = DuckDbWarehouse()
        self.addCleanup(self.warehouse.connection.close)
        self.at = datetime(2026, 12, 1, tzinfo=timezone.utc)
        self.older = [unconfigured_workspace("qa", requirement_for("gcp"))]
        self.newer: List[ReadinessCheck] = [
            *judge_reports("production", EXPECTED_REPORT_NAMES[2:]),
            unreachable_workspace("uat", requirement_for("servicenow"), "HTTP 404"),
            unconfigured_workspace("uat", requirement_for("oci")),
        ]
        self.warehouse.add("old", READINESS_CATEGORY, self.at, [c.as_dict() for c in self.older])
        self.warehouse.add(
            "new",
            READINESS_CATEGORY,
            self.at + timedelta(hours=6),
            [c.as_dict() for c in self.newer],
        )
        self.warehouse.add("other", "data_quality", self.at + timedelta(days=1), [])
        self.data = UnityCatalogData(self.warehouse, "main.ardoq")

    def test_every_check_has_a_key_of_its_own_whatever_it_leaves_out(self) -> None:
        # The copy of the view in Lakebase is keyed on the envelope and this
        # number (ADR 0057). A row with a null in its key is left out of a copy,
        # and two rows with one key stop it, so neither may ever happen: not for
        # a check with a field missing, and not for two checks that are alike.
        whole = self.newer[0].as_dict()
        sparse = [
            whole,
            dict(whole),
            {k: v for k, v in whole.items() if k not in ("name", "kind", "environment")},
            {k: v for k, v in whole.items() if k not in ("name", "kind", "environment")},
            {"status": "missing"},
            {},
        ]
        self.warehouse.add("sparse", READINESS_CATEGORY, self.at, sparse)
        rows = self.warehouse.connection.execute(
            f"SELECT evidence_id, check_position FROM {ARDOQ_READINESS_VIEW.name}"  # noqa: S608
        ).fetchall()
        expected = {"old": len(self.older), "new": len(self.newer), "sparse": len(sparse)}
        self.assertEqual(len(rows), sum(expected.values()))
        self.assertEqual(len(set(rows)), len(rows))
        for evidence_id, count in expected.items():
            positions = sorted(position for found, position in rows if found == evidence_id)
            self.assertEqual(positions, [*range(1, count + 1)])
        self.assertEqual(
            [name for name, _ in ARDOQ_READINESS_VIEW.columns if name == "check_position"],
            ["check_position"],
        )

    async def test_the_newest_result_is_named_and_counted_from_the_view(self) -> None:
        result = await self.data.ardoq_readiness()
        assert result is not None
        self.assertEqual(result["evidence_id"], "new")
        self.assertEqual(result["generated_at"], self.at + timedelta(hours=6))
        self.assertTrue(result["signed"])
        self.assertEqual(
            result["summary"],
            {"present": 14, "missing": 2, "ambiguous": 0, "unreachable": 1, "not_configured": 1},
        )

    async def test_the_rows_match_the_in_memory_records_id_for_id(self) -> None:
        query = Query(filters=(), sort=(SortKey("id"),), limit=200)
        rows = await self.data.ardoq_readiness_checks("new", None).fetch(query)
        expected = sorted(
            (readiness_record(check.as_dict()) for check in self.newer), key=lambda r: r["id"]
        )
        self.assertEqual(rows, expected)

    async def test_a_use_case_is_bound_as_a_parameter_and_matched_whole(self) -> None:
        use_case = next(
            case for case in USE_CASE_IDS if any(case in c.use_cases for c in self.newer)
        )
        query = Query(filters=(), sort=(SortKey("id"),), limit=200)
        rows = await self.data.ardoq_readiness_checks("new", use_case).fetch(query)
        self.assertEqual(
            sorted(r["id"] for r in rows),
            sorted(readiness_check_id(c.as_dict()) for c in self.newer if use_case in c.use_cases),
        )
        sql, parameters = self.warehouse.statements[-1]
        self.assertNotIn(use_case, sql)
        self.assertIn(use_case, parameters.values())

    async def test_pages_of_the_production_query_cover_every_check_once(self) -> None:
        codec = CursorCodec(b"c" * 32)
        repository = self.data.ardoq_readiness_checks("new", None)
        sort = (*READINESS_SPEC.default_sort, SortKey("id"))
        query = Query(filters=(), sort=sort, limit=3, fingerprint="f")
        seen: List[str] = []
        while True:
            items, pagination = await paginate(repository, query, codec)
            seen += [item["id"] for item in items]
            if not pagination.next_cursor:
                break
            after = tuple(codec.decode(pagination.next_cursor, "f"))
            query = Query(filters=(), sort=sort, limit=3, after=after, fingerprint="f")
        self.assertEqual(sorted(seen), sorted(readiness_check_id(c.as_dict()) for c in self.newer))

    async def test_tampered_evidence_is_served_alike_by_both_sources(self) -> None:
        later = self.at + timedelta(days=2)
        record, text = readiness_evidence(self.newer, later, "tampered")
        envelope = json.loads(text)
        envelope["content"]["checks"][0]["status"] = "present"
        envelope["content"]["checks"].pop()
        tampered = json.dumps(envelope)
        self.warehouse.add("tampered", READINESS_CATEGORY, later, [], text=tampered)
        memory = ServiceData(InMemoryRepository([]), {}, evidence_records=[(record, tampered)])
        empty = {"present": 0, "missing": 0, "ambiguous": 0, "unreachable": 0, "not_configured": 0}
        query = Query(filters=(), sort=(SortKey("id"),), limit=200)
        for name, data in (("warehouse", self.data), ("in memory", memory)):
            with self.subTest(source=name):
                result = await data.ardoq_readiness()
                assert result is not None
                self.assertEqual(result["evidence_id"], "tampered")
                self.assertEqual(result["summary"], empty)
                self.assertEqual(
                    await data.ardoq_readiness_checks("tampered", None).fetch(query), []
                )
                self.assertEqual(await data.ardoq_readiness_counts("tampered", None), {})

    async def test_a_newer_result_does_not_clear_the_verdict_on_an_unverified_one(self) -> None:
        later = self.at + timedelta(days=2)
        _, text = readiness_evidence(self.newer, later, "tampered")
        envelope = json.loads(text)
        envelope["content"]["checks"].pop()
        self.warehouse.add("tampered", READINESS_CATEGORY, later, [], text=json.dumps(envelope))
        await self.data.ardoq_readiness()
        self.warehouse.add(
            "newest",
            READINESS_CATEGORY,
            later + timedelta(hours=1),
            [c.as_dict() for c in self.older],
        )
        # The cached answer has expired.
        self.data.evidence_cache.clear()
        result = await self.data.ardoq_readiness()
        assert result is not None
        self.assertEqual(result["evidence_id"], "newest")
        query = Query(filters=(), sort=(SortKey("id"),), limit=200)
        # A request that read the tampered result before the newest one was
        # published still gets none of its checks.
        self.assertEqual(await self.data.ardoq_readiness_checks("tampered", None).fetch(query), [])
        self.assertEqual(await self.data.ardoq_readiness_counts("tampered", None), {})
        self.assertEqual(
            len(await self.data.ardoq_readiness_checks("newest", None).fetch(query)),
            len(self.older),
        )

    async def test_an_envelope_of_another_category_has_no_checks(self) -> None:
        later = self.at + timedelta(days=2)
        _, text = readiness_evidence(self.newer, later, "mislabelled")
        envelope = json.loads(text)
        envelope["category"] = "drift"
        self.warehouse.add("mislabelled", READINESS_CATEGORY, later, [], text=json.dumps(envelope))
        result = await self.data.ardoq_readiness()
        assert result is not None
        self.assertEqual(result["evidence_id"], "mislabelled")
        self.assertEqual(sum(result["summary"].values()), 0)

    async def test_without_readiness_evidence_there_is_no_result(self) -> None:
        self.warehouse.connection.execute(
            "DELETE FROM evidence WHERE category = ?", [READINESS_CATEGORY]
        )
        self.assertIsNone(await self.data.ardoq_readiness())


if __name__ == "__main__":
    unittest.main()
