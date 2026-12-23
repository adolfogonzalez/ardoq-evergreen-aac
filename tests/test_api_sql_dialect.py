"""The Postgres form of the API's reads must page exactly like the in-memory
repository, name no table outside the served ones and carry every value as a
parameter (ADR 0057).

The generated Postgres is parsed with sqlglot's Postgres grammar, and run on
SQLite with the few Postgres functions it uses registered, against the rows the
in-memory repository holds.
"""

import asyncio
import importlib
import json
import pkgutil
import re
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone
from importlib import resources
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError, TokenError
from starlette.datastructures import QueryParams

import ardoq_sync
from ardoq_sync import read_surface
from ardoq_sync.api.core.querying import (
    CursorCodec,
    FieldType,
    InMemoryRepository,
    paginate,
    parse_query,
)
from ardoq_sync.api.core.serving_tables import (
    LAYER_GOLD,
    LAYER_READ_MODEL,
    SCHEDULING_POLICY,
    served_tables,
    served_views,
)
from ardoq_sync.api.core.sql_dialect import (
    DATABRICKS,
    POSTGRES_EXPRESSIONS,
    READINESS_ID,
    PostgresDialect,
)
from ardoq_sync.api.service import serving_store, site_rotations, unity_catalog_data
from ardoq_sync.api.service.sources import CATALOG_SPEC
from ardoq_sync.api.service.unity_catalog_data import (
    CATALOG_COLUMNS,
    UnityCatalogData,
    UnityCatalogRepository,
)
from ardoq_sync.canonical import (
    data_quality,
    dq_dimensions,
    dq_exceptions,
    gold_reconciliation,
    site_rotation,
)
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.mcp import gold_queries
from ardoq_sync.mcp.gold_queries import GoldViews, finops_allocation_statement
from ardoq_sync.store import evidence_views, read_model_tables
from ardoq_sync.sync import read_model, unity_catalog
from ardoq_sync.utils.exceptions import ConfigurationError

CODEC = CursorCodec(b"k" * 32)
NOW = datetime(2026, 11, 1, tzinfo=timezone.utc)
SCHEMA = "ardoq_serving"
ALL_TABLES = served_views(gold=True, mcp=True)
POSTGRES = PostgresDialect(SCHEMA, ALL_TABLES)
PARAMETER = re.compile(r"%\((\w+)\)s")
ColumnMap = Mapping[str, Tuple[str, FieldType]]


def column_maps() -> Dict[str, ColumnMap]:
    """Every column map a reader selects with, by the name it has in its module."""
    found: Dict[str, ColumnMap] = {}
    for module in (unity_catalog_data, site_rotations, gold_queries):
        for name, value in vars(module).items():
            if name.endswith("_COLUMNS") and isinstance(value, dict) and value:
                first: object = next(iter(value.values()))  # type: ignore[reportUnknownArgumentType]
                if isinstance(first, tuple):
                    found[f"{module.__name__}.{name}"] = value
    return found


def postgres_problems(sql: str) -> List[str]:
    """Why Postgres would not parse ``sql``; empty when it would."""
    text = PARAMETER.sub("'x'", sql)
    try:
        trees = sqlglot.parse(text, read="postgres")
    except (ParseError, TokenError) as error:
        return [str(error).splitlines()[0]]
    return ["parsed only as an opaque command" for tree in trees if isinstance(tree, exp.Command)]


def _rows() -> List[Tuple[Any, ...]]:
    rows: List[Tuple[Any, ...]] = []
    for index in range(90):
        stale = index % 7 == 0
        rows.append(
            (
                "AWS",
                f"item-{index:03d}",
                # Upper and lower case, to tell byte order from a locale's.
                None if stale else f"{'Svc' if index % 2 else 'svc'}-{index % 13}",
                None if stale else ("ec2", "s3", "rds")[index % 3],
                None if stale or index % 5 == 0 else ("eastus", "westeurope")[index % 2],
                None if stale else f"{index:016x}",
                1 if stale else 0,
                (NOW - timedelta(days=index % 4)).isoformat() if stale else None,
                (NOW - timedelta(hours=index % 11)).isoformat(),
            )
        )
    rows.append(
        ("Azure", "other-source", "svc-1", "vm", "eastus", "f" * 16, 0, None, NOW.isoformat())
    )
    return rows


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


def _to_sqlite(sql: str) -> str:
    sql = sql.replace(f'"{SCHEMA}"."v_catalog_items"', "items")
    sql = re.sub(r"CAST\(%\((\w+)\)s AS BOOLEAN\)", r"(:\1 = 'true')", sql)
    sql = re.sub(r"CAST\(%\((\w+)\)s AS (?:TEXT|TIMESTAMPTZ)\)", r":\1", sql)
    return sql.replace("IS NOT DISTINCT FROM", "IS")


def _starts_with(text: Optional[str], prefix: Optional[str]) -> Optional[bool]:
    return None if text is None or prefix is None else text.startswith(prefix)


def _strpos(text: Optional[str], part: Optional[str]) -> Optional[int]:
    return None if text is None or part is None else text.find(part) + 1


def _byte_order(left: str, right: str) -> int:
    a, b = left.encode("utf-8"), right.encode("utf-8")
    return (a > b) - (a < b)


SERVED_VIEWS = frozenset(
    {
        "v_backups",
        "v_catalog_items",
        "v_enabled_sources",
        "v_environments",
        "v_evidence",
        "v_evidence_ardoq_readiness",
        "v_sources",
        "v_sync_run_results",
        "vw_app_site_rotation_compliance",
        "vw_canonical_entity_current",
        "vw_data_quality_dimension_scores",
        "vw_data_quality_exceptions",
        "vw_data_quality_quarantine_summary",
        "vw_fact_app_site_rotations_current",
        "vw_fact_entity_exposures_current",
        "vw_fact_entity_finops_current",
        "vw_fact_entity_relationships_current",
    }
)


class SqlitePostgres:
    """Runs the generated Postgres on SQLite; refuses a statement that still
    holds a placeholder it did not translate."""

    def __init__(self, rows: List[Tuple[Any, ...]]) -> None:
        self.connection = sqlite3.connect(":memory:", check_same_thread=False)
        self.connection.create_function("starts_with", 2, _starts_with)
        self.connection.create_function("strpos", 2, _strpos)
        self.connection.create_collation("C", _byte_order)
        self.connection.execute(f"CREATE TABLE items ({', '.join(COLUMNS)})")
        self.connection.executemany("INSERT INTO items VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        self.statements: List[Tuple[str, Dict[str, str]]] = []

    def execute(self, sql: str, parameters: Dict[str, str]) -> List[List[Any]]:
        self.statements.append((sql, parameters))
        translated = _to_sqlite(sql)
        if "%(" in translated:
            raise AssertionError(translated)
        result: List[List[Any]] = []
        for row in self.connection.execute(translated, parameters).fetchall():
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
    "limit=7&sort=name",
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


class TestPostgresKeysetParity(unittest.TestCase):
    def setUp(self) -> None:
        rows = _rows()
        self.postgres = SqlitePostgres(rows)
        self.addCleanup(self.postgres.connection.close)
        self.sql_repository = UnityCatalogRepository(
            self.postgres.execute,
            "c.s.v_catalog_items",
            CATALOG_COLUMNS,
            scope={"source_id": "AWS"},
            constants={"source_id": "aws"},
            dialect=POSTGRES,
        )
        self.memory_repository = InMemoryRepository(_api_records(rows))

    def test_every_query_pages_as_the_in_memory_repository_does(self) -> None:
        for raw in QUERIES:
            with self.subTest(query=raw):
                expected = asyncio.run(_all_pages(self.memory_repository, raw))
                actual = asyncio.run(_all_pages(self.sql_repository, raw))
                self.assertEqual(actual, expected)
                self.assertEqual(len(actual), len(set(actual)))

    def test_every_statement_run_is_postgres(self) -> None:
        for raw in QUERIES:
            asyncio.run(_all_pages(self.sql_repository, raw))
        self.assertGreater(len(self.postgres.statements), len(QUERIES))
        for sql, _ in self.postgres.statements:
            with self.subTest(sql=sql[:120]):
                self.assertEqual(postgres_problems(sql), [])
                self.assertNotIn("IDENTIFIER(", sql)
                self.assertNotIn("<=>", sql)

    def test_values_reach_postgres_only_as_parameters(self) -> None:
        hostile = "x'; DROP TABLE items; --"
        query = parse_query(
            QueryParams({"name[eq]": hostile, "region[in]": f"{hostile},b", "limit": "5"}),
            CATALOG_SPEC,
            CODEC,
            "/catalog",
        )
        self.assertEqual(asyncio.run(self.sql_repository.fetch(query)), [])
        sql, parameters = self.postgres.statements[-1]
        self.assertNotIn("DROP", sql)
        self.assertIn(hostile, parameters.values())
        # Every parameter the statement names is one it was sent, and no other.
        self.assertEqual(set(PARAMETER.findall(sql)), set(parameters))

    def test_text_sorts_in_byte_order_whatever_the_database_collates_in(self) -> None:
        asyncio.run(_all_pages(self.sql_repository, "limit=7&sort=name"))
        sql, _ = self.postgres.statements[0]
        self.assertIn('CAST(name AS TEXT) COLLATE "C" ASC', sql)


class TestPostgresDialect(unittest.TestCase):
    def test_a_view_outside_the_served_tables_has_no_source(self) -> None:
        for view in ("c.s.secrets", "pg_authid", "c.s.v_sources; DROP TABLE x", '"x"."y"'):
            with self.subTest(view=view), self.assertRaises(ConfigurationError):
                POSTGRES.source(view, "IDENTIFIER(:view)")

    def test_a_served_view_is_read_from_the_copys_schema_under_its_own_name(self) -> None:
        self.assertEqual(
            POSTGRES.source("`cat`.`04_gold`.`vw_canonical_entity_current`", "x"),
            ('"ardoq_serving"."vw_canonical_entity_current"', False),
        )
        self.assertEqual(
            POSTGRES.source("cat.inventory.v_sources", "x"), ('"ardoq_serving"."v_sources"', False)
        )

    def test_the_databricks_dialect_binds_the_view_as_a_parameter(self) -> None:
        self.assertEqual(DATABRICKS.source("c.s.v_sources", ":view"), ("IDENTIFIER(:view)", True))

    def test_the_schema_and_the_tables_are_plain_identifiers(self) -> None:
        for schema in ('a"b', "A", "1a", "a.b", "", "a" * 64):
            with self.subTest(schema=schema), self.assertRaises(ConfigurationError):
                PostgresDialect(schema, frozenset({"v_sources"}))
        with self.assertRaises(ConfigurationError):
            PostgresDialect("ok", frozenset({'v"x'}))

    def test_an_expression_without_a_postgres_form_is_refused(self) -> None:
        for expression in ("array_join(x, ',')", "a || b", "CAST(a AS INT)", "pg_sleep(10)"):
            with self.subTest(expression=expression), self.assertRaises(ConfigurationError):
                POSTGRES.expression(expression)

    def test_a_cast_to_text_reads_the_column_itself(self) -> None:
        # The client writes the value as text, as the warehouse's cast would.
        self.assertEqual(POSTGRES.expression("CAST(pct_owner AS STRING)"), "pct_owner")
        self.assertEqual(POSTGRES.expression("to_json(attr_provenance)"), "attr_provenance")

    def test_every_column_of_every_reader_has_a_postgres_form(self) -> None:
        maps = column_maps()
        self.assertGreaterEqual(len(maps), 15)
        for name, columns in maps.items():
            for field, (expression, _) in columns.items():
                with self.subTest(columns=name, field=field):
                    translated = POSTGRES.expression(expression)
                    self.assertEqual(postgres_problems(f"SELECT {translated} FROM t"), [])  # noqa: S608

    def test_every_known_expression_is_one_a_reader_uses(self) -> None:
        used = {expr for columns in column_maps().values() for expr, _ in columns.values()}
        used |= {READINESS_ID, "COUNT(*)"}
        self.assertEqual(set(POSTGRES_EXPRESSIONS) - used, set())

    def test_the_readiness_id_hashes_what_the_engine_hashes(self) -> None:
        # ardoq_sync.api.service.data.readiness_check_id: the SHA-256 of the
        # four fields as compact JSON, keys in this order, a null field left out.
        text = POSTGRES.expression(READINESS_ID)
        positions = [
            text.index(f'"{key}":') for key in ("environment", "workspace_role", "kind", "name")
        ]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("sha256(convert_to(", text)

    def test_the_allocation_statement_is_postgres_over_a_served_table(self) -> None:
        source, named = POSTGRES.source("c.g.vw_fact_entity_finops_current", "IDENTIFIER(:view)")
        self.assertFalse(named)
        sql = finops_allocation_statement(POSTGRES, source)
        self.assertEqual(postgres_problems(sql), [])
        self.assertIn('"ardoq_serving"."vw_fact_entity_finops_current"', sql)

    def test_the_statement_that_looks_for_write_privileges_is_postgres(self) -> None:
        self.assertEqual(postgres_problems(serving_store.ROLE_PRIVILEGES), [])
        self.assertEqual(
            set(PARAMETER.findall(serving_store.ROLE_PRIVILEGES)), {"schema", "tables"}
        )
        # Not the tables alone: a role that could create beside them, or act as
        # one that can write, is counted too.
        for check in (
            "has_table_privilege(r.oid, c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE')",
            "has_schema_privilege(r.oid, s.oid, 'CREATE')",
            "has_schema_privilege(n.oid, 'USAGE')",
            "has_table_privilege(c.oid, 'SELECT')",
            "has_database_privilege(r.oid, current_database(), 'CREATE')",
            "pg_has_role(current_user, r.oid, 'MEMBER')",
            "r.rolsuper OR r.rolcreaterole OR r.rolbypassrls",
        ):
            self.assertIn(check, serving_store.ROLE_PRIVILEGES)


class RecordingClient:
    """Stands in for the Lakebase client: records each statement, returns no row."""

    def __init__(self) -> None:
        self.statements: List[Tuple[str, Dict[str, str]]] = []

    def execute(
        self,
        statement: str,
        parameters: Optional[Mapping[str, str]] = None,
        cancel_event: Optional[Any] = None,
    ) -> List[List[Any]]:
        self.statements.append((statement, dict(parameters or {})))
        return [["0"]] if statement.lstrip().startswith("SELECT COUNT(*)") else []


def order_terms(sql: str) -> List[List[str]]:
    """The terms of each ORDER BY of ``sql``, as written."""
    found: List[List[str]] = []
    for start in re.finditer(r"ORDER BY ", sql):
        terms: List[str] = []
        term, depth = "", 0
        for char in sql[start.end() :]:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth < 0:
                    break
            if char == "," and depth == 0:
                terms.append(term.strip())
                term = ""
                continue
            term += char
        terms.append(re.split(r" LIMIT ", term)[0].strip())
        found.append(terms)
    return found


NULL_FLAG = re.compile(r"^\((?P<value>.+) IS NULL\) (?:ASC|DESC)$")
# The position WITH ORDINALITY numbers an element with, which is never null.
NEVER_NULL = frozenset({"use_case.position"})


def terms_that_leave_nulls_to_the_store(sql: str) -> List[str]:
    """The ORDER BY terms of ``sql`` whose nulls land where the store's default
    puts them: Databricks sorts them first ascending, Postgres last. A term is
    fixed by NULLS FIRST or NULLS LAST, or by a flag before it that sorts on
    whether its value is null."""
    loose: List[str] = []
    for terms in order_terms(sql):
        flagged: Optional[str] = None
        for term in terms:
            flag = NULL_FLAG.match(term)
            fixed = (
                flag is not None
                or re.search(r" NULLS (?:FIRST|LAST)$", term) is not None
                or (flagged is not None and flagged in term)
                or term in NEVER_NULL
            )
            if not fixed:
                loose.append(term)
            flagged = flag.group("value") if flag else None
    return loose


class TestNullsAreOrderedTheSameInBothStores(unittest.IsolatedAsyncioTestCase):
    def test_the_check_finds_a_term_left_to_the_store(self) -> None:
        self.assertEqual(
            terms_that_leave_nulls_to_the_store(
                "SELECT a FROM t WHERE b IN (SELECT b FROM u ORDER BY run_id DESC LIMIT 5) "
                "ORDER BY (a IS NULL) ASC, a ASC, c ASC, d DESC NULLS LAST, e LIMIT 3"
            ),
            ["run_id DESC", "c ASC", "e"],
        )
        self.assertEqual(
            order_terms("SELECT string_agg(v, ',' ORDER BY p) FROM f(x, y) AS e(v, p)"), [["p"]]
        )

    async def test_no_statement_of_either_dialect_leaves_its_nulls_to_the_store(self) -> None:
        for name, dialect in (("postgres", POSTGRES), ("databricks", None)):
            client = RecordingClient()
            if dialect is None:
                data = UnityCatalogData(client, "cat.inventory", "cat.gold")
                gold = GoldViews.over_warehouse(client.execute, "cat.gold")
            else:
                data = UnityCatalogData(client, "cat.inventory", "cat.gold", dialect)
                gold = GoldViews.over_warehouse(client.execute, "cat.gold", dialect)
            await read_everything(data, gold)
            ordered = [sql for sql, _ in client.statements if "ORDER BY" in sql]
            self.assertGreaterEqual(len(ordered), 20)
            for sql in ordered:
                with self.subTest(dialect=name, sql=sql[:100]):
                    self.assertEqual(terms_that_leave_nulls_to_the_store(sql), [])


def page_query(sort: str = "id") -> Any:
    from ardoq_sync.api.core.querying import Query, SortKey

    return Query(filters=(), sort=(SortKey(sort),), limit=5)


async def read_everything(data: UnityCatalogData, gold: GoldViews) -> None:
    """Every read the API and the MCP server make, once."""
    query = page_query()
    await data.source_records()
    await data.recent_run_results(5)
    await data.run_results("request")
    await data.environments()
    await data.evidence().fetch(query)
    await data.evidence_record("e", {"a"})
    await data.evidence_record("e")
    await data.latest_evidence("category")
    await data.backups("workspace").fetch(query)
    await data.backup("workspace", "backup")
    catalog = data.catalog("aws")
    assert catalog is not None
    await catalog.fetch(query)
    await data.ardoq_readiness()
    await data.ardoq_readiness_checks("e", "UC-01").fetch(query)
    await data.ardoq_readiness_checks("e", None).fetch(query)
    await data.ardoq_readiness_counts("e", "UC-01")
    await data.ardoq_readiness_counts("e", None)
    await data.data_quality_exceptions().fetch(query)
    await data.site_rotations().fetch(query)
    await data.site_rotation_compliance().fetch(query)
    for name in (
        "entities",
        "entity_summaries",
        "relationships",
        "finops",
        "exposures",
        "dimension_scores",
        "quarantine",
        "site_rotations",
        "site_rotation_compliance",
    ):
        await getattr(gold, name).fetch(query)
    await gold.finops_allocation("2026-11")


class TestEveryReaderOverPostgres(unittest.IsolatedAsyncioTestCase):
    """Each read the API and the MCP server make, with the Postgres dialect: the
    statement parses, reads only served tables and names only its parameters."""

    def setUp(self) -> None:
        self.client = RecordingClient()
        self.data = UnityCatalogData(self.client, "cat.inventory", "cat.gold", POSTGRES)
        self.gold = GoldViews.over_warehouse(self.client.execute, "cat.gold", POSTGRES)

    def _query(self, sort: str = "id") -> Any:
        return page_query(sort)

    async def _read_everything(self) -> None:
        await read_everything(self.data, self.gold)

    async def test_every_statement_is_postgres_over_served_tables_only(self) -> None:
        await self._read_everything()
        self.assertGreaterEqual(len(self.client.statements), 25)
        read: set[str] = set()
        for sql, parameters in self.client.statements:
            with self.subTest(sql=sql[:100]):
                self.assertEqual(postgres_problems(sql), [])
                self.assertEqual(set(PARAMETER.findall(sql)), set(parameters))
                for forbidden in ("IDENTIFIER(", "<=>", "`", " STRING)", ":p0", ":view"):
                    self.assertNotIn(forbidden, sql)
                tree = sqlglot.parse_one(PARAMETER.sub("'x'", sql), read="postgres")
                for table in tree.find_all(exp.Table):
                    if not table.name:
                        # A set-returning function in FROM, as jsonb_array_elements_text.
                        continue
                    self.assertEqual(table.db, SCHEMA, table.sql())
                    self.assertIn(table.name, ALL_TABLES)
                    read.add(table.name)
        # Every served table is read by something, so none is copied for nothing.
        self.assertEqual(read, set(ALL_TABLES))

    async def test_without_a_gold_schema_no_gold_table_may_be_read(self) -> None:
        dialect = PostgresDialect(SCHEMA, served_views(gold=False, mcp=True))
        with self.assertRaises(ConfigurationError):
            dialect.source("c.g.vw_canonical_entity_current", "x")
        data = UnityCatalogData(self.client, "cat.inventory", None, dialect)
        await data.source_records()
        self.assertEqual(await data.data_quality_exceptions().fetch(self._query()), [])


class TestServedTables(unittest.TestCase):
    def test_the_file_lists_each_view_once_with_a_key(self) -> None:
        tables = served_tables()
        written = json.loads(
            resources.files("ardoq_sync.api").joinpath("serving_tables.json").read_text("utf-8")
        )
        self.assertEqual(sorted(t.view for t in tables), sorted(SERVED_VIEWS))
        self.assertEqual([t.view for t in tables], [entry["view"] for entry in written["tables"]])
        self.assertEqual(len({t.view for t in tables}), len(tables))
        for table in tables:
            with self.subTest(view=table.view):
                self.assertIn(table.layer, (LAYER_READ_MODEL, LAYER_GOLD))
                self.assertTrue(table.primary_key)
                self.assertEqual(len(set(table.primary_key)), len(table.primary_key))

    def test_every_key_column_is_a_column_its_view_declares(self) -> None:
        declared: Dict[str, Tuple[str, ...]] = {
            **gold_reconciliation.VIEW_COLUMNS,
            **site_rotation.VIEW_COLUMNS,
            "vw_data_quality_quarantine_summary": data_quality.QUARANTINE_SUMMARY_COLUMNS,
            "vw_data_quality_dimension_scores": dq_dimensions.DIMENSION_COLUMNS,
            "vw_data_quality_exceptions": dq_exceptions.EXCEPTION_COLUMNS,
            evidence_views.ARDOQ_READINESS_VIEW.name: tuple(
                name for name, _ in evidence_views.ARDOQ_READINESS_VIEW.columns
            ),
            **{
                view: tuple(name for name, _ in columns)
                for columns, view in read_model_tables.TABLES.values()
            },
            read_surface.VIEW_CATALOG_ITEMS: tuple(n for n, _ in unity_catalog._ITEM_COLUMNS),
            # The view of sources is an aggregate of the items; its one column
            # named here is the one it groups by.
            read_surface.VIEW_SOURCES: ("source_id",),
        }
        for table in served_tables():
            with self.subTest(view=table.view):
                self.assertLessEqual(set(table.primary_key), set(declared[table.view]))

    def test_a_key_the_engine_merges_on_is_part_of_the_key_of_its_copy(self) -> None:
        # The read model keeps one row for each of these keys, so a copy keyed on
        # them, or on more, never meets two rows with one key.
        views = {view: table for table, (_, view) in read_model_tables.TABLES.items()}
        newest_run_only = {read_model_tables.TABLES[t][1] for t in read_model._NEWEST_RUN_OF}
        for table in served_tables():
            if table.view not in views:
                continue
            merged_on = set(read_model._KEYS[views[table.view]])
            if table.view in newest_run_only:
                # The view shows one run, so the run is no part of the key.
                merged_on -= {"run_id"}
            with self.subTest(view=table.view):
                self.assertLessEqual(merged_on, set(table.primary_key))

    def test_the_two_views_without_a_key_of_their_own_are_given_one(self) -> None:
        keys = {table.view: table.primary_key for table in served_tables()}
        self.assertEqual(keys["v_evidence_ardoq_readiness"], ("evidence_id", "check_position"))
        self.assertEqual(keys["vw_data_quality_quarantine_summary"], ("quarantine_summary_id",))

    def test_every_view_is_copied_as_a_snapshot(self) -> None:
        # A view has no change data feed, which the incremental modes need.
        self.assertEqual(SCHEDULING_POLICY, "SNAPSHOT")

    def test_every_served_view_is_one_the_package_names(self) -> None:
        names: set[str] = set()
        for info in pkgutil.walk_packages(ardoq_sync.__path__, "ardoq_sync."):
            module = importlib.import_module(info.name)
            names |= {
                value
                for name, value in vars(module).items()
                if "VIEW" in name and isinstance(value, str)
            }
        for table in served_tables():
            with self.subTest(view=table.view):
                self.assertIn(table.view, names)

    def test_the_read_model_and_the_gold_views_are_told_apart(self) -> None:
        published = {
            value
            for name, value in vars(read_model).items()
            if name.startswith("VIEW_") and isinstance(value, str)
        }
        layers = {table.view: table.layer for table in served_tables()}
        self.assertTrue(CanonicalSchemas().gold)
        for view in published & set(layers):
            self.assertEqual(layers[view], LAYER_READ_MODEL, view)
        for view, layer in layers.items():
            self.assertEqual(layer == LAYER_GOLD, view.startswith("vw_"), view)

    def test_without_gold_only_the_read_model_is_served(self) -> None:
        read_model = served_views(gold=False, mcp=True)
        self.assertEqual(read_model, served_views(gold=False, mcp=False))
        self.assertLess(read_model, served_views(gold=True, mcp=False))
        self.assertTrue(all(view.startswith("v_") for view in read_model))


if __name__ == "__main__":
    unittest.main()
