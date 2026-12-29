"""Every statement sent to Databricks parses as Databricks SQL.

The fake warehouse recognises statements by their text, so a
statement Databricks would refuse to parse passed every other test. Here each one
is parsed with sqlglot's Databricks dialect: the module-level statements, every
statement the five canonical tasks run end to end, the read model's tables, views
and merges, the evidence views, the API's Unity Catalog queries, the metric views'
expressions and the Genie spaces' SQL.

Two checks are this file's own. sqlglot accepts an unquoted identifier that begins
with a digit, but Spark's lexer reads ``.03_silver`` as a decimal and fails, so such
an identifier fails here. And a statement sqlglot keeps only as an opaque command
fails too, unless it is one of the shapes sqlglot does not model, named below.
"""

import asyncio
import importlib
import json
import logging
import pkgutil
import re
import sqlite3
import unittest
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Set, Tuple, cast

import duckdb
import sqlglot
import yaml
from _fakewarehouse import (
    DeltaRefusal,
    StatefulWarehouse,
    connect,
    duckdb_only_forms,
    for_duckdb,
    is_unsafe_array_read,
    number_as_text_keys,
)
from sqlglot import exp
from sqlglot.errors import ParseError, TokenError
from starlette.datastructures import QueryParams
from test_api_unity_catalog_data import CATALOG_COLUMNS, CATALOG_SPEC, CODEC, QUERIES, FakeWarehouse
from test_integration_canonical_pipeline import RUNS, Platform

import ardoq_sync
from ardoq_sync import read_surface
from ardoq_sync.api import SCOPE_INTEL, SCOPE_READ
from ardoq_sync.api.core.querying import Filter, Op, Query, SortKey, parse_query
from ardoq_sync.api.service.unity_catalog_data import UnityCatalogData, UnityCatalogRepository
from ardoq_sync.architecture.ardoq_blueprint import requirement_for
from ardoq_sync.architecture.ardoq_judgement import (
    EVIDENCE_CATEGORY,
    EVIDENCE_SOURCE,
    READINESS_VIEW,
    judge_reports,
    summarise,
    unconfigured_workspace,
)
from ardoq_sync.architecture.drift import DriftReport
from ardoq_sync.architecture.policy_config import PolicyReport, Violation
from ardoq_sync.canonical import bronze_silver, finops, gold_reconciliation, survivorship
from ardoq_sync.canonical import identity_resolution as identity
from ardoq_sync.canonical.data_quality import (
    CREATE_DIMENSIONS_TABLE,
    DATA_QUALITY_VIEW_SEMANTICS,
    data_quality_dimensions_refresh,
    data_quality_exceptions_refresh,
    data_quality_views,
)
from ardoq_sync.canonical.dq_dimensions import (
    DIMENSION_COLUMNS,
    DIMENSIONS_REFRESH_CLOSING,
    DIMENSIONS_REFRESH_OPENING,
)
from ardoq_sync.canonical.dq_exceptions import (
    CREATE_EXCEPTIONS_TABLE,
    EXCEPTION_COLUMNS,
    EXCEPTIONS_REFRESH_CLOSING,
    EXCEPTIONS_REFRESH_OPENING,
)
from ardoq_sync.canonical.exposure_and_assets import VR_ATTRIBUTES
from ardoq_sync.canonical.genie_ontology import PERSONAS, genie_space
from ardoq_sync.canonical.layout import SOURCE_TABLE_TOKENS, CanonicalSchemas
from ardoq_sync.canonical.relationships import CREATE_CANONICAL_RELATIONSHIP
from ardoq_sync.canonical.site_rotation import SiteRotationLedger
from ardoq_sync.canonical.site_rotation_views import ROTATION_VIEWS
from ardoq_sync.canonical.statements import affected_rows
from ardoq_sync.intel.enricher import ThreatIntelReport
from ardoq_sync.intel.models import Exposure, IntelObject
from ardoq_sync.mcp.gold_queries import GoldViews, page
from ardoq_sync.mcp.protocol import Caller, ToolError
from ardoq_sync.mcp.tools import (
    EntityLookup,
    EntitySearch,
    FinopsAllocation,
    NoArguments,
    RotationCompliance,
    RotationSearch,
    ToolData,
)
from ardoq_sync.store import read_model_tables
from ardoq_sync.store.evidence_views import EVIDENCE_VIEWS
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import COLUMNS_READ
from ardoq_sync.sync import read_model, unity_catalog
from ardoq_sync.sync.node_quality import NodeQuality, SourceQuality
from ardoq_sync.sync.run_records import data_quality_evidence
from ardoq_sync.utils.json_types import is_json_array, is_json_object

_STATEMENT = re.compile(r"^(SELECT|WITH|INSERT|MERGE|CREATE|ALTER|DELETE|UPDATE|COMMENT|SHOW) ")
_IDENTIFIER_CLAUSE = re.compile(r"IDENTIFIER\(:(\w+)\)")
# Shapes sqlglot keeps only as a command; each is checked by its own pattern instead.
_SHOW_PROPERTY = re.compile(r"^SHOW TBLPROPERTIES IDENTIFIER\(:\w+\) \('[\w.]+'\)$")
_METRIC_VIEW = re.compile(
    r"^(CREATE VIEW IF NOT EXISTS IDENTIFIER\(:view\) WITH METRICS LANGUAGE YAML|"
    r"ALTER VIEW IDENTIFIER\(:view\)) AS \$\$\n(.*)\$\$$",
    re.S,
)
# Clauses spliced into other statements, not statements of their own.
_FRAGMENTS = {
    "ardoq_sync.canonical.statements.TABLE_COMMENT",
    "ardoq_sync.canonical.statements.ADD_COLUMNS_PREFIX",
    "ardoq_sync.canonical.dq_dimensions.DIMENSIONS_REFRESH_OPENING",
    "ardoq_sync.canonical.dq_exceptions.EXCEPTIONS_REFRESH_OPENING",
    "ardoq_sync.sync.read_model._TABLE_COMMENT",
}
# Sent to Lakebase Postgres, never to Databricks; tests/test_api_sql_dialect.py
# parses them as Postgres.
POSTGRES_STATEMENTS = {
    "ardoq_sync.api.service.serving_store.ROLE_PRIVILEGES",
}
# Sent to BigQuery, which reads Google's flow logs (ADR 0087).
BIGQUERY_STATEMENTS = {
    "ardoq_sync.connectors.gcp_connections.FLOWS_QUERY",
}
SCHEMAS = CanonicalSchemas()
# The Databricks functions the engine calls that sqlglot does not model. Any other
# name sqlglot passes through is one DuckDB may have and Databricks may not.
DATABRICKS_FUNCTIONS = frozenset(
    {"read_files", "get", "map_entries", "try_to_timestamp", "try_to_date", "measure"}
)


def problems(sql: str) -> List[str]:
    """Why Databricks would not parse ``sql``; empty when it would."""
    metric = _METRIC_VIEW.match(sql)
    if metric:
        return metric_view_problems(metric.group(2))
    if _SHOW_PROPERTY.match(sql):
        return []
    # IDENTIFIER(:name) is bound to a name at run time; sqlglot cannot take it
    # everywhere Databricks does, as in CREATE TABLE.
    text = _IDENTIFIER_CLAUSE.sub(lambda m: f"`{m.group(1)}`", sql)
    try:
        tokens = sqlglot.tokenize(text, read="databricks")
        trees = sqlglot.parse(text, read="databricks")
    except (ParseError, TokenError) as error:
        return [str(error).splitlines()[0]]
    found = [
        f"unquoted identifier {t.text!r} begins with a digit"
        for t in tokens
        if t.token_type.name == "VAR" and t.text[:1].isdigit()
    ]
    if any(isinstance(tree, exp.Command) for tree in trees):
        found.append("parsed only as an opaque command")
    unknown = sorted(
        {
            node.name.lower()
            for tree in trees
            if tree is not None
            for node in tree.find_all(exp.Anonymous)
        }
        - DATABRICKS_FUNCTIONS
    )
    found.extend(f"function {name!r} is not one Databricks is known to have" for name in unknown)
    parsed = [tree for tree in trees if tree is not None]
    found.extend(unsafe_array_reads(parsed))
    found.extend(duckdb_only_forms(text, parsed))
    found.extend(number_as_text_keys(parsed))
    return found


def unsafe_array_reads(trees: Iterable[exp.Expr]) -> List[str]:
    """Each read of an element with ``[n]`` or ``element_at``. A SQL warehouse fails
    the statement when the index is past the array's end; ``get`` and
    ``try_element_at`` answer NULL. A map read by a text key is not one."""
    return [
        f"{node.sql('databricks')!r} fails past the end of an array: use get or try_element_at"
        for tree in trees
        for node in tree.find_all(exp.Bracket)
        if is_unsafe_array_read(node)
    ]


def expression_problems(text: str) -> List[str]:
    try:
        tokens = sqlglot.tokenize(text, read="databricks")
        tree = sqlglot.parse_one(text, read="databricks")
    except (ParseError, TokenError) as error:
        return [f"{text!r}: {str(error).splitlines()[0]}"]
    return [
        f"{text!r}: unquoted identifier {t.text!r} begins with a digit"
        for t in tokens
        if t.token_type.name == "VAR" and t.text[:1].isdigit()
    ] + [
        f"{text!r}: {problem}"
        for problem in (
            *unsafe_array_reads([tree]),
            *duckdb_only_forms(text, [tree]),
            *number_as_text_keys([tree]),
        )
    ]


def metric_view_problems(document: str) -> List[str]:
    """Each SQL expression of a metric view's YAML: its source and every expr, on
    and filter it holds."""
    loaded: Any = yaml.safe_load(document)
    found: List[str] = []
    found += expression_problems(f"SELECT * FROM {loaded['source']}")  # noqa: S608
    for text in _expressions(loaded):
        found += expression_problems(text)
    return found


def _expressions(node: object) -> Iterator[str]:
    if is_json_object(node):
        for key, value in node.items():
            if key in ("expr", "on", "filter") and isinstance(value, str):
                yield value
            else:
                yield from _expressions(value)
    elif is_json_array(node):
        for item in node:
            yield from _expressions(item)


def module_statements() -> Dict[str, str]:
    """Every module-level string of the package that is a statement, by its name."""
    found: Dict[str, str] = {}
    fragments: Set[str] = set()
    for info in pkgutil.walk_packages(ardoq_sync.__path__, "ardoq_sync."):
        module = importlib.import_module(info.name)
        for name, value in vars(module).items():
            if not isinstance(value, str):
                continue
            if f"{info.name}.{name}" in _FRAGMENTS | POSTGRES_STATEMENTS | BIGQUERY_STATEMENTS:
                fragments.add(value)
            elif _STATEMENT.match(value):
                found.setdefault(value, f"{info.name}.{name}")
    return {name: sql for sql, name in found.items() if sql not in fragments}


class DialectTestCase(unittest.TestCase):
    def assert_parse(self, statements: Dict[str, str]) -> None:
        self.assertTrue(statements)
        for name, sql in statements.items():
            with self.subTest(statement=name):
                self.assertEqual(problems(sql), [], sql[:300])


class TestTheCheck(unittest.TestCase):
    def test_it_refuses_what_databricks_refuses(self) -> None:
        for sql in (
            "SELECT coalesce(a, b FROM t",
            "SELECT a FROM t WHERE x = 'unterminated",
            "SELECT * FROM arch.03_silver_canonical.canonical_entity",
            "SELECT 1 FROM t WHERE x IN (SELECT y FROM u",
            "SELECT list_has_any(a, b) FROM t",
            "SELECT epoch_ms(1) FROM t",
            "SELECT split(a, ',')[0] FROM t",
            "SELECT element_at(a, 1) FROM t",
            "SELECT a[n] FROM t",
            "SELECT 1 FROM t WHERE element_at(split(a, ','), -1) = 'x'",
        ):
            with self.subTest(sql=sql):
                self.assertNotEqual(problems(sql), [])

    def test_it_refuses_what_only_duckdb_takes(self) -> None:
        """Each of these a SQL warehouse refused on 2026-12-20, by the name given;
        sqlglot reads every one under its Databricks dialect and DuckDB runs it."""
        for sql, named in (
            ("SELECT * EXCLUDE (a) FROM t", "PARSE_SYNTAX_ERROR"),
            ("SELECT CAST(1 AS HUGEINT)", "UNSUPPORTED_DATATYPE"),
            ("SELECT [1, 2, 3]", "PARSE_SYNTAX_ERROR"),
            ("INSERT OR REPLACE INTO t VALUES ('a', 9)", "PARSE_SYNTAX_ERROR"),
            ("SELECT * FROM t USING SAMPLE 1", "PARSE_SYNTAX_ERROR"),
            ("PIVOT t ON source USING sum(n)", "PARSE_SYNTAX_ERROR"),
            ("SELECT * FROM read_csv('/tmp/x.csv')", "UNRESOLVABLE_TABLE_VALUED_FUNCTION"),
            ("SELECT list(n) FROM t", "UNRESOLVED_ROUTINE"),
            ("SELECT $1", "PARSE_SYNTAX_ERROR"),
            ("SELECT n FROM t ORDER BY n LIMIT :n", "INVALID_LIMIT_LIKE_EXPRESSION"),
            ("SELECT n FROM t ORDER BY n LIMIT 1 OFFSET :n", "INVALID_LIMIT_LIKE_EXPRESSION"),
        ):
            with self.subTest(sql=sql):
                found = problems(sql)
                self.assertEqual(len(found), 1, found)
                self.assertIn(named, found[0])
        for sql in ("SELECT a['0'] FROM t", "SELECT element_at(a, '1') FROM t"):
            with self.subTest(sql=sql):
                self.assertIn("no text index", " ".join(problems(sql)))
        yaml_text = "version: 1.1\nsource: c.s.t\nmeasures:\n- name: m\n  expr: sum(a['0'])\n"
        self.assertIn(
            "no text index",
            " ".join(
                problems(
                    "CREATE VIEW IF NOT EXISTS IDENTIFIER(:view) WITH METRICS LANGUAGE YAML "
                    f"AS $$\n{yaml_text}$$"
                )
            ),
        )

    def test_it_takes_the_databricks_form_beside_each_duckdb_one(self) -> None:
        for sql in (
            "SELECT * EXCEPT (a) FROM t",
            "SELECT array(1, 2, 3)",
            "SELECT * FROM t TABLESAMPLE (10 PERCENT)",
            "SELECT * FROM t PIVOT (sum(n) FOR source IN ('a', 'b'))",
            "SELECT collect_list(n) FROM t",
            "SELECT n FROM t ORDER BY n LIMIT CAST(:n AS INT)",
            "SELECT n FROM t ORDER BY n LIMIT 5 OFFSET 2",
            "SELECT get_json_object(j, '$.a[0]'), '$1', '[1, 2]', m['a1'] FROM t",
        ):
            with self.subTest(sql=sql):
                self.assertEqual(problems(sql), [])

    def test_it_accepts_the_databricks_shapes_the_engine_uses(self) -> None:
        for sql in (
            "SELECT a FROM `arch`.`03_silver_canonical`.`canonical_entity` WHERE b = :run_id",
            "INSERT INTO IDENTIFIER(:t) REPLACE WHERE run = :run SELECT 1 AS run",
            "INSERT INTO IDENTIFIER(:t) BY NAME REPLACE WHERE run = :run SELECT 1 AS run",
            "MERGE INTO IDENTIFIER(:t) t USING (SELECT 1 AS id) s ON t.id = s.id "
            "WHEN MATCHED THEN DELETE",
            "SELECT try_cast(a AS INT), get_json_object(j, '$.x') FROM IDENTIFIER(:t)",
            "SHOW TBLPROPERTIES IDENTIFIER(:table) ('delta.enableChangeDataFeed')",
            "SELECT get(split(a, ','), 0), try_element_at(b, 1), try_element_at(m, k) FROM t",
            "SELECT m['key'], element_at(m, 'key') FROM t",
        ):
            with self.subTest(sql=sql):
                self.assertEqual(problems(sql), [])


class TestTheTestWarehouseRefusesWhatDeltaRefuses(unittest.TestCase):
    """DuckDB runs statements a SQL warehouse refuses, and answers some otherwise.
    The test warehouse refuses and answers as the warehouse did, in the cases held
    here; a case nobody has held is not shown by passing on it (ADR 0058)."""

    TABLE = "`c`.`s`.`t`"

    def setUp(self) -> None:
        self.warehouse = StatefulWarehouse()
        self.warehouse.execute(
            "CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) (source STRING, n BIGINT) COMMENT 'x'",
            {"table": self.TABLE},
        )
        self.run_sql("INSERT INTO IDENTIFIER(:table) VALUES ('a', 1), ('b', 2)")

    def run_sql(self, statement: str, **params: str) -> List[List[Any]]:
        return self.warehouse.execute(statement, {"table": self.TABLE, **params})

    def rows(self) -> List[Tuple[Any, Any]]:
        return sorted((row["source"], row["n"]) for row in self.warehouse.tables[self.TABLE])

    def test_a_column_list_before_replace_where(self) -> None:
        with self.assertRaisesRegex(DeltaRefusal, "BY NAME"):
            self.run_sql(
                "INSERT INTO IDENTIFIER(:table) (source, n) REPLACE WHERE source = :source "
                "SELECT 'a' AS source, CAST(5 AS BIGINT) AS n",
                source="a",
            )

    def test_a_row_outside_the_replace_where_predicate_and_the_table_is_left_as_it_was(
        self,
    ) -> None:
        replace = (
            "INSERT INTO IDENTIFIER(:table) BY NAME REPLACE WHERE source = :source "
            "SELECT CAST(5 AS BIGINT) AS n, :written AS source"
        )
        with self.assertRaisesRegex(DeltaRefusal, "DELTA_REPLACE_WHERE_MISMATCH"):
            self.run_sql(replace, source="a", written="c")
        self.assertEqual(self.rows(), [("a", 1), ("b", 2)])
        self.run_sql(replace, source="a", written="a")
        self.assertEqual(self.rows(), [("a", 5), ("b", 2)])

    def test_a_merge_source_that_matches_one_row_twice(self) -> None:
        source = "(SELECT 'a' AS source, 7 AS n UNION ALL SELECT 'a' AS source, 8 AS n) s"
        with self.assertRaisesRegex(DeltaRefusal, "MULTIPLE_SOURCE_ROW_MATCHING_TARGET_ROW"):
            self.run_sql(
                f"MERGE INTO IDENTIFIER(:table) t USING {source} ON t.source = s.source "
                "WHEN MATCHED THEN UPDATE SET n = s.n"
            )
        self.assertEqual(self.rows(), [("a", 1), ("b", 2)])
        # Every match deleted is not ambiguous, and Delta takes it.
        self.run_sql(
            f"MERGE INTO IDENTIFIER(:table) t USING {source} ON t.source = s.source "
            "WHEN MATCHED THEN DELETE"
        )
        self.assertEqual(self.rows(), [("b", 2)])

    def test_a_merge_whose_conditions_leave_one_match_is_taken(self) -> None:
        """When every WHEN MATCHED clause has a condition, a source row matches
        only where one holds. A SQL warehouse took the first two of these and
        refused the others on 2026-12-20."""
        source = "(SELECT 'b' AS source, 7 AS n UNION ALL SELECT 'b' AS source, 8 AS n) s"
        merge = f"MERGE INTO IDENTIFIER(:table) t USING {source} ON t.source = s.source "  # noqa: S608
        self.run_sql(merge + "WHEN MATCHED AND s.n = 8 THEN UPDATE SET n = s.n")
        self.assertEqual(self.rows(), [("a", 1), ("b", 8)])
        self.run_sql(
            merge + "WHEN MATCHED AND s.n = 7 THEN UPDATE SET n = s.n "
            "WHEN MATCHED AND s.n = 99 THEN DELETE"
        )
        self.assertEqual(self.rows(), [("a", 1), ("b", 7)])
        for clauses in (
            "WHEN MATCHED AND s.n = 8 THEN UPDATE SET n = s.n "
            "WHEN MATCHED AND s.n = 7 THEN UPDATE SET n = 70",
            "WHEN MATCHED AND s.n = 8 THEN UPDATE SET n = s.n WHEN MATCHED THEN UPDATE SET n = 0",
            "WHEN MATCHED AND s.n > 1 THEN UPDATE SET n = s.n",
            "WHEN MATCHED AND s.n > 1 THEN DELETE",
        ):
            with (
                self.subTest(clauses=clauses),
                self.assertRaisesRegex(DeltaRefusal, "MULTIPLE_SOURCE_ROW_MATCHING_TARGET_ROW"),
            ):
                self.run_sql(merge + clauses)
        self.assertEqual(self.rows(), [("a", 1), ("b", 7)])

    def test_a_subquery_inside_a_subquery_in_a_condition(self) -> None:
        nested = (
            "source IN (SELECT source FROM IDENTIFIER(:table) WHERE n > "
            "(SELECT min(n) FROM IDENTIFIER(:table)))"
        )
        for statement in (
            # Constant text: nothing here comes from outside the test.
            f"DELETE FROM IDENTIFIER(:table) WHERE {nested}",  # noqa: S608
            f"UPDATE IDENTIFIER(:table) SET n = 0 WHERE {nested}",  # noqa: S608
            "MERGE INTO IDENTIFIER(:table) t USING (SELECT 'a' AS source) s "
            f"ON t.source = s.source AND t.{nested} WHEN MATCHED THEN DELETE",
        ):
            with (
                self.subTest(statement=statement),
                self.assertRaisesRegex(DeltaRefusal, "DELTA_UNSUPPORTED_SUBQUERY"),
            ):
                self.run_sql(statement)
        self.assertEqual(self.rows(), [("a", 1), ("b", 2)])
        deleted = self.run_sql(
            "DELETE FROM IDENTIFIER(:table) WHERE n > (SELECT min(n) FROM IDENTIFIER(:table))"
        )
        self.assertEqual(affected_rows(deleted), 1)
        self.assertEqual(self.rows(), [("a", 1)])

    def assert_refused(self, statement: str, named: str, **params: str) -> None:
        with self.subTest(statement=statement):
            with self.assertRaises(DeltaRefusal) as refused:
                self.run_sql(statement, **params)
            self.assertTrue(str(refused.exception).startswith(f"{named}: "), refused.exception)

    def test_an_array_read_past_its_end(self) -> None:
        """A SQL warehouse fails ``[n]`` and ``element_at`` outside the array, each
        by a name of its own; DuckDB answers NULL. ``get`` and ``try_element_at``
        answer NULL on both."""
        for statement in (
            "SELECT array(10, 20)[2]",
            "SELECT array(10, 20)[-1]",
            "SELECT split(source, ',')[n] FROM IDENTIFIER(:table)",  # noqa: S608
            "SELECT array(array(1))[0][1]",
            "SELECT 6 / array(1, 2)[2]",
        ):
            self.assert_refused(statement, "INVALID_ARRAY_INDEX")
        for statement in (
            "SELECT element_at(array(10, 20), 3)",
            "SELECT element_at(array(10, 20), -3)",
            "SELECT 1 FROM IDENTIFIER(:table) WHERE element_at(split(source, ','), 2) = 'x'",  # noqa: S608
        ):
            self.assert_refused(statement, "INVALID_ARRAY_INDEX_IN_ELEMENT_AT")
        self.assert_refused("SELECT element_at(array(10, 20), 0)", "INVALID_INDEX_OF_ZERO")
        inside = (
            "SELECT array(10, 20)[0], array(10, 20)[1], element_at(array(10, 20), 1), "
            "element_at(array(10, 20), -1), array(array(1, 7))[0][1], "
            "split('a,b', ',')[1], CAST(NULL AS ARRAY<INT>)[4]"
        )
        self.assertEqual(self.run_sql(inside), [["10", "20", "10", "20", "7", "b", None]])
        tolerant = (
            "SELECT get(array(10, 20), 2), try_element_at(array(10, 20), 3), "
            "get(array(10, 20), 1), try_element_at(array(10, 20), 2)"
        )
        self.assertEqual(self.run_sql(tolerant), [[None, None, "20", "20"]])

    def test_a_map_is_read_by_its_key_and_an_array_by_no_text(self) -> None:
        """A map has no end: a key it does not hold answers NULL, and a key that is
        a number is a key, not a position. An array read by text is refused in
        every form, ``try_element_at`` included."""
        maps = (
            "SELECT map('k', 1)['k'], element_at(map('k', 1), 'k'), map('k', 1)['z'], "
            "try_element_at(map('k', 1), 'z'), element_at(map(1, 'one'), 1), "
            "map(1, 'one')[1], map(1, 'one')[2], element_at(map(1, 'one'), 2), "
            "map(0, 'zero')[0]"
        )
        self.assertEqual(
            self.run_sql(maps), [["1", "1", None, None, "one", "one", None, None, "zero"]]
        )
        for statement in (
            "SELECT array(10, 20)['1']",
            "SELECT array(10, 20)['5']",
            "SELECT element_at(array(10, 20), '1')",
            "SELECT try_element_at(array(10, 20), '1')",
        ):
            self.assert_refused(statement, "DATATYPE_MISMATCH.UNEXPECTED_INPUT_TYPE")
        # An index that is a column of text does not bind in DuckDB either.
        with self.assertRaises(duckdb.BinderException):
            self.run_sql("SELECT split(source, ',')[source] FROM IDENTIFIER(:table)")  # noqa: S608

    def test_a_division_by_zero(self) -> None:
        """A SQL warehouse runs in ANSI mode and fails a division, an integer
        division or a remainder by zero; DuckDB answers NULL. ``try_divide`` is the
        division that answers NULL on both."""
        for statement in (
            "SELECT n / (n - n) FROM IDENTIFIER(:table)",  # noqa: S608
            "SELECT sum(n) / (count(*) - count(*)) FROM IDENTIFIER(:table)",  # noqa: S608
            "SELECT 1.5 / 0",
            "SELECT n DIV (n - n) FROM IDENTIFIER(:table)",  # noqa: S608
        ):
            self.assert_refused(statement, "DIVIDE_BY_ZERO")
        for statement in (
            "SELECT n % (n - n) FROM IDENTIFIER(:table)",  # noqa: S608
            "SELECT mod(n, 0) FROM IDENTIFIER(:table)",  # noqa: S608
        ):
            self.assert_refused(statement, "REMAINDER_BY_ZERO")
        self.assertEqual(self.run_sql("SELECT n / n FROM IDENTIFIER(:table)"), [["1.0"], ["1.0"]])  # noqa: S608
        self.assertEqual(
            self.run_sql("SELECT try_divide(n, n - n) FROM IDENTIFIER(:table)"),  # noqa: S608
            [[None], [None]],
        )
        self.assertEqual(
            self.run_sql("SELECT n % 2, n DIV 2 FROM IDENTIFIER(:table) ORDER BY n"),  # noqa: S608
            [["1", "0"], ["0", "1"]],
        )

    def test_another_error_in_a_statement_that_divides_is_not_called_a_division(self) -> None:
        """DuckDB quotes the statement in the errors of its binder and its catalog,
        and the translated statement holds the names of the refusals."""
        for statement in (
            "SELECT nosuchcolumn / 2 FROM IDENTIFIER(:table)",  # noqa: S608
            "SELECT n / 2 FROM `c`.`s`.`nosuchtable`",
            "SELECT nosuchfunction(n) / 2 FROM IDENTIFIER(:table)",  # noqa: S608
            "SELECT split(source, ',')[0], nosuchcolumn FROM IDENTIFIER(:table)",  # noqa: S608
            "SELECT 'DIVIDE_BY_ZERO' AS label, nosuchcolumn FROM IDENTIFIER(:table)",  # noqa: S608
            "SELECT CAST(nosuchcolumn AS INT) % 2 FROM IDENTIFIER(:table)",  # noqa: S608
        ):
            with self.subTest(statement=statement):
                with self.assertRaises(duckdb.Error) as raised:
                    self.run_sql(statement)
                self.assertNotIsInstance(raised.exception, duckdb.InvalidInputException)

    def test_a_cast_is_made_as_a_warehouse_makes_it(self) -> None:
        """A fraction cast to a whole number is cut where DuckDB rounds it. Text is
        a whole number only as digits under a sign and a date only in ISO form:
        CAST refuses other text and try_cast answers NULL, where DuckDB reads
        '1.5' as 2 and '2026/11/02' as a date."""
        self.assertEqual(
            self.run_sql(
                "SELECT CAST(1.5 AS INT), CAST(-1.5 AS INT), CAST(1.7 AS BIGINT), "
                "CAST(CAST(2.5 AS DOUBLE) AS INT), CAST(1.9 AS SMALLINT), CAST(true AS INT), "
                "CAST(' 7 ' AS INT), CAST('+7' AS BIGINT), CAST(n AS INT), CAST(NULL AS INT) "
                "FROM IDENTIFIER(:table) WHERE source = 'a'"  # noqa: S608
            ),
            [["1", "-1", "1", "2", "1", "1", "7", "7", "1", None]],
        )
        self.assertEqual(
            self.run_sql(
                "SELECT try_cast('1.5' AS INT), try_cast('x' AS INT), try_cast('1e3' AS INT), "
                "try_cast('7.0' AS BIGINT), try_cast('' AS INT), try_cast('1_000' AS INT), "
                "try_cast('true' AS INT), try_cast('1.5' AS DOUBLE), "
                "try_cast('1.5' AS DECIMAL(10, 0))"
            ),
            [[None, None, None, None, None, None, None, "1.5", "2"]],
        )
        self.assertEqual(
            self.run_sql(
                "SELECT try_cast('2026/11/02' AS DATE), try_to_date('2026/11/02'), "
                "try_to_timestamp('2026/11/02'), try_cast('2026' AS DATE), "
                "try_cast('2026-11' AS DATE), try_cast('2026-11-2' AS DATE), "
                "try_cast(' 2026-11-02 ' AS DATE), CAST('2026-11-02T23:30:00-05:00' AS DATE), "
                "try_cast('2026-11' AS TIMESTAMP)"
            ),
            [
                [
                    None,
                    None,
                    None,
                    "2026-01-01",
                    "2026-11-01",
                    "2026-11-02",
                    "2026-11-02",
                    "2026-11-02",
                    "2026-11-01T00:00:00.000Z",
                ]
            ],
        )
        for statement in (
            "SELECT CAST('1.5' AS INT)",
            "SELECT CAST(:text AS BIGINT)",
            "SELECT CAST('2026/11/02' AS DATE)",
            "SELECT to_date('2026/11/02')",
            "SELECT CAST('2026-11-02xyz' AS DATE)",
            "SELECT CAST('2026/11/02 06:00:00' AS TIMESTAMP)",
            "SELECT to_timestamp('02.11.2026')",
        ):
            self.assert_refused(statement, "CAST_INVALID_INPUT", text="1.5")

    def test_text_that_names_an_offset_is_the_instant_it_names(self) -> None:
        """A SQL warehouse's session is in UTC and a timestamp is an instant;
        DuckDB reads the same text and drops the offset."""
        self.assertEqual(
            self.run_sql(
                "SELECT CAST('2026-11-02T06:00:00+02:00' AS TIMESTAMP), "
                "to_timestamp('2026-11-02T06:00:00+02:00'), "
                "try_to_timestamp('2026-11-02T06:00:00+02:00'), "
                "try_cast('2026-11-02T06:00:00-05:00' AS TIMESTAMP), "
                "CAST('2026-11-02T06:00:00Z' AS TIMESTAMP), "
                "CAST('2026-11-02 06:00:00' AS TIMESTAMP), CAST('2026-11-02' AS TIMESTAMP)"
            ),
            [
                [
                    "2026-11-02T04:00:00.000Z",
                    "2026-11-02T04:00:00.000Z",
                    "2026-11-02T04:00:00.000Z",
                    "2026-11-02T11:00:00.000Z",
                    "2026-11-02T06:00:00.000Z",
                    "2026-11-02T06:00:00.000Z",
                    "2026-11-02T00:00:00.000Z",
                ]
            ],
        )

    def test_a_timestamp_is_answered_as_a_warehouse_writes_one(self) -> None:
        """In UTC, to the millisecond with what is finer cut off, and with a
        ``Z``, as a SQL warehouse wrote each on 2026-12-20; a date as its day."""
        self.assertEqual(
            self.run_sql(
                "SELECT CAST('2026-11-02 06:00:00.123987' AS TIMESTAMP), "
                "CAST('2026-11-02 06:00:00.000999' AS TIMESTAMP), "
                "CAST('2026-11-02 06:00:00' AS TIMESTAMP), CAST('2026-11-02' AS DATE)"
            ),
            [
                [
                    "2026-11-02T06:00:00.123Z",
                    "2026-11-02T06:00:00.000Z",
                    "2026-11-02T06:00:00.000Z",
                    "2026-11-02",
                ]
            ],
        )

    def test_a_slice_counts_from_one(self) -> None:
        self.assertEqual(
            self.run_sql(
                "SELECT slice(array(1, 2, 3), 1, 2), slice(array(1, 2, 3), -2, 2), "
                "slice(array(1, 2, 3), 2, 9), slice(array(1, 2, 3), 1, 0), "
                "slice(array(1, 2, 3), 5, 1)"
            ),
            [["[1,2]", "[2,3]", "[2,3]", "[]", "[]"]],
        )
        self.assert_refused("SELECT slice(array(1, 2, 3), 0, 1)", "INVALID_PARAMETER_VALUE.START")
        self.assert_refused(
            "SELECT slice(array(1, 2, 3), CAST(n AS INT) - 1, 1) FROM IDENTIFIER(:table) "  # noqa: S608
            "WHERE source = 'a'",
            "INVALID_PARAMETER_VALUE.START",
        )
        self.assert_refused("SELECT slice(array(1, 2, 3), 1, -1)", "INVALID_PARAMETER_VALUE.LENGTH")

    def test_a_where_that_names_a_column_of_the_select_list(self) -> None:
        """DuckDB resolves a name in WHERE against the select list when FROM has no
        such column; a SQL warehouse does not."""
        for statement in (
            "SELECT n AS x FROM IDENTIFIER(:table) WHERE x = 1",  # noqa: S608
            "SELECT count(*) FROM (SELECT n + 1 AS m FROM IDENTIFIER(:table) WHERE m > 1) s",  # noqa: S608
            "INSERT INTO IDENTIFIER(:table) SELECT source, n + 1 AS m FROM IDENTIFIER(:table) "  # noqa: S608
            "WHERE m > 5",
            "DELETE FROM IDENTIFIER(:table) WHERE n IN "  # noqa: S608
            "(SELECT n * 2 AS twice FROM IDENTIFIER(:table) WHERE twice = 2)",
        ):
            self.assert_refused(statement, "UNRESOLVED_COLUMN.WITH_SUGGESTION")
        self.assertEqual(self.rows(), [("a", 1), ("b", 2)])
        taken = self.run_sql(
            "SELECT upper(source) AS source, n AS x, n + 1 AS y FROM IDENTIFIER(:table) "  # noqa: S608
            "WHERE source = 'a' AND n = 1"
        )
        self.assertEqual(taken, [["A", "1", "2"]])
        # Where a warehouse does take a name of the select list.
        grouped = self.run_sql(
            "SELECT source AS s2, sum(n) AS total FROM IDENTIFIER(:table) GROUP BY s2 "  # noqa: S608
            "HAVING total > 1 ORDER BY total"
        )
        self.assertEqual(grouped, [["b", "2"]])
        with self.assertRaisesRegex(DeltaRefusal, "UNRESOLVED_COLUMN"):
            self.warehouse.execute(
                "CREATE VIEW IF NOT EXISTS IDENTIFIER(:view) AS "
                "SELECT n AS x FROM `c`.`s`.`t` WHERE x = 1",
                {"view": "`c`.`s`.`v`"},
            )

    def test_a_limit_given_as_a_parameter(self) -> None:
        """A parameter is text, and a SQL warehouse takes no text for a LIMIT."""
        ordered = "SELECT n FROM IDENTIFIER(:table) ORDER BY n "  # noqa: S608
        self.assert_refused(ordered + "LIMIT :n", "INVALID_LIMIT_LIKE_EXPRESSION.DATA_TYPE", n="1")
        self.assert_refused(
            ordered + "LIMIT 1 OFFSET :n", "INVALID_LIMIT_LIKE_EXPRESSION.DATA_TYPE", n="1"
        )
        self.assertEqual(self.run_sql(ordered + "LIMIT CAST(:n AS INT)", n="1"), [["1"]])

    def test_what_only_duckdb_takes(self) -> None:
        for statement, named in (
            ("SELECT * EXCLUDE (source) FROM IDENTIFIER(:table)", "PARSE_SYNTAX_ERROR"),  # noqa: S608
            ("SELECT CAST(1 AS HUGEINT)", "UNSUPPORTED_DATATYPE"),
            ("SELECT [1, 2, 3]", "PARSE_SYNTAX_ERROR"),
            ("INSERT OR REPLACE INTO IDENTIFIER(:table) VALUES ('a', 9)", "PARSE_SYNTAX_ERROR"),
            ("SELECT * FROM IDENTIFIER(:table) USING SAMPLE 1", "PARSE_SYNTAX_ERROR"),  # noqa: S608
            ("PIVOT IDENTIFIER(:table) ON source USING sum(n)", "PARSE_SYNTAX_ERROR"),
            ("SELECT * FROM read_csv('/tmp/x.csv')", "UNRESOLVABLE_TABLE_VALUED_FUNCTION"),
            ("SELECT list(n) FROM IDENTIFIER(:table)", "UNRESOLVED_ROUTINE"),  # noqa: S608
            ("SELECT $1", "PARSE_SYNTAX_ERROR"),
        ):
            self.assert_refused(statement, named)
        self.assertEqual(self.rows(), [("a", 1), ("b", 2)])
        self.assertEqual(
            self.run_sql("SELECT * EXCEPT (source) FROM IDENTIFIER(:table) ORDER BY n"),  # noqa: S608
            [["1"], ["2"]],
        )

    def test_an_identifier_that_is_more_than_a_name(self) -> None:
        """IDENTIFIER() takes a name; the model writes the value into the statement
        DuckDB runs, so it refuses what a name cannot be."""
        select = "SELECT n FROM IDENTIFIER(:table) ORDER BY n"  # noqa: S608
        for value in (
            f"{self.TABLE} WHERE 1 = 0",
            "(SELECT 99 AS n)",
            f"{self.TABLE}; DROP TABLE x",
            f"{self.TABLE} --",
            "",
        ):
            with self.subTest(value=value):
                with self.assertRaises(DeltaRefusal) as refused:
                    self.warehouse.execute(select, {"table": value})
                self.assertTrue(str(refused.exception).startswith("PARSE_SYNTAX_ERROR: "))
        with self.assertRaisesRegex(DeltaRefusal, "^IDENTIFIER_TOO_MANY_NAME_PARTS: "):
            self.warehouse.execute(select, {"table": "a.b.c.d"})
        for value in (self.TABLE, "c.s.t"):
            with self.subTest(value=value):
                self.assertEqual(self.warehouse.execute(select, {"table": value}), [["1"], ["2"]])

    def test_a_fraction_stored_in_a_whole_number_column(self) -> None:
        """A SQL warehouse cuts the fraction, storing 1 for 1.7, and DuckDB rounds
        it to 2. The model refuses the statement, which is to cast the value."""
        for statement in (
            "INSERT INTO IDENTIFIER(:table) VALUES ('c', 1.7)",
            "INSERT INTO IDENTIFIER(:table) SELECT 'c', n / 2 FROM IDENTIFIER(:table)",  # noqa: S608
            "INSERT INTO IDENTIFIER(:table) (n, source) SELECT 0.5, 'c'",
            "INSERT INTO IDENTIFIER(:table) BY NAME SELECT CAST(0.5 AS DOUBLE) AS n, 'c' AS source",
            "UPDATE IDENTIFIER(:table) SET n = n + 0.9 WHERE source = 'a'",  # noqa: S608
            "MERGE INTO IDENTIFIER(:table) t USING (SELECT 'a' AS source, 2.9 AS n) s "
            "ON t.source = s.source WHEN MATCHED THEN UPDATE SET n = s.n",
            "MERGE INTO IDENTIFIER(:table) t USING (SELECT 'z' AS source, 2.9 AS n) s "
            "ON t.source = s.source WHEN NOT MATCHED THEN INSERT (source, n) "
            "VALUES (s.source, s.n)",
            "MERGE INTO IDENTIFIER(:table) t USING (SELECT 'z' AS source, 2.9 AS n) s "
            "ON t.source = s.source WHEN NOT MATCHED THEN INSERT *",
        ):
            with (
                self.subTest(statement=statement),
                self.assertRaisesRegex(DeltaRefusal, "whole-number column n"),
            ):
                self.run_sql(statement)
        self.assertEqual(self.rows(), [("a", 1), ("b", 2)])
        self.run_sql("INSERT INTO IDENTIFIER(:table) VALUES ('c', CAST(1.7 AS BIGINT))")
        self.run_sql("UPDATE IDENTIFIER(:table) SET n = CAST(n + 0.9 AS BIGINT) WHERE source = 'a'")  # noqa: S608
        self.run_sql(
            "MERGE INTO IDENTIFIER(:table) t USING (SELECT 'b' AS source, 5 AS n) s "
            "ON t.source = s.source WHEN MATCHED THEN UPDATE SET n = s.n"
        )
        self.assertEqual(self.rows(), [("a", 1), ("b", 5), ("c", 1)])


class TestModuleStatements(DialectTestCase):
    def test_every_module_statement_parses(self) -> None:
        self.assert_parse(module_statements())


class TestCanonicalPipeline(DialectTestCase):
    executed: List[str]

    @classmethod
    def setUpClass(cls) -> None:
        logging.disable(logging.CRITICAL)
        try:
            platform = Platform()
            for run in RUNS:
                platform.sync(run, job=run == 2)
        finally:
            logging.disable(logging.NOTSET)
        cls.executed = list(dict.fromkeys(platform.warehouse.executed))

    def test_every_statement_the_five_tasks_run_parses(self) -> None:
        self.assert_parse({f"executed[{i}]": sql for i, sql in enumerate(self.executed)})

    def test_the_run_covered_the_gold_views_and_the_metric_views(self) -> None:
        self.assertTrue(any(_METRIC_VIEW.match(sql) for sql in self.executed))
        self.assertTrue(
            any(
                sql.startswith("ALTER VIEW IDENTIFIER(:view) AS SELECT")
                or sql.startswith("ALTER VIEW IDENTIFIER(:view) AS WITH")
                for sql in self.executed
            )
        )
        self.assertTrue(any(sql.startswith("MERGE INTO") for sql in self.executed))


class TestReadModelAndEvidence(DialectTestCase):
    def test_every_read_model_statement_parses(self) -> None:
        statements: Dict[str, str] = {}
        for table, (_, view) in read_model_tables.TABLES.items():
            quoted_table = f"`main`.`ardoq_sync`.`{table}`"
            statements[f"{table} create"] = read_model._create_table(table)
            statements[f"{table} source"] = read_model._source_query(table)
            statements[f"{table} merge"] = read_model._merge(table)
            statements[f"{view} view"] = read_model._view(table, quoted_table)
        self.assert_parse(statements)

    def test_every_read_model_view_runs_and_selects_its_columns(self) -> None:
        for table, (columns, view) in read_model_tables.TABLES.items():
            with self.subTest(view=view), closing(sqlite3.connect(":memory:")) as connection:
                connection.execute(f"CREATE TABLE t ({', '.join(n for n, _ in columns)})")
                for run in ("20261101T000000Z-1", "20261102T000000Z-2"):
                    values = [run if name == "run_id" else f"{name}-{run}" for name, _ in columns]
                    marks = ", ".join("?" for _ in columns)
                    connection.execute(f"INSERT INTO t VALUES ({marks})", values)  # noqa: S608
                cursor = connection.execute(read_model._view(table, '"t"', '"t"'))
                selected = [d[0] for d in cursor.description]
                rows = cursor.fetchall()
                self.assertEqual(selected, [n for n, _ in columns if n != "published_at"])
                expected = 1 if table in read_model._NEWEST_RUN_OF else 2
                self.assertEqual(len(rows), expected)

    def test_the_platform_metric_view_parses(self) -> None:
        metric = read_model_tables.platform_sync_slo("main", "ardoq_sync")
        self.assertEqual(metric_view_problems(metric.yaml()), [])

    def test_every_evidence_view_parses(self) -> None:
        self.assert_parse(
            {view.name: view.body("`main`.`ardoq_sync`.`evidence`") for view in EVIDENCE_VIEWS}
        )


class TestApiQueries(DialectTestCase):
    def test_every_catalog_page_query_parses(self) -> None:
        repository = UnityCatalogRepository(
            lambda sql, parameters: [],
            "c.s.v_catalog_items",
            CATALOG_COLUMNS,
            scope={"source_id": "AWS"},
            constants={"source_id": "aws"},
        )
        statements: Dict[str, str] = {}
        for raw in QUERIES:
            query = parse_query(QueryParams(raw), CATALOG_SPEC, CODEC, "/catalog")
            statements[raw] = repository.build(query)[0]
        self.assert_parse(statements)

    def test_every_read_the_api_makes_parses(self) -> None:
        warehouse = FakeWarehouse([])
        data = UnityCatalogData(warehouse, "main.ardoq", "arch.04_gold_architecture")
        query = Query(filters=(), sort=(SortKey("id"),), limit=10)
        after = Query(filters=(), sort=(SortKey("id", True),), limit=10, after=("x",))

        async def read_everything() -> None:
            await data.source_records()
            await data.backups("ws-1").fetch(query)
            await data.backup("ws-1", "b-1")
            await data.evidence().fetch(after)
            await data.data_quality_exceptions().fetch(query)
            await data.data_quality_exceptions().fetch(after)
            for rotation_read in (data.site_rotations(), data.site_rotation_compliance()):
                await rotation_read.fetch(query)
                await rotation_read.fetch(after)
            await data.evidence_record("e-1")
            await data.evidence_record("e-1", frozenset({"site_rotation"}))
            await data.latest_evidence("threat_intel")
            await data.run_results("r-1")
            await data.recent_run_results(10)
            await data.environments()

        asyncio.run(read_everything())
        statements = {f"call[{i}]": sql for i, (sql, _) in enumerate(warehouse.calls)}
        self.assertGreaterEqual(len(statements), 15)
        self.assert_parse(statements)

    def test_every_read_the_api_makes_runs_against_the_views_definitions(self) -> None:
        """Parsing proves the syntax; running proves every column a statement names
        is one its view has."""
        connection = connection_with_views()

        def create(statement: str, flat: str) -> None:
            ddl = re.sub(r"\) (COMMENT|TBLPROPERTIES|USING) .*$", ")", statement, flags=re.S)
            connection.execute(for_duckdb(ddl.replace("IDENTIFIER(:table)", f"`{flat}`")))

        for table, (_, view) in read_model_tables.TABLES.items():
            create(read_model._create_table(table), f"ardoq__{table}")
            body = read_model._view(table, f"`main`.`ardoq`.`{table}`")
            connection.execute(f'CREATE VIEW "ardoq__{view}" AS {for_duckdb(body)}')
        create(unity_catalog._CREATE_CATALOG_ITEMS, f"ardoq__{read_surface.TABLE_CATALOG_ITEMS}")
        create(unity_catalog._CREATE_SYNC_RUNS, f"ardoq__{read_surface.TABLE_SYNC_RUNS}")
        publisher = unity_catalog.UnityCatalogPublisher.__new__(unity_catalog.UnityCatalogPublisher)
        publisher.schema_name = "main.ardoq"
        for view, body in publisher._view_definitions().items():
            connection.execute(f'CREATE VIEW "ardoq__{view}" AS {for_duckdb(body)}')

        ran: List[str] = []

        class RunningWarehouse(FakeWarehouse):
            def execute(
                self,
                statement: str,
                parameters: Optional[Mapping[str, str]] = None,
                cancel_event: Any = None,
            ) -> List[List[Any]]:
                values = dict(parameters or {})
                if statement == COLUMNS_READ:
                    # The information schema shows nothing here, so every
                    # column is read by name, which is what this test is for.
                    return []

                def quoted_name(match: "re.Match[str]") -> str:
                    value = values[match.group(1)]
                    return value if value.startswith("`") else f"`{'`.`'.join(value.split('.'))}`"

                translated = for_duckdb(_IDENTIFIER_CLAUSE.sub(quoted_name, statement))
                used = set(re.findall(r"\$([a-z_][a-z0-9_]*)", translated))
                connection.cursor().execute(
                    translated, {name: value for name, value in values.items() if name in used}
                ).fetchall()
                ran.append(statement)
                return []

        data = UnityCatalogData(RunningWarehouse([]), "main.ardoq", f"arch.{SCHEMAS.gold}")
        first = Query(filters=(), sort=(SortKey("id"),), limit=10)
        after = Query(filters=(), sort=(SortKey("id", True),), limit=10, after=("x",))
        by_time = Query(
            filters=(),
            sort=(SortKey("created_at", True), SortKey("id")),
            limit=10,
            after=(datetime(2026, 11, 1, tzinfo=timezone.utc), "x"),
        )

        async def read_everything() -> None:
            await data.source_records()
            for query in (first, after, by_time):
                await data.backups("ws-1").fetch(query)
                await data.evidence().fetch(query)
            await data.backup("ws-1", "b-1")
            await data.data_quality_exceptions().fetch(first)
            await data.data_quality_exceptions().fetch(after)
            for name in ("rotation_type", "dog_tag_apm", "to_site", "observed_at"):
                await data.site_rotations().fetch(replace(first, sort=(SortKey(name), *first.sort)))
            for name in ("application_criticality", "days_since_last_rotation"):
                await data.site_rotation_compliance().fetch(
                    replace(first, sort=(SortKey(name, True), *first.sort))
                )
            for rotation_read in (data.site_rotations(), data.site_rotation_compliance()):
                await rotation_read.fetch(after)
                await rotation_read.fetch(
                    replace(first, filters=(Filter("dog_tag_apm", Op.IN, ("APM00001",)),))
                )
            await data.evidence_record("e-1")
            await data.evidence_record("e-1", frozenset({"site_rotation"}))
            await data.latest_evidence("threat_intel")
            await data.run_results("r-1")
            await data.recent_run_results(10)
            await data.environments()
            catalog = data.catalog("aws")
            assert catalog is not None
            for raw in QUERIES:
                await catalog.fetch(parse_query(QueryParams(raw), CATALOG_SPEC, CODEC, "/catalog"))

        asyncio.run(read_everything())
        self.assertGreaterEqual(len(ran), 26 + len(QUERIES))


class TestGenieSpaces(unittest.TestCase):
    def test_every_join_snippet_and_example_parses(self) -> None:
        for persona in PERSONAS:
            space = genie_space(persona, "arch", SCHEMAS, "inventory")
            for where, text in _sql_of(space, persona):
                with self.subTest(persona=persona, where=where):
                    if text.startswith("--") and text.endswith("--"):
                        continue
                    found = problems(text) if _STATEMENT.match(text) else expression_problems(text)
                    self.assertEqual(found, [], text)


def _canonical_tables() -> Dict[str, str]:
    """Each relation the Gold, data quality and evidence views read, by its flat
    name, with the statement the engine creates it with."""
    tables = {
        f"{SCHEMAS.silver_cleansed}__{token}_clean": bronze_silver.CREATE_CLEAN
        for token in SOURCE_TABLE_TOKENS.values()
    }
    tables.update(
        {
            f"{SCHEMAS.silver_cleansed}__quarantine_items": bronze_silver.CREATE_QUARANTINE,
            f"{SCHEMAS.silver_cleansed}__canonical_batches_clean": bronze_silver.CREATE_BATCH_LOG,
            f"{SCHEMAS.silver_cleansed}__finops_costs_clean": finops.CREATE_FINOPS_CLEAN,
            f"{SCHEMAS.silver_canonical}__canonical_entity": survivorship.CREATE_CANONICAL_ENTITY,
            f"{SCHEMAS.silver_canonical}__canonical_entity_survivorship_candidates": (
                survivorship.CREATE_SNAPSHOT_CANDIDATES
            ),
            f"{SCHEMAS.silver_canonical}__canonical_entity_survivorship_quarantine": (
                survivorship.CREATE_SNAPSHOT_QUARANTINE
            ),
            f"{SCHEMAS.silver_canonical}__canonical_relationship": CREATE_CANONICAL_RELATIONSHIP,
            f"{SCHEMAS.silver_canonical}__entity_merge_history": identity.CREATE_HISTORY,
            f"{SCHEMAS.silver_canonical}__entity_xref": identity.CREATE_XREF,
            f"{SCHEMAS.gold}__dim_entity": gold_reconciliation.CREATE_DIM_ENTITY,
            f"{SCHEMAS.gold}__fact_entity_exposures": gold_reconciliation.CREATE_EXPOSURES_FACT,
            f"{SCHEMAS.gold}__fact_entity_relationships": (
                gold_reconciliation.CREATE_RELATIONSHIPS_FACT
            ),
            f"{SCHEMAS.gold}__fact_entity_finops_costs": finops.CREATE_FINOPS_FACT,
            f"{SCHEMAS.gold}__fact_data_quality_dimension_scores": CREATE_DIMENSIONS_TABLE,
            f"{SCHEMAS.gold}__fact_data_quality_exceptions": CREATE_EXCEPTIONS_TABLE,
            "ardoq_sync__evidence": read_model._create_table(read_surface.TABLE_EVIDENCE),
        }
    )
    tables.update({f"{SCHEMAS.gold}__{r.name}": ddl for r, ddl, _ in rotation_ledger().tables()})
    return tables


def rotation_ledger() -> SiteRotationLedger:
    """The rotation ledger, for its statements alone: it is given no warehouse."""
    return SiteRotationLedger(cast(SqlWarehouseClient, None), "arch", SCHEMAS)


def connection_with_views() -> "duckdb.DuckDBPyConnection":
    """A DuckDB database holding every canonical table, created from the engine's
    statements, and every Gold and data quality view, created from its bodies."""
    connection = connect()
    for name, statement in _canonical_tables().items():
        # The comment and table properties are Databricks's own.
        ddl = re.sub(r"\) COMMENT '.*$", ")", statement, flags=re.S)
        connection.execute(for_duckdb(ddl.replace("IDENTIFIER(:table)", f"`{name}`")))
    views = [
        *gold_reconciliation.view_definitions("arch", SCHEMAS).items(),
        *((relation.name, body) for relation, body, _ in data_quality_views("arch", SCHEMAS)),
        *((relation.name, body) for relation, body, _ in rotation_ledger().views()),
    ]
    for name, body in views:
        connection.execute(f'CREATE VIEW "{SCHEMAS.gold}__{name}" AS {for_duckdb(body)}')
    return connection


def sample_envelopes() -> List[Tuple[str, str, str, Dict[str, Any]]]:
    """An envelope of each category the evidence views read, as its writer builds
    it, with one written before ADR 0029 and one before ADR 0030: the evidence ID,
    the category, the source and the content."""
    # 1. PolicyReport.to_dict() (with "location") + pre-ADR-0029 without cccControlIds
    policy_report = PolicyReport(
        violations=[
            Violation(
                rule="approved-technology",
                severity="error",
                message="Deprecated technology",
                element_id="api-svc",
                location="manifest.yaml:12",
                ccc_control_ids=("CCC.Core.C01",),
                aigf_control_ids=("MI-03", "MI-17"),
            )
        ]
    )
    policy_content = {
        **policy_report.to_dict(),
        "riskPolicy": {"elevated": 3, "exceptionsExpiring30d": 1},
        "riskPolicyViolations": [
            {"riskId": "RISK-01", "message": "Unmitigated critical risk", "extra": "ignored"}
        ],
    }
    legacy_policy_content = {
        "violations": [
            {
                "rule": "owner-required",
                "severity": "warning",
                "message": "Missing owner",
                "elementId": "legacy-svc",
                "location": "manifest.yaml:4",
            }
        ]
    }
    # 2. DriftReport.to_dict() + pre-ADR-0029 resiliency finding without cccControlIds
    drift_report = DriftReport(
        generated_at="2026-11-01T00:00:00Z",
        providers_evaluated=["aws"],
        phantom=[
            {"elementId": "db-node", "provider": "aws", "resourceId": "orders-db", "extra": 1}
        ],
        shadow=[
            {
                "provider": "aws",
                "resourceId": "i-shadow",
                "name": "rogue",
                "resourceType": "EC2",
            }
        ],
        shadow_total=1,
        configuration=[
            {
                "elementId": "app-node",
                "attribute": "region",
                "declared": "us-east-1",
                "actual": "us-west-2",
                "note": "Region mismatch",
            }
        ],
        resiliency_drift=[
            {
                "elementId": "db-node",
                "provider": "aws",
                "resourceId": "orders-db",
                "property": "multiZone",
                "expected": "true",
                "actual": "false",
                "severity": "high",
                "cccControlIds": ["CCC.RDBMS.C05"],
                "aigfControlIds": ["MI-14"],
            },
            {
                "elementId": "legacy-db",
                "provider": "aws",
                "resourceId": "legacy-rds",
                "property": "encryptionAtRest",
                "expected": "true",
                "actual": "false",
                "severity": "high",
            },
        ],
        resiliency_not_observable=[
            {
                "elementId": "vm-node",
                "provider": "vmware",
                "resourceId": "vm-1",
                "property": "backup",
                "expected": "daily",
                "reason": "vCenter reports no backup policy",
            }
        ],
    )
    # 3. Real ThreatIntelReport.to_evidence() (includes extra providerId, description, cpes)
    intel_obj = IntelObject.build(
        provider="GTI",
        provider_id="vuln-1",
        kind="vulnerability",
        name="Log4Shell",
        description="Remote code execution",
        cve_id="CVE-2021-44228",
        cpes=("cpe:2.3:a:apache:log4j:2.14.1",),
        attributes={"exploitation_state": "Confirmed"},
    )
    threat_report = ThreatIntelReport(
        generated_at=datetime(2026, 11, 1, tzinfo=timezone.utc),
        providers=["GTI"],
        objects={intel_obj.key: intel_obj},
        exposures={
            Exposure(
                component_node_id="comp-1",
                intel_key=intel_obj.key,
                match="cpe",
                matched_on="cpe:2.3:a:apache:log4j:2.14.1",
            )
        },
        components_considered=1,
    )
    threat_content = threat_report.to_evidence()
    # 4. Sync data_quality_evidence + Canonical GoldDataQuality envelopes
    sq = SourceQuality("Azure")
    sq.add(NodeQuality(score=80, status="Incomplete", missing=("Owner",)))
    sync_dq_content = data_quality_evidence("20261101T000000Z-00000001", {"Azure": sq}, 2)
    canonical_dq_content = {
        "runId": "20261101T000000Z-00000001",
        "sources": [
            {
                "source_system": "ServiceNow",
                "active_entities": 10,
                "missing_owner_entities": 1,
                "unclassified_entities": 2,
                "defaulted_entities": 2,
                "quarantined_records": 0,
                "completeness_pct": 90.0,
                "validity_pct": 100.0,
                "uniqueness_pct": 100.0,
                "consistency_pct": 95.0,
                "accuracy_pct": 88.5,
                "timeliness_pct": 100.0,
                "overall_dq_score": 95.6,
            }
        ],
        "exceptions": [
            {"anomaly_code": "MISSING_DOG_TAG", "dama_dimension": "completeness", "count": 4}
        ],
    }
    # 5. The readiness envelope, with the checks as the judgement gives them.
    readiness_checks = [
        *judge_reports("production", ["Runtime Drift"], ["Runtime Drift", "Missing One"]),
        unconfigured_workspace("uat", requirement_for("oci")),
    ]
    readiness_content = {
        "runId": "20261101T000000Z-00000001",
        "summary": summarise(readiness_checks),
        "checks": [check.as_dict() for check in readiness_checks],
    }
    return [
        ("ev-pol-1", "architecture_policy", "ArchitectureAsCode", policy_content),
        ("ev-pol-2", "architecture_policy", "ArchitectureAsCode", legacy_policy_content),
        ("ev-drf-1", "architecture_drift", "ArchitectureAsCode", drift_report.to_dict()),
        ("ev-thr-1", "threat_intel", "GTI", threat_content),
        ("ev-dq-1", "data_quality", "SyncManager", sync_dq_content),
        ("ev-dq-2", "canonical_data_quality", "GoldDataQuality", canonical_dq_content),
        ("ev-rdy-1", EVIDENCE_CATEGORY, EVIDENCE_SOURCE, readiness_content),
    ]


class TestViewsRunInDuckDB(unittest.TestCase):
    """The data quality and evidence views use Spark functions
    SQLite lacks, so they were parsed but never run. DuckDB runs them, translated by
    sqlglot, over every table created from the engine's own statements."""

    connection: "duckdb.DuckDBPyConnection"

    @classmethod
    def setUpClass(cls) -> None:
        cls.connection = connection_with_views()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.connection.close()

    def columns_of(self, sql: str) -> List[str]:
        cursor = self.connection.execute(for_duckdb(sql))
        cursor.fetchall()
        return [column[0] for column in cursor.description]

    def test_every_data_quality_view_runs_with_its_declared_columns(self) -> None:
        for relation, _, _ in data_quality_views("arch", SCHEMAS):
            with self.subTest(view=relation.name):
                declared = [c for c, _ in DATA_QUALITY_VIEW_SEMANTICS[relation.name].columns]
                selected = self.columns_of(f"SELECT * FROM {relation.quoted}")  # noqa: S608
                self.assertEqual(selected, declared)

    def test_every_rotation_view_parses_and_runs_with_its_declared_columns(self) -> None:
        views = rotation_ledger().views()
        self.assertEqual(tuple(relation.name for relation, _, _ in views), ROTATION_VIEWS)
        for relation, body, semantics in views:
            with self.subTest(view=relation.name):
                self.assertEqual(problems(body), [], body[:300])
                selected = self.columns_of(f"SELECT * FROM {relation.quoted}")  # noqa: S608
                self.assertEqual(selected, [c for c, _ in semantics.columns])

    def test_the_exceptions_query_runs_with_the_rotation_findings(self) -> None:
        statement = data_quality_exceptions_refresh("arch", SCHEMAS, rotation=True)
        self.assertEqual(problems(statement), [], statement[:300])
        body = statement.removeprefix(EXCEPTIONS_REFRESH_OPENING).removesuffix(
            EXCEPTIONS_REFRESH_CLOSING
        )
        self.assertEqual(self.columns_of(body), list(EXCEPTION_COLUMNS))

    def test_the_dimension_scores_query_runs_and_equi_joins_conflicts(self) -> None:
        statement = data_quality_dimensions_refresh("arch", SCHEMAS)
        body = statement.removeprefix(DIMENSIONS_REFRESH_OPENING).removesuffix(
            DIMENSIONS_REFRESH_CLOSING
        )
        self.assertEqual(self.columns_of(body), list(DIMENSION_COLUMNS))
        self.assertNotIn("IN (r.source_enterprise_entity_id, r.target_enterprise_entity_id)", body)
        self.assertIn("ON ci.enterprise_entity_id = r.ci_id", body)

    def test_the_exceptions_query_runs_and_fills_the_table_s_columns(self) -> None:
        statement = data_quality_exceptions_refresh("arch", SCHEMAS)
        body = statement.removeprefix(EXCEPTIONS_REFRESH_OPENING).removesuffix(
            EXCEPTIONS_REFRESH_CLOSING
        )
        self.assertEqual(self.columns_of(body), list(EXCEPTION_COLUMNS))

    def _add_entity(
        self,
        entity_id: str,
        name: str,
        kind: str,
        sources: List[str],
        c4_level: Optional[str] = None,
    ) -> None:
        entity = f'"{SCHEMAS.silver_canonical}__canonical_entity"'
        listed = ", ".join(f"'{source}'" for source in sources)
        level_sql = f"'{c4_level}'" if c4_level is not None else "NULL"
        self.connection.execute(
            f"INSERT INTO {entity} (enterprise_entity_id, record_status, canonical_name, "  # noqa: S608
            "entity_type, c4_level, contributing_sources, _attr_provenance, first_seen_at, "
            f"last_seen_batch_id, updated_at) VALUES ('{entity_id}', 'ACTIVE', '{name}', "
            f"'{kind}', {level_sql}, [{listed}], MAP {{'canonical_name': '{sources[0]}'}}, "
            "TIMESTAMP '2026-11-01 00:00:00', 'b1', TIMESTAMP '2026-11-01 00:00:00')"
        )

    def test_the_scorecard_and_the_exceptions_run_over_rows_and_leave_drawings_out(self) -> None:
        entity = f'"{SCHEMAS.silver_canonical}__canonical_entity"'
        self._add_entity("ENT-app", "Orders", "application", ["ServiceNow"])
        self._add_entity("ENT-c4", "Orders API", "service", ["ArchitectureAsCode"], "Container")
        self._add_entity("ENT-shape", "Orders box", "lucidchartshape", ["Lucidchart"])
        self._add_entity("ENT-page", "Page 1", "lucidchartpage", ["Lucidchart"])
        self._add_entity("ENT-lib", "SQL Injection", "threat", ["IriusRiskLibrary"])
        for idx, meta_kind in enumerate(
            (
                "risk register",
                "risk",
                "reference pattern",
                "pattern building block",
                "technology catalogue",
                "technology standard",
            )
        ):
            self._add_entity(f"ENT-meta-{idx}", f"Meta {idx}", meta_kind, ["ArchitectureAsCode"])
        try:
            scorecard = f'"{SCHEMAS.gold}__vw_data_quality_entity_scorecard"'
            scored = self.connection.execute(
                f"SELECT enterprise_entity_id, data_quality_band, is_multi_source, "  # noqa: S608
                f"len(missing_attributes) FROM {scorecard} ORDER BY 1"
            ).fetchall()
            self.assertEqual([row[0] for row in scored], ["ENT-app", "ENT-c4"])
            self.assertEqual(scored[0][1:3], ("POOR", False))
            self.assertGreater(scored[0][3], 0)
            statement = data_quality_exceptions_refresh("arch", SCHEMAS)
            body = statement.removeprefix(EXCEPTIONS_REFRESH_OPENING).removesuffix(
                EXCEPTIONS_REFRESH_CLOSING
            )
            cursor = self.connection.execute(for_duckdb(body))
            columns = [column[0] for column in cursor.description]
            findings = [dict(zip(columns, row, strict=True)) for row in cursor.fetchall()]
            self.assertTrue(findings)
            self.assertEqual({f["enterprise_entity_id"] for f in findings}, {"ENT-app", "ENT-c4"})
            self.assertIn("CRITICAL_COMPLETENESS_GAP", {f["anomaly_code"] for f in findings})
            for finding in findings:
                self.assertIsInstance(finding["exception_id"], str)
        finally:
            self.connection.execute(f"DELETE FROM {entity}")  # noqa: S608

    def test_a_past_cost_follows_the_record_it_was_allocated_through(self) -> None:
        # On the view's own SQL: after a split the record's
        # crosswalk row names the new entity, and so does its cost.
        xref = f'"{SCHEMAS.silver_canonical}__entity_xref"'
        fact = f'"{SCHEMAS.gold}__fact_entity_finops_costs"'
        self.connection.execute(
            f"INSERT INTO {xref} VALUES ('ServiceNow', 'servicenow-app', 'ENT-new', "  # noqa: S608
            "'EXACT_DOG_TAG', 'b1', 'b2', NULL, TIMESTAMP '2026-11-02 00:00:00')"
        )
        self.connection.execute(
            f"INSERT INTO {fact} (finops_fact_id, batch_id, observed_at, "  # noqa: S608
            "original_enterprise_entity_id, enterprise_entity_id, is_unallocated, "
            "allocation_method, source_system, cost_record_id, currency_code, actual_cost, "
            "allocated_source_system, allocated_source_record_id) VALUES ('f1', 'b1', "
            "TIMESTAMP '2026-11-01 00:00:00', 'ENT-old', 'ENT-old', false, 'DOG_TAG_APM', "
            "'ServiceNow', 'apm', 'USD', 1, 'ServiceNow', 'servicenow-app'), ('f2', 'b1', "
            "TIMESTAMP '2026-11-01 00:00:00', 'ENT-old', 'ENT-old', false, 'DOG_TAG_APM', "
            "'ServiceNow', 'legacy', 'USD', 1, NULL, NULL)"
        )
        try:
            view = f'"{SCHEMAS.gold}__vw_fact_entity_finops_current"'
            rows = self.connection.execute(
                f"SELECT cost_record_id, enterprise_entity_id FROM {view} ORDER BY 1"  # noqa: S608
            ).fetchall()
            self.assertEqual(rows, [("apm", "ENT-new"), ("legacy", "ENT-old")])
        finally:
            self.connection.execute(f"DELETE FROM {fact}")  # noqa: S608
            self.connection.execute(f"DELETE FROM {xref}")  # noqa: S608

    def test_every_evidence_view_runs_with_its_declared_columns(self) -> None:
        for view in EVIDENCE_VIEWS:
            with self.subTest(view=view.name):
                selected = self.columns_of(view.body("`main`.`ardoq_sync`.`evidence`"))
                self.assertEqual(selected, [name for name, _ in view.columns])

    def test_an_exposure_reads_the_intel_object_its_key_names(self) -> None:
        # Every object names every field: DuckDB's cast of JSON to a struct refuses
        # a missing one, where Spark's from_json reads it as NULL.
        def intel(key: Optional[str], provider: str, cve: Optional[str], state: Optional[str]):
            attributes = {"exploitation_state": state} if state else {}
            return {"key": key, "provider": provider, "cveId": cve, "attributes": attributes}

        def exposure(component: str, key: str) -> Dict[str, str]:
            return {"component": component, "intel": key, "match": "cpe", "matchedOn": "cpe:x"}

        content = {
            "content": {
                "objects": [
                    intel("k1", "GTI", "CVE-2026-0001", "Wide"),
                    intel("k2", "Sentinel", None, None),
                    intel(None, "no key", None, None),
                ],
                "exposures": [exposure("c1", "k1"), exposure("c2", "k2"), exposure("c3", "gone")],
            }
        }
        self.connection.execute(
            'INSERT INTO "ardoq_sync__evidence" (evidence_id, category, source, created_at, '
            "sha256, signed, content) VALUES ('e1', 'threat_intel', 'GTI', "
            "TIMESTAMP '2026-11-01 00:00:00', 'abc', true, ?)",
            [json.dumps(content)],
        )
        view = next(v for v in EVIDENCE_VIEWS if v.name == "v_evidence_threat_exposures")
        try:
            rows = self.connection.execute(
                "SELECT component_id, provider, cve_id, intel_key, exploitation_state "  # noqa: S608
                f"FROM ({for_duckdb(view.body('`main`.`ardoq_sync`.`evidence`'))}) "
                "ORDER BY component_id"
            ).fetchall()
        finally:
            self.connection.execute('DELETE FROM "ardoq_sync__evidence"')
        self.assertEqual(
            rows,
            [
                ("c1", "GTI", "CVE-2026-0001", "k1", "Wide"),
                ("c2", "Sentinel", None, "k2", None),
                ("c3", None, None, "gone", None),
            ],
        )

    def test_all_four_evidence_views_return_non_empty_rows_on_real_and_legacy_envelopes(
        self,
    ) -> None:
        envelopes = sample_envelopes()
        for ev_id, category, src, body in envelopes:
            self.connection.execute(
                'INSERT INTO "ardoq_sync__evidence" (evidence_id, category, source, created_at, '
                "sha256, signed, content) VALUES (?, ?, ?, TIMESTAMP '2026-11-01 00:00:00', "
                "'sha', true, ?)",
                [ev_id, category, src, json.dumps({"content": body})],
            )
        by_name = {v.name: v for v in EVIDENCE_VIEWS}
        evidence_rel = "`main`.`ardoq_sync`.`evidence`"

        def view_sql(name: str) -> str:
            return for_duckdb(by_name[name].body(evidence_rel))

        try:
            pol_rows = self.connection.execute(
                "SELECT evidence_id, rule, element_id, risk_id, elevated_risks, "  # noqa: S608
                "ccc_control_ids, aigf_control_ids "
                f"FROM ({view_sql('v_evidence_policy_violations')}) ORDER BY evidence_id, rule"
            ).fetchall()
            self.assertEqual(
                pol_rows,
                [
                    (
                        "ev-pol-1",
                        "approved-technology",
                        "api-svc",
                        None,
                        3,
                        ["CCC.Core.C01"],
                        ["MI-03", "MI-17"],
                    ),
                    # A risk-policy violation and an envelope written before ADR 0030
                    # carry no mitigation.
                    ("ev-pol-1", "risk-mitigation", None, "RISK-01", 3, None, None),
                    ("ev-pol-2", "owner-required", "legacy-svc", None, None, None, None),
                ],
            )
            drift_rows = self.connection.execute(
                "SELECT drift_kind, element_id, resource_id, ccc_control_ids, "  # noqa: S608
                "aigf_control_ids "
                f"FROM ({view_sql('v_evidence_drift_findings')}) "
                "ORDER BY drift_kind, coalesce(element_id, resource_id)"
            ).fetchall()
            self.assertEqual(
                drift_rows,
                [
                    ("configuration", "app-node", None, None, None),
                    ("not_observable", "vm-node", "vm-1", None, None),
                    ("phantom", "db-node", "orders-db", None, None),
                    ("resiliency", "db-node", "orders-db", ["CCC.RDBMS.C05"], ["MI-14"]),
                    ("resiliency", "legacy-db", "legacy-rds", None, None),
                    ("shadow", None, "i-shadow", None, None),
                ],
            )
            threat_rows = self.connection.execute(
                "SELECT component_id, provider, cve_id, exploitation_state "  # noqa: S608
                f"FROM ({view_sql('v_evidence_threat_exposures')})"
            ).fetchall()
            self.assertEqual(threat_rows, [("comp-1", "GTI", "CVE-2021-44228", "Confirmed")])
            dq_rows = self.connection.execute(
                "SELECT category, source_id, scored_nodes, overall_dq_score, "  # noqa: S608
                f"anomaly_code, exception_count FROM ({view_sql('v_evidence_data_quality')}) "
                "ORDER BY evidence_id, coalesce(source_id, anomaly_code)"
            ).fetchall()
            self.assertEqual(
                dq_rows,
                [
                    ("data_quality", "Azure", 1, None, None, None),
                    ("canonical_data_quality", None, None, None, "MISSING_DOG_TAG", 4),
                    ("canonical_data_quality", "ServiceNow", None, 95.6, None, None),
                ],
            )
            readiness_rows = self.connection.execute(
                "SELECT evidence_id, signed, environment, workspace_role, check_kind, name, "  # noqa: S608
                f"status, required, use_cases FROM ({view_sql(READINESS_VIEW)}) "
                "ORDER BY environment, name"
            ).fetchall()
            self.assertEqual(
                readiness_rows,
                [
                    (
                        "ev-rdy-1",
                        True,
                        "production",
                        "",
                        "report",
                        "Missing One",
                        "missing",
                        True,
                        [],
                    ),
                    (
                        "ev-rdy-1",
                        True,
                        "production",
                        "",
                        "report",
                        "Runtime Drift",
                        "present",
                        True,
                        ["UC-06"],
                    ),
                    (
                        "ev-rdy-1",
                        True,
                        "uat",
                        "oci",
                        "workspace",
                        "OCI",
                        "not_configured",
                        True,
                        ["UC-06", "UC-13"],
                    ),
                ],
            )
        finally:
            self.connection.execute('DELETE FROM "ardoq_sync__evidence"')


def _as_the_warehouse_returns(value: Any) -> Any:
    """The SQL Statement API returns every value as text; DuckDB returns it typed."""
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


class TestMcpGoldQueriesRunInDuckDB(unittest.TestCase):
    """Every statement the MCP tools send to the warehouse, run against the Gold
    views as the engine defines them. A recording warehouse answers any column
    name; these statements named columns the views do not have, and passed."""

    connection: "duckdb.DuckDBPyConnection"
    statements: List[str]
    tools: ToolData
    CALLER = Caller("test", frozenset({SCOPE_READ, SCOPE_INTEL}))

    @classmethod
    def setUpClass(cls) -> None:
        cls.connection = connection_with_views()
        entity = f'"{SCHEMAS.silver_canonical}__canonical_entity"'
        history = f'"{SCHEMAS.silver_canonical}__entity_merge_history"'
        relationships = f'"{SCHEMAS.gold}__fact_entity_relationships"'
        cls.connection.execute(
            f"INSERT INTO {entity} (enterprise_entity_id, record_status, "  # noqa: S608
            "surviving_enterprise_id, canonical_name, entity_type, c4_level, csdm_class, "
            "dog_tag_apm, application_criticality, owner_email, pattern_role, tbm_sub_tower, "
            "exploitation_state, contributing_sources, _attr_provenance, first_seen_at, "
            "last_seen_batch_id, updated_at) VALUES "
            "('ENT-a', 'ACTIVE', NULL, 'Orders', 'application', 'Container', "
            "'Application Service', 'APM1', 'High', 'o@example.com', 'gateway', 'Database', "
            "'Wide', ['ServiceNow'], MAP {'canonical_name': 'ServiceNow'}, "
            "TIMESTAMP '2026-11-01 00:00:00', 'b1', TIMESTAMP '2026-11-01 00:00:00'), "
            "('ENT-old', 'MERGED', 'ENT-a', 'Orders (old)', 'application', 'Container', "
            "'Application Service', 'APM1', 'High', 'o@example.com', NULL, NULL, NULL, "
            "['AWS'], MAP {'canonical_name': 'AWS'}, TIMESTAMP '2026-10-01 00:00:00', 'b0', "
            "TIMESTAMP '2026-11-01 00:00:00'), "
            "('ENT-b', 'ACTIVE', NULL, 'Orders DB', 'database', 'Container', NULL, NULL, "
            "NULL, NULL, NULL, NULL, NULL, ['AWS'], MAP {'canonical_name': 'AWS'}, "
            "TIMESTAMP '2026-11-01 00:00:00', 'b1', TIMESTAMP '2026-11-01 00:00:00')"
        )
        cls.connection.execute(
            f"INSERT INTO {history} VALUES ('e1', 'ENT-old', 'ENT-a', 'MERGE', "  # noqa: S608
            "'EXACT_DOG_TAG', 'r1', TIMESTAMP '2026-11-01 00:00:00')"
        )
        cls.connection.execute(
            f"INSERT INTO {relationships} (relationship_id, relationship_type, "  # noqa: S608
            "original_source_enterprise_entity_id, original_target_enterprise_entity_id, "
            "source_enterprise_entity_id, target_enterprise_entity_id, record_status, "
            "contributing_sources, first_seen_at, last_seen_batch_id) VALUES "
            "('r1', 'Uses', 'ENT-old', 'ENT-b', 'ENT-old', 'ENT-b', 'ACTIVE', ['AWS'], "
            "TIMESTAMP '2026-11-01 00:00:00', 'b1')"
        )
        cls.connection.execute(
            f"UPDATE {entity} SET dog_tag_trmp = 'TRMP1' "  # noqa: S608
            "WHERE enterprise_entity_id = 'ENT-b'"
        )
        cls.connection.execute(
            f"UPDATE {entity} SET ai_risk_tier = 'HIGH', "  # noqa: S608
            "ai_approval_status = 'PHASE_2_REVIEW' WHERE enterprise_entity_id <> 'ENT-b'"
        )
        cls.connection.execute(
            f"UPDATE {entity} SET asset_lifecycle_state = 'IN_USE', "  # noqa: S608
            "license_compliance_status = 'NON_COMPLIANT', "
            "vr_remediation_status = 'PAST_DUE_TTR', vr_open_vit_count = 3, "
            "vr_critical_vit_count = 1, vr_overdue_sla_count = 1, vr_max_risk_score = 87 "
            "WHERE enterprise_entity_id = 'ENT-b'"
        )
        # Both facts were recorded against the retired ID, before the merge.
        cls.connection.execute(
            f'INSERT INTO "{SCHEMAS.gold}__fact_entity_finops_costs" '  # noqa: S608
            "(finops_fact_id, batch_id, observed_at, original_enterprise_entity_id, "
            "enterprise_entity_id, is_unallocated, allocation_method, source_system, "
            "cost_record_id, fiscal_period, currency_code, actual_cost, budget_cost) VALUES "
            "('f1', '20261101T000000Z', TIMESTAMP '2026-11-01 00:00:00', 'ENT-old', "
            "'ENT-old', false, 'DOG_TAG', 'ServiceNow', 'c1', '2026-11', 'USD', 1234.5600, "
            "2000.0000)"
        )
        cls.connection.execute(
            f'INSERT INTO "{SCHEMAS.gold}__fact_entity_exposures" '  # noqa: S608
            "(exposure_fact_id, batch_id, observed_at, original_enterprise_entity_id, "
            "enterprise_entity_id, source_system, source_record_id, provider, intel_key, "
            "intel_kind, cve_id, exploitation_state, match_method) VALUES "
            "('x1', '20261101T000000Z', TIMESTAMP '2026-11-01 00:00:00', 'ENT-old', "
            "'ENT-old', 'AWS', 'i-1', 'sentinel', 'CVE-2026-0001', 'cve', 'CVE-2026-0001', "
            "'Wide', 'CPE')"
        )
        cls.connection.execute(
            f'INSERT INTO "{SCHEMAS.gold}__fact_app_site_rotations" '  # noqa: S608
            "(rotation_id, rotation_type, dog_tag_apm, app_enterprise_entity_id, from_site, "
            "to_site, site_kind, batch_id, prior_batch_id, observed_at, active_workload_count, "
            "last_confirmed_at, soak_duration_hours, soak_batch_count, soak_frozen_at, "
            "min_soak_hours, evidence_id, evidence_sha256) VALUES "
            "('rot-1', 'REGION_FAILOVER', 'APM00007', 'ENT-old', 'eu-west-1', 'eu-central-1', "
            "'REGION', 'b1', 'b0', TIMESTAMP '2026-11-01 00:00:00', 3, "
            "TIMESTAMP '2026-11-02 06:30:00', 30.5, 6, TIMESTAMP '2026-11-02 12:00:00', 4, "
            "'ev-1', 'abc')"
        )
        cls.statements = []

        def execute(sql: str, parameters: Dict[str, str]) -> List[List[Any]]:
            values = dict(parameters)
            named = _IDENTIFIER_CLAUSE.sub(lambda match: values.pop(match.group(1)), sql)
            cls.statements.append(sql)
            # A cursor of its own: the tools run their reads on worker threads.
            cursor = cls.connection.cursor()
            try:
                statement = for_duckdb(named)
                cursor.execute(statement, values)
                zoned = [
                    column[0]
                    for column in cursor.description or ()
                    if str(column[1]) == "TIMESTAMP WITH TIME ZONE"
                ]
                if zoned:
                    # Fetching a zoned timestamp needs pytz, which nothing here installs.
                    casts = ", ".join(f'CAST("{name}" AS TIMESTAMP) AS "{name}"' for name in zoned)
                    cursor.execute(
                        f"SELECT * REPLACE ({casts}) FROM ({statement})",  # noqa: S608
                        values,
                    )
                rows = cursor.fetchall()
            finally:
                cursor.close()
            return [[_as_the_warehouse_returns(value) for value in row] for row in rows]

        cls.tools = ToolData(gold=GoldViews.over_warehouse(execute, f"arch.{SCHEMAS.gold}"))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.connection.close()

    def test_a_search_with_every_filter_runs_and_leaves_merged_ids_out(self) -> None:
        found: Any = asyncio.run(
            self.tools.search_canonical_entities(
                EntitySearch(
                    name="Orders",
                    csdm_class="Application Service",
                    c4_level="Container",
                    dog_tag_apm="APM1",
                    application_criticality="High",
                    owner_email="o@example.com",
                    ai_risk_tier="HIGH",
                    ai_approval_status="PHASE_2_REVIEW",
                ),
                self.CALLER,
            )
        )
        # ENT-old repeats its survivor's attributes in the view; it is not an entity.
        self.assertEqual([item["id"] for item in found["items"]], ["ENT-a"])
        self.assertEqual(found["items"][0]["record_status"], "ACTIVE")
        self.assertEqual(found["items"][0]["contributing_sources"], ["ServiceNow"])
        everything: Any = asyncio.run(
            self.tools.search_canonical_entities(EntitySearch(), self.CALLER)
        )
        self.assertEqual([item["id"] for item in everything["items"]], ["ENT-a", "ENT-b"])
        tagged: Any = asyncio.run(
            self.tools.search_canonical_entities(EntitySearch(dog_tag_trmp="TRMP1"), self.CALLER)
        )
        self.assertEqual([item["id"] for item in tagged["items"]], ["ENT-b"])
        for search, expected in (
            (EntitySearch(ai_risk_tier="HIGH"), ["ENT-a"]),
            (EntitySearch(ai_risk_tier="LOW"), []),
            (EntitySearch(ai_approval_status="PHASE_2_REVIEW"), ["ENT-a"]),
            (EntitySearch(ai_approval_status="APPROVED"), []),
        ):
            found = asyncio.run(self.tools.search_canonical_entities(search, self.CALLER))
            self.assertEqual([item["id"] for item in found["items"]], expected)
        self.assertEqual(everything["items"][0]["ai_risk_tier"], "HIGH")

    def test_the_rotation_tools_run_on_the_views_as_they_are_defined(self) -> None:
        reader = Caller("reader", frozenset({SCOPE_READ}))
        before = len(self.statements)
        moves: Any = asyncio.run(
            self.tools.list_app_site_rotations(
                RotationSearch(
                    dog_tag_apm="APM00007", rotation_type="REGION_FAILOVER", to_site="eu-central-1"
                ),
                reader,
            )
        )
        (move,) = moves["items"]
        self.assertEqual(move["id"], "rot-1")
        # The application was merged after the move: the view names its survivor.
        self.assertEqual(move["enterprise_entity_id"], "ENT-a")
        self.assertEqual(move["soak_duration_hours"], 30.5)
        self.assertTrue(move["soak_met"])
        self.assertFalse(move["soak_open"])
        self.assertEqual(move["active_workload_count"], 3)
        other: Any = asyncio.run(
            self.tools.list_app_site_rotations(
                RotationSearch(rotation_type="ZONE_ROTATION"), reader
            )
        )
        self.assertEqual(other["items"], [])
        for search in (
            RotationCompliance(),
            RotationCompliance(
                dog_tag_apm="APM00007",
                rotation_compliance_status="OVERDUE",
                application_criticality="High",
            ),
        ):
            found: Any = asyncio.run(self.tools.get_app_site_rotation_compliance(search, reader))
            self.assertEqual(found["has_more"], False)
        for sql in self.statements[before:]:
            self.assertIn("FROM IDENTIFIER(:p0)", sql)
            self.assertNotIn("APM00007", sql)
            self.assertNotIn("eu-central-1", sql)
            self.assertRegex(sql, r"LIMIT \d+$")
        self.assertEqual(len(self.statements) - before, 4)

    def test_the_asset_and_vulnerability_filters_run_on_the_view_as_it_is_defined(self) -> None:
        for search, expected in (
            (EntitySearch(asset_lifecycle_state="IN_USE"), ["ENT-b"]),
            (EntitySearch(asset_lifecycle_state="DISPOSED"), []),
            (EntitySearch(license_compliance_status="NON_COMPLIANT"), ["ENT-b"]),
            (EntitySearch(license_compliance_status="COMPLIANT"), []),
            (EntitySearch(vr_remediation_status="PAST_DUE_TTR"), ["ENT-b"]),
            (EntitySearch(vr_remediation_status="CLEAN"), []),
        ):
            with self.subTest(search=search.model_dump(exclude_none=True)):
                found: Any = asyncio.run(self.tools.search_canonical_entities(search, self.CALLER))
                self.assertEqual([item["id"] for item in found["items"]], expected)

    def test_the_vulnerability_columns_of_the_view_are_withheld_without_intel_read(self) -> None:
        reader = Caller("reader", frozenset({SCOPE_READ}))
        expected = {
            "vr_remediation_status": "PAST_DUE_TTR",
            "vr_open_vit_count": 3,
            "vr_critical_vit_count": 1,
            "vr_overdue_sla_count": 1,
            "vr_max_risk_score": 87,
        }
        self.assertEqual(set(expected), set(VR_ATTRIBUTES))
        for caller, shown in ((self.CALLER, expected), (reader, {})):
            with self.subTest(caller=caller.subject):
                listed: Any = asyncio.run(
                    self.tools.search_canonical_entities(
                        EntitySearch(asset_lifecycle_state="IN_USE"), caller
                    )
                )
                (item,) = listed["items"]
                # A summary holds none of them, whoever asks.
                self.assertFalse(set(VR_ATTRIBUTES) & set(item))
                self.assertEqual(item["id"], "ENT-b")
                one: Any = asyncio.run(
                    self.tools.get_canonical_entity(EntityLookup(entity_id="ENT-b"), caller)
                )
                entity = one["entity"]
                self.assertEqual(
                    {name: entity[name] for name in VR_ATTRIBUTES if name in entity}, shown
                )
                # What is no vulnerability column is read under sync.read.
                self.assertEqual(entity["license_compliance_status"], "NON_COMPLIANT")
        with self.assertRaisesRegex(ToolError, "requires scope: intel.read"):
            asyncio.run(
                self.tools.search_canonical_entities(
                    EntitySearch(vr_remediation_status="PAST_DUE_TTR"), reader
                )
            )

    def test_an_entity_is_read_with_its_relationships_costs_and_exposures(self) -> None:
        result: Any = asyncio.run(
            self.tools.get_canonical_entity(EntityLookup(entity_id="ENT-a"), self.CALLER)
        )
        entity = result["entity"]
        self.assertEqual(entity["surviving_enterprise_id"], "ENT-a")
        self.assertEqual((entity["pattern_role"], entity["tbm_sub_tower"]), ("gateway", "Database"))
        self.assertEqual(entity["attr_provenance"], {"canonical_name": "ServiceNow"})
        self.assertNotIn("first_seen_at", entity)
        # The relationship was asserted from the retired ID and follows its survivor.
        (downstream,) = result["downstream"]["items"]
        self.assertEqual(downstream["target_enterprise_entity_id"], "ENT-b")
        self.assertEqual(downstream["record_status"], "ACTIVE")
        self.assertEqual(result["upstream"]["items"], [])
        (cost,) = result["allocated_costs"]["items"]
        # The amount is the warehouse's own text: no float on the way out.
        self.assertEqual((cost["actual_cost"], cost["budget_cost"]), ("1234.5600", "2000.0000"))
        self.assertIs(cost["is_unallocated"], False)
        (exposure,) = result["exposures"]["items"]
        self.assertEqual((exposure["cve_id"], exposure["match_method"]), ("CVE-2026-0001", "CPE"))

    def test_a_retired_id_resolves_to_the_entity_it_is_now(self) -> None:
        retired: Any = asyncio.run(
            self.tools.get_canonical_entity(EntityLookup(entity_id="ENT-old"), self.CALLER)
        )
        current: Any = asyncio.run(
            self.tools.get_canonical_entity(EntityLookup(entity_id="ENT-a"), self.CALLER)
        )
        self.assertEqual(retired["entity"]["surviving_enterprise_id"], "ENT-a")
        self.assertEqual(retired["entity"]["canonical_name"], "Orders")
        # The facts are held under the surviving ID, so the retired one reads the same.
        for block in ("downstream", "upstream", "allocated_costs", "exposures"):
            with self.subTest(block=block):
                self.assertEqual(retired[block]["items"], current[block]["items"])
        self.assertEqual(
            [item["target_enterprise_entity_id"] for item in retired["downstream"]["items"]],
            ["ENT-b"],
        )
        self.assertEqual(len(retired["allocated_costs"]["items"]), 1)
        self.assertEqual(len(retired["exposures"]["items"]), 1)

    def test_the_allocation_and_the_data_quality_reads_run(self) -> None:
        allocation: Any = asyncio.run(
            self.tools.get_finops_allocation(FinopsAllocation(fiscal_period="2026-11"), self.CALLER)
        )
        self.assertEqual(len(allocation["by_currency"]), 1)
        summary: Any = asyncio.run(self.tools.get_data_quality_summary(NoArguments(), self.CALLER))
        self.assertEqual(set(summary), {"dimension_scores_by_source", "quarantine"})

    def test_every_repository_of_the_gold_views_was_read(self) -> None:
        # Run last by name order is not relied on: read each repository here too.
        gold = self.tools.gold
        assert gold is not None
        for name in (
            "entities",
            "entity_summaries",
            "relationships",
            "finops",
            "exposures",
            "dimension_scores",
            "quarantine",
        ):
            with self.subTest(repository=name):
                repository = getattr(gold, name)
                rows = asyncio.run(repository.fetch(page((), 5, (SortKey("id"),))))
                self.assertIsInstance(rows, list)


def _sql_of(node: object, path: str) -> Iterator[Tuple[str, str]]:
    if is_json_object(node):
        for key, value in node.items():
            if key == "sql" and is_json_array(value):
                for index, text in enumerate(value):
                    if isinstance(text, str):
                        yield f"{path}.sql[{index}]", text
            else:
                yield from _sql_of(value, f"{path}.{key}")
    elif is_json_array(node):
        for index, item in enumerate(node):
            yield from _sql_of(item, f"{path}[{index}]")


if __name__ == "__main__":
    unittest.main()
