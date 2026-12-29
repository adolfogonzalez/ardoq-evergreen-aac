"""The SQL the product sends to a warehouse, run on both back ends (ADR 0058).

Each class of cases here is one test body. It runs on the embedded DuckDB model
in every run of the suite, and on a real Databricks SQL warehouse when the
variables of the live suite are set (``docs/testing.md``); without them the
warehouse classes are skipped. Both run the same statements over the same seeded
estate (``_sqlpublished``), so a view or a read that holds no row and a measure
that answers NULL is a failure on either.

The last class runs on the warehouse alone: it reads every view and every measure
on both back ends and holds the warehouse's answer to the model's.
"""

import asyncio
import json
import logging
import re
import unittest
from collections import Counter
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import (
    Any,
    Callable,
    ClassVar,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)
from unittest.mock import patch

import _build_records as build_records
import _cloud_flow_records as cloud_flow_records
import _findings_records as findings_records
import _flow_records as flow_records
import _hosting_records as hosting_records
import _library_records as library_records
import _scorecard_records as scorecard_records
import _sqlbackends
import duckdb
from _live import have
from _masked_warehouse import masking_functions
from _scorecard_records import SCORES
from _sqlbackends import (
    DATABRICKS,
    DUCKDB,
    LIVE_VARIABLES,
    BackendCases,
    DuckDbBackend,
    Rows,
    SqlBackend,
    WarehouseBackend,
    checked_identifier,
    comparable,
    differing_rows,
    on_both_backends,
    open_backend,
    refused_as,
    requires_workspace,
    same_measure,
)
from _sqlpublished import (
    BACKUP_ID,
    CONFORMANCE,
    DATACENTER,
    EMPTIED_SOURCE,
    EXPOSED_RECORD,
    FINDINGS_APPLICATION,
    HOSTED_APPLICATION,
    KEPT_CALL_DAY,
    LONG_RACK,
    MASKING,
    MASKING_KEY,
    OWNER,
    REQUESTS,
    ROTATING_APPLICATION,
    RUN_DAYS,
    SCORED_APPLICATION,
    SETTLED_APPLICATION,
    SITES,
    STALE_ITEM,
    STEPS,
    Published,
    relation_names,
    run_of,
)
from starlette.datastructures import QueryParams
from test_api_unity_catalog_data import CATALOG_SPEC, CODEC, QUERIES
from test_canonical_resolution_scenarios import START
from test_placement_name_cuts import LINE_ENDS, LONGER, WITHIN
from test_sql_databricks_dialect import module_statements, problems

from ardoq_sync import architecture_findings as findings
from ardoq_sync import read_surface
from ardoq_sync.api import SCOPE_INTEL, SCOPE_READ
from ardoq_sync.api.core import sql_dialect
from ardoq_sync.api.core.querying import Filter, Op, Query, SortKey, parse_query
from ardoq_sync.api.service import unity_catalog_data
from ardoq_sync.api.service.unity_catalog_data import UnityCatalogData
from ardoq_sync.architecture.ardoq_judgement import READINESS_VIEW
from ardoq_sync.architecture.scorecard_fields import SCORE_FIELDS
from ardoq_sync.canonical import (
    ai_governance,
    application_build_views,
    bronze_silver,
    classification,
    data_flow_views,
    dog_tags,
    gold_reconciliation,
    identity_resolution,
    site_rotation,
    site_rotation_extraction,
    site_rotation_upkeep,
    survivorship,
    tombstone,
    vmware_guest_views,
)
from ardoq_sync.canonical import architecture_decisions_sql as decisions_sql
from ardoq_sync.canonical import architecture_decisions_views as decisions_views
from ardoq_sync.canonical import architecture_findings_sql as architecture_sql
from ardoq_sync.canonical import architecture_findings_views as architecture_views
from ardoq_sync.canonical import cloud_network_views as network_views
from ardoq_sync.canonical import hosting_exposure_sql as hosting_sql
from ardoq_sync.canonical import hosting_exposure_views as hosting_views
from ardoq_sync.canonical import impact_coverage_views as impact_views
from ardoq_sync.canonical import name_normalisation as name_views
from ardoq_sync.canonical import scorecard_capability_sql as scorecard_sql
from ardoq_sync.canonical import scorecard_capability_views as scorecard_views
from ardoq_sync.canonical import security_findings_views as findings_views
from ardoq_sync.canonical.ai_governance import VIEW_AI_GOVERNANCE_CURRENT
from ardoq_sync.canonical.application_build_views import APPLICATION_BUILD_VIEWS
from ardoq_sync.canonical.architecture_decisions_views import ARCHITECTURE_DECISIONS_VIEWS
from ardoq_sync.canonical.architecture_findings_views import ARCHITECTURE_FINDINGS_VIEWS
from ardoq_sync.canonical.csdm import CSDM_DOMAIN_SQL, csdm_class_sql
from ardoq_sync.canonical.data_flow_views import DATA_FLOW_VIEWS
from ardoq_sync.canonical.data_quality import DATA_QUALITY_VIEWS, VIEW_DQ_QUARANTINE
from ardoq_sync.canonical.design_consistency_views import DESIGN_CONSISTENCY_VIEWS
from ardoq_sync.canonical.dq_exceptions import VIEW_DQ_EXCEPTIONS
from ardoq_sync.canonical.entity_records_views import ENTITY_RECORDS_VIEWS
from ardoq_sync.canonical.exposure_and_assets import (
    VIEW_IT_ASSET_LIFECYCLE_CURRENT,
    VIEW_VR_EXPOSURE_CURRENT,
)
from ardoq_sync.canonical.finops import VIEW_FINOPS_CURRENT
from ardoq_sync.canonical.genie_metric_views import canonical_metric_views
from ardoq_sync.canonical.gold_reconciliation import (
    GOLD_VIEWS,
    VIEW_ENTITY_CURRENT,
    VIEW_EXPOSURES_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
    VIEW_SEMANTICS,
    view_definitions,
)
from ardoq_sync.canonical.hosting_exposure_views import HOSTING_EXPOSURE_VIEWS
from ardoq_sync.canonical.identity_tables import CANONICAL_ENTITY_TABLE, HISTORY_TABLE
from ardoq_sync.canonical.impact_coverage_views import IMPACT_COVERAGE_VIEWS
from ardoq_sync.canonical.messaging_views import MESSAGING_VIEWS
from ardoq_sync.canonical.scorecard_capability_sql import CAPABILITY_SOURCES
from ardoq_sync.canonical.scorecard_capability_views import SCORECARD_CAPABILITY_VIEWS
from ardoq_sync.canonical.site_rotation_views import (
    MAX_TEXT_LENGTH,
    ROTATION_VIEWS,
    VIEW_COMPLIANCE,
    VIEW_PLACEMENT_CURRENT,
    VIEW_ROTATIONS_CURRENT,
)
from ardoq_sync.canonical.statements import TABLE_COMMENT, affected_rows
from ardoq_sync.canonical.stored_rows import ROWS_OLDER, StoredRows
from ardoq_sync.canonical.stored_views import STORED_VIEWS
from ardoq_sync.canonical.survivorship import SurvivorshipPlan, sql_literal
from ardoq_sync.connectors import active_placement
from ardoq_sync.entrio.portfolio import rows_from_view
from ardoq_sync.hosting_exposure import rules as hosting_rules
from ardoq_sync.impact_coverage.rules import (
    AREA_CAPABILITIES,
    AREA_DECISIONS,
    AREA_DRIFT,
    AREA_POLICY,
    AREA_SCORECARD,
)
from ardoq_sync.masking.classification import load_classification
from ardoq_sync.masking.pseudonyms import (
    KIND_COST,
    KIND_EMAIL,
    KIND_ID,
    KIND_IP,
    KIND_NAME,
    KIND_PLAIN,
    KIND_TEXT,
    LIST_SUFFIX,
    Pseudonymizer,
)
from ardoq_sync.masking.views import FUNCTION_PREFIX, PREPARED_PREFIX
from ardoq_sync.mcp.gold_queries import GoldViews, finops_allocation_statement, page
from ardoq_sync.mcp.protocol import Caller
from ardoq_sync.mcp.tools import (
    EntityLookup,
    EntitySearch,
    FinopsAllocation,
    NoArguments,
    RotationCompliance,
    RotationSearch,
    ToolData,
)
from ardoq_sync.registries import RegistryManager
from ardoq_sync.store import read_model_tables, uc_semantics
from ardoq_sync.store.evidence_views import EVIDENCE_VIEWS
from ardoq_sync.store.uc_semantics import (
    MASKED_MARK,
    SEMANTICS_PROPERTY,
    MetricView,
    Relation,
    UnityCatalogSemantics,
    semantics_for,
)
from ardoq_sync.sync import (
    kubernetes_links,
    merged_model,
    read_model,
    rotation_posture,
    unity_catalog,
)
from ardoq_sync.sync.fold_plan import FoldState, RunRecords, plan_folds
from ardoq_sync.sync.merged_model import VIEW_ENTITIES
from ardoq_sync.sync.merged_records import FOLDING_SOURCES
from ardoq_sync.utils.exceptions import StatementRefusedError
from ardoq_sync.utils.text import words_within

# Every view the canonical job creates in Gold, whatever a feature flag says.
JOB_VIEWS: Tuple[str, ...] = (
    *GOLD_VIEWS,
    *ROTATION_VIEWS,
    *findings_views.SECURITY_FINDINGS_VIEWS,
    *name_views.NAME_NORMALISATION_VIEWS,
    *network_views.CLOUD_NETWORK_VIEWS,
    *MESSAGING_VIEWS,
    *vmware_guest_views.VMWARE_GUEST_VIEWS,
    *DESIGN_CONSISTENCY_VIEWS,
    *ENTITY_RECORDS_VIEWS,
    *DATA_FLOW_VIEWS,
    *APPLICATION_BUILD_VIEWS,
    *HOSTING_EXPOSURE_VIEWS,
    *IMPACT_COVERAGE_VIEWS,
    *ARCHITECTURE_FINDINGS_VIEWS,
    *ARCHITECTURE_DECISIONS_VIEWS,
    *SCORECARD_CAPABILITY_VIEWS,
    *DATA_QUALITY_VIEWS,
)
READ_MODEL_VIEWS: Tuple[str, ...] = (
    *(view for _, view in read_model_tables.TABLES.values()),
    *(view.name for view in EVIDENCE_VIEWS),
    read_surface.VIEW_CATALOG_ITEMS,
    read_surface.VIEW_SOURCES,
    read_surface.VIEW_SYNC_RUNS,
)
NEWEST = run_of(STEPS - 1)
# What a view reads from the day it is asked on, not from the estate: equal on
# both back ends only when both are asked on the same UTC day.
READ_FROM_TODAY = frozenset({"days_since_last_rotation", "days_since_last_host_rotation"})
# An exposure's ID is a hash over its row, the path of the staged file it was
# read from included, and each back end stages under a path of its own.
HASHED_FROM_A_PATH = frozenset({"exposure_fact_id"})
NOT_COMPARED = READ_FROM_TODAY | HASHED_FROM_A_PATH
# What the compliance view says of an application that rotated: which of the two
# depends on the day it is asked.
ROTATED_STATUSES = ("COMPLIANT", "OVERDUE")
# The measures that count one of those statuses: one of the two is zero on any day.
COUNTED_FROM_TODAY = frozenset(
    {
        "mv_app_site_rotation_posture.compliant_applications",
        "mv_app_site_rotation_posture.overdue_applications",
    }
)
CALLER = Caller("test", frozenset({SCOPE_READ, SCOPE_INTEL}))
# A statement the package keeps as a constant that no sync run and no publisher
# sends. There is none: one a reader builds, such as the allocation the MCP
# server groups in the store, is held by the case that reads through it.
RUN_BY_A_CASE: Tuple[str, ...] = ()
# The measures of the canonical metric views, and those of the read model's.
CANONICAL_MEASURES = 59
# The envelopes the estate holds: the seven signed by the canonical job and the
# seven samples of the other writers.
EVIDENCE = 14
SYNC_MEASURES = 9

_PUBLISHED: Dict[str, Published] = {}
_UNBUILT: Dict[str, BaseException] = {}


def published(name: str) -> Published:
    """The seeded estate on the named back end, built once for the module. A back
    end whose estate did not build is not built again for the next class: on a
    warehouse each attempt is several thousand statements."""
    if name in _UNBUILT:
        raise AssertionError(f"the estate did not build on {name}") from _UNBUILT[name]
    if name not in _PUBLISHED:
        backend = open_backend(name)
        estate = Published(backend)
        try:
            estate.build()
        except BaseException as error:
            # Closed here: no test of the module is given it.
            _UNBUILT[name] = error
            backend.close()
            raise
        _PUBLISHED[name] = estate
    return _PUBLISHED[name]


def tearDownModule() -> None:
    """Drops what every back end of the module created, a failed run's too."""
    failures: List[BaseException] = []
    while _PUBLISHED:
        _, done = _PUBLISHED.popitem()
        try:
            done.backend.close()
        except Exception as error:  # noqa: BLE001 - every back end is closed
            failures.append(error)
    if failures:
        raise failures[0]


class PublishedCases(BackendCases):
    """Cases over the seeded estate of the class's back end."""

    estate: ClassVar[Published]
    backend: ClassVar[SqlBackend]

    @classmethod
    def setUpClass(cls) -> None:
        cls.estate = published(cls.backend_name)
        cls.backend = cls.estate.backend

    def gold(self, view: str, columns: Sequence[str], where: str = "", **values: str) -> Rows:
        return self.backend.select(self.backend.schemas.gold, view, columns, where, **values)

    def read(self, view: str, columns: Sequence[str], where: str = "", **values: str) -> Rows:
        return self.backend.select(self.backend.read_model_schema, view, columns, where, **values)

    def measures(self, schema: str, metric: MetricView) -> Dict[str, Optional[str]]:
        return self.backend.metric_measures(schema, metric, [m.name for m in metric.measures])

    def assert_number(self, got: Optional[str], expected: float) -> None:
        self.assertIsNotNone(got)
        self.assertAlmostEqual(float(str(got)), expected, places=4)


class DeltaRefusalCases(PublishedCases):
    """What a SQL warehouse refuses and DuckDB would run, the model refuses, by the
    name the warehouse gives the refusal; and what the warehouse answers where
    DuckDB answers otherwise, the model answers. Each case here was first a single
    statement sent to a warehouse to learn what it does (ADR 0058)."""

    TABLE = "refusal_cases"

    def setUp(self) -> None:
        backend = self.backend
        self.table = backend.relation(backend.schemas.silver_cleansed, self.TABLE)
        backend.client.execute(
            f"CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) (source STRING, n BIGINT) "
            f"{TABLE_COMMENT}",
            {"table": self.table},
        )
        self.run_sql("DELETE FROM IDENTIFIER(:table)")  # noqa: S608
        self.run_sql("INSERT INTO IDENTIFIER(:table) VALUES ('a', 1), ('b', 2)")  # noqa: S608

    def run_sql(self, statement: str, **values: str) -> List[List[Optional[str]]]:
        return self.backend.execute(statement, {"table": self.table, **values})

    def assert_refused(self, statement: str, named: str, **values: str) -> None:
        """The back end refuses ``statement`` and names ``named`` as why."""
        with self.subTest(statement=statement):
            said = self.backend.refusal(statement, {"table": self.table, **values})
            self.assertTrue(refused_as(said, named), f"{named} is not in {said!r}")

    def rows(self) -> List[Tuple[Optional[str], Optional[str]]]:
        held = self.backend.select(
            self.backend.schemas.silver_cleansed, self.TABLE, ("source", "n")
        )
        return sorted((row["source"], row["n"]) for row in held)

    def test_a_row_outside_the_replace_where_predicate_is_refused_and_nothing_is_written(
        self,
    ) -> None:
        replace = (
            "INSERT INTO IDENTIFIER(:table) BY NAME REPLACE WHERE source = :source "  # noqa: S608
            "SELECT CAST(5 AS BIGINT) AS n, :written AS source"
        )
        self.assert_refused(replace, "DELTA_REPLACE_WHERE_MISMATCH", source="a", written="c")
        self.assertEqual(self.rows(), [("a", "1"), ("b", "2")])
        self.run_sql(replace, source="a", written="a")
        self.assertEqual(self.rows(), [("a", "5"), ("b", "2")])

    def test_a_merge_source_that_matches_one_row_twice_is_refused_unless_it_deletes(self) -> None:
        twice = "DELTA_MULTIPLE_SOURCE_ROW_MATCHING_TARGET_ROW_IN_MERGE"
        source = "(SELECT 'a' AS source, 7 AS n UNION ALL SELECT 'a' AS source, 8 AS n) s"
        merge = f"MERGE INTO IDENTIFIER(:table) t USING {source} ON t.source = s.source "  # noqa: S608
        self.assert_refused(merge + "WHEN MATCHED THEN UPDATE SET n = s.n", twice)
        # A condition that both source rows meet narrows nothing, also when it deletes.
        self.assert_refused(merge + "WHEN MATCHED AND s.n > 1 THEN UPDATE SET n = s.n", twice)
        self.assert_refused(merge + "WHEN MATCHED AND s.n > 1 THEN DELETE", twice)
        self.assert_refused(
            merge + "WHEN MATCHED AND s.n = 8 THEN UPDATE SET n = s.n "  # noqa: S608
            "WHEN MATCHED THEN UPDATE SET n = 0",
            twice,
        )
        self.assertEqual(self.rows(), [("a", "1"), ("b", "2")])
        # When every clause has a condition and one source row meets one, the row
        # is matched once.
        self.run_sql(merge + "WHEN MATCHED AND s.n = 8 THEN UPDATE SET n = s.n")
        self.assertEqual(self.rows(), [("a", "8"), ("b", "2")])
        # Every match deleted is not ambiguous, and Delta takes it.
        self.run_sql(merge + "WHEN MATCHED THEN DELETE")
        self.assertEqual(self.rows(), [("b", "2")])

    def test_a_delete_under_a_subquery_answers_the_rows_it_removed(self) -> None:
        deleted = self.run_sql(
            "DELETE FROM IDENTIFIER(:table) WHERE n > "  # noqa: S608
            "(SELECT min(n) FROM IDENTIFIER(:table))"
        )
        self.assertEqual(affected_rows(deleted), 1)
        self.assertEqual(self.rows(), [("a", "1")])

    def test_a_subquery_in_a_merge_condition_is_refused_and_nothing_is_written(self) -> None:
        self.assert_refused(
            "MERGE INTO IDENTIFIER(:table) t USING (SELECT 'a' AS source) s "  # noqa: S608
            "ON t.source = s.source AND t.source IN "
            "(SELECT source FROM IDENTIFIER(:table) WHERE n > "
            "(SELECT min(n) FROM IDENTIFIER(:table))) WHEN MATCHED THEN DELETE",
            "DELTA_UNSUPPORTED_SUBQUERY",
        )
        self.assertEqual(self.rows(), [("a", "1"), ("b", "2")])

    def test_a_division_by_zero_is_refused_and_try_divide_answers_null(self) -> None:
        self.assert_refused("SELECT n / (n - n) FROM IDENTIFIER(:table)", "DIVIDE_BY_ZERO")  # noqa: S608
        self.assert_refused("SELECT n DIV (n - n) FROM IDENTIFIER(:table)", "DIVIDE_BY_ZERO")  # noqa: S608
        self.assert_refused("SELECT n % (n - n) FROM IDENTIFIER(:table)", "REMAINDER_BY_ZERO")  # noqa: S608
        self.assert_refused("SELECT mod(n, 0) FROM IDENTIFIER(:table)", "REMAINDER_BY_ZERO")  # noqa: S608
        answered = self.run_sql(
            "SELECT try_divide(n, n - n) FROM IDENTIFIER(:table) ORDER BY n"  # noqa: S608
        )
        self.assertEqual(answered, [[None], [None]])

    def test_a_statement_that_fails_for_another_reason_names_no_refusal_of_these(self) -> None:
        """A misspelt column in a statement that divides is no division by zero:
        the warehouse names the column it cannot resolve, and the model raises
        DuckDB's own error for it, which is no refusal."""
        for statement in (
            "SELECT nosuchcolumn / 2 FROM IDENTIFIER(:table)",  # noqa: S608
            "SELECT split(source, ',')[0], nosuchcolumn FROM IDENTIFIER(:table)",  # noqa: S608
        ):
            with self.subTest(statement=statement):
                try:
                    said = self.backend.refusal(statement, {"table": self.table})
                except duckdb.BinderException as error:
                    said = type(error).__name__
                self.assertTrue(
                    refused_as(said, "UNRESOLVED_COLUMN") or said == "BinderException", said
                )
                self.assertFalse(refused_as(said, "DIVIDE_BY_ZERO"), said)
                self.assertFalse(refused_as(said, "INVALID_ARRAY_INDEX"), said)

    def test_an_array_read_past_its_end_or_by_text_is_refused(self) -> None:
        self.assert_refused("SELECT array(10, 20)[2]", "INVALID_ARRAY_INDEX")
        self.assert_refused("SELECT array(10, 20)[-1]", "INVALID_ARRAY_INDEX")
        self.assert_refused(
            "SELECT element_at(array(10, 20), 3)", "INVALID_ARRAY_INDEX_IN_ELEMENT_AT"
        )
        self.assert_refused("SELECT element_at(array(10, 20), 0)", "INVALID_INDEX_OF_ZERO")
        by_text = "DATATYPE_MISMATCH.UNEXPECTED_INPUT_TYPE"
        self.assert_refused("SELECT array(10, 20)['1']", by_text)
        self.assert_refused("SELECT element_at(array(10, 20), '1')", by_text)
        self.assert_refused("SELECT try_element_at(array(10, 20), '1')", by_text)
        answered = self.run_sql(
            "SELECT array(10, 20)[1], element_at(array(10, 20), -1), get(array(10, 20), 2), "
            "try_element_at(array(10, 20), 3), map(1, 'one')[1], map(1, 'one')[2], "
            "element_at(map(1, 'one'), 2), map('k', 1)['z'], map('k', 1)['k']"
        )
        self.assertEqual(answered, [["20", "20", None, None, "one", None, None, None, "1"]])

    def test_a_cast_of_text_that_is_no_value_of_the_type_is_refused_and_try_cast_is_null(
        self,
    ) -> None:
        for statement in (
            "SELECT CAST('1.5' AS INT)",
            "SELECT CAST(:text AS BIGINT)",
            "SELECT CAST('2026/11/02' AS DATE)",
            "SELECT to_date('2026/11/02')",
            "SELECT CAST('2026-11-02xyz' AS DATE)",
            "SELECT CAST('2026/11/02 06:00:00' AS TIMESTAMP)",
        ):
            self.assert_refused(statement, "CAST_INVALID_INPUT", text="1.5")
        answered = self.run_sql(
            "SELECT try_cast('1.5' AS INT), try_cast('x' AS INT), try_cast(' 7 ' AS INT), "
            "try_cast('+7' AS INT), try_cast('1e3' AS INT), try_cast('7.0' AS BIGINT), "
            "try_cast('' AS INT), try_cast('true' AS INT), try_cast('1.5' AS DOUBLE), "
            "try_cast('1.5' AS DECIMAL(10, 0)), CAST(true AS INT)"
        )
        self.assertEqual(
            answered, [[None, None, "7", "7", None, None, None, None, "1.5", "2", "1"]]
        )
        dates = self.run_sql(
            "SELECT try_cast('2026/11/02' AS DATE), try_to_date('2026/11/02'), "
            "try_to_timestamp('2026/11/02'), try_cast('2026' AS DATE), "
            "try_cast('2026-11' AS DATE), try_cast('2026-11-2' AS DATE), "
            "try_cast(' 2026-11-02 ' AS DATE), CAST('2026-11-02T23:30:00-05:00' AS DATE)"
        )
        self.assertEqual(
            dates,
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
                ]
            ],
        )

    def test_a_fraction_cast_to_a_whole_number_is_cut_not_rounded(self) -> None:
        answered = self.run_sql(
            "SELECT CAST(1.5 AS INT), CAST(-1.5 AS INT), CAST(1.7 AS BIGINT), "
            "CAST(CAST(2.5 AS DOUBLE) AS INT), CAST(1.9 AS INT), CAST(n + 0.9 AS BIGINT) "
            "FROM IDENTIFIER(:table) WHERE source = 'a'"  # noqa: S608
        )
        self.assertEqual(answered, [["1", "-1", "1", "2", "1", "1"]])
        # A cast to a decimal rounds, half away from zero, on both.
        rounded = self.run_sql(
            "SELECT CAST(1.5 AS DECIMAL(10, 0)), CAST(2.5 AS DECIMAL(10, 0)), "
            "CAST(-1.5 AS DECIMAL(10, 0)), round(2.5), round(-2.5)"
        )
        self.assertEqual(rounded, [["2", "3", "-2", "3", "-3"]])

    def test_a_double_is_rounded_half_up_over_the_digits_it_is_written_with(self) -> None:
        """What a warehouse answered on 2026-12-26: a double that is written
        as a half is rounded away from zero, though its binary value lies
        under the half. The overall data quality score of a source with six
        dimensions, one of 43.3 and five of 100, is such a double."""
        scores = (
            "SELECT round(avg(score), 1) AS completeness, round(100.0 * 3 / 3, 1) AS validity "
            "FROM VALUES (43.3D), (43.3D) AS scored(score)"
        )
        (overall,) = self.run_sql(
            "SELECT round((coalesce(1 * completeness, 0) + 5 * coalesce(1 * validity, 0)) / "  # noqa: S608
            f"nullif(1 + 5, 0), 1) FROM ({scores}) dimensions"
        )
        self.assertEqual(overall, ["90.6"])
        (answered,) = self.run_sql(
            "SELECT round(CAST(90.55 AS DOUBLE), 1), round(-90.55D, 1), round(2.675D, 2), "
            "round(1.005D, 2), round(0.285D, 2), round(8.345D, 2), round(1.45D, 1), "
            "round(CAST(0.15 AS DOUBLE) + CAST(0.2 AS DOUBLE), 2), round(1234.5678D, -2), "
            "round(CAST(5 AS DOUBLE) / 3, 20), round(1e300, 1), round(5e-7, 6), "
            "round(CAST(NULL AS DOUBLE), 1), round(2.675, 2), round(90.54D, 1), round(2.5D)"
        )
        self.assertEqual(
            [None if cell is None else float(cell) for cell in answered],
            [
                90.6,
                -90.6,
                2.68,
                1.01,
                0.29,
                8.35,
                1.5,
                0.35,
                1200.0,
                1.6666666666666667,
                1e300,
                1e-06,
                None,
                2.68,
                90.5,
                3.0,
            ],
        )
        # What is no double keeps its type, and with it the text it is
        # answered as: a decimal the places it was rounded to, a whole number
        # none.
        (kept,) = self.run_sql(
            "SELECT round(CAST(12.345 AS DECIMAL(10, 3)), 2), "
            "round(CAST(12.5 AS DECIMAL(10, 2)), 0), round(CAST(1.005 AS DECIMAL(10, 3)), 2), "
            "round(CAST(2.50 AS DECIMAL(10, 2)), 1), "
            "round(7, 1), round(1250, -2), round(CAST(-12.345 AS DECIMAL(10, 3)), 2)"
        )
        self.assertEqual(kept, ["12.35", "13", "1.01", "2.5", "7", "1300", "-12.35"])

    def test_text_that_names_an_offset_is_the_instant_it_names(self) -> None:
        (answered,) = self.run_sql(
            "SELECT CAST('2026-11-02T06:00:00+02:00' AS TIMESTAMP), "
            "to_timestamp('2026-11-02T06:00:00+02:00'), "
            "try_to_timestamp('2026-11-02T06:00:00-05:00'), "
            "CAST('2026-11-02T06:00:00Z' AS TIMESTAMP), "
            "CAST('2026-11-02 06:00:00' AS TIMESTAMP), try_cast('2026-11' AS TIMESTAMP)"
        )
        self.assertEqual(
            [comparable(cell) for cell in answered],
            [
                "2026-11-02T04:00:00",
                "2026-11-02T04:00:00",
                "2026-11-02T11:00:00",
                "2026-11-02T06:00:00",
                "2026-11-02T06:00:00",
                "2026-11-01T00:00:00",
            ],
        )

    def test_a_timestamp_is_answered_in_utc_to_the_millisecond(self) -> None:
        """The text itself, not as ``comparable`` holds it: the engine reads it
        back and writes it into signed evidence (ADR 0058)."""
        (answered,) = self.run_sql(
            "SELECT CAST('2026-11-02 06:00:00.123987' AS TIMESTAMP), "
            "CAST('2026-11-02T08:00:00+02:00' AS TIMESTAMP), CAST('2026-11-02' AS DATE)"
        )
        self.assertEqual(
            list(answered),
            ["2026-11-02T06:00:00.123Z", "2026-11-02T06:00:00.000Z", "2026-11-02"],
        )

    def test_a_slice_counts_from_one_and_takes_no_zero(self) -> None:
        self.assert_refused("SELECT slice(array(1, 2, 3), 0, 1)", "INVALID_PARAMETER_VALUE.START")
        self.assert_refused("SELECT slice(array(1, 2, 3), 1, -1)", "INVALID_PARAMETER_VALUE.LENGTH")
        (answered,) = self.run_sql(
            "SELECT slice(array(1, 2, 3), 1, 2), slice(array(1, 2, 3), -2, 2), "
            "slice(array(1, 2, 3), 2, 9), slice(array(1, 2, 3), 1, 0), slice(array(1, 2, 3), 5, 1)"
        )
        # A warehouse writes each number in an array as text, ["1","2"], and the
        # model as a number (ADR 0058): the elements are compared as numbers.
        self.assertEqual(
            [[int(element) for element in json.loads(str(cell))] for cell in answered],
            [[1, 2], [2, 3], [2, 3], [], []],
        )

    def test_a_where_resolves_against_from_alone(self) -> None:
        self.assert_refused(
            "SELECT n AS x FROM IDENTIFIER(:table) WHERE x = 1",  # noqa: S608
            "UNRESOLVED_COLUMN",
        )
        grouped = self.run_sql(
            "SELECT source AS s2, sum(n) AS total FROM IDENTIFIER(:table) GROUP BY s2 "  # noqa: S608
            "HAVING total > 1 ORDER BY total"
        )
        self.assertEqual(grouped, [["b", "2"]])

    def test_a_limit_takes_no_bare_parameter(self) -> None:
        ordered = "SELECT n FROM IDENTIFIER(:table) ORDER BY n "  # noqa: S608
        named = "INVALID_LIMIT_LIKE_EXPRESSION"
        self.assert_refused(ordered + "LIMIT :n", named, n="1")
        self.assert_refused(ordered + "LIMIT 1 OFFSET :n", named, n="1")
        self.assertEqual(self.run_sql(ordered + "LIMIT CAST(:n AS INT)", n="1"), [["1"]])

    def test_what_only_duckdb_takes_is_refused(self) -> None:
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
        self.assertEqual(self.rows(), [("a", "1"), ("b", "2")])
        answered = self.run_sql("SELECT * EXCEPT (source) FROM IDENTIFIER(:table) ORDER BY n")  # noqa: S608
        self.assertEqual(answered, [["1"], ["2"]])

    def test_an_identifier_takes_a_name_and_nothing_else(self) -> None:
        select = "SELECT n FROM IDENTIFIER(:table) ORDER BY n"  # noqa: S608
        for value in (f"{self.table} WHERE 1 = 0", "(SELECT 99 AS n)"):
            with self.subTest(value=value):
                said = self.backend.refusal(select, {"table": value})
                self.assertTrue(refused_as(said, "PARSE_SYNTAX_ERROR"), said)
        said = self.backend.refusal(select, {"table": "a.b.c.d"})
        self.assertTrue(refused_as(said, "IDENTIFIER_TOO_MANY_NAME_PARTS"), said)


class GoldViewCases(PublishedCases):
    """Every view and metric view the canonical job creates, over rows."""

    def test_every_view_the_job_creates_holds_rows_and_answers_every_column(self) -> None:
        """Every column is read, not the rows counted: a column that divides by
        zero or reads past an array over these rows fails here, on DuckDB too."""
        for view in JOB_VIEWS:
            with self.subTest(view=view):
                rows = self.backend.read_whole(self.backend.schemas.gold, view)
                self.assertGreater(len(rows), 0)
                self.assertGreater(len(rows[0]), 0)

    def test_an_exposure_is_a_row_with_its_provider_and_its_state(self) -> None:
        rows = self.gold(
            VIEW_EXPOSURES_CURRENT,
            ("source_record_id", "provider", "cve_id", "exploitation_state", "batch_id"),
            "batch_id = :batch",
            batch=NEWEST,
        )
        self.assertEqual(
            rows,
            [
                {
                    "source_record_id": EXPOSED_RECORD,
                    "provider": "GTI",
                    "cve_id": "CVE-2026-0001",
                    "exploitation_state": "Confirmed",
                    "batch_id": NEWEST,
                }
            ],
        )

    def test_the_costs_are_allocated_by_record_and_by_dog_tag_or_left_unallocated(self) -> None:
        rows = self.gold(
            VIEW_FINOPS_CURRENT,
            (
                "cost_record_id",
                "allocation_method",
                "is_unallocated",
                "actual_cost",
                "currency_code",
            ),
        )
        by_record = {str(row["cost_record_id"]): row for row in rows}
        self.assertEqual(sorted(by_record), ["claims-oct", "crm-oct", "orphan"])
        self.assertEqual(
            {name: row["is_unallocated"] for name, row in by_record.items()},
            {"claims-oct": "false", "crm-oct": "false", "orphan": "true"},
        )
        self.assert_number(by_record["claims-oct"]["actual_cost"], 100.25)
        self.assertEqual({row["currency_code"] for row in rows}, {"USD"})

    def test_the_ai_posture_names_each_system_with_its_tier_and_its_approval(self) -> None:
        rows = self.gold(
            VIEW_AI_GOVERNANCE_CURRENT,
            (
                "canonical_name",
                "ai_risk_tier",
                "ai_approval_status",
                "ai_hosting_type",
                "is_shadow_ai",
            ),
        )
        by_name = {str(row["canonical_name"]): row for row in rows}
        self.assertEqual(len(by_name), 9)
        self.assertEqual(
            by_name["ServiceNow claims"],
            {
                "canonical_name": "ServiceNow claims",
                "ai_risk_tier": "HIGH",
                "ai_approval_status": "APPROVED",
                "ai_hosting_type": "EXTERNAL",
                "is_shadow_ai": "false",
            },
        )
        shadow = sorted(name for name, row in by_name.items() if row["is_shadow_ai"] == "true")
        self.assertEqual(shadow, ["agent-shadow", "claims-openai"])

    def test_the_asset_life_cycle_says_what_is_past_its_end_of_life(self) -> None:
        rows = self.gold(
            VIEW_IT_ASSET_LIFECYCLE_CURRENT,
            (
                "canonical_name",
                "asset_lifecycle_state",
                "license_compliance_status",
                "is_past_end_of_life",
            ),
        )
        self.assertEqual(len(rows), 12)
        past = sorted(str(r["canonical_name"]) for r in rows if r["is_past_end_of_life"] == "true")
        # A product whose end of life only Entrio states (ADR 0059) is past it too.
        self.assertEqual(
            past, ["ServiceNow gone", "ServiceNow old", "ServiceNow p1", "ServiceNow zombie"]
        )
        licences = {
            str(r["canonical_name"]): r["license_compliance_status"]
            for r in rows
            if r["license_compliance_status"]
        }
        self.assertEqual(
            licences,
            {"ServiceNow short": "NON_COMPLIANT", "ServiceNow spare-seats": "OVER_LICENSED"},
        )

    def test_the_vulnerable_items_are_counted_on_the_entity_they_are_open_on(self) -> None:
        rows = self.gold(
            VIEW_VR_EXPOSURE_CURRENT,
            (
                "canonical_name",
                "vr_remediation_status",
                "vr_open_vit_count",
                "vr_critical_vit_count",
                "vr_overdue_sla_count",
                "vr_max_risk_score",
                "is_unpatchable",
            ),
        )
        by_name = {str(row["canonical_name"]): row for row in rows}
        self.assertEqual(len(by_name), 5)
        self.assertEqual(
            by_name["ServiceNow critical"],
            {
                "canonical_name": "ServiceNow critical",
                "vr_remediation_status": "PAST_DUE_TTR",
                "vr_open_vit_count": "3",
                "vr_critical_vit_count": "1",
                "vr_overdue_sla_count": "2",
                "vr_max_risk_score": "90",
                "is_unpatchable": "true",
            },
        )

    def test_a_move_between_sites_is_placed_recorded_and_judged(self) -> None:
        placed = self.gold(
            VIEW_PLACEMENT_CURRENT,
            ("dog_tag_apm", "site_id", "site_kind", "active_state", "batch_id"),
        )
        self.assertEqual(
            sorted(placed, key=lambda row: str(row["dog_tag_apm"])),
            [
                {
                    "dog_tag_apm": application,
                    "site_id": site,
                    "site_kind": kind,
                    "active_state": "ACTIVE",
                    "batch_id": NEWEST,
                }
                for application, site, kind in (
                    (ROTATING_APPLICATION, SITES[0], "REGION"),
                    (SETTLED_APPLICATION, SITES[0], "REGION"),
                    (HOSTED_APPLICATION, DATACENTER, "DATACENTER"),
                )
            ],
        )
        moves = self.gold(
            VIEW_ROTATIONS_CURRENT,
            (
                "rotation_type",
                "dog_tag_apm",
                "from_site",
                "to_site",
                "batch_id",
                "prior_batch_id",
                "active_workload_count",
                "soak_batch_count",
                "soak_duration_hours",
                "min_soak_hours",
                "soak_met",
                "soak_open",
                "evidence_id",
                "soak_evidence_id",
            ),
        )
        # The machine of the third application went to another host of its
        # datacenter in the second run: a move of host, and none of site.
        (rehosted,) = [move for move in moves if move["dog_tag_apm"] == HOSTED_APPLICATION]
        self.assertEqual(
            {name: rehosted[name] for name in ("rotation_type", "from_site", "to_site")},
            {"rotation_type": "ESXI_HOST_ROTATION", "from_site": DATACENTER, "to_site": DATACENTER},
        )
        self.assertEqual((rehosted["batch_id"], rehosted["prior_batch_id"]), (run_of(1), run_of(0)))
        between_sites = [move for move in moves if move["dog_tag_apm"] == ROTATING_APPLICATION]
        self.assertEqual(len(between_sites) + 1, len(moves))
        there, back = sorted(between_sites, key=lambda row: str(row["batch_id"]))
        proofs = self.estate.shelf.ids("site_rotation")
        self.assertEqual(len(proofs), 2)
        self.assert_number(there.pop("soak_duration_hours"), 24)
        self.assert_number(back.pop("soak_duration_hours"), 0)
        # The move away: the third run found the workload still there and confirmed
        # the soak, and the move back, in the fourth, froze it.
        self.assertEqual(
            there,
            {
                "rotation_type": "REGION_FAILOVER",
                "dog_tag_apm": ROTATING_APPLICATION,
                "from_site": SITES[0],
                "to_site": SITES[1],
                "batch_id": run_of(1),
                "prior_batch_id": run_of(0),
                "active_workload_count": "1",
                "soak_batch_count": "2",
                "min_soak_hours": "4",
                "soak_met": "true",
                "soak_open": "false",
                "evidence_id": proofs[0],
                "soak_evidence_id": proofs[1],
            },
        )
        self.assertEqual(
            back,
            {
                "rotation_type": "REGION_FAILOVER",
                "dog_tag_apm": ROTATING_APPLICATION,
                "from_site": SITES[1],
                "to_site": SITES[0],
                "batch_id": NEWEST,
                "prior_batch_id": run_of(2),
                "active_workload_count": "1",
                "soak_batch_count": "1",
                "min_soak_hours": "4",
                "soak_met": "false",
                "soak_open": "true",
                "evidence_id": proofs[1],
                "soak_evidence_id": None,
            },
        )
        judged = self.gold(
            VIEW_COMPLIANCE,
            (
                "dog_tag_apm",
                "application_criticality",
                "active_sites",
                "last_rotation_type",
                "in_rotation_scope",
                "rotation_compliance_status",
            ),
        )
        moved, settled, hosted = sorted(judged, key=lambda row: str(row["dog_tag_apm"]))
        # A move of host is no rotation of site: the application never rotated.
        self.assertEqual(
            hosted,
            {
                "dog_tag_apm": HOSTED_APPLICATION,
                "application_criticality": "TIER_1",
                "active_sites": DATACENTER,
                "last_rotation_type": None,
                "in_rotation_scope": "true",
                "rotation_compliance_status": "NEVER_ROTATED",
            },
        )
        # The status is read from the day the view is asked on: a rotation is
        # compliant until it is older than the application's limit.
        self.assertIn(moved.pop("rotation_compliance_status"), ROTATED_STATUSES)
        self.assertEqual(
            moved,
            {
                "dog_tag_apm": ROTATING_APPLICATION,
                "application_criticality": "TIER_1",
                "active_sites": SITES[0],
                "last_rotation_type": "REGION_FAILOVER",
                "in_rotation_scope": "true",
            },
        )
        self.assertEqual(
            settled,
            {
                "dog_tag_apm": SETTLED_APPLICATION,
                "application_criticality": "TIER_1",
                "active_sites": SITES[0],
                "last_rotation_type": None,
                "in_rotation_scope": "true",
                "rotation_compliance_status": "NEVER_ROTATED",
            },
        )

    def test_each_cloud_s_finding_is_a_row_with_its_service_and_its_resource_s_status(
        self,
    ) -> None:
        rows = self.gold(findings_views.VIEW_FINDINGS_CURRENT, findings_views.VIEW_FINDINGS_COLUMNS)
        found = {
            str(row["provider"]): (
                row["finding_name"],
                row["finding_severity"],
                row["finding_status"],
                row["security_findings_service"],
                row["resource_name"],
                row["dog_tag_apm"],
                row["security_findings_status"],
                row["batch_id"],
            )
            for row in rows
        }
        application, status = FINDINGS_APPLICATION, "Reported"
        self.assertEqual(
            found,
            {
                "AWS": (
                    "control-0 on bucket-0",
                    "High",
                    "Open",
                    "AWS Security Hub",
                    "bucket-0",
                    application,
                    status,
                    NEWEST,
                ),
                "Azure": (
                    "Machines should have vulnerability findings resolved on azure-resource",
                    "High",
                    "Open",
                    "Microsoft Defender for Cloud",
                    "azure-resource",
                    application,
                    status,
                    NEWEST,
                ),
                "GCP": (
                    "PUBLIC_BUCKET_ACL on gcp-resource",
                    "High",
                    "Open",
                    "Security Command Center",
                    "gcp-resource",
                    application,
                    status,
                    NEWEST,
                ),
                "OCI": (
                    "BUCKET_IS_PUBLIC on oci-resource",
                    "Critical",
                    "Open",
                    "Oracle Cloud Guard",
                    "oci-resource",
                    application,
                    status,
                    NEWEST,
                ),
            },
        )
        # One AWS finding closed and a bucket went: neither is in the newest batch.
        self.assertEqual(len(rows), 4)
        azure = next(row for row in rows if row["provider"] == "Azure")
        self.assertEqual(
            (azure["finding_first_seen"], azure["finding_last_seen"], azure["finding_age_days"]),
            ("2026-12-10", "2026-12-16", "9"),
        )

    def test_each_resource_asked_for_carries_its_counts_and_its_status(self) -> None:
        rows = self.gold(
            findings_views.VIEW_FINDING_COUNTS_CURRENT,
            findings_views.VIEW_FINDING_COUNTS_COLUMNS,
            "security_findings_status IS NOT NULL",
        )
        counted = {
            str(row["provider"]): (
                row["resource_name"],
                row["security_findings_status"],
                row["security_findings_open"],
                row["security_findings_critical"],
                row["security_findings_high"],
                row["security_highest_severity"],
            )
            for row in rows
        }
        self.assertEqual(
            counted,
            {
                "AWS": ("bucket-0", "Reported", "1", "0", "1", "High"),
                "Azure": ("azure-resource", "Reported", "1", "0", "1", "High"),
                "GCP": ("gcp-resource", "Reported", "1", "0", "1", "High"),
                "OCI": ("oci-resource", "Reported", "1", "1", "0", "Critical"),
            },
        )

    def test_a_vmware_machine_is_a_row_with_its_software_and_whom_it_calls(self) -> None:
        """The three views of the VMware guest inventory over one estate (ADR 0064)."""
        machines = {
            str(row["machine_name"]): row
            for row in self.gold(
                vmware_guest_views.VIEW_MACHINES_CURRENT,
                (
                    "machine_name",
                    "machine_source_record_id",
                    "vmware_dependency_status",
                    "vmware_dependency_outbound_count",
                    "batch_id",
                ),
            )
        }
        self.assertEqual(
            sorted(machines),
            [
                "alpha-01",
                "app-01",
                "db-01",
                "ord-db-01",
                "pay-web-01",
                "shop-vm-01",
                "vm-hosted",
                "web-01",
            ],
        )
        self.assertEqual({row["batch_id"] for row in machines.values()}, {NEWEST})
        self.assertEqual(machines["web-01"]["vmware_dependency_status"], "Reported")
        self.assertEqual(machines["app-01"]["vmware_dependency_status"], "Not reported")
        software = self.gold(
            vmware_guest_views.VIEW_INSTALLED_SOFTWARE_CURRENT, ("machine_name", "batch_id")
        )
        self.assertIn("web-01", {row["machine_name"] for row in software})
        self.assertEqual({row["batch_id"] for row in software}, {NEWEST})
        called = self.gold(
            vmware_guest_views.VIEW_DEPENDENCIES_CURRENT,
            ("machine_name", "destination_name"),
            "destination_record_id = :record",
            record=str(machines["db-01"]["machine_source_record_id"]),
        )
        self.assertEqual(
            [(row["machine_name"], row["destination_name"]) for row in called],
            [("web-01", "db-01")],
        )
        # The machines web-01 calls: db-01 as read, and a server no export names
        # any more, as last read and dated; both counted in its fields.
        calls = self.gold(
            vmware_guest_views.VIEW_DEPENDENCIES_CURRENT,
            ("destination_name", "last_read"),
            "machine_source_record_id = :record AND destination_record_id IS NOT NULL",
            record=str(machines["web-01"]["machine_source_record_id"]),
        )
        self.assertEqual(
            sorted((str(row["destination_name"]), row["last_read"]) for row in calls),
            [("db-01", None), ("old-01", KEPT_CALL_DAY)],
        )
        self.assert_number(machines["web-01"]["vmware_dependency_outbound_count"], len(calls))

    def test_a_flow_is_graded_lifted_to_its_applications_compared_and_covered(self) -> None:
        """The four views of flows over one estate (ADR 0074): what the CMDB
        records, what a machine was seen to call and what an identity may reach."""
        entities = {
            str(row["canonical_name"]): str(row["enterprise_entity_id"])
            for row in self.gold(
                VIEW_ENTITY_CURRENT,
                ("canonical_name", "enterprise_entity_id"),
                # Another record of the estate is named Orders too, and is no application.
                "canonical_name IN ('Payments', 'Orders', 'Ledger') "
                "AND csdm_class = 'Business Application' OR canonical_name = 'edge-gateway'",
            )
        }
        self.assertEqual(sorted(entities), ["Ledger", "Orders", "Payments", "edge-gateway"])
        payments, orders, ledger = (entities[name] for name in ("Payments", "Orders", "Ledger"))
        flows = self.gold(
            data_flow_views.VIEW_DATA_FLOWS_CURRENT,
            (
                "evidence_grade",
                "basis",
                "relationship_type",
                "from_application_enterprise_entity_id",
                "to_application_enterprise_entity_id",
                "to_enterprise_entity_id",
                "application_attribution",
                "to_identified_by",
                "data_direction",
                "destination_address",
                "destination_ports",
                "shared_service",
                "observed_window_days",
                "last_seen_batch_id",
            ),
            "from_application_enterprise_entity_id IN (:payments, :orders)",
            payments=payments,
            orders=orders,
        )
        self.assertEqual({row["last_seen_batch_id"] for row in flows}, {NEWEST})
        graded = sorted(
            (
                str(row["evidence_grade"]),
                str(row["relationship_type"]),
                row["destination_address"],
                row["to_identified_by"],
                row["shared_service"],
            )
            for row in flows
        )
        observed, typed = "OBSERVED CONNECTION", "OBSERVED_CONNECTION"
        self.assertEqual(
            graded,
            [
                ("DEPENDENCY", "DEPENDS_ON", None, "Source record", None),
                (observed, typed, "10.0.0.9", "Source record", None),
                (observed, typed, flow_records.SHARED_ADDRESS, "Unidentified address", None),
                (observed, typed, flow_records.UNKNOWN_ADDRESS, "Unidentified address", None),
                (observed, typed, flow_records.NAME_SERVER_ADDRESS, "Unidentified address", "DNS"),
                (observed, typed, flow_records.GATEWAY_ADDRESS, "Address", None),
                ("RECORDED", "RECEIVES_DATA_FROM", None, "Source record", None),
            ],
        )
        recorded = next(row for row in flows if row["evidence_grade"] == "RECORDED")
        # Payments receives: the row runs from Orders, the sender.
        self.assertEqual(recorded["from_application_enterprise_entity_id"], orders)
        self.assertEqual(recorded["to_application_enterprise_entity_id"], payments)
        self.assertEqual(recorded["data_direction"], "From to")
        self.assertEqual(recorded["basis"], "declared")
        self.assertIsNone(recorded["observed_window_days"])
        seen = next(row for row in flows if row["destination_address"] == "10.0.0.9")
        self.assertEqual(seen["to_application_enterprise_entity_id"], orders)
        self.assertEqual(seen["application_attribution"], "Attributed")
        self.assertEqual(seen["data_direction"], "Not reported")
        self.assertEqual(seen["basis"], "observed")
        self.assert_number(seen["observed_window_days"], 30)
        by_address = next(
            row for row in flows if row["destination_address"] == flow_records.GATEWAY_ADDRESS
        )
        self.assertEqual(by_address["to_enterprise_entity_id"], entities["edge-gateway"])

        # What a file declares on a relationship is a recorded flow whatever the
        # type of the relationship, runs the way the file says, and keeps the
        # protocol as it was written beside the closed list's word for it.
        declared = self.gold(
            data_flow_views.VIEW_DATA_FLOWS_CURRENT,
            (
                "evidence_grade",
                "relationship_type",
                "data_direction",
                "flow_protocol",
                "flow_protocol_declared",
                "flow_style",
                "application_attribution",
            ),
            "flow_protocol_declared IS NOT NULL AND evidence_grade <> 'DECLARED CONNECTION'",
        )
        self.assertEqual(
            [
                (
                    row["evidence_grade"],
                    row["relationship_type"],
                    row["data_direction"],
                    row["flow_protocol"],
                    row["flow_protocol_declared"],
                    row["flow_style"],
                    row["application_attribution"],
                )
                for row in declared
            ],
            [
                (
                    "RECORDED",
                    "DEPENDS_ON",
                    "Both ways",
                    "Other",
                    flow_records.DESIGNED_PROTOCOL,
                    "file",
                    "Not attributed",
                )
            ],
        )

        pairs = {
            str(row["counterpart_enterprise_entity_id"]): row
            for row in self.gold(
                data_flow_views.VIEW_APPLICATION_DATA_FLOWS_CURRENT,
                data_flow_views.APPLICATION_DATA_FLOWS_COLUMNS,
                "application_enterprise_entity_id = :payments",
                payments=payments,
            )
        }
        self.assertEqual(sorted(pairs), sorted([orders, ledger]))
        self.assertEqual(pairs[orders]["comparison"], "RECORDED AND OBSERVED")
        self.assert_number(pairs[orders]["recorded_flows"], 1)
        self.assert_number(pairs[orders]["observed_connections"], 1)
        self.assert_number(pairs[orders]["inbound_flows"], 1)
        self.assert_number(pairs[orders]["outbound_flows"], 0)
        self.assertEqual(pairs[orders]["ambiguous_attribution"], "No")
        self.assertEqual(pairs[orders]["inherited_attribution"], "No")
        self.assert_number(pairs[orders]["shared_service_connections"], 0)
        self.assertEqual(pairs[orders]["data_exchanged"], "Not reported")
        self.assertEqual(
            json.loads(str(pairs[orders]["contributing_sources"])), ["ServiceNow", "VMware"]
        )
        self.assertEqual(pairs[ledger]["comparison"], "DEPENDENCY ONLY")
        self.assert_number(pairs[ledger]["recorded_dependencies"], 1)

        coverage = {
            str(row["application_enterprise_entity_id"]): row
            for row in self.gold(
                data_flow_views.VIEW_APPLICATION_FLOW_COVERAGE_CURRENT,
                data_flow_views.APPLICATION_FLOW_COVERAGE_COLUMNS,
                "application_enterprise_entity_id IN (:payments, :orders, :ledger)",
                payments=payments,
                orders=orders,
                ledger=ledger,
            )
        }
        self.assertEqual(
            {
                name: coverage[entity]["observation_status"]
                for name, entity in entities.items()
                if entity in coverage
            },
            {"Payments": "Partly reported", "Orders": "Not reported", "Ledger": "Not read"},
        )
        self.assertEqual(coverage[ledger]["recorded_status"], "None found")
        self.assertEqual(coverage[payments]["recorded_status"], "Found")
        # The newest batch read the CMDB's flows, and the view says which
        # sources were looked in. Two hosts of Payments are in no source that
        # observes connections, both resources of Azure the hosting records
        # hold, so its machines were analysed in part.
        for entity in (payments, orders, ledger):
            self.assertIn("ServiceNow", str(coverage[entity]["flow_sources_read"]))
        self.assert_number(coverage[payments]["hosts_not_observed"], 2)
        self.assert_number(coverage[payments]["observed_connections"], 4)
        self.assert_number(coverage[payments]["shared_service_connections"], 1)
        self.assert_number(coverage[payments]["unidentified_addresses"], 2)
        self.assert_number(coverage[payments]["machines_reported"], 1)
        self.assert_number(coverage[orders]["machines"], 1)
        self.assert_number(coverage[orders]["machines_reported"], 0)

        granted = self.gold(
            data_flow_views.VIEW_PERMITTED_ACCESS_CURRENT,
            data_flow_views.PERMITTED_ACCESS_COLUMNS,
        )
        self.assertEqual(
            [(row["evidence_grade"], row["relationship_type"]) for row in granted],
            [("PERMITTED", "CONNECTS")] * 2,
        )
        # The hosting records hold a grant too, of an identity of no application.
        permitted = [
            row for row in granted if row["from_application_enterprise_entity_id"] == payments
        ]
        self.assertEqual(len(permitted), 1)
        self.assertEqual(json.loads(str(permitted[0]["contributing_sources"])), ["EntraID"])
        self.assertEqual(
            (
                permitted[0]["from_application_enterprise_entity_id"],
                permitted[0]["to_application_enterprise_entity_id"],
                permitted[0]["application_attribution"],
            ),
            (payments, ledger, "Attributed"),
        )
        # A permission is in no view of flows.
        reached = self.gold(
            data_flow_views.VIEW_DATA_FLOWS_CURRENT,
            ("evidence_grade",),
            "from_enterprise_entity_id = :identity OR to_enterprise_entity_id = :api",
            identity=str(permitted[0]["from_enterprise_entity_id"]),
            api=str(permitted[0]["to_enterprise_entity_id"]),
        )
        self.assertEqual(reached, [])

    def test_a_connection_a_cloud_s_logs_show_is_graded_tied_and_covered(self) -> None:
        """What the flow logs and the telemetry of two clouds showed (ADR 0080),
        read from the fields their records carry."""
        applications = {
            str(row["dog_tag_apm"]): str(row["enterprise_entity_id"])
            for row in self.gold(
                VIEW_ENTITY_CURRENT,
                ("dog_tag_apm", "enterprise_entity_id"),
                "dog_tag_apm IN (:checkout, :stock) AND csdm_class = 'Business Application'",
                checkout=cloud_flow_records.CHECKOUT,
                stock=cloud_flow_records.STOCK,
            )
        }
        checkout = applications[cloud_flow_records.CHECKOUT]
        stock = applications[cloud_flow_records.STOCK]
        flows = self.gold(
            data_flow_views.VIEW_DATA_FLOWS_CURRENT,
            (
                "to_application_enterprise_entity_id",
                "to_identified_by",
                "destination_address",
                "destination_name",
                "destination_ports",
                "observed_protocols",
                "observations",
                "observed_window_days",
            ),
            "from_application_enterprise_entity_id = :checkout "
            "AND evidence_grade = 'OBSERVED CONNECTION'",
            checkout=checkout,
        )
        stated = {
            (
                row["destination_address"] or row["destination_name"],
                row["destination_ports"],
                row["observed_protocols"],
                row["to_identified_by"],
                row["to_application_enterprise_entity_id"],
                int(str(row["observations"])),
                int(str(row["observed_window_days"])),
            )
            for row in flows
        }
        self.assertEqual(len(flows), len(stated))
        self.assertEqual(
            stated,
            {
                (cloud_flow_records.STOCK_ADDRESS, "5432", "TCP", "Source record", stock, 9, 2),
                (flow_records.GATEWAY_ADDRESS, "443", "TCP", "Address", None, 4, 2),
                (
                    cloud_flow_records.PARTNER_ADDRESS,
                    "443",
                    "TCP",
                    "Unidentified address",
                    None,
                    2,
                    2,
                ),
                (cloud_flow_records.STOCK_HOST, "443", "HTTP", "Source record", stock, 30, 1),
                (cloud_flow_records.PARTNER_HOST, "443", "HTTP", "Unidentified target", None, 6, 1),
                (None, None, "Azure Service Bus", "Unidentified target", None, 3, 1),
            },
        )
        (pair,) = self.gold(
            data_flow_views.VIEW_APPLICATION_DATA_FLOWS_CURRENT,
            ("counterpart_enterprise_entity_id", "comparison", "contributing_sources"),
            "application_enterprise_entity_id = :checkout",
            checkout=checkout,
        )
        self.assertEqual(pair["counterpart_enterprise_entity_id"], stock)
        self.assertEqual(pair["comparison"], "OBSERVED ONLY")
        self.assertEqual(json.loads(str(pair["contributing_sources"])), ["AWS", "Azure"])
        coverage = {
            str(row["application_enterprise_entity_id"]): row
            for row in self.gold(
                data_flow_views.VIEW_APPLICATION_FLOW_COVERAGE_CURRENT,
                data_flow_views.APPLICATION_FLOW_COVERAGE_COLUMNS,
                "application_enterprise_entity_id IN (:checkout, :stock)",
                checkout=checkout,
                stock=stock,
            )
        }
        # One instance of Checkout is of a region no flow log group is named for.
        self.assertEqual(coverage[checkout]["observation_status"], "Partly reported")
        self.assert_number(coverage[checkout]["machines"], 3)
        self.assert_number(coverage[checkout]["machines_reported"], 2)
        self.assert_number(coverage[checkout]["unidentified_addresses"], 2)
        self.assertEqual(coverage[stock]["observation_status"], "Reported")
        # The reader of its log knows a holder of the address, and could not
        # settle that it was the one called: the CMDB is not asked.
        self.assert_number(coverage[stock]["unidentified_addresses"], 1)
        for row in coverage.values():
            self.assert_number(row["observed_window_days"], 1)
        # A call another log shows for longer than its caller's own says so.
        (older,) = self.gold(
            data_flow_views.VIEW_DATA_FLOWS_CURRENT,
            ("destination_address", "observed_window_days"),
            "from_application_enterprise_entity_id = :stock "
            "AND evidence_grade = 'OBSERVED CONNECTION'",
            stock=stock,
        )
        self.assertEqual(older["destination_address"], flow_records.GATEWAY_ADDRESS)
        self.assert_number(older["observed_window_days"], 2)

    def test_a_stated_host_name_and_a_declared_connection_are_shown_as_that(self) -> None:
        """A call to the name one record's provider states ends there, and one two
        records state does not; a connection of a design is no flow (ADR 0083)."""
        names = self.build_names()
        called = {
            str(row["destination_name"]): (
                names.get(str(row["to_enterprise_entity_id"])),
                row["to_identified_by"],
            )
            for row in self.gold(
                data_flow_views.VIEW_DATA_FLOWS_CURRENT,
                ("destination_name", "to_enterprise_entity_id", "to_identified_by"),
                "destination_name IN (:once, :twice)",
                once=cloud_flow_records.STATED_HOST,
                twice=cloud_flow_records.TWICE_STATED_HOST,
            )
        }
        self.assertEqual(
            called,
            {
                cloud_flow_records.STATED_HOST: ("depot-db", "Stated host name"),
                cloud_flow_records.TWICE_STATED_HOST: (None, "Unidentified target"),
            },
        )
        (row,) = self.gold(
            data_flow_views.VIEW_DATA_FLOWS_CURRENT,
            (
                "from_enterprise_entity_id",
                "to_enterprise_entity_id",
                "data_direction",
                "data_exchanged",
                "flow_protocol",
                "flow_protocol_declared",
            ),
            "evidence_grade = 'DECLARED CONNECTION'",
        )
        self.assertEqual(names[str(row["from_enterprise_entity_id"])], "Session API")
        self.assertEqual(names[str(row["to_enterprise_entity_id"])], "Session cache")
        self.assertEqual((row["flow_protocol"], row["flow_protocol_declared"]), ("TCP", "tcp"))
        self.assertEqual({row["data_direction"], row["data_exchanged"]}, {"Not reported"})

    def build_names(self) -> Dict[str, str]:
        """The name of each entity of the estate whose build is read, by its ID."""
        return {
            str(row["enterprise_entity_id"]): str(row["canonical_name"])
            for row in self.gold(VIEW_ENTITY_CURRENT, ("canonical_name", "enterprise_entity_id"))
            if row["canonical_name"] is not None
        }

    def build_applications(self) -> Dict[str, str]:
        found = {
            str(row["canonical_name"]): str(row["enterprise_entity_id"])
            for row in self.gold(
                VIEW_ENTITY_CURRENT,
                ("canonical_name", "enterprise_entity_id"),
                "dog_tag_apm IN (:shop, :billing, :idle) AND csdm_class = 'Business Application'",
                shop=build_records.SHOP,
                billing=build_records.BILLING,
                idle=build_records.IDLE,
            )
        }
        self.assertEqual(sorted(found), ["Billing", "Idle", "Shop"])
        return found

    def test_two_versions_are_compared_only_as_dotted_numbers(self) -> None:
        """Every way a version is written (ADR 0075): a suffix, an epoch and
        zeros before a number set aside, and a range, a wildcard, a word and a
        form of a vendor alone compared with nothing, each shown as read."""
        names = self.build_names()
        lab = [
            str(row["enterprise_entity_id"])
            for row in self.gold(
                VIEW_ENTITY_CURRENT,
                ("enterprise_entity_id",),
                "dog_tag_apm = :lab AND csdm_class = 'Business Application'",
                lab=build_records.LAB,
            )
        ]
        self.assertEqual(len(lab), 1)
        rows = self.gold(
            application_build_views.VIEW_APPLICATION_TECHNOLOGIES_CURRENT,
            application_build_views.TECHNOLOGIES_COLUMNS,
            "application_enterprise_entity_id = :lab",
            lab=lab[0],
        )
        stated = {
            (
                str(row["technology"]).lower(),
                names[str(row["element_enterprise_entity_id"])],
            ): row
            for row in rows
        }
        self.assertEqual(len(stated), len(rows))
        for name, version, versions, expected, each in build_records.VERSION_CASES:
            with self.subTest(case=name):
                declared = stated[(name, "Bench")]
                self.assertEqual(
                    (declared["version_comparison"], declared["technology_version"]),
                    (expected, "Not reported" if version is None else version.strip(" ")),
                )
                self.assertEqual(declared["differs_from"] is not None, expected == "DIFFERS")
                for number, (reported, comparison) in enumerate(zip(versions, each, strict=True)):
                    row = stated[(name, f"{name}-{number}")]
                    self.assertEqual(
                        (row["version_comparison"], row["technology_version"]),
                        (comparison, "Not reported" if reported is None else reported),
                    )
                    self.assertEqual(
                        row["differs_from"],
                        f"{str(version).strip(' ')} (declared, ArchitectureAsCode)"
                        if comparison == "DIFFERS"
                        else None,
                    )

    def test_a_technology_is_found_in_five_places_and_a_version_that_differs_is_reported(
        self,
    ) -> None:
        """The view of technologies over one estate (ADR 0075): what is declared
        beside what a repository, an image and a cloud service report, each
        version compared and none corrected, and a tag shown as a tag."""
        applications, names = self.build_applications(), self.build_names()
        rows = self.gold(
            application_build_views.VIEW_APPLICATION_TECHNOLOGIES_CURRENT,
            application_build_views.TECHNOLOGIES_COLUMNS,
            "application_enterprise_entity_id IN (:shop, :billing)",
            shop=applications["Shop"],
            billing=applications["Billing"],
        )
        self.assertEqual({row["batch_id"] for row in rows}, {NEWEST})
        self.assertEqual({row["application_attribution"] for row in rows}, {"Attributed"})
        found = sorted(
            (
                names[str(row["application_enterprise_entity_id"])],
                names[str(row["element_enterprise_entity_id"])],
                str(row["technology"]),
                str(row["technology_version"]),
                str(row["where_found"]),
                str(row["source_system"]),
                str(row["version_comparison"]),
            )
            for row in rows
        )
        image = "shop-cluster/shop/web (Deployment)"
        self.assertEqual(
            found,
            sorted(
                [
                    (
                        "Billing",
                        "Ledger Store",
                        "Kafka",
                        "Not reported",
                        "declared",
                        "ArchitectureAsCode",
                        "DECLARED ONLY",
                    ),
                    (
                        "Billing",
                        "Ledger Store",
                        "PostgreSQL",
                        "16",
                        "declared",
                        "ArchitectureAsCode",
                        "AGREES",
                    ),
                    ("Billing", "ledger-db", "postgres", "16.4", "cloud service", "AWS", "AGREES"),
                    (
                        "Billing",
                        "ledger-export",
                        "python3.13",
                        "Not reported",
                        "cloud service",
                        "AWS",
                        "DISCOVERED ONLY",
                    ),
                    (
                        "Shop",
                        "Shop Database",
                        "Postgres",
                        "16.4",
                        "declared",
                        "ArchitectureAsCode",
                        "DIFFERS",
                    ),
                    (
                        "Shop",
                        "Shop Platform",
                        "Kubernetes",
                        "1.33",
                        "declared",
                        "ArchitectureAsCode",
                        "AGREES",
                    ),
                    (
                        "Shop",
                        "Shop Platform",
                        "Redis",
                        "7.4",
                        "declared",
                        "ArchitectureAsCode",
                        "NOT COMPARED",
                    ),
                    (
                        "Shop",
                        "Shop Web",
                        "Node",
                        "20.11",
                        "declared",
                        "ArchitectureAsCode",
                        "DECLARED ONLY",
                    ),
                    (
                        "Shop",
                        "Shop Web",
                        "nginx",
                        "1.26",
                        "declared",
                        "ArchitectureAsCode",
                        "NOT COMPARED",
                    ),
                    (
                        "Shop",
                        "aks-shop-prod",
                        "Kubernetes",
                        "Not reported",
                        "cloud service",
                        "Azure",
                        "NOT COMPARED",
                    ),
                    (
                        "Shop",
                        "psql-shop-prod",
                        "PostgreSQL",
                        "15",
                        "cloud service",
                        "Azure",
                        "DIFFERS",
                    ),
                    (
                        "Shop",
                        "shop-cluster",
                        "Kubernetes",
                        "v1.33.2",
                        "cloud service",
                        "Kubernetes",
                        "AGREES",
                    ),
                    (
                        "Shop",
                        image,
                        "nginx",
                        "Not reported",
                        "container image",
                        "Kubernetes",
                        "NOT COMPARED",
                    ),
                    (
                        "Shop",
                        image,
                        "redis",
                        "Not reported",
                        "container image",
                        "Kubernetes",
                        "NOT COMPARED",
                    ),
                    (
                        "Shop",
                        image,
                        "shop-web",
                        "Not reported",
                        "container image",
                        "Kubernetes",
                        "DISCOVERED ONLY",
                    ),
                    (
                        "Shop",
                        image,
                        "sidecar",
                        "Not reported",
                        "container image",
                        "Kubernetes",
                        "DISCOVERED ONLY",
                    ),
                    (
                        "Shop",
                        "shop-tools",
                        "TypeScript",
                        "Not reported",
                        "repository",
                        "GitHub",
                        "DISCOVERED ONLY",
                    ),
                    (
                        "Shop",
                        "shop-web",
                        "TypeScript",
                        "Not reported",
                        "repository",
                        "GitHub",
                        "DISCOVERED ONLY",
                    ),
                    (
                        "Shop",
                        "shop-web",
                        "express",
                        "Not reported",
                        "repository",
                        "GitHub",
                        "DISCOVERED ONLY",
                    ),
                ]
            ),
        )
        by_version = {
            str(row["technology_version"]): row
            for row in rows
            if row["version_comparison"] == "DIFFERS"
        }
        self.assertEqual(sorted(by_version), ["15", "16.4"])
        self.assertEqual(by_version["16.4"]["differs_from"], "15 (cloud service, Azure)")
        self.assertEqual(by_version["15"]["differs_from"], "16.4 (declared, ArchitectureAsCode)")
        self.assertEqual(
            (by_version["16.4"]["basis"], by_version["15"]["basis"]), ("declared", "discovered")
        )
        self.assertEqual(
            {
                str(row["technology"]): row["differs_from"]
                for row in rows
                if row["version_comparison"] != "DIFFERS"
            },
            {
                str(row["technology"]): None
                for row in rows
                if row["version_comparison"] != "DIFFERS"
            },
        )
        images = {
            str(row["image"]): (str(row["technology"]), row["image_tag"], row["image_digest"])
            for row in rows
            if row["where_found"] == "container image"
        }
        self.assertEqual(
            images,
            {
                build_records.WEB_IMAGE: ("shop-web", "3.1.0", None),
                build_records.PINNED_IMAGE: ("sidecar", None, "sha256:0123abcd"),
                build_records.PINNED_TAGGED_IMAGE: ("redis", "7.2.5", "sha256:4567ef01"),
                build_records.BARE_IMAGE: ("nginx", None, None),
            },
        )
        catalogue = {
            str(row["technology"]): (row["catalogue_status"], row["catalogue_replacement"])
            for row in rows
            if row["where_found"] == "declared"
        }
        self.assertEqual(catalogue["nginx"], ("deprecated", "Envoy"))
        self.assertEqual(catalogue["Postgres"], ("approved", None))
        self.assertEqual(catalogue["Kafka"], ("uncatalogued", None))
        # Nothing installed on a machine is in the view every reader is given.
        self.assertNotIn("installed software", {row["where_found"] for row in rows})
        # A resource of no application is a row of none.
        spare = self.gold(
            application_build_views.VIEW_APPLICATION_TECHNOLOGIES_CURRENT,
            ("application_enterprise_entity_id", "application_attribution", "version_comparison"),
            "technology_version = '1.32' AND source_system = 'AWS'",
        )
        self.assertEqual(
            [
                (row["application_enterprise_entity_id"], row["application_attribution"])
                for row in spare
            ],
            [(None, "Not attributed")],
        )

    def test_installed_software_is_compared_with_what_is_declared_in_its_own_view(self) -> None:
        applications, names = self.build_applications(), self.build_names()
        rows = self.gold(
            application_build_views.VIEW_APPLICATION_INSTALLED_SOFTWARE_CURRENT,
            application_build_views.INSTALLED_SOFTWARE_COLUMNS,
            "application_enterprise_entity_id IN (:shop, :billing)",
            shop=applications["Shop"],
            billing=applications["Billing"],
        )
        self.assertEqual({row["where_found"] for row in rows}, {"installed software"})
        self.assertEqual({row["batch_id"] for row in rows}, {NEWEST})
        found = sorted(
            (
                names[str(row["application_enterprise_entity_id"])],
                names[str(row["element_enterprise_entity_id"])],
                str(row["technology"]),
                str(row["technology_version"]),
                str(row["source_system"]),
                str(row["version_comparison"]),
                str(row["application_attribution"]),
                row["differs_from"],
            )
            for row in rows
        )
        declared = "1.26 (declared, ArchitectureAsCode)"
        self.assertEqual(
            found,
            sorted(
                [
                    (
                        "Billing",
                        "shared-host-01",
                        "OpenSSL",
                        "Not reported",
                        "ServiceNow",
                        "DISCOVERED ONLY",
                        "Ambiguous",
                        None,
                    ),
                    (
                        "Shop",
                        "shared-host-01",
                        "OpenSSL",
                        "Not reported",
                        "ServiceNow",
                        "DISCOVERED ONLY",
                        "Ambiguous",
                        None,
                    ),
                    (
                        "Shop",
                        "shop-app-01",
                        "Node",
                        "20.11.1",
                        "ServiceNow",
                        "AGREES",
                        "Attributed",
                        None,
                    ),
                    (
                        "Shop",
                        "shop-app-01",
                        "nginx",
                        "1.24.0",
                        "ServiceNow",
                        "DIFFERS",
                        "Attributed",
                        declared,
                    ),
                    (
                        "Shop",
                        "shop-vm-01",
                        "Contoso Agent 2.1",
                        "Not reported",
                        "VMware",
                        "DISCOVERED ONLY",
                        "Attributed",
                        None,
                    ),
                    (
                        "Shop",
                        "shop-vm-01",
                        "nginx 1.24.0 (F5)",
                        "Not reported",
                        "VMware",
                        "DISCOVERED ONLY",
                        "Attributed",
                        None,
                    ),
                ]
            ),
        )

    def test_the_components_interfaces_and_repositories_of_an_application_are_rows(self) -> None:
        applications, names = self.build_applications(), self.build_names()
        shop = applications["Shop"]
        components = self.gold(
            application_build_views.VIEW_APPLICATION_COMPONENTS_CURRENT,
            application_build_views.COMPONENTS_COLUMNS,
            "application_enterprise_entity_id = :shop",
            shop=shop,
        )
        self.assertEqual(
            sorted(
                (
                    names[str(row["element_enterprise_entity_id"])],
                    names.get(str(row["parent_enterprise_entity_id"])),
                    str(row["c4_level"]),
                    float(str(row["containment_depth"])),
                    str(row["technology_catalog_status"]),
                    str(row["basis"]),
                )
                for row in components
            ),
            [
                ("Checkout", "Shop Web", "Component", 2.0, "Not reported", "declared"),
                ("Shop", None, "Context", 0.0, "Not reported", "declared"),
                ("Shop Database", "Shop", "Container", 1.0, "approved", "declared"),
                ("Shop Platform", "Shop", "Container", 1.0, "Not reported", "declared"),
                ("Shop Web", "Shop", "Container", 1.0, "deprecated", "declared"),
            ],
        )
        web = next(
            r for r in components if names[str(r["element_enterprise_entity_id"])] == "Shop Web"
        )
        self.assertEqual(
            (web["pattern_id"], web["pattern_role"], web["pattern_conformance"]),
            ("resilient-web-api", "app_service", "Compliant"),
        )
        self.assertEqual(json.loads(str(web["contributing_sources"])), ["ArchitectureAsCode"])
        self.assertEqual(web["last_seen_batch_id"], NEWEST)

        interfaces = self.gold(
            application_build_views.VIEW_APPLICATION_INTERFACES_CURRENT,
            application_build_views.INTERFACES_COLUMNS,
            "application_enterprise_entity_id = :shop",
            shop=shop,
        )
        self.assertEqual(
            sorted(
                (
                    names[str(row["element_enterprise_entity_id"])],
                    str(row["interface_id"]),
                    str(row["interface_kind"]),
                    str(row["interface_protocol"]),
                    str(row["interface_authentication"]),
                    row["interface_specification"],
                    str(row["basis"]),
                    str(row["source_system"]),
                    str(row["batch_id"]),
                )
                for row in interfaces
            ),
            [
                (
                    "Shop Database",
                    "db-tcp",
                    "protocol",
                    "Not reported",
                    "Not reported",
                    None,
                    "declared",
                    "ArchitectureAsCode",
                    NEWEST,
                ),
                (
                    "Shop Web",
                    "web-https",
                    "api",
                    "HTTPS",
                    "OAuth2",
                    "specs/shop.openapi.yaml",
                    "declared",
                    "ArchitectureAsCode",
                    NEWEST,
                ),
            ],
        )

        repositories = self.gold(
            application_build_views.VIEW_APPLICATION_REPOSITORIES_CURRENT,
            application_build_views.REPOSITORIES_COLUMNS,
            "application_enterprise_entity_id = :shop",
            shop=shop,
        )
        self.assertEqual(
            sorted(
                (
                    str(row["repository"]),
                    str(row["link_status"]),
                    names.get(str(row["element_enterprise_entity_id"])),
                    names.get(str(row["repository_enterprise_entity_id"])),
                    row["repository_url"],
                    str(row["basis"]),
                    str(row["source_system"]),
                )
                for row in repositories
            ),
            [
                # It carries the key of Shop, and only another design declares it.
                (
                    "example-org/reading-annex",
                    "Not declared",
                    None,
                    "reading-annex",
                    None,
                    "discovered",
                    "GitHub",
                ),
                (
                    "example-org/shop-legacy",
                    "Not found",
                    "Shop Web",
                    None,
                    None,
                    "declared",
                    "ArchitectureAsCode",
                ),
                (
                    "example-org/shop-tools",
                    "Not declared",
                    None,
                    "shop-tools",
                    None,
                    "discovered",
                    "GitHub",
                ),
                (
                    "example-org/shop-web",
                    "Linked",
                    "Shop Web",
                    "shop-web",
                    build_records.REPOSITORY_URL,
                    "declared",
                    "ArchitectureAsCode",
                ),
            ],
        )

    def test_the_libraries_of_a_repository_and_what_was_not_read_of_another(self) -> None:
        """What the dependency reports of the repositories of one application gave
        (ADR 0082): one read, one cut, one refused, one that only its design
        leads to, one that carries the key of another application, which is told
        why it was not read too, and one its design declares and GitHub does not
        show."""
        (application,) = [
            str(row["enterprise_entity_id"])
            for row in self.gold(
                VIEW_ENTITY_CURRENT,
                ("enterprise_entity_id",),
                "dog_tag_apm = :room AND csdm_class = 'Business Application'",
                room=library_records.READING_ROOM,
            )
        ]
        names = self.build_names()
        rows = self.gold(
            application_build_views.VIEW_APPLICATION_TECHNOLOGIES_CURRENT,
            application_build_views.TECHNOLOGIES_COLUMNS,
            "application_enterprise_entity_id = :room",
            room=application,
        )
        self.assertEqual({row["technology_kind"] for row in rows}, {"library"})
        self.assertEqual({row["version_comparison"] for row in rows}, {"DISCOVERED ONLY"})
        self.assertEqual(
            sorted(
                (
                    names[str(row["element_enterprise_entity_id"])],
                    str(row["library_ecosystem"]),
                    str(row["technology"]),
                    str(row["technology_version"]),
                    str(row["library_relationship"]),
                )
                for row in rows
            ),
            [
                (
                    "reading-router",
                    "golang",
                    "github.com/quic-go/quic-go",
                    "v0.60.0",
                    "Direct or not placed",
                ),
                ("reading-shelf", "pypi", "anyio", "4.16.0", "Direct or not placed"),
                ("reading-shelf", "pypi", "pydantic", "2.14.4", "Direct or not placed"),
                ("reading-shelf", "pypi", "pydantic-core", "2.50.5", "Transitive"),
                ("reading-shelf", "pypi", "starlette", "1.7.0", "Direct or not placed"),
                ("reading-web", "npm", "asynckit", "0.4.0", "Transitive"),
                ("reading-web", "npm", "axios", "1.16.0", "Direct"),
                ("reading-web", "npm", "follow-redirects", "1.16.2", "Transitive"),
                ("reading-web", "npm", "follow-redirects", "1.16.3", "Direct or not placed"),
                ("reading-web", "npm", "form-data", "4.0.6", "Transitive"),
                ("reading-web", "npm", "form-data", "4.0.7", "Direct or not placed"),
                ("reading-web", "npm", "left-pad", "Not reported", "Direct"),
                ("reading-web", "npm", "mime-types", "2.1.35", "Transitive"),
                ("reading-web", "npm", "typescript", "4.9.5", "Direct or not placed"),
                ("reading-web", "npm", "typescript", "5.9.3", "Direct or not placed"),
                ("reading-web", "npm", "typescript", "7.0.2", "Direct or not placed"),
            ],
        )
        repositories = {
            str(row["repository"]): row
            for row in self.gold(
                application_build_views.VIEW_APPLICATION_REPOSITORIES_CURRENT,
                application_build_views.REPOSITORIES_COLUMNS,
                "application_enterprise_entity_id = :room",
                room=application,
            )
        }
        self.assertEqual(len(repositories), 6)
        (owned,) = self.gold(
            application_build_views.VIEW_APPLICATION_REPOSITORIES_CURRENT,
            application_build_views.REPOSITORIES_COLUMNS,
            "application_key = :shop AND repository = 'example-org/reading-annex'",
            shop=build_records.SHOP,
        )
        annex = repositories["example-org/reading-annex"]
        self.assertEqual((annex["link_status"], owned["link_status"]), ("Linked", "Not declared"))
        for row in (annex, owned):
            self.assertEqual(
                (row["dependency_status"], row["dependency_status_reason"]),
                ("Not permitted", library_records.REFUSED),
            )
        for name, status, reported, listed in (
            ("example-org/reading-web", "Read", 10, 10),
            ("example-org/reading-router", "Partly read", 4, 1),
            ("example-org/reading-shelf", "Read", 4, 4),
        ):
            self.assertEqual(repositories[name]["dependency_status"], status)
            self.assert_number(repositories[name]["dependencies_reported"], reported)
            self.assert_number(repositories[name]["dependencies_listed"], listed)
        closed = repositories["example-org/reading-closed"]
        self.assertEqual(
            (
                closed["dependency_status"],
                closed["dependency_status_reason"],
                closed["dependencies_reported"],
                closed["dependencies_listed"],
            ),
            ("Not permitted", library_records.REFUSED, None, None),
        )
        (area,) = self.gold(
            application_build_views.VIEW_APPLICATION_BUILD_COVERAGE_CURRENT,
            application_build_views.BUILD_COVERAGE_COLUMNS,
            "application_enterprise_entity_id = :room AND build_area = 'libraries'",
            room=application,
        )
        self.assertEqual(area["build_status"], "Found")
        self.assert_number(area["facts_found"], len(rows))
        self.assert_number(area["things_read"], 5)
        self.assert_number(area["things_not_read"], 4)
        # Two applications share a key a repository carries: it was read, whose it
        # is cannot be told, and neither is told that there is none.
        shared = self.gold(
            application_build_views.VIEW_APPLICATION_BUILD_COVERAGE_CURRENT,
            application_build_views.BUILD_COVERAGE_COLUMNS,
            "application_key = :shared AND build_area IN ('libraries', 'repository')",
            shared=library_records.SHARED_KEY,
        )
        self.assertEqual(len(shared), 4)
        self.assertEqual(len({row["application_enterprise_entity_id"] for row in shared}), 2)
        for row in shared:
            self.assertEqual(row["build_status"], "Not read")
            self.assert_number(row["facts_found"], 0)
            self.assert_number(row["things_not_read"], 1)

    def test_the_coverage_of_a_build_tells_found_from_not_reported_from_none_found(self) -> None:
        applications = self.build_applications()
        rows = self.gold(
            application_build_views.VIEW_APPLICATION_BUILD_COVERAGE_CURRENT,
            application_build_views.BUILD_COVERAGE_COLUMNS,
            "application_enterprise_entity_id IN (:shop, :billing, :idle)",
            shop=applications["Shop"],
            billing=applications["Billing"],
            idle=applications["Idle"],
        )
        named = {entity: name for name, entity in applications.items()}
        coverage = {
            (
                named[str(row["application_enterprise_entity_id"])],
                str(row["build_area"]),
                str(row["source_system"]),
            ): row
            for row in rows
        }
        # Eleven pairs of an area and a source, for each of three applications.
        self.assertEqual(len(rows), 33)
        self.assertEqual(len(coverage), 33)
        # Every source of the estate is read in every run.
        self.assertEqual({row["last_read_batch_id"] for row in rows}, {NEWEST})
        self.assertEqual(
            {row["build_status"] for key, row in coverage.items() if key[0] == "Idle"},
            {"None found"},
        )
        expected = {
            ("Shop", "components", "ArchitectureAsCode"): ("Found", 4),
            ("Shop", "declared", "ArchitectureAsCode"): ("Found", 5),
            ("Shop", "repository", "GitHub"): ("Found", 3),
            # The one its package.json names: its repositories say nothing more.
            ("Shop", "libraries", "GitHub"): ("Found", 1),
            ("Shop", "container image", "Kubernetes"): ("Found", 4),
            ("Shop", "installed software", "VMware"): ("Found", 2),
            ("Shop", "installed software", "ServiceNow"): ("Found", 3),
            ("Shop", "cloud service", "Azure"): ("Found", 2),
            ("Shop", "cloud service", "AWS"): ("None found", 0),
            ("Shop", "cloud service", "Kubernetes"): ("Found", 1),
            ("Shop", "interfaces", "ArchitectureAsCode"): ("Found", 2),
            ("Billing", "interfaces", "ArchitectureAsCode"): ("Not reported", 0),
            ("Billing", "repository", "GitHub"): ("None found", 0),
            ("Billing", "cloud service", "AWS"): ("Found", 2),
        }
        for key, (status, facts) in expected.items():
            with self.subTest(key=key):
                self.assertEqual(coverage[key]["build_status"], status)
                self.assert_number(coverage[key]["facts_found"], facts)
        self.assert_number(
            coverage[("Billing", "interfaces", "ArchitectureAsCode")]["things_read"], 2
        )
        self.assertEqual(
            coverage[("Shop", "declared", "ArchitectureAsCode")]["application_key"],
            build_records.SHOP,
        )

    def test_hosting_exposure_and_privilege_say_what_is_known_and_what_is_not(self) -> None:
        """Where three applications run and what of each the internet reaches,
        with the three absences, the links the run stated and the identities
        tied to them, over the same statements on either back end."""
        entities = {
            str(row["canonical_name"]): str(row["enterprise_entity_id"])
            for row in self.gold(
                VIEW_ENTITY_CURRENT,
                ("canonical_name", "enterprise_entity_id"),
                "canonical_name IN ('Payments', 'Orders', 'Ledger') "
                "AND csdm_class = 'Business Application'",
            )
        }
        payments, orders, ledger = (entities[name] for name in ("Payments", "Orders", "Ledger"))
        names = {
            str(row["enterprise_entity_id"]): str(row["canonical_name"])
            for row in self.gold(VIEW_ENTITY_CURRENT, ("canonical_name", "enterprise_entity_id"))
            if row["canonical_name"] is not None
        }

        hosting = self.gold(
            hosting_views.VIEW_HOSTING_CURRENT,
            hosting_views.HOSTING_COLUMNS,
            "application_enterprise_entity_id IN (:payments, :orders, :ledger)",
            payments=payments,
            orders=orders,
            ledger=ledger,
        )
        self.assertEqual({row["last_seen_batch_id"] for row in hosting}, {NEWEST})
        placed = {
            names[str(row["resource_enterprise_entity_id"])]: row
            for row in hosting
            if row["application_enterprise_entity_id"] == payments
        }
        self.assertEqual(
            {
                name: (row["hosting_relation"], row["basis"], row["provider"])
                for name, row in placed.items()
            },
            {
                "pay-web": ("SUPPORTED_BY", "observed", "Azure"),
                "pay-db": ("SUPPORTED_BY", "observed", "Azure"),
                "pay-api": ("SUPPORTED_BY", "observed", "Kubernetes"),
                "pay-ing": ("SUPPORTED_BY", "observed", "Kubernetes"),
                "pay-web-01": ("SUPPORTED_BY", "observed", "VMware"),
                "Payments Cluster": ("DEPLOYED_IN", "declared", "Not reported"),
            },
        )
        web = placed["pay-web"]
        self.assertEqual(
            (web["account_scope_kind"], web["account_scope"], web["region"]),
            ("Subscription", hosting_records.SUBSCRIPTION, "westeurope"),
        )
        self.assertEqual(web["resource_type"], "microsoft.compute/virtualmachines")
        self.assertEqual(web["managed_by_code"], "Managed by code")
        self.assertEqual(placed["pay-db"]["managed_by_code"], "Not reported")
        workload = placed["pay-api"]
        self.assertEqual((workload["cluster_name"], workload["namespace"]), ("aks-pay", "payments"))
        self.assertIsNone(workload["account_scope"])
        self.assertIsNone(placed["pay-web-01"]["account_scope_kind"])
        node = placed["Payments Cluster"]
        self.assertEqual(names[str(node["hosted_enterprise_entity_id"])], "Payments API")
        self.assertEqual(json.loads(str(node["contributing_sources"])), ["ArchitectureAsCode"])
        lone = self.gold(
            hosting_views.VIEW_HOSTING_CURRENT,
            ("hosted_enterprise_entity_id", "hosting_relation"),
            "application_enterprise_entity_id IS NULL AND hosting_relation = 'DEPLOYED_IN'",
        )
        self.assertEqual(
            sorted(names[str(row["hosted_enterprise_entity_id"])] for row in lone),
            # The second states the key of an application that only a design declares.
            ["Lone Worker", "Returns Far"],
        )

        links = self.gold(
            hosting_views.VIEW_HOSTING_LINKS_CURRENT, hosting_views.HOSTING_LINKS_COLUMNS
        )
        self.assertEqual(
            sorted(
                (
                    str(row["link_type"]),
                    names.get(str(row["from_enterprise_entity_id"])),
                    names.get(str(row["to_enterprise_entity_id"])),
                    str(row["link_status"]),
                )
                for row in links
            ),
            [
                ("CLUSTER_IS_CLOUD_RESOURCE", "aks-pay", "aks-pay", "Linked"),
                ("CLUSTER_IS_CLOUD_RESOURCE", "edge-lab", None, "Not read"),
                ("CLUSTER_IS_CLOUD_RESOURCE", "shop-cluster", None, "Not read"),
                ("CLUSTER_RUNS_ON_INSTANCE", "aks-pay", "aks-nodes", "Linked"),
                # No source an entity is named from names a resource managed as code.
                ("MANAGED_AS_CODE", None, "pay-web", "Linked"),
            ],
        )
        self.assertEqual({row["batch_id"] for row in links}, {NEWEST})
        is_resource = next(row for row in links if row["link_status"] == "Linked")
        self.assertNotEqual(
            is_resource["from_enterprise_entity_id"], is_resource["to_enterprise_entity_id"]
        )

        exposure = {
            names[str(row["resource_enterprise_entity_id"])]: row
            for row in self.gold(
                hosting_views.VIEW_INTERNET_EXPOSURE_CURRENT,
                hosting_views.INTERNET_EXPOSURE_COLUMNS,
                "source_system IN ('Azure', 'Kubernetes') AND (exposure_role IS NOT NULL "
                "OR application_enterprise_entity_id IN (:payments, :orders, :ledger))",
                payments=payments,
                orders=orders,
                ledger=ledger,
            )
        }
        self.assertEqual(
            {
                name: (row["exposure_status"], row["exposure_reason"], row["evidence_word"])
                for name, row in exposure.items()
            },
            {
                "pip-pay": ("Internet exposed", "Public address", "Stated"),
                "edge-apim": ("Internet exposed", "API gateway", "Stated"),
                "ledger-lb": ("Internet exposed", "Rule open to any source", "Inferred"),
                "ledger-gw": ("Internet exposed", "Public entry point", "Stated"),
                "pay-web": ("Internet exposed", "Rule open to any source", "Inferred"),
                "led-app": ("Internet exposed", "Behind a public entry point", "Inferred"),
                "led-public": ("Internet exposed", "Public network access", "Stated"),
                "pay-ing": ("Internet exposed", "Ingress with a public host name", "Inferred"),
                "pay-internal": ("Not reported", None, None),
                "pay-lb": ("Not reported", None, None),
                "pay-lb-public": ("Internet exposed", "Load balancer service", "Stated"),
                "pay-lb-internal": ("None found", None, None),
                # The three absences: found closed, not said, not assessed.
                "pay-db": ("None found", None, None),
                "ord-store": ("Not reported", None, None),
                "ord-func": ("Not read", None, None),
            },
        )
        self.assertEqual(exposure["pip-pay"]["public_address"], hosting_records.PUBLIC_ADDRESS)
        self.assertEqual(exposure["pay-ing"]["host_names"], "pay.corp, pay.example.com")
        self.assertEqual(exposure["pay-internal"]["host_names"], "localhost, pay.svc.cluster.local")
        opened = exposure["pay-web"]
        self.assertEqual(
            (
                opened["open_ports"],
                opened["source_range"],
                opened["exposure_path"],
                opened["entry_points"],
                opened["batch_id"],
            ),
            ("443", "0.0.0.0/0", "Internet > pip-pay > pay-web", "pip-pay", NEWEST),
        )
        self.assertEqual(exposure["ledger-lb"]["open_ports"], "80, 443")
        self.assertIsNone(exposure["ord-func"]["exposure_role"])

        privilege = self.gold(
            hosting_views.VIEW_IDENTITY_PRIVILEGE_CURRENT,
            hosting_views.IDENTITY_PRIVILEGE_COLUMNS,
            "application_enterprise_entity_id IN (:payments, :ledger)",
            payments=payments,
            ledger=ledger,
        )
        self.assertEqual(
            sorted(
                (
                    "Payments" if row["application_enterprise_entity_id"] == payments else "Ledger",
                    str(row["identity_link"]),
                    str(row["identity_kind"]),
                    str(row["identity_privilege"]),
                    str(row["high_privilege"]),
                    row["privilege_reason"],
                )
                for row in privilege
            ),
            [
                # Granted on the registration of the ledger's API, which is tagged
                # for the application and is no identity itself.
                (
                    "Ledger",
                    hosting_sql.LINK_MAY_REACH,
                    "Service principal",
                    *["Not reported"] * 2,
                    None,
                ),
                (
                    "Ledger",
                    "Tagged with the application key",
                    "Managed identity, user assigned",
                    "Standard",
                    "No",
                    None,
                ),
                (
                    "Payments",
                    "Tagged with the application key",
                    "Service principal",
                    "High privilege",
                    "Yes",
                    "Owner of a subscription",
                ),
            ],
        )
        self.assertEqual({row["source_system"] for row in privilege}, {"EntraID"})
        identities = {str(row["identity_enterprise_entity_id"]) for row in privilege}
        self.assertFalse(
            identities
            & {
                str(row["resource_enterprise_entity_id"])
                for row in self.gold(
                    hosting_views.VIEW_INTERNET_EXPOSURE_CURRENT, ("resource_enterprise_entity_id",)
                )
            }
        )

        summary = {
            str(row["application_enterprise_entity_id"]): row
            for row in self.gold(
                hosting_views.VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT,
                hosting_views.APPLICATION_HOSTING_EXPOSURE_COLUMNS,
                "application_enterprise_entity_id IN (:payments, :orders, :ledger)",
                payments=payments,
                orders=orders,
                ledger=ledger,
            )
        }
        self.assertEqual(
            {name: summary[entity]["exposure_status"] for name, entity in entities.items()},
            {"Payments": "Internet exposed", "Ledger": "Internet exposed", "Orders": "Not read"},
        )
        self.assertEqual({row["hosting_status"] for row in summary.values()}, {"Found"})
        counted = {
            name: tuple(
                int(float(str(summary[entity][column])))
                for column in (
                    "running_resources",
                    "declared_resources",
                    "exposed_resources",
                    "none_found_resources",
                    "not_reported_resources",
                    "not_read_resources",
                )
            )
            for name, entity in entities.items()
        }
        self.assertEqual(
            counted,
            {
                # Two reachable, the database found closed, and the workload, the
                # machine and the declared node that nothing assessed.
                "Payments": (6, 1, 2, 1, 0, 3),
                "Ledger": (5, 0, 5, 0, 0, 0),
                # A store the source did not say of, and a function and a machine
                # nothing assessed.
                "Orders": (3, 0, 0, 0, 1, 2),
            },
        )
        paid = summary[payments]
        self.assertEqual(
            json.loads(str(paid["exposure_reasons"])),
            ["Ingress with a public host name", "Rule open to any source"],
        )
        self.assertEqual(json.loads(str(paid["evidence_words"])), ["Inferred"])
        self.assertEqual(json.loads(str(paid["providers"])), ["Azure", "Kubernetes", "VMware"])
        self.assertEqual(json.loads(str(paid["regions"])), ["westeurope"])
        self.assertEqual(
            json.loads(str(paid["hosting_sources_read"])),
            ["AWS", "Azure", "GCP", "Kubernetes", "OCI", "ServiceNow", "VMware"],
        )
        self.assertEqual(paid["basis"], "observed")
        self.assertEqual(paid["last_seen_batch_id"], NEWEST)
        self.assertEqual(json.loads(str(summary[ledger]["evidence_words"])), ["Inferred", "Stated"])
        # An application the sources hold nothing of runs nowhere that is known,
        # and is never called closed.
        nowhere = self.gold(
            hosting_views.VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT,
            ("hosting_status", "exposure_status", "basis"),
            "running_resources = 0",
        )
        self.assertTrue(nowhere)
        self.assertEqual(
            {(row["hosting_status"], row["exposure_status"], row["basis"]) for row in nowhere},
            {("None found", "Not read", "Not reported")},
        )

    def test_impact_and_review_coverage_say_what_is_known_and_what_is_not(self) -> None:
        """What the failure of an application or of a cluster reaches and how
        sure that is, the recovery objectives a design declares, and of each
        area of a review one of five answers, over the same statements on
        either back end."""
        names = {
            str(row["enterprise_entity_id"]): str(row["canonical_name"])
            for row in self.gold(VIEW_ENTITY_CURRENT, ("canonical_name", "enterprise_entity_id"))
            if row["canonical_name"] is not None
        }
        entities = {
            str(row["canonical_name"]): str(row["enterprise_entity_id"])
            for row in self.gold(
                VIEW_ENTITY_CURRENT,
                ("canonical_name", "enterprise_entity_id"),
                "canonical_name IN ('Payments', 'Orders', 'Ledger') "
                "AND csdm_class = 'Business Application'",
            )
        }
        payments, orders, ledger = (entities[name] for name in ("Payments", "Orders", "Ledger"))

        impact = self.gold(
            impact_views.VIEW_IMPACT_CURRENT,
            impact_views.IMPACT_COLUMNS,
            "failed_enterprise_entity_id IN (:payments, :orders, :ledger)",
            payments=payments,
            orders=orders,
            ledger=ledger,
        )
        self.assertEqual(
            sorted(
                (
                    names[str(row["failed_enterprise_entity_id"])],
                    names[str(row["affected_enterprise_entity_id"])],
                    str(row["impact_certainty"]),
                    int(float(str(row["steps"]))),
                    str(row["path_relationships"]),
                    str(row["basis"]),
                )
                for row in impact
            ),
            [
                # Ledger needs nothing of the others; Payments needs Ledger.
                (
                    "Ledger",
                    "Orders",
                    "Possibly affected",
                    2,
                    "DEPENDS_ON > RECEIVES_DATA_FROM",
                    "declared",
                ),
                ("Ledger", "Payments", "Affected", 1, "DEPENDS_ON", "declared"),
                ("Ledger", "Payments API", "Affected", 2, "DEPENDS_ON > CONTAINS", "declared"),
                # The part of Payments the findings of ADR 0079 are on.
                ("Ledger", "Payments Gate", "Affected", 2, "DEPENDS_ON > CONTAINS", "declared"),
                # Payments takes data from Orders: it is affected when Orders
                # fails, and Orders only possibly when Payments does.
                ("Orders", "Payments", "Affected", 1, "RECEIVES_DATA_FROM", "declared"),
                (
                    "Orders",
                    "Payments API",
                    "Affected",
                    2,
                    "RECEIVES_DATA_FROM > CONTAINS",
                    "declared",
                ),
                (
                    "Orders",
                    "Payments Gate",
                    "Affected",
                    2,
                    "RECEIVES_DATA_FROM > CONTAINS",
                    "declared",
                ),
                ("Payments", "Orders", "Possibly affected", 1, "RECEIVES_DATA_FROM", "declared"),
                ("Payments", "Payments API", "Affected", 1, "CONTAINS", "declared"),
                ("Payments", "Payments Gate", "Affected", 1, "CONTAINS", "declared"),
            ],
        )
        # Only the walk of Orders followed everything to its end: the other
        # two met Orders, possibly affected, and followed nothing from it.
        self.assertEqual(
            {
                (names[str(row["failed_enterprise_entity_id"])], str(row["walk_status"]))
                for row in impact
            },
            {
                ("Ledger", "Stopped at possibly affected things: 1"),
                ("Orders", "Complete"),
                ("Payments", "Stopped at possibly affected things: 1"),
            },
        )
        self.assertEqual({row["last_seen_batch_id"] for row in impact}, {NEWEST})
        reached = next(
            row
            for row in impact
            if row["failed_enterprise_entity_id"] == ledger
            and row["affected_enterprise_entity_id"] == payments
        )
        self.assertEqual(
            (
                reached["csdm_class"],
                reached["owner_email"],
                reached["application_criticality"],
                reached["via_enterprise_entity_id"],
                reached["impact_path"],
                reached["relationship_type"],
                json.loads(str(reached["contributing_sources"])),
            ),
            (
                "Business Application",
                "owner@example.com",
                "TIER_1",
                ledger,
                f"{ledger} > {payments}",
                "DEPENDS_ON",
                ["ServiceNow"],
            ),
        )
        # A cluster two sources hold: its failure reaches, through the link
        # the run stated between them, the workloads and the application.
        clusters = [
            str(row["to_enterprise_entity_id"])
            for row in self.gold(
                hosting_views.VIEW_HOSTING_LINKS_CURRENT,
                ("to_enterprise_entity_id",),
                "link_type = 'CLUSTER_IS_CLOUD_RESOURCE' AND to_enterprise_entity_id IS NOT NULL",
            )
        ]
        self.assertEqual(len(clusters), 1)
        through = self.gold(
            impact_views.VIEW_IMPACT_CURRENT,
            ("impact_certainty", "steps", "path_relationships", "basis"),
            "failed_enterprise_entity_id = :cluster AND affected_enterprise_entity_id = :payments",
            cluster=clusters[0],
            payments=payments,
        )
        self.assertEqual(
            [
                (
                    row["impact_certainty"],
                    int(float(str(row["steps"]))),
                    row["path_relationships"],
                    row["basis"],
                )
                for row in through
            ],
            [
                (
                    "Affected",
                    4,
                    "CLUSTER_IS_CLOUD_RESOURCE > CONTAINS > CONTAINS > SUPPORTED_BY",
                    "observed",
                )
            ],
        )
        pairs = self.gold(
            impact_views.VIEW_IMPACT_CURRENT,
            ("failed_enterprise_entity_id", "affected_enterprise_entity_id", "impact_certainty"),
        )
        self.assertEqual(
            len(pairs),
            len(
                {
                    (row["failed_enterprise_entity_id"], row["affected_enterprise_entity_id"])
                    for row in pairs
                }
            ),
        )
        self.assertEqual(
            {row["impact_certainty"] for row in pairs}, {"Affected", "Possibly affected"}
        )
        self.assertFalse(
            [
                row
                for row in pairs
                if row["failed_enterprise_entity_id"] == row["affected_enterprise_entity_id"]
            ]
        )

        summed = {
            names[str(row["application_enterprise_entity_id"])]: row
            for row in self.gold(
                impact_views.VIEW_APPLICATION_IMPACT_CURRENT,
                impact_views.APPLICATION_IMPACT_COLUMNS,
                "application_enterprise_entity_id IN (:payments, :orders, :ledger)",
                payments=payments,
                orders=orders,
                ledger=ledger,
            )
        }
        counted = {
            name: tuple(
                int(float(str(row[column])))
                for column in (
                    "directly_affected",
                    "indirectly_affected",
                    "possibly_affected",
                    "applications_affected",
                    "applications_possibly_affected",
                )
            )
            for name, row in summed.items()
        }
        self.assertEqual(
            counted,
            # Payments holds two parts, each reached a step beyond it.
            {"Ledger": (1, 2, 1, 1, 1), "Orders": (1, 2, 0, 1, 0), "Payments": (2, 0, 1, 0, 1)},
        )
        self.assertEqual({row["impact_status"] for row in summed.values()}, {"Found"})
        # The ratings of the applications that are affected for sure.
        self.assertEqual(json.loads(str(summed["Ledger"]["criticalities_affected"])), ["TIER_1"])
        self.assertEqual(json.loads(str(summed["Payments"]["criticalities_affected"])), [])
        self.assertEqual(
            json.loads(str(summed["Ledger"]["sources_read"])),
            ["ArchitectureAsCode", "Collibra", "ServiceNow", "VMware"],
        )
        # The rules name the lakehouse as a source of dependencies, and the
        # estate never read it: it is named, and taken for nothing.
        self.assertEqual(json.loads(str(summed["Ledger"]["sources_not_read"])), ["Databricks"])
        self.assertEqual(summed["Ledger"]["application_key"], hosting_records.LEDGER)
        nothing = self.gold(
            impact_views.VIEW_APPLICATION_IMPACT_CURRENT,
            ("impact_status", "walk_status", "basis", "last_seen_batch_id"),
            "directly_affected = 0 AND possibly_affected = 0",
        )
        self.assertTrue(nothing)
        self.assertEqual(
            {tuple(row.values()) for row in nothing},
            # Nothing is said to be absent while a source that could state a
            # dependency was never read; nor is such a walk called complete.
            # The walk is of this run, or the status would name an older one.
            {("Not read", "Walked without a source of dependencies", "Not reported", None)},
        )

        # Every reading an area rests on is dated by the clock of the run that
        # made it, the cost rows among them: one dated by the clock of the
        # machine is another on each back end that holds this estate.
        read = self.gold(
            impact_views.VIEW_REVIEW_COVERAGE_CURRENT, ("review_area", "oldest_read_at")
        )
        days = {(START + timedelta(days=day)).date().isoformat() for day in RUN_DAYS}
        self.assertEqual(
            {str(row["review_area"]) for row in read if str(row["oldest_read_at"])[:10] in days},
            {
                "composition",
                "technology",
                "infrastructure",
                "exposure",
                "data flows",
                "ownership",
                "recovery targets",
                "cost",
                # The two engines of ADR 0079, read in the batch of the designs.
                AREA_POLICY,
                AREA_DRIFT,
                # And the decisions, of two sources (ADR 0084).
                AREA_DECISIONS,
                # And how each application scored and what its products do (ADR 0090).
                AREA_SCORECARD,
                AREA_CAPABILITIES,
            },
        )

        objectives = self.gold(
            impact_views.VIEW_RECOVERY_OBJECTIVES_CURRENT,
            impact_views.RECOVERY_OBJECTIVES_COLUMNS,
        )

        def minutes(value: object) -> Optional[int]:
            return None if value is None else int(float(str(value)))

        self.assertEqual(
            sorted(
                (
                    names[str(row["element_enterprise_entity_id"])],
                    names.get(str(row["application_enterprise_entity_id"])),
                    str(row["declared_on"]),
                    str(row["recovery_statement"]),
                    minutes(row["recovery_time_minutes"]),
                    minutes(row["recovery_point_minutes"]),
                    minutes(row["service_tier"]),
                    str(row["objective_reading"]),
                    row["recovery_time_declared"],
                    row["recovery_point_declared"],
                )
                for row in objectives
            ),
            [
                # A part of no application, and a time that is no number of
                # minutes: shown as written, and no objective.
                (
                    "Lone Worker",
                    None,
                    "None",
                    "Required",
                    None,
                    None,
                    None,
                    "Declared and not read",
                    "an hour",
                    None,
                ),
                ("Payments", "Payments", "Application", "Required", 30, 5, 1, "Read", None, None),
                (
                    "Payments API",
                    "Payments",
                    "Part",
                    "Required",
                    60,
                    None,
                    None,
                    "Read",
                    None,
                    None,
                ),
                # What the node gives, and a point that is no number is none.
                (
                    "Payments Cluster",
                    "Payments",
                    "What the application runs on",
                    "Provided",
                    15,
                    None,
                    None,
                    "Declared and not read",
                    None,
                    "soon",
                ),
            ],
        )
        self.assertEqual(
            {(row["basis"], row["source_system"], row["batch_id"]) for row in objectives},
            {("declared", "ArchitectureAsCode", NEWEST)},
        )

        coverage = {
            (names[str(row["application_enterprise_entity_id"])], str(row["review_area"])): row
            for row in self.gold(
                impact_views.VIEW_REVIEW_COVERAGE_CURRENT,
                impact_views.REVIEW_COVERAGE_COLUMNS,
                "application_enterprise_entity_id IN (:payments, :orders, :ledger)",
                payments=payments,
                orders=orders,
                ledger=ledger,
            )
        }
        self.assertEqual(len(coverage), 39)
        self.assertEqual(
            {key: row["coverage_status"] for key, row in coverage.items()},
            {
                ("Payments", "composition"): "Partly answered",
                ("Payments", "technology"): "Partly answered",
                ("Payments", "infrastructure"): "Answered",
                ("Payments", "exposure"): "Partly answered",
                # Flows are recorded; two hosts of it are in no source that observes.
                ("Payments", "data flows"): "Partly answered",
                ("Payments", "ownership"): "Answered",
                ("Payments", "recovery targets"): "Answered",
                ("Payments", "cost"): "None found",
                # What the two engines found of it, and what the comparison
                # left out; the case of the findings holds the parts (ADR 0079).
                ("Payments", AREA_POLICY): "Answered",
                ("Payments", AREA_DRIFT): "Partly answered",
                ("Payments", AREA_DECISIONS): "Answered",
                # The scoring ran and scored nothing of it, and nobody looked
                # for what its resources are set up to do (ADR 0090).
                ("Payments", AREA_SCORECARD): "Not reported",
                ("Payments", AREA_CAPABILITIES): "Not reported",
                # No design holds Orders or Ledger, and the designs were read.
                ("Orders", "composition"): "None found",
                ("Orders", "technology"): "Not reported",
                ("Orders", "infrastructure"): "Answered",
                # Nothing assessed two of its resources and one was not said of.
                ("Orders", "exposure"): "Not read",
                ("Orders", "data flows"): "Partly answered",
                ("Orders", "ownership"): "Answered",
                ("Orders", "recovery targets"): "None found",
                ("Orders", "cost"): "None found",
                # No engine was given a design of it: never a finding of none.
                ("Orders", AREA_POLICY): "Not reported",
                ("Orders", AREA_DRIFT): "Partly answered",
                ("Orders", AREA_DECISIONS): "None found",
                ("Orders", AREA_SCORECARD): "Not reported",
                ("Orders", AREA_CAPABILITIES): "Not reported",
                ("Ledger", "composition"): "None found",
                ("Ledger", "technology"): "Not reported",
                ("Ledger", "infrastructure"): "Answered",
                ("Ledger", "exposure"): "Answered",
                # No source that observes connections saw its machines.
                ("Ledger", "data flows"): "Not read",
                ("Ledger", "ownership"): "Answered",
                ("Ledger", "recovery targets"): "None found",
                ("Ledger", "cost"): "None found",
                ("Ledger", AREA_POLICY): "Not reported",
                ("Ledger", AREA_DRIFT): "Not reported",
                ("Ledger", AREA_DECISIONS): "None found",
                ("Ledger", AREA_SCORECARD): "Not reported",
                ("Ledger", AREA_CAPABILITIES): "Not reported",
            },
        )

        def listed(key: Tuple[str, str], column: str) -> List[str]:
            held: List[str] = json.loads(str(coverage[key][column]))
            return held

        self.assertEqual(listed(("Payments", "composition"), "answered_by"), ["components"])
        self.assertEqual(listed(("Payments", "composition"), "not_reported"), ["interfaces"])
        self.assertEqual(
            listed(("Payments", "recovery targets"), "answered_by"),
            ["recovery point objective", "recovery time objective"],
        )
        self.assertEqual(listed(("Payments", "exposure"), "not_read"), ["resources not assessed"])
        self.assertEqual(
            (
                listed(("Orders", "exposure"), "not_reported"),
                listed(("Orders", "exposure"), "not_read"),
            ),
            (["resources the source did not say of"], ["resources not assessed"]),
        )
        self.assertEqual(
            listed(("Ledger", "data flows"), "not_read"), ["Databricks", "observed connections"]
        )
        self.assertEqual(listed(("Ledger", "data flows"), "sources_not_read"), ["Databricks"])
        self.assertEqual(
            (
                listed(("Payments", "data flows"), "answered_by"),
                listed(("Payments", "data flows"), "not_reported"),
            ),
            (["recorded flows"], ["observed connections"]),
        )
        self.assertEqual(
            listed(("Ledger", "infrastructure"), "sources_read"),
            ["AWS", "Azure", "GCP", "Kubernetes", "OCI", "VMware"],
        )
        self.assertEqual(listed(("Ledger", "cost"), "sources_read"), ["ServiceNow"])
        self.assertEqual(listed(("Ledger", "cost"), "not_read"), [])
        every = self.gold(
            impact_views.VIEW_REVIEW_COVERAGE_CURRENT,
            ("coverage_status", "ardoq_publishing", "sources_not_read", "data_age_days"),
        )
        self.assertLessEqual(
            {row["coverage_status"] for row in every},
            {"Answered", "Partly answered", "None found", "Not reported", "Not read"},
        )
        # The job that built the views was not told where it publishes.
        self.assertEqual({row["ardoq_publishing"] for row in every}, {"Not reported"})
        # One source the rules name was never read, and every area that names it says so.
        self.assertEqual({str(row["sources_not_read"]) for row in every}, {"[]", '["Databricks"]'})
        for row in every:
            if row["coverage_status"] in ("Answered", "None found"):
                self.assertEqual(str(row["sources_not_read"]), "[]")
        self.assertTrue(all(int(float(str(row["data_age_days"]))) >= 0 for row in every))

        sources = {
            str(row["source_system"]): row
            for row in self.gold(
                impact_views.VIEW_REVIEW_SOURCES_CURRENT, impact_views.REVIEW_SOURCES_COLUMNS
            )
        }
        self.assertEqual(len(sources), 15)
        # A source the rules name that never gave a batch has a row that says so.
        never = sources.pop("Databricks")
        self.assertEqual(
            (
                never["read_status"],
                never["last_read_batch_id"],
                never["last_read_at"],
                never["data_age_days"],
                never["records_read"],
            ),
            ("Not read", None, None, None, None),
        )
        self.assertEqual({row["read_status"] for row in sources.values()}, {"Read"})
        self.assertEqual({row["last_read_batch_id"] for row in sources.values()}, {NEWEST})
        self.assertEqual(
            {
                name: (
                    minutes(row["records_read"]),
                    minutes(row["running_resources"]),
                    minutes(row["resources_without_application_key"]),
                )
                for name, row in sources.items()
                if name in ("GCP", "OCI", "Collibra", "GitHub")
            },
            {
                "GCP": (4, 3, 0),
                "OCI": (4, 3, 0),
                # A source that holds no running resource counts none.
                "Collibra": (2, None, None),
                # Five of the build cases and five of the libraries.
                "GitHub": (13, None, None),
            },
        )
        unattributed = self.gold(
            impact_views.VIEW_UNATTRIBUTED_RESOURCES_CURRENT,
            impact_views.UNATTRIBUTED_RESOURCES_COLUMNS,
        )
        # A resource with the key of no application the model holds is listed
        # with that word, and is not one without a key.
        strangers = [
            row for row in unattributed if row["application_link"] == "Key of no known application"
        ]
        self.assertTrue(strangers)
        by_source: Dict[str, int] = {}
        for row in unattributed:
            if row["application_link"] != "Key of no known application":
                source = str(row["source_system"])
                by_source[source] = by_source.get(source, 0) + 1
        self.assertEqual(
            by_source,
            {
                name: minutes(row["resources_without_application_key"])
                for name, row in sources.items()
                if minutes(row["resources_without_application_key"])
            },
        )
        self.assertEqual({row["basis"] for row in unattributed}, {"observed"})
        self.assertEqual({row["batch_id"] for row in unattributed}, {NEWEST})
        self.assertLessEqual(
            {row["application_link"] for row in unattributed},
            {"No application", "Linked without a key", "Key of no known application"},
        )
        hosted = {
            str(row["resource_enterprise_entity_id"])
            for row in self.gold(
                hosting_views.VIEW_HOSTING_CURRENT,
                ("resource_enterprise_entity_id",),
                "hosting_relation = 'SUPPORTED_BY'",
            )
        }
        self.assertFalse(
            hosted & {str(row["resource_enterprise_entity_id"]) for row in unattributed}
        )

        links = self.gold(
            impact_views.VIEW_CROSS_SOURCE_LINKS_CURRENT, impact_views.CROSS_SOURCE_LINKS_COLUMNS
        )
        self.assertEqual(
            [
                (minutes(row["link_order"]), row["link_kind"], row["curated_status"])
                for row in sorted(links, key=lambda row: int(float(str(row["link_order"]))))
            ],
            [
                (1, "repository", "Carried"),
                (2, "threat_model", "Partly carried"),
                (3, "runtime", "Carried"),
                (4, "threat_engine", "Not carried"),
                (5, "servicenow", "Partly carried"),
                (6, "terraform", "Carried"),
                (7, "kubernetes", "Carried"),
                (8, "aws_iam", "Partly carried"),
                (9, "gcp_identity", "Partly carried"),
                (10, "oci_identity", "Partly carried"),
                (11, "design", "Partly carried"),
                (12, "merged_record", "Partly carried"),
            ],
        )
        for row in links:
            self.assertEqual(row["held_in"] is None, row["curated_status"] == "Not carried")
            self.assertEqual(row["gap"] is None, row["curated_status"] == "Carried")
            if row["held_in"] is not None:
                self.assertIn(row["held_in"], JOB_VIEWS)

    def test_a_decision_is_tied_to_each_application_it_governs_and_says_how(self) -> None:
        """The decisions of ServiceNow and of a design with the applications each
        is tied to by identifiers, the nearest tie alone, the ones tied to none
        with the reason, and of an application ServiceNow does not hold never
        that it has none (ADR 0084)."""
        names = {
            str(row["enterprise_entity_id"]): str(row["canonical_name"])
            for row in self.gold(VIEW_ENTITY_CURRENT, ("canonical_name", "enterprise_entity_id"))
            if row["canonical_name"] is not None
        }
        rows = self.gold(
            decisions_sql.VIEW_APPLICATION_DECISIONS_CURRENT, decisions_views.DECISIONS_COLUMNS
        )
        self.assertEqual({(row["basis"], row["batch_id"]) for row in rows}, {("declared", NEWEST)})
        self.assertEqual(
            sorted(
                (
                    str(row["decision_title"]),
                    names.get(str(row["application_enterprise_entity_id"])),
                    str(row["decision_tie"]),
                    names.get(str(row["governed_enterprise_entity_id"])),
                    row["governed_name"],
                    row["untied_reason"],
                    str(row["source_system"]),
                )
                for row in rows
            ),
            [
                (
                    "Keep one ledger of payments",
                    "Payments",
                    decisions_sql.GOVERNS_APPLICATION,
                    "Payments",
                    None,
                    None,
                    "ServiceNow",
                ),
                # One host, two applications: a row for each.
                *(
                    (
                        "Patch the shared host monthly",
                        application,
                        decisions_sql.GOVERNS_PART,
                        "shared-host-01",
                        None,
                        None,
                        "ServiceNow",
                    )
                    for application in ("Billing", "Shop")
                ),
                (
                    "Put a gate before payments",
                    "Payments",
                    decisions_sql.GOVERNS_PART,
                    "Payments Gate",
                    None,
                    None,
                    "ArchitectureAsCode",
                ),
                (
                    "Retire the old database",
                    None,
                    decisions_sql.UNTIED,
                    None,
                    None,
                    decisions_sql.UNTIED_NOT_FOUND,
                    "ServiceNow",
                ),
                (
                    "Use one event bus",
                    "Settlements",
                    decisions_sql.GOVERNS_RELATED,
                    "Event Bus",
                    "Event Bus",
                    None,
                    "ServiceNow",
                ),
                (
                    "Write short documents",
                    None,
                    decisions_sql.UNTIED,
                    None,
                    None,
                    decisions_sql.UNTIED_NAMES_NOTHING,
                    "ArchitectureAsCode",
                ),
            ],
        )
        by_title = {str(row["decision_title"]): row for row in rows}
        stated = by_title["Keep one ledger of payments"]
        self.assertEqual(
            tuple(
                stated[column]
                for column in (
                    "application_key",
                    "decision_number",
                    "decision_state",
                    "decision_version",
                    "newer_version",
                    "newer_version_state",
                    "document_state",
                    "decision_category",
                    "owner_email",
                    "decision_address",
                    "decision_file",
                    "targets_not_found",
                )
            ),
            (
                "APM00771",
                None,
                "Approved",
                "3.0",
                "4.0",
                "Draft",
                "Active",
                "Architecture Decision",
                OWNER,
                "https://cmdb.example.com/decision?id=d-ledger",
                None,
                None,
            ),
        )
        self.assertEqual(str(stated["changed_at"])[:19].replace("T", " "), "2026-11-20 09:30:00")
        lost = by_title["Retire the old database"]
        self.assertEqual(
            (
                lost["decision_state"],
                int(float(str(lost["targets_not_found"]))),
                json.loads(str(lost["targets_not_found_list"])),
            ),
            ("Rejected", 1, ["cmdb_ci_db_instance gone1"]),
        )
        drawn = by_title["Put a gate before payments"]
        self.assertEqual(
            (drawn["decision_number"], drawn["decision_state"], drawn["decision_file"]),
            ("0007", "accepted", "09-decisions/0001-a.md"),
        )

        coverage = {
            str(row["application_key"]): tuple(
                json.loads(str(row[column]))
                for column in ("answered_by", "not_reported", "not_read")
            )
            for row in self.gold(
                impact_views.VIEW_REVIEW_COVERAGE_CURRENT,
                impact_views.REVIEW_COVERAGE_COLUMNS,
                "review_area = :area AND application_key IN (:payments, :orders, :refunds)",
                area=AREA_DECISIONS,
                payments="APM00771",
                orders="APM00772",
                refunds="APM00775",
            )
        }
        self.assertEqual(
            coverage,
            {
                "APM00771": (["decisions"], [], []),
                "APM00772": ([], [], []),
                # A design alone holds it: ServiceNow can say nothing of it.
                "APM00775": ([], ["a record of the application in ServiceNow"], []),
            },
        )

    def test_a_scorecard_and_the_capabilities_are_read_as_the_run_made_them(self) -> None:
        """The scorecard of each application with an empty score left empty, the
        rules it fails, and what its products do on every cloud, one nobody
        looked at never said to lack anything (ADR 0090)."""

        def whole(value: object) -> Optional[int]:
            return None if value is None else int(float(str(value)))

        made = {node.id: node for node in scorecard_records.estate()[SCORES]}
        cards = {
            str(row["application_key"]): row
            for row in self.gold(
                scorecard_sql.VIEW_APPLICATION_SCORECARDS_CURRENT,
                scorecard_views.SCORECARDS_COLUMNS,
            )
        }
        keys = {scorecard_records.KEYS[name] for name in ("Alpha", "Beta", "Gamma")}
        self.assertEqual(set(cards), {*keys, scorecard_records.STRAY_KEY})
        for key, row in cards.items():
            fields = made[f"scorecard-{key.lower()}"].extra_fields
            with self.subTest(key=key):
                self.assertEqual(
                    {name: whole(row[name]) for name in SCORE_FIELDS},
                    {name: fields.get(name) for name in SCORE_FIELDS},
                )
                self.assertEqual(
                    json.loads(str(row["waf_pillars_not_assessed"])),
                    fields["waf_pillars_not_assessed"],
                )
                tied = key in keys
                self.assertEqual(row["application_enterprise_entity_id"] is not None, tied)
                self.assertEqual(
                    row["scorecard_tie"], scorecard_sql.TIED if tied else scorecard_sql.UNTIED
                )
                self.assertEqual((row["basis"], row["batch_id"]), ("computed", NEWEST))
        alpha = scorecard_records.KEYS["Alpha"]
        (versions,) = self.gold(
            scorecard_sql.VIEW_APPLICATION_SCORECARD_FINDINGS_CURRENT,
            scorecard_views.SCORECARD_FINDINGS_COLUMNS,
            "application_key = :key AND rule_id = 'REL-02'",
            key=alpha,
        )
        self.assertEqual(
            (
                whole(versions["failing_resources"]),
                whole(versions["assessed_resources"]),
                versions["failing_sample"],
                json.loads(str(versions["nist_objectives"])),
            ),
            (2, 4, "alpha-logs, alpha-archive", ["Prepare", "Reconstitute"]),
        )
        states = {
            (str(row["provider"]), str(row["resource_type"]), row["capability"]): (
                row["capability_state"],
                whole(row["resources_in_use"]),
                whole(row["resources_not_in_use"]),
                whole(row["resources_not_looked_for"]),
                row["resources_without"],
            )
            for row in self.gold(
                scorecard_sql.VIEW_APPLICATION_PRODUCT_CAPABILITIES_CURRENT,
                scorecard_views.PRODUCT_CAPABILITIES_COLUMNS,
                "application_key = :key",
                key=alpha,
            )
        }
        for wanted, expected in {
            ("AWS", "aws-s3-bucket", "versioning"): ("Partly in use", 1, 1, 0, "alpha-logs"),
            ("AWS", "aws-s3-bucket", None): ("Not looked for", 0, 0, 1, None),
            ("AWS", "aws-sqs-queue", None): ("Not looked for", 0, 0, 1, None),
            ("GCP", "storage.googleapis.com/bucket", "versioning"): ("In use", 1, 0, 0, None),
            ("OCI", "bucket", "versioning"): ("Not in use", 0, 1, 0, "alpha-archive"),
        }.items():
            with self.subTest(wanted=wanted):
                self.assertEqual(states[wanted], expected)
        self.assertEqual({provider for provider, _, _ in states}, set(CAPABILITY_SOURCES))

    def test_a_finding_is_tied_by_identifiers_or_kept_untied_and_an_absence_is_said(self) -> None:
        """What the policy engine and the drift comparison found, tied to an
        application through an element or a running resource, kept where no
        identifier ties it, with its resources in a view of their own and
        the two engines' rows whatever was read (ADR 0079), over the same
        statements on either back end."""
        names = {
            str(row["enterprise_entity_id"]): str(row["canonical_name"])
            for row in self.gold(VIEW_ENTITY_CURRENT, ("canonical_name", "enterprise_entity_id"))
            if row["canonical_name"] is not None
        }

        def named(value: object) -> Optional[str]:
            return None if value is None else names[str(value)]

        def whole(value: object) -> int:
            return int(float(str(value)))

        found = self.gold(
            architecture_views.VIEW_ARCHITECTURE_FINDINGS_CURRENT,
            architecture_views.FINDINGS_COLUMNS,
        )
        self.assertEqual({row["batch_id"] for row in found}, {NEWEST})
        self.assertEqual({row["source_system"] for row in found}, {findings.SOURCE})
        self.assertEqual(
            sorted(
                (
                    str(row["finding_engine"]),
                    str(row["finding_kind"]),
                    str(row["finding_tie"]),
                    named(row["application_enterprise_entity_id"]),
                    row["application_key"],
                    str(row["finding_on"]),
                    named(row["subject_enterprise_entity_id"]),
                    str(row["severity"]),
                    str(row["finding_status"]),
                    str(row["basis"]),
                )
                for row in found
            ),
            [
                # What the comparison could not compare is a row, not a finding of none.
                (
                    "drift",
                    "not_compared",
                    "Tied",
                    "Payments",
                    "APM00771",
                    "application",
                    "Payments",
                    "Not reported",
                    "Not compared",
                    "derived",
                ),
                # One of a binding the element no longer has is tied to nothing.
                (
                    "drift",
                    "not_compared",
                    "Untied",
                    None,
                    None,
                    "design element",
                    None,
                    "Not reported",
                    "Not compared",
                    "derived",
                ),
                (
                    "drift",
                    "resiliency",
                    "Tied",
                    "Payments",
                    "APM00771",
                    "design element",
                    "Payments Gate",
                    "high",
                    "Open",
                    "derived",
                ),
                # A resource no element is bound to, written in another case
                # than Azure's record of it: tied to the application it hosts.
                (
                    "drift",
                    "shadow",
                    "Tied",
                    "Orders",
                    "APM00772",
                    "running resource",
                    "ord-store",
                    "Not reported",
                    "Open",
                    "observed",
                ),
                # And one no source read: kept, and tied to nothing.
                (
                    "drift",
                    "shadow",
                    "Untied",
                    None,
                    None,
                    "running resource",
                    None,
                    "Not reported",
                    "Open",
                    "observed",
                ),
                (
                    "policy",
                    "encryption-at-rest",
                    "Tied",
                    "Payments",
                    "APM00771",
                    "design element",
                    "Payments Gate",
                    "high",
                    "Open",
                    "declared",
                ),
                # An element the design no longer holds.
                (
                    "policy",
                    "naming",
                    "Untied",
                    None,
                    None,
                    "design element",
                    None,
                    "low",
                    "Open",
                    "declared",
                ),
                # A rule broken by the repository, which names nothing.
                (
                    "policy",
                    "repository-layout",
                    "Untied",
                    None,
                    None,
                    "design",
                    None,
                    "low",
                    "Open",
                    "declared",
                ),
                (
                    "policy",
                    "tls-everywhere",
                    "Tied",
                    "Payments",
                    "APM00771",
                    "design element",
                    "Payments Gate",
                    "high",
                    "Waived",
                    "declared",
                ),
            ],
        )
        self.assertEqual(
            {
                str(row["finding_kind"]): row["untied_reason"]
                for row in found
                if row["finding_tie"] == architecture_sql.UNTIED
            },
            {
                "not_compared": architecture_sql.UNTIED_OTHER_BINDING,
                "shadow": architecture_sql.UNTIED_NO_RESOURCE,
                "naming": architecture_sql.UNTIED_NO_RECORD,
                "repository-layout": architecture_sql.UNTIED_NAMES_NOTHING,
            },
        )
        (waived,) = [row for row in found if row["finding_status"] == findings.WAIVED]
        self.assertEqual(str(waived["waived_until"]), "2027-03-31")
        self.assertEqual(
            {
                (str(row["finding_engine"]), str(row["evidence_id"]), str(row["evidence_sha256"]))
                for row in found
            },
            {
                ("policy", findings_records.POLICY_EVIDENCE, findings_records.POLICY_DIGEST),
                ("drift", findings_records.DRIFT_EVIDENCE, findings_records.DRIFT_DIGEST),
            },
        )

        resources = self.gold(
            architecture_views.VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT,
            architecture_views.FINDING_RESOURCES_COLUMNS,
        )
        by_id = {str(row["finding_id"]): row for row in found}
        self.assertEqual(
            sorted(
                (
                    str(row["finding_kind"]),
                    str(row["finding_tie"]),
                    named(row["application_enterprise_entity_id"]),
                    str(row["resource_id"]),
                    named(row["resource_enterprise_entity_id"]),
                )
                for row in resources
            ),
            [
                ("not_compared", "Tied", "Payments", findings_records.CLUSTER_ARN, None),
                ("not_compared", "Untied", None, findings_records.CLUSTER_ARN, None),
                ("resiliency", "Tied", "Payments", findings_records.WEB, "pay-web"),
                # The ID as the comparison wrote it.
                ("shadow", "Tied", "Orders", findings_records.STORE.upper(), "ord-store"),
                ("shadow", "Untied", None, findings_records.UNREAD_ARN, None),
            ],
        )
        self.assertEqual(
            {
                (str(row["finding_kind"]), row["declared_value"], row["observed_value"])
                for row in resources
            },
            {
                ("not_compared", None, None),
                ("resiliency", "true", "false"),
                ("shadow", None, None),
            },
        )
        for row in resources:
            finding = by_id[str(row["finding_id"])]
            self.assertEqual(
                (row["finding_tie"], row["application_key"], row["finding_engine"]),
                (finding["finding_tie"], finding["application_key"], finding["finding_engine"]),
            )

        evaluated = {
            str(row["evaluation_engine"]): row
            for row in self.gold(
                architecture_views.VIEW_ARCHITECTURE_EVALUATIONS_CURRENT,
                architecture_views.EVALUATIONS_COLUMNS,
            )
        }
        self.assertEqual(
            {
                engine: (
                    str(row["evaluation_status"]),
                    str(row["evaluation_scope"]),
                    None if row["rules_applied"] is None else whole(row["rules_applied"]),
                    whole(row["findings_in_evidence"]),
                    whole(row["findings_listed"]),
                    whole(row["findings_tied"]),
                    whole(row["findings_untied"]),
                    str(row["evidence_signed"]),
                )
                for engine, row in evaluated.items()
            },
            {
                "policy": (
                    "Evaluated",
                    "1 of 2 rules applied; not applied: ai-controls",
                    1,
                    4,
                    4,
                    2,
                    2,
                    "Yes",
                ),
                "drift": (
                    "Evaluated",
                    "Providers compared: azure; 1 of 2 bindings of the design compared",
                    None,
                    4,
                    4,
                    3,
                    2,
                    "Yes",
                ),
            },
        )
        self.assertEqual({row["batch_id"] for row in evaluated.values()}, {NEWEST})

        coverage = {
            (named(row["application_enterprise_entity_id"]), str(row["review_area"])): row
            for row in self.gold(
                impact_views.VIEW_REVIEW_COVERAGE_CURRENT,
                impact_views.REVIEW_COVERAGE_COLUMNS,
                "review_area IN (:policy, :drift) "
                "AND application_key IN (:payments, :orders, :ledger, :refunds, :returns)",
                policy=AREA_POLICY,
                drift=AREA_DRIFT,
                payments="APM00771",
                orders="APM00772",
                ledger="APM00773",
                refunds="APM00775",
                returns="APM00776",
            )
        }
        self.assertEqual(
            {
                key: (
                    str(row["coverage_status"]),
                    json.loads(str(row["answered_by"])),
                    json.loads(str(row["not_reported"])),
                    json.loads(str(row["not_read"])),
                )
                for key, row in coverage.items()
            },
            {
                ("Payments", AREA_POLICY): ("Answered", ["policy violations"], [], []),
                # A finding, an element the comparison left out, and a design
                # that binds none of its elements to a resource: a part.
                ("Payments", AREA_DRIFT): (
                    "Partly answered",
                    ["drift findings"],
                    ["an element bound to a running resource"],
                    ["elements not compared"],
                ),
                # No design declares Orders: a resource of it is found
                # running all the same, and nothing else could be.
                ("Orders", AREA_POLICY): ("Not reported", [], ["a declared design"], []),
                ("Orders", AREA_DRIFT): (
                    "Partly answered",
                    ["drift findings"],
                    ["a declared design"],
                    [],
                ),
                ("Ledger", AREA_POLICY): ("Not reported", [], ["a declared design"], []),
                ("Ledger", AREA_DRIFT): ("Not reported", [], ["a declared design"], []),
                # Another design binds a node to the store of Refunds, whose
                # own design binds nothing. One part of Returns is bound, another
                # is bound to nothing and deployed nowhere, and one outside its
                # system states its key and is deployed on a node bound to nothing.
                ("Refunds", AREA_POLICY): ("None found", [], [], []),
                ("Refunds", AREA_DRIFT): (
                    "Not reported",
                    [],
                    ["an element bound to a running resource"],
                    [],
                ),
                ("Returns", AREA_POLICY): ("None found", [], [], []),
                ("Returns", AREA_DRIFT): (
                    "Not reported",
                    [],
                    [
                        "the running resource of a node it is deployed on",
                        "the running resource of a part of it that is deployed nowhere",
                    ],
                    [],
                ),
            },
        )

    def test_a_record_set_aside_is_counted_by_run_source_and_reason(self) -> None:
        rows = self.gold(
            VIEW_DQ_QUARANTINE,
            (
                "run_id",
                "source_id",
                "quarantine_layer",
                "failure_reason",
                "quarantined_record_count",
            ),
        )
        self.assertEqual(
            sorted(rows, key=lambda row: str(row["run_id"])),
            [
                {
                    "run_id": run_of(step),
                    "source_id": "Azure",
                    "quarantine_layer": "SILVER_CLEANSE",
                    "failure_reason": "MISSING_IDENTITY",
                    "quarantined_record_count": "1",
                }
                for step in range(STEPS)
            ],
        )

    def test_the_exceptions_name_the_findings_of_every_family(self) -> None:
        codes = {
            str(row["anomaly_code"]) for row in self.gold(VIEW_DQ_EXCEPTIONS, ("anomaly_code",))
        }
        for code in (
            "ORPHAN_APM_DOG_TAG",
            "ZOMBIE_DISPOSED_HARDWARE",
            "EOL_ASSET_IN_PROD",
            "UNLICENSED_SOFTWARE_EXPOSURE",
            "OVERDUE_CRITICAL_VULNERABILITY",
        ):
            with self.subTest(code=code):
                self.assertIn(code, codes)

    def test_every_measure_of_every_metric_view_answers(self) -> None:
        answered: Dict[str, Optional[str]] = {}
        gold = self.backend.schemas.gold
        for _, metric in canonical_metric_views(self.backend.catalog, self.backend.schemas):
            with self.subTest(metric_view=metric.name):
                found = self.measures(gold, metric)
                self.assertEqual(sorted(found), sorted(m.name for m in metric.measures))
                answered.update({f"{metric.name}.{name}": value for name, value in found.items()})
        expected = {
            "mv_enterprise_risk_posture.exploited_entities": 1,
            # With the web container of the application whose build is read,
            # which is bound to a pattern and conforms (ADR 0075).
            "mv_pattern_and_resiliency_conformance.bound_elements": len(CONFORMANCE) + 1,
            "mv_pattern_and_resiliency_conformance.compliant_elements": 2,
            "mv_pattern_and_resiliency_conformance.non_compliant_elements": 1,
            "mv_pattern_and_resiliency_conformance.exempt_elements": 1,
            "mv_pattern_and_resiliency_conformance.conformance_rate": 2 / (len(CONFORMANCE) + 1),
            "mv_estate_and_provenance_health.stale_entities": 1,
            "mv_finops_tbm_posture.cost_records": 3,
            "mv_finops_tbm_posture.actual_spend": 1007.25,
            "mv_finops_tbm_posture.forecast": 950,
            "mv_finops_tbm_posture.rightsizing_savings": 40,
            "mv_finops_tbm_posture.average_commitment_coverage": 62.5,
            "mv_finops_tbm_posture.unallocated_spend": 7,
            "mv_finops_tbm_posture.unallocated_share": 7 / 1007.25,
            "mv_ai_governance_posture.active_ai_entities": 9,
            "mv_ai_governance_posture.shadow_ai_entities": 2,
            "mv_ai_governance_posture.ai_actual_spend": 100.25,
            "mv_it_asset_lifecycle_posture.tracked_assets": 12,
            "mv_it_asset_lifecycle_posture.assets_past_end_of_life": 4,
            "mv_it_asset_lifecycle_posture.disposed_assets_still_discovered": 1,
            "mv_vr_exposure_posture.open_vulnerable_items": 7,
            "mv_vr_exposure_posture.critical_vulnerable_items": 2,
            "mv_vr_exposure_posture.unpatchable_exposures": 1,
            "mv_app_site_rotation_posture.applications": 3,
            "mv_app_site_rotation_posture.never_rotated_applications": 2,
            # AWS, ArchitectureAsCode, Azure, Collibra, EntraID, GCP, GitHub,
            # Kubernetes, Lucidchart, OCI, ServiceNow, TerraformCloud and VMware.
            "mv_data_quality_six_dimensions.sources": 13,
            "mv_data_quality_six_dimensions.accuracy_score": 100,
            "mv_data_quality_six_dimensions.quarantined_records": 1,
        }
        for name, value in expected.items():
            with self.subTest(measure=name):
                self.assert_number(answered[name], value)
        # The estate is seeded so that a measure has something to measure: none
        # is NULL, and none is zero but the one of the two that count a status
        # read from today.
        self.assertEqual(len(answered), CANONICAL_MEASURES)
        self.assertEqual([name for name, value in answered.items() if value is None], [])
        zero = {name for name, value in answered.items() if float(str(value)) == 0}
        self.assertLessEqual(zero, COUNTED_FROM_TODAY)
        self.assertEqual(len(zero), 1, zero)


class StoredRowsCases(PublishedCases):
    """The heavy views, whose rows each pass writes down (ADR 0083)."""

    def stored_rows(self) -> StoredRows:
        backend = self.backend
        return StoredRows(backend.client, backend.catalog, backend.schemas, STORED_VIEWS)

    def test_a_stored_view_answers_as_its_query_does(self) -> None:
        """Each query is asked beside its view. It reads the views before it,
        each of which was compared the same way, so what is equal here is equal
        to the whole stack of queries as it was before any row was stored."""
        gold = self.estate.tasks()._gold
        assert gold._derived is not None
        queries = {
            **{
                name: (body, VIEW_SEMANTICS[name])
                for name, body in view_definitions(
                    self.backend.catalog, self.backend.schemas
                ).items()
            },
            **{relation.name: (body, said) for relation, body, said in gold._derived.views()},
        }
        for stored in STORED_VIEWS:
            with self.subTest(view=stored.name):
                query, said = queries[stored.name]
                columns = [name for name, _ in said.columns]
                schema = self.backend.schemas.gold
                self.assertEqual(
                    [name for name, _ in self.backend.described(schema, stored.name)], columns
                )
                asked = self.backend.execute(
                    f"SELECT {', '.join(columns)} FROM ({query}) q"  # noqa: S608
                )
                answered = self.gold(stored.name, columns)
                self.assertTrue(answered)
                self.assertEqual(
                    differing_rows(
                        answered, [dict(zip(columns, row, strict=True)) for row in asked]
                    ),
                    "",
                )

    def test_rows_of_an_older_pass_are_not_shown_as_today_s(self) -> None:
        stored = self.stored_rows()
        coverage = impact_views.VIEW_REVIEW_COVERAGE_CURRENT
        areas = self.gold(coverage, ("coverage_status",))
        self.assertGreater(len({row["coverage_status"] for row in areas}), 1)
        later = datetime(2027, 1, 1, tzinfo=timezone.utc).isoformat()
        try:
            # A pass that began and has written nothing yet.
            stored.begin(NEWEST, later)
            older = self.gold(coverage, ("coverage_status", "not_read"))
            self.assertEqual({row["coverage_status"] for row in older}, {"Not read"})
            self.assertEqual(
                {str(row["not_read"]) for row in older}, {f'["{ROWS_OLDER}: {NEWEST}"]'}
            )
        finally:
            stored.begin(NEWEST, self.estate.now.isoformat())
        self.assertEqual(self.gold(coverage, ("coverage_status",)), areas)

    def test_a_view_that_did_not_change_is_not_refreshed_again(self) -> None:
        """The fingerprint of a view is read back: a warehouse answers a view's
        property in another shape than a table's."""
        backend = self.backend
        view = Relation(backend.catalog, backend.schemas.silver_cleansed, "vw_described_once")
        said = semantics_for("One row.", ("batch_id",), {"batch_id": "A batch."})
        for changed in (True, False):
            with self.subTest(changed=changed):
                self.assertEqual(
                    UnityCatalogSemantics(backend.client).refresh_view(
                        view, "SELECT 'a' AS batch_id", said
                    ),
                    changed,
                )
        # The mark a masked view holds is read back too: the publisher that
        # would take its masking away is asked first.
        backend.client.execute(
            f"ALTER VIEW IDENTIFIER(:relation) SET TBLPROPERTIES ('{SEMANTICS_PROPERTY}' = "
            f"'{MASKED_MARK}{'0' * 64}')",
            {"relation": view.quoted},
        )
        asked: List[str] = []
        UnityCatalogSemantics(backend.client, None, lambda: asked.append("asked")).refresh_view(
            view, "SELECT 'a' AS batch_id", said
        )
        self.assertEqual(asked, ["asked"])


class EngineStatementCases(PublishedCases):
    """Every statement the package holds runs on the back end, and the reads the
    engine makes outside the five tasks answer."""

    def test_every_statement_of_the_package_ran_while_the_estate_was_built(self) -> None:
        """A statement is a module's own, or a part one is built from. The estate
        is seeded so that each runs: nothing is left to run on DuckDB alone."""
        sent = self.estate.built
        self.assertGreater(len(sent), 100)
        statements = module_statements()
        self.assertGreater(len(statements), 100)
        never = sorted(
            name for name, text in statements.items() if not any(text in one for one in sent)
        )
        self.assertEqual(never, sorted(RUN_BY_A_CASE))

    def test_the_statements_the_estate_was_extended_for_ran(self) -> None:
        sent = self.estate.built
        for name, statement in (
            ("EXPOSURES_CLEAR", bronze_silver.EXPOSURES_CLEAR),
            ("LAST_RECONCILED", gold_reconciliation.LAST_RECONCILED),
            ("ANY_STATE", site_rotation.ANY_STATE),
            ("SOAK_CONFIRM", site_rotation_upkeep.SOAK_CONFIRM),
            ("SOAK_FREEZE", site_rotation_upkeep.SOAK_FREEZE),
            ("KEYS_PROPERTY_READ", uc_semantics.KEYS_PROPERTY_READ),
            ("COMPLIANCE_READ", rotation_posture.COMPLIANCE_READ),
            ("_DELETE_CATALOG_ITEMS", unity_catalog._DELETE_CATALOG_ITEMS),
            ("_RECORD_SYNC_RUN", unity_catalog._RECORD_SYNC_RUN),
            ("REANCHOR_RETIRED", identity_resolution.REANCHOR_RETIRED),
            ("XREF_MERGE_SINGLETONS", identity_resolution.XREF_MERGE_SINGLETONS),
            ("HISTORY_APPEND", identity_resolution.HISTORY_APPEND),
            ("STATUS_MERGE", tombstone.STATUS_MERGE),
        ):
            with self.subTest(statement=name):
                self.assertIn(statement, sent)

    def test_a_unit_longer_than_its_limit_survives_as_its_whole_words(self) -> None:
        """Through the statement that refreshes the survivorship candidates: the
        rack the CMDB names is the unit of the entity its server became part of,
        cut as the connector cuts one, and is no zone of the placement ledger."""
        self.assertGreater(len(LONG_RACK), MAX_TEXT_LENGTH)
        expected = active_placement.unit_named(LONG_RACK)
        self.assertEqual(expected, ("row " * 62).rstrip())
        backend = self.backend
        held = backend.select(
            backend.schemas.silver_canonical,
            CANONICAL_ENTITY_TABLE,
            ("hosting_unit", "hosting_site"),
            "hosting_unit LIKE :start AND record_status = 'ACTIVE'",
            start="row row %",
        )
        self.assertEqual(held, [{"hosting_unit": expected, "hosting_site": SITES[0]}])
        placed = self.gold(
            VIEW_PLACEMENT_CURRENT, ("zone_id",), "dog_tag_apm = :tag", tag=SETTLED_APPLICATION
        )
        self.assertEqual(placed, [{"zone_id": None}])

    def test_the_engine_reads_each_application_s_rotation_posture(self) -> None:
        posture = self.estate.posture
        assert posture is not None
        self.assertEqual(
            sorted(posture), [ROTATING_APPLICATION, SETTLED_APPLICATION, HOSTED_APPLICATION]
        )
        hosted = posture[HOSTED_APPLICATION]
        self.assertEqual(
            (hosted["active_sites"], hosted["active_hosts"], hosted["rotation_compliance_status"]),
            (DATACENTER, "esx-02.corp", "NEVER_ROTATED"),
        )
        self.assertEqual(posture[ROTATING_APPLICATION]["active_sites"], SITES[0])
        self.assertIn(posture[ROTATING_APPLICATION]["rotation_compliance_status"], ROTATED_STATUSES)
        self.assertEqual(
            posture[SETTLED_APPLICATION]["rotation_compliance_status"], "NEVER_ROTATED"
        )
        self.assertTrue(all(row["in_rotation_scope"] for row in posture.values()))

    def test_the_engine_reads_the_portfolio_of_names_the_view_holds(self) -> None:
        held = self.gold(name_views.VIEW_PORTFOLIO, name_views.VIEW_PORTFOLIO_COLUMNS)
        self.assertTrue(self.estate.portfolio)
        self.assertEqual(self.estate.portfolio, rows_from_view(held))

    def test_the_engine_reads_which_records_are_one_thing_and_their_merged_values(self) -> None:
        merged = self.estate.merged
        self.assertIsNotNone(merged)
        assert merged is not None
        (view,) = ENTITY_RECORDS_VIEWS
        rows = self.gold(view, ("source_system", "source_record_id", "enterprise_entity_id"))
        self.assertEqual(
            {(*record.key, record.entity_id) for record in merged.records},
            {tuple(row.values()) for row in rows},
        )
        # In the order they were asked for, so no page repeats or skips one.
        keys = [record.key for record in merged.records]
        self.assertEqual(keys, sorted(set(keys)))
        shared = Counter(record.entity_id for record in merged.records)
        several = {entity for entity, records in shared.items() if records > 1}
        self.assertTrue(several)
        self.assertEqual(set(merged.values), several)
        entities = {
            row["enterprise_entity_id"]: row
            for row in self.gold(
                VIEW_ENTITIES, ("enterprise_entity_id", *merged_model.MERGED_ATTRIBUTES)
            )
        }
        given: Set[str] = set()
        for entity, values in merged.values.items():
            for name, held in values.items():
                given.add(name)
                with self.subTest(entity=entity, attribute=name):
                    self.assertNotIn(held.source, merged_model.NOT_SUPPLIED)
                    said = entities[entity][name]
                    if name in merged_model.MERGED_NUMBERS:
                        self.assert_number(said, float(str(held.value)))
                    else:
                        self.assertEqual(held.value, said)
        self.assertLessEqual({"owner_email", "hosting_site"}, given)

    def test_the_runbook_s_preview_lists_what_a_first_run_would_fold(self) -> None:
        text = (Path(__file__).resolve().parents[1] / "docs/ardoq_sync_runbooks.md").read_text(
            encoding="utf-8"
        )
        _, _, runbook = text.partition("## Runbook 40:")
        query = runbook.split("```sql\n", 1)[1].split("```", 1)[0]
        for view in (*ENTITY_RECORDS_VIEWS, VIEW_ENTITIES):
            self.assertIn(view, query)
            query = query.replace(view, self.backend.relation(self.backend.schemas.gold, view))
        shown = {
            (folded_source, folded, home_source, home, rule)
            for _, _, home_source, home, folded_source, folded, rule in self.backend.execute(query)
        }
        merged = self.estate.merged
        assert merged is not None
        keys = {record.key for record in merged.records if record.key[0] in FOLDING_SOURCES}
        run = RunRecords(FOLDING_SOURCES, dict.fromkeys(keys, "x"), {*FOLDING_SOURCES}, keys, START)
        folds = plan_folds(merged.records, run, FoldState()).folded
        self.assertTrue(folds)
        rules = {
            (row["source_system"], row["source_record_id"]): row["match_rule"]
            for row in self.gold(
                ENTITY_RECORDS_VIEWS[0], ("source_system", "source_record_id", "match_rule")
            )
        }
        self.assertEqual(shown, {(*key, *home, rules[key]) for key, home in folds.items()})

    def test_the_envelopes_to_mask_again_are_the_newest_the_two_bounds_allow(self) -> None:
        """The read that chooses them ranks IDs, dates and lengths and joins the
        text of the chosen ones. Eight envelopes: one of the current rules, which
        never waits; the newest; one far larger than the bound; three of one
        instant; one whose text is no envelope; and the oldest."""
        backend = self.backend
        table = backend.relation(backend.schemas.silver_cleansed, "envelopes_to_mask")
        backend.client.execute(
            "CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) (evidence_id STRING, "
            f"created_at TIMESTAMP, content STRING, masked_rules STRING) {TABLE_COMMENT}",
            {"table": table},
        )
        backend.execute("DELETE FROM IDENTIFIER(:table)", {"table": table})  # noqa: S608
        backend.execute(
            "INSERT INTO IDENTIFIER(:table) VALUES "  # noqa: S608
            "('current', TIMESTAMP'2026-11-01 00:04:00', repeat('c', 10), :rules), "
            "('newest', TIMESTAMP'2026-11-01 00:03:00', repeat('n', 10), NULL), "
            "('huge', TIMESTAMP'2026-11-01 00:02:00', repeat('h', 500), 'earlier'), "
            "('tie-a', TIMESTAMP'2026-11-01 00:01:00', repeat('a', 10), NULL), "
            "('tie-b', TIMESTAMP'2026-11-01 00:01:00', repeat('b', 10), NULL), "
            "('tie-c', TIMESTAMP'2026-11-01 00:01:00', repeat('c', 10), 'earlier'), "
            "('unreadable', TIMESTAMP'2026-11-01 00:00:30', '{', NULL), "
            "('oldest', TIMESTAMP'2026-11-01 00:00:00', repeat('o', 10), NULL)",
            {"table": table, "rules": "now"},
        )

        def chosen(most: int, characters: int) -> List[str]:
            rows = backend.execute(
                read_model._BACKFILL_READ,
                {
                    "table": table,
                    "rules": "now",
                    "most": str(most),
                    "characters": str(characters),
                },
            )
            for name, content in rows:
                # The text joined is the envelope's own.
                self.assertIn(
                    (name, content),
                    [
                        ("newest", "n" * 10),
                        ("huge", "h" * 500),
                        ("tie-a", "a" * 10),
                        ("tie-b", "b" * 10),
                        ("tie-c", "c" * 10),
                        ("unreadable", "{"),
                        ("oldest", "o" * 10),
                    ],
                )
            return [str(name) for name, _ in rows]

        def made(*names: str) -> None:
            for name in names:
                backend.execute(
                    "DELETE FROM IDENTIFIER(:table) WHERE evidence_id = :id",  # noqa: S608
                    {"table": table, "id": name},
                )

        everything = ["newest", "huge", "tie-c", "tie-b", "tie-a", "unreadable", "oldest"]
        self.assertEqual(chosen(2000, 6291456), everything)
        self.assertEqual(chosen(4, 6291456), everything[:4])
        self.assertEqual(chosen(1, 6291456), ["newest"])
        # Exactly what fits is taken, and one character less takes one fewer.
        self.assertEqual(chosen(2000, 530), everything[:4])
        self.assertEqual(chosen(2000, 529), everything[:3])
        # The huge one holds every older envelope back until it is the newest,
        # and is then made alone, whatever the bound.
        self.assertEqual(chosen(3, 40), ["newest"])
        made("newest")
        self.assertEqual(chosen(3, 40), ["huge"])
        self.assertEqual(chosen(3, 0), ["huge"])
        made("huge")
        self.assertEqual(chosen(3, 40), ["tie-c", "tie-b", "tie-a"])
        self.assertEqual(chosen(3, 25), ["tie-c", "tie-b"])
        made("tie-c", "tie-b", "tie-a")
        self.assertEqual(chosen(3, 40), ["unreadable", "oldest"])
        made("unreadable", "oldest")
        self.assertEqual(chosen(3, 40), [])

    def test_a_table_s_keys_read_back_as_their_fingerprint(self) -> None:
        self.assertRegex(str(self.estate.keys_fingerprint), r"^[0-9a-f]{64}$")

    def test_an_id_history_never_retired_is_not_re_anchored(self) -> None:
        self.assertEqual(self.estate.reanchored, [])

    def test_two_entities_that_became_one_leave_a_merge_and_a_redirect(self) -> None:
        """The CMDB's item named its workload from the second run on."""
        backend = self.backend
        merged = backend.select(
            backend.schemas.silver_canonical,
            HISTORY_TABLE,
            ("event_type", "retired_enterprise_id", "surviving_enterprise_id"),
        )
        self.assertEqual([row["event_type"] for row in merged], ["MERGE"])
        retired, kept = merged[0]["retired_enterprise_id"], merged[0]["surviving_enterprise_id"]
        entities = backend.select(
            backend.schemas.silver_canonical,
            CANONICAL_ENTITY_TABLE,
            ("enterprise_entity_id", "record_status"),
            "enterprise_entity_id IN (:retired, :kept)",
            retired=str(retired),
            kept=str(kept),
        )
        self.assertEqual(
            {row["enterprise_entity_id"]: row["record_status"] for row in entities},
            {retired: "MERGED", kept: "ACTIVE"},
        )


class ReadModelCases(PublishedCases):
    """The catalogue and the API's read model, published by their own publishers:
    their tables, views, typed evidence views and the run metric view."""

    def test_every_view_of_the_read_side_holds_rows_and_answers_every_column(self) -> None:
        for view in READ_MODEL_VIEWS:
            with self.subTest(view=view):
                rows = self.backend.read_whole(self.backend.read_model_schema, view)
                self.assertGreater(len(rows), 0)
                self.assertGreater(len(rows[0]), 0)

    def test_the_run_results_are_one_row_a_source_a_run(self) -> None:
        rows = self.read(
            read_surface.VIEW_RUN_RESULTS,
            ("run_id", "request_id", "source_id", "extracted", "deletes", "breaker_tripped"),
        )
        self.assertEqual(
            sorted(
                (r["run_id"], r["source_id"], r["extracted"], r["breaker_tripped"]) for r in rows
            ),
            [
                (run_of(step), source, extracted, tripped)
                for step in range(STEPS)
                for source, extracted, tripped in (
                    ("AWS", str(10 + step), "false"),
                    ("Azure", "20", "true" if step == 1 else "false"),
                )
            ],
        )
        self.assertEqual({r["request_id"] for r in rows}, set(REQUESTS))

    def test_the_sync_metric_view_measures_the_runs(self) -> None:
        backend = self.backend
        metric = read_model_tables.platform_sync_slo(backend.catalog, backend.read_model_schema)
        found = self.measures(backend.read_model_schema, metric)
        self.assertEqual(sorted(found), sorted(m.name for m in metric.measures))
        for name, value in (
            ("runs", 4),
            ("source_runs", 8),
            ("items_extracted", 126),
            ("upserts", 24),
            ("deletes", 6),
            ("stale_items", 4),
            ("breaker_trips", 1),
            ("breaker_trip_rate", 0.125),
        ):
            with self.subTest(measure=name):
                self.assert_number(found[name], value)
        self.assertEqual(found["latest_run_date"], "2026-11-10")
        self.assertEqual(len(found), SYNC_MEASURES)

    def test_the_views_of_the_newest_run_show_that_run_alone(self) -> None:
        enabled = self.read(read_surface.VIEW_ENABLED_SOURCES, ("run_id", "source_id"))
        self.assertEqual({r["run_id"] for r in enabled}, {NEWEST})
        self.assertEqual(sorted(str(r["source_id"]) for r in enabled), ["AWS", "Azure", "GitHub"])
        cards = self.read(read_model_tables.VIEW_SCORECARDS, ("run_id", "application"))
        self.assertEqual(cards, [{"run_id": NEWEST, "application": SCORED_APPLICATION}])
        failed = self.read(read_model_tables.VIEW_SCORECARD_FINDINGS, ("run_id", "application"))
        self.assertEqual(failed, [{"run_id": NEWEST, "application": SCORED_APPLICATION}])

    def test_a_failed_push_keeps_the_time_of_the_last_that_succeeded(self) -> None:
        (environment,) = self.read(
            read_surface.VIEW_ENVIRONMENTS, ("env_id", "label", "drift_status", "last_push_at")
        )
        self.assertEqual(
            (environment["env_id"], environment["label"], environment["drift_status"]),
            ("1", "production", "drifted"),
        )
        self.assertEqual(comparable(environment["last_push_at"]), "2026-11-01T05:00:00")

    def test_a_backup_retention_removed_leaves_the_read_model(self) -> None:
        rows = self.read(read_surface.VIEW_BACKUPS, ("backup_id", "kind", "component_count"))
        self.assertEqual(
            sorted((r["backup_id"], r["kind"], r["component_count"]) for r in rows),
            [(BACKUP_ID, "delta", "20"), ("backup-3", "delta", "30")],
        )

    def test_the_catalogue_replaces_a_source_s_items_and_counts_them(self) -> None:
        items = self.read(read_surface.VIEW_CATALOG_ITEMS, ("source_id", "item_id", "stale"))
        self.assertEqual(
            sorted((r["source_id"], r["item_id"], r["stale"]) for r in items),
            [
                ("AWS", "b-1", "false"),
                ("AWS", "i-1", "false"),
                ("AWS", "i-2", "false"),
                ("AWS", STALE_ITEM, "true"),
                ("Azure", "vm-1", "false"),
            ],
        )
        sources = self.read(
            read_surface.VIEW_SOURCES, ("source_id", "item_count", "stale_count", "ardoq_pending")
        )
        self.assertEqual(
            sorted(tuple(r.values()) for r in sources),
            [("AWS", "3", "1", "2"), ("Azure", "1", "0", "0")],
        )
        # A source whose catalogue is empty in the newest run has no item left
        # and no row among the sources; the run counted it.
        self.assertNotIn(EMPTIED_SOURCE, {r["source_id"] for r in items})
        runs = self.read(
            read_surface.VIEW_SYNC_RUNS, ("run_id", "source_count", "item_count", "stale_count")
        )
        self.assertEqual(
            sorted(tuple(r.values()) for r in runs),
            [(run_of(STEPS - 2), "1", "1", "0"), (NEWEST, "3", "4", "1")],
        )

    def test_an_envelope_is_signed_only_when_its_writer_s_key_verifies(self) -> None:
        rows = self.read(read_surface.VIEW_EVIDENCE, ("evidence_id", "category", "signed"))
        signed = sorted(str(r["category"]) for r in rows if r["signed"] == "true")
        # One data quality envelope a run, the prelude's too, and one for each move.
        self.assertEqual(signed, ["canonical_data_quality"] * (STEPS + 1) + ["site_rotation"] * 2)
        self.assertEqual(len(rows), EVIDENCE)

    def typed(
        self, view: str, columns: Sequence[str], order: Sequence[str]
    ) -> List[Tuple[Any, ...]]:
        rows = self.read(view, columns)
        return sorted(
            (tuple(row[column] for column in columns) for row in rows),
            key=lambda row: tuple(str(row[columns.index(name)]) for name in order),
        )

    def test_the_policy_and_drift_views_read_each_finding_of_an_envelope(self) -> None:
        ids = self.estate.envelope_ids
        policy = self.typed(
            "v_evidence_policy_violations",
            ("evidence_id", "rule", "element_id", "risk_id", "elevated_risks"),
            ("evidence_id", "rule"),
        )
        self.assertEqual(
            sorted(policy, key=str),
            sorted(
                [
                    (ids["ev-pol-1"], "approved-technology", "api-svc", None, "3"),
                    (ids["ev-pol-1"], "risk-mitigation", None, "RISK-01", "3"),
                    (ids["ev-pol-2"], "owner-required", "legacy-svc", None, None),
                ],
                key=str,
            ),
        )
        controls = self.read(
            "v_evidence_policy_violations",
            ("ccc_control_ids", "aigf_control_ids"),
            "rule = :rule",
            rule="approved-technology",
        )
        self.assertEqual(
            [
                (json.loads(str(r["ccc_control_ids"])), json.loads(str(r["aigf_control_ids"])))
                for r in controls
            ],
            [(["CCC.Core.C01"], ["MI-03", "MI-17"])],
        )
        drift = self.typed(
            "v_evidence_drift_findings",
            ("drift_kind", "element_id", "resource_id"),
            ("drift_kind", "resource_id"),
        )
        self.assertEqual(
            sorted(drift, key=str),
            sorted(
                [
                    ("configuration", "app-node", None),
                    ("not_observable", "vm-node", "vm-1"),
                    ("phantom", "db-node", "orders-db"),
                    ("resiliency", "db-node", "orders-db"),
                    ("resiliency", "legacy-db", "legacy-rds"),
                    ("shadow", None, "i-shadow"),
                ],
                key=str,
            ),
        )

    def test_the_threat_readiness_and_rotation_views_read_theirs(self) -> None:
        threat = self.read(
            "v_evidence_threat_exposures",
            ("component_id", "provider", "cve_id", "exploitation_state"),
        )
        self.assertEqual(
            [tuple(r.values()) for r in threat], [("comp-1", "GTI", "CVE-2021-44228", "Confirmed")]
        )
        readiness = self.read(
            READINESS_VIEW,
            (
                "environment",
                "workspace_role",
                "check_kind",
                "name",
                "status",
                "required",
                "use_cases",
            ),
        )
        self.assertEqual(
            sorted(
                (
                    r["environment"],
                    r["workspace_role"],
                    r["check_kind"],
                    r["name"],
                    r["status"],
                    r["required"],
                    tuple(json.loads(str(r["use_cases"]))),
                )
                for r in readiness
            ),
            [
                ("production", "", "report", "Missing One", "missing", "true", ()),
                ("production", "", "report", "Runtime Drift", "present", "true", ("UC-06",)),
                ("uat", "oci", "workspace", "OCI", "not_configured", "true", ("UC-06", "UC-13")),
            ],
        )
        moves = self.read(
            "v_evidence_site_rotations",
            ("evidence_id", "signed", "rotation_type", "dog_tag_apm", "from_site", "to_site"),
        )
        there, back = self.estate.shelf.ids("site_rotation")
        self.assertEqual(
            sorted(tuple(move.values()) for move in moves),
            [
                (there, "true", "ESXI_HOST_ROTATION", HOSTED_APPLICATION, DATACENTER, DATACENTER),
                (there, "true", "REGION_FAILOVER", ROTATING_APPLICATION, SITES[0], SITES[1]),
                (back, "true", "REGION_FAILOVER", ROTATING_APPLICATION, SITES[1], SITES[0]),
            ],
        )

    def test_the_data_quality_view_reads_the_sync_s_and_the_canonical_job_s_envelopes(
        self,
    ) -> None:
        ids = self.estate.envelope_ids
        rows = self.read(
            "v_evidence_data_quality",
            (
                "evidence_id",
                "category",
                "source_id",
                "scored_nodes",
                "overall_dq_score",
                "anomaly_code",
                "exception_count",
            ),
            "evidence_id IN (:sync, :canonical)",
            sync=ids["ev-dq-1"],
            canonical=ids["ev-dq-2"],
        )
        found = [
            (
                r["category"],
                r["source_id"],
                r["scored_nodes"],
                comparable(r["overall_dq_score"]),
                r["anomaly_code"],
                r["exception_count"],
            )
            for r in rows
        ]
        self.assertEqual(
            sorted(found, key=str),
            sorted(
                [
                    ("canonical_data_quality", None, None, None, "MISSING_DOG_TAG", "4"),
                    ("canonical_data_quality", "ServiceNow", None, comparable("95.6"), None, None),
                    ("data_quality", "Azure", "1", None, None, None),
                ],
                key=str,
            ),
        )


class ApiAndMcpReadCases(PublishedCases):
    """Every read the API and the MCP tools make, through their own code, over the
    views as the publishers created them."""

    data: ClassVar[UnityCatalogData]
    tools: ClassVar[ToolData]

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        read_side, gold = relation_names(cls.estate)
        client = cls.backend.client

        def execute(sql: str, parameters: Dict[str, str]) -> List[List[Any]]:
            return client.execute(sql, parameters)

        cls.data = UnityCatalogData(client, read_side, gold)
        cls.tools = ToolData(gold=GoldViews.over_warehouse(execute, gold))

    def test_the_api_lists_the_sources_with_their_counts(self) -> None:
        records = {r["id"]: r for r in asyncio.run(self.data.source_records())}
        self.assertEqual(
            (records["aws"]["enabled"], records["aws"]["catalog_item_count"]), (True, 3)
        )
        self.assertEqual(records["aws"]["stale_item_count"], 1)
        self.assertTrue(records["github"]["enabled"])
        self.assertFalse(records["gcp"]["enabled"])

    def test_the_api_pages_a_catalogue_under_every_sort(self) -> None:
        catalogue = self.data.catalog("aws")
        assert catalogue is not None
        read = 0
        for raw in QUERIES:
            with self.subTest(query=raw):
                query = parse_query(QueryParams(raw), CATALOG_SPEC, CODEC, "/catalog")
                rows = asyncio.run(catalogue.fetch(query))
                read += len(rows)
        # A query that filters on a value the catalogue lacks answers no row; the
        # ones that only sort answer its items.
        self.assertGreater(read, len(QUERIES))

    def test_the_api_reads_the_runs_the_environments_and_the_backups(self) -> None:
        first = Query(filters=(), sort=(SortKey("id"),), limit=10)

        async def read() -> Tuple[Any, ...]:
            return (
                await self.data.run_results(REQUESTS[1]),
                await self.data.recent_run_results(10),
                await self.data.environments(),
                await self.data.backups("ws-1").fetch(first),
                await self.data.backup("ws-1", BACKUP_ID),
            )

        results, recent, environments, backups, backup = asyncio.run(read())
        self.assertEqual(sorted(r["source_id"] for r in results), ["AWS", "Azure"])
        self.assertEqual(len(recent), 2 * STEPS)
        self.assertEqual([e["label"] for e in environments], ["production"])
        self.assertEqual(len(backups), 2)
        self.assertEqual(backup["id"], BACKUP_ID)

    def test_the_api_reads_evidence_by_page_by_id_and_by_category(self) -> None:
        ids = self.estate.envelope_ids
        first = Query(filters=(), sort=(SortKey("id"),), limit=20)
        after = Query(filters=(), sort=(SortKey("id", True),), limit=3, after=("x",))

        async def read() -> Tuple[Any, ...]:
            return (
                await self.data.evidence().fetch(first),
                await self.data.evidence().fetch(after),
                await self.data.evidence_record(ids["ev-thr-1"]),
                await self.data.latest_evidence("threat_intel"),
                await self.data.ardoq_readiness(),
            )

        listed, page_after, record, latest, readiness = asyncio.run(read())
        self.assertEqual(len(listed), EVIDENCE)
        # A page is read one row past its limit, to say whether more follow.
        self.assertEqual(len(page_after), 4)
        metadata, content = record
        self.assertEqual(metadata["id"], ids["ev-thr-1"])
        self.assertEqual(json.loads(content)["category"], "threat_intel")
        # The newest envelope of a category is decoded: its digest matched.
        self.assertIsNotNone(latest)
        self.assertEqual(readiness["evidence_id"], ids["ev-rdy-1"])
        self.assertEqual(sum(readiness["summary"].values()), 3)

    def test_the_api_reads_the_gold_views_it_serves(self) -> None:
        first = Query(filters=(), sort=(SortKey("id"),), limit=200)
        tagged = Query(
            filters=(Filter("dog_tag_apm", Op.IN, (ROTATING_APPLICATION,)),),
            sort=(SortKey("id"),),
            limit=10,
        )

        async def read() -> Tuple[Any, ...]:
            return (
                await self.data.data_quality_exceptions().fetch(first),
                await self.data.site_rotations().fetch(tagged),
                await self.data.site_rotation_compliance().fetch(tagged),
            )

        exceptions, moves, judged = asyncio.run(read())
        self.assertGreater(len(exceptions), 50)
        self.assertEqual(sorted(m["to_site"] for m in moves), sorted(SITES))
        self.assertEqual(len(judged), 1)
        self.assertIn(judged[0]["rotation_compliance_status"], ROTATED_STATUSES)

    def test_the_api_reads_exceptions_from_a_view_of_an_earlier_release(self) -> None:
        """The API may be deployed before the canonical job has run on the
        release that gives a finding its subject columns. The view is then the
        one an earlier release built: thirteen columns, written out here."""
        backend = self.backend
        earlier = "vw_data_quality_exceptions_as_they_were"
        current = backend.relation(backend.schemas.gold, VIEW_DQ_EXCEPTIONS)
        backend.client.execute(
            "CREATE VIEW IF NOT EXISTS IDENTIFIER(:view) AS SELECT exception_id, "  # noqa: S608
            "run_id, dama_dimension, severity, anomaly_code, source_system, source_record_id, "
            "enterprise_entity_id, canonical_name, dog_tag, field_name, issue_summary, "
            f"remediation_action FROM {current}",
            {"view": backend.relation(backend.schemas.gold, earlier)},
        )
        read_side, gold = relation_names(self.estate)
        # A page that holds every finding of the estate, those with a subject among them.
        first = Query(filters=(), sort=(SortKey("id"),), limit=1000)
        asked = [s for s in backend.executed if s == uc_semantics.COLUMNS_READ]

        async def read() -> Tuple[List[Dict[str, Any]], ...]:
            now = await self.data.data_quality_exceptions().fetch(first)
            with patch.object(unity_catalog_data, "VIEW_DATA_QUALITY_EXCEPTIONS", earlier):
                before = UnityCatalogData(backend.client, read_side, gold)
                with self.assertLogs(unity_catalog_data.__name__, level="WARNING") as said:
                    then = await before.data_quality_exceptions().fetch(first)
                    again = await before.data_quality_exceptions().fetch(first)
            self.assertEqual(
                [record.getMessage() for record in said.records],
                [
                    f"The Gold view {earlier} has no column subject_id, subject_name yet; "
                    "each is read as NULL until the canonical job has run on the release "
                    "that writes it."
                ],
            )
            return now, then, again

        now, then, again = asyncio.run(read())
        subjects = ("subject_id", "subject_name")
        self.assertGreater(len(then), 50)
        self.assertEqual(then, again)
        # Every finding is served, with every field the earlier view has.
        self.assertEqual(
            then, [{k: v for k, v in record.items() if k not in subjects} for record in now]
        )
        # The view of this release holds the two fields, and they are read from it.
        self.assertTrue(any(record.get("subject_id") for record in now))
        self.assertTrue(any(record.get("subject_name") for record in now))
        self.assertTrue(
            any(
                "CAST(NULL AS STRING) AS subject_id, CAST(NULL AS STRING) AS subject_name" in s
                for s in backend.executed
            )
        )
        # The store is asked for each view's columns once, and not again for a
        # view that has them all or within the minute for one that has not.
        self.assertLessEqual(
            len([s for s in backend.executed if s == uc_semantics.COLUMNS_READ]) - len(asked), 2
        )

    def test_the_mcp_tools_search_and_read_an_entity_with_its_facts(self) -> None:
        tools = self.tools
        found: Any = asyncio.run(
            tools.search_canonical_entities(EntitySearch(name="i-0abc"), CALLER)
        )
        (item,) = found["items"]
        one: Any = asyncio.run(
            tools.get_canonical_entity(EntityLookup(entity_id=item["id"]), CALLER)
        )
        self.assertEqual(one["entity"]["canonical_name"], "i-0abc")
        self.assertEqual({e["cve_id"] for e in one["exposures"]["items"]}, {"CVE-2026-0001"})
        risky: Any = asyncio.run(
            tools.search_canonical_entities(EntitySearch(ai_risk_tier="HIGH"), CALLER)
        )
        self.assertEqual([i["canonical_name"] for i in risky["items"]], ["ServiceNow claims"])
        overdue: Any = asyncio.run(
            tools.search_canonical_entities(
                EntitySearch(vr_remediation_status="EXPIRED_DEFERRAL"), CALLER
            )
        )
        self.assertEqual([i["canonical_name"] for i in overdue["items"]], ["ServiceNow deferred"])

    def test_the_mcp_tools_read_rotations_costs_and_data_quality(self) -> None:
        tools = self.tools
        moves: Any = asyncio.run(
            tools.list_app_site_rotations(
                RotationSearch(dog_tag_apm=ROTATING_APPLICATION, to_site=SITES[1]), CALLER
            )
        )
        self.assertEqual([m["rotation_type"] for m in moves["items"]], ["REGION_FAILOVER"])
        judged: Any = asyncio.run(
            tools.get_app_site_rotation_compliance(
                RotationCompliance(dog_tag_apm=ROTATING_APPLICATION), CALLER
            )
        )
        self.assertEqual(len(judged["items"]), 1)
        allocation: Any = asyncio.run(
            tools.get_finops_allocation(FinopsAllocation(fiscal_period="2026-10"), CALLER)
        )
        self.assertEqual(
            sorted((a["allocated"], a["actual_cost"]) for a in allocation["by_currency"]),
            [(False, "7.0000"), (True, "1000.2500")],
        )
        grouped = finops_allocation_statement(sql_dialect.DATABRICKS, "IDENTIFIER(:view)")
        self.assertEqual(problems(grouped), [])
        self.assertIn(grouped, self.backend.executed)
        summary: Any = asyncio.run(tools.get_data_quality_summary(NoArguments(), CALLER))
        self.assertEqual(set(summary), {"dimension_scores_by_source", "quarantine"})
        self.assertTrue(summary["quarantine"])

    def test_every_repository_of_the_gold_views_pages(self) -> None:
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
                rows = asyncio.run(getattr(gold, name).fetch(page((), 5, (SortKey("id"),))))
                self.assertGreater(len(rows), 0)


def cleansed(document: Mapping[str, Any], **columns: Optional[str]) -> Dict[str, Optional[str]]:
    return {"attributes_json": json.dumps(document), **columns}


class ExpressionCases(PublishedCases):
    """The expressions the cleanse and survivorship statements are built from,
    each over rows of its own: what the unit tests evaluate one row at a time on
    DuckDB, here in one statement on either back end."""

    def test_the_dog_tag_class_and_governance_expressions_read_a_cleansed_row(self) -> None:
        rows = [
            cleansed({"extra_fields": {"dog_tag_apm": " apm00001 "}}),
            cleansed(
                {
                    "extra_fields": {
                        "dog_tag_apm": "APM00002",
                        "dog_tag_apm_all": ["APM00002", "x", "apm00003"],
                    }
                }
            ),
            cleansed({"dog_tag_apm": "APM1"}),
            cleansed({}, csdm_class="Business Application", entity_type="businessapplication"),
            cleansed(
                {"depth": 2, "extra_fields": {"ai_risk_tier": " high ", "kind": "OpenAI"}},
                entity_type="microsoft.cognitiveservices/accounts",
            ),
        ]
        expressions = (
            dog_tags.primary_sql("aws", dog_tags.APM),
            dog_tags.all_sql("gcp", dog_tags.APM),
            dog_tags.primary_sql("aws", dog_tags.TRMP),
            CSDM_DOMAIN_SQL,
            csdm_class_sql("servicenow"),
            classification.class_sql("aws"),
            ai_governance.ai_runtime_record_sql("azure"),
        )
        answered = self.backend.evaluate(expressions, rows)
        self.assertEqual(len(answered), len(rows))
        primary = [row[0] for row in answered]
        self.assertEqual(primary, ["APM00001", "APM00002", None, None, None])
        every = [json.loads(str(row[1])) for row in answered]
        self.assertEqual(every, [["APM00001"], ["APM00002", "APM00003"], [], [], []])
        self.assertEqual([row[2] for row in answered], [None] * len(rows))
        self.assertEqual(answered[3][3], "Design and Planning")
        self.assertEqual([row[6] for row in answered], ["false"] * 4 + ["true"])
        # Every row is of some class: the expression has an answer for any record.
        self.assertTrue(all(row[5] for row in answered))

    def test_a_rolled_up_sensitivity_never_replaces_a_higher_or_an_unranked_stated_one(
        self,
    ) -> None:
        plan = SurvivorshipPlan(RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY)
        rule = plan.rule("data_sensitivity")
        value, rank = rule.rolled_up_columns()
        stated_by = rule.column("ServiceNow")
        columns = [rule.column(source) for source in rule.sources] + [value, rank]
        cases: List[Tuple[Optional[str], Optional[str], Optional[int], str, str]] = [
            ("CONFIDENTIAL", "INTERNAL", 1, "CONFIDENTIAL", "ServiceNow"),
            ("CONFIDENTIAL", "CONFIDENTIAL", 2, "CONFIDENTIAL", "ServiceNow"),
            ("CONFIDENTIAL", "RESTRICTED", 3, "RESTRICTED", "Collibra"),
            ("HIGHLY CONFIDENTIAL", "INTERNAL", 1, "HIGHLY CONFIDENTIAL", "ServiceNow"),
            ("STRICTLY CONFIDENTIAL", "PUBLIC", 0, "STRICTLY CONFIDENTIAL", "ServiceNow"),
            ("TOP SECRET", "RESTRICTED", 3, "TOP SECRET", "ServiceNow"),
            (None, "INTERNAL", 1, "INTERNAL", "Collibra"),
            (None, "PCI DATA", -1, "PCI DATA", "Collibra"),
            ("INTERNAL", None, None, "INTERNAL", "ServiceNow"),
        ]

        def cell(
            column: str, case: Tuple[Optional[str], Optional[str], Optional[int], str, str]
        ) -> str:
            stated, rolled, level = case[:3]
            if column == rank:
                return f"CAST({'NULL' if level is None else level} AS INT)"
            held = {stated_by: stated, value: rolled}.get(column)
            return f"CAST({sql_literal(held)} AS STRING)"

        rows = " UNION ALL ".join(
            f"SELECT {n} AS n, "
            + ", ".join(f"{cell(column, case)} AS {column}" for column in columns)
            for n, case in enumerate(cases)
        )
        answered = self.backend.execute(
            f"SELECT {rule.value_sql()}, {rule.provenance_sql()} "  # noqa: S608 - package SQL
            f"FROM ({rows}) AS pivoted ORDER BY n"
        )
        self.assertEqual([tuple(row) for row in answered], [(case[3], case[4]) for case in cases])

    def test_a_unit_is_cut_between_words_as_the_engine_cuts_it(self) -> None:
        """The cut of a hosting unit in SQL against the connector's, row by row
        (ADR 0068): whole within the limit, ended at the last space within it,
        one longer word cut at the limit; and at the limit, wherever it falls,
        for a site and for the unit of a source the ledger reads a zone from."""
        spaced = {
            f"a space numbered {ord(space):#x}": "a" * 200 + space + "b" * 100
            for space in ("\t", "\x1c", "\x85", "\u00a0", "\u1680", "\u2003", "\u2028", "\u3000")
        }
        # The end of a line before the last space within the limit: the words
        # after it are kept, whatever either engine takes for the end of a line.
        lined = ["a" * 100 + end + "b" * 100 + " " + "c" * 100 for end in LINE_ENDS]
        units = [
            *WITHIN.values(),
            *LONGER.values(),
            *spaced.values(),
            *lined,
            *(f"  {unit}   " for unit in LONGER.values()),
        ]
        rows = [
            cleansed({"extra_fields": {"hosting_unit": unit, "hosting_site": unit}})
            for unit in units
        ]
        rows.append(cleansed({"hosting_unit": LONG_RACK}))
        rows.append(cleansed({}))
        expressions = (
            survivorship.survived_extraction("ansible", "hosting_unit"),
            survivorship.survived_extraction("servicenow", "hosting_unit"),
            survivorship.survived_extraction("aws", "hosting_unit"),
            survivorship.survived_extraction("kubernetes", "hosting_site"),
        )
        answered = self.backend.evaluate(expressions, rows)
        self.assertEqual(len(answered), len(rows))
        for unit, row in zip(units, answered, strict=False):
            with self.subTest(unit=f"{len(unit)}: {unit[:12]!r}"):
                # A tab is a space to the connector, which writes one line; the
                # statement keeps it and cuts at it all the same.
                text = unit.strip(" ")
                between_words = words_within(text, MAX_TEXT_LENGTH) or text[:MAX_TEXT_LENGTH]
                if "\t" not in unit and "\x1c" not in unit and unit not in lined:
                    self.assertEqual(between_words, active_placement.unit_named(unit))
                if unit in lined:
                    self.assertEqual(between_words, unit[: unit.index(" ")])
                self.assertEqual(row[0], between_words)
                self.assertEqual(row[1], between_words)
                self.assertEqual(row[2], text[:MAX_TEXT_LENGTH])
                self.assertEqual(row[3], text[:MAX_TEXT_LENGTH])
        whole_words = active_placement.unit_named(LONG_RACK)
        self.assertEqual(
            answered[-2], [whole_words, whole_words, LONG_RACK[:MAX_TEXT_LENGTH], None]
        )
        self.assertEqual(answered[-1], [None] * len(expressions))

    def test_a_space_of_any_kind_around_a_unit_is_taken_as_the_engine_takes_it(self) -> None:
        """A no-break space and the other space separators at either end of a
        hosting unit (ADR 0068): ``trim`` takes the space character alone on a
        warehouse, so the statement strips the class the connector strips. A
        site and the unit of a source the ledger reads a zone from are read as
        they always were."""
        ends = ("\u00a0", "\u3000", "\u2003", "\u00a0 \u3000", " \u2003\u00a0")
        bodies = (
            "Rack 12",
            f"Salle{chr(0xA0)}4 est",
            "x" * MAX_TEXT_LENGTH,
            LONG_RACK,
            LONGER["one word too long"],
            LONGER["a no-break space before the limit"],
        )
        units = [f"{end}{body}{end[::-1]}" for end in ends for body in bodies]
        units += [f"{end}{body}" for end in ends[:2] for body in bodies[:4:3]]
        units += [f"{body}{end}" for end in ends[:2] for body in bodies[:4:3]]
        nothing = ["\u00a0", "\u3000\u00a0", " \u2003 "]
        rows = [cleansed({"extra_fields": {"hosting_unit": unit}}) for unit in units + nothing]
        rows += [cleansed({"hosting_unit": unit}) for unit in units]
        expressions = (
            survivorship.survived_extraction("ansible", "hosting_unit"),
            survivorship.survived_extraction("servicenow", "hosting_unit"),
            survivorship.attribute_extraction("kubernetes", "hosting_unit"),
        )
        answered = self.backend.evaluate(expressions, rows)
        self.assertEqual(len(answered), len(rows))
        for unit, row in zip(units + nothing + units, answered, strict=True):
            with self.subTest(unit=f"{len(unit)}: {unit[:6]!r} to {unit[-6:]!r}"):
                engine = active_placement.unit_named(unit)
                self.assertEqual(engine, engine.strip())
                self.assertLessEqual(len(engine), MAX_TEXT_LENGTH)
                self.assertEqual(row, [engine or None] * len(expressions))
        self.assertEqual(
            active_placement.unit_named(f"\u00a0{LONG_RACK}\u3000"),
            active_placement.unit_named(LONG_RACK),
        )

    def test_the_cut_of_a_unit_over_a_text_no_trim_touched(self) -> None:
        """The statement's own stripping and cut (ADR 0068), over a text read
        without ``trim``: the narrow and the thin space as places to cut, a
        zero-width space as none and never stripped, a text of spaces alone as
        no unit, one long word after spaces cut from its first letter; and a
        VMware unit, which the ledger reads a host from, cut where it always was."""
        untrimmed = site_rotation_extraction.words_within_sql(
            "get_json_object(attributes_json, '$.hosting_unit')"
        )
        zero_width = "\u200b"
        cut_places = {space: "a" * 200 + space + "b" * 100 for space in ("\u200a", "\u202f")}
        units = [
            *cut_places.values(),
            "a" * 200 + zero_width + "b" * 100,
            f"{zero_width}Rack 12{zero_width}",
            f"\u00a0{zero_width} Rack 12 {zero_width}\u3000",
            f"\u00a0 \u3000{'x' * 300}",
            f" \u2003{'x' * 300} tail\u00a0",
            f"\u3000{LONG_RACK}\u202f",
            "\u200a Rack 12 \u202f",
            "x",
            "\u00a0x\u3000",
        ]
        nothing = ["\u00a0", " ", "\u3000\u00a0 \u2003", "\u200a\u202f", ""]
        cluster = f"{'cluster a ' * 30}esx-01.corp.example.com (host-11)"
        rows = [cleansed({"hosting_unit": unit}) for unit in [*units, *nothing, cluster]]
        expressions = (
            untrimmed,
            survivorship.survived_extraction("servicenow", "hosting_unit"),
            survivorship.survived_extraction("vmware", "hosting_unit"),
        )
        answered = self.backend.evaluate(expressions, rows)
        self.assertEqual(len(answered), len(rows))
        for unit, row in zip([*units, *nothing], answered, strict=False):
            with self.subTest(unit=f"{len(unit)}: {unit[:4]!r} to {unit[-4:]!r}"):
                engine = active_placement.unit_named(unit)
                self.assertEqual(row[:2], [engine or None] * 2)
        for space, unit in cut_places.items():
            with self.subTest(space=repr(space)):
                self.assertEqual(active_placement.unit_named(unit), "a" * 200)
        self.assertEqual(answered[2][0], units[2][:MAX_TEXT_LENGTH])
        self.assertEqual(answered[3][0], units[3])
        self.assertEqual(answered[4][0], f"{zero_width} Rack 12 {zero_width}")
        self.assertEqual(answered[5][0], "x" * MAX_TEXT_LENGTH)
        self.assertEqual(answered[6][0], "x" * MAX_TEXT_LENGTH)
        # The unit of a source the ledger keys by is cut at the limit, inside a word.
        self.assertEqual(len(cluster), 333)
        self.assertEqual(
            answered[-1],
            [
                active_placement.unit_named(cluster),
                active_placement.unit_named(cluster),
                cluster[:MAX_TEXT_LENGTH],
            ],
        )
        self.assertNotEqual(active_placement.unit_named(cluster), cluster[:MAX_TEXT_LENGTH])

    def test_a_host_an_account_a_cluster_s_status_and_the_end_of_an_id_read_alike(self) -> None:
        """The expressions the hosting and exposure views judge text with (ADR
        0076), over text the two back ends could read differently: a line break
        at the end of a host or an ID, another case, and text of no known form."""
        rules = hosting_rules.load_rules()
        hosts: Dict[str, bool] = {
            "shop.example.com": True,
            "corp.example.com.attacker.net": True,
            "pay.corp.attacker.net": True,
            "x.internal.example.com.": True,
            "x.notlocal": True,
            "shop.example.com\n": True,
            "SHOP.EXAMPLE.COM\r\n": True,
            "x.local": False,
            "X.LOCAL": False,
            "a.corp.": False,
            "localhost": False,
            "": False,
            " ": False,
            "\r\n": False,
            # A host that holds what no name holds is never judged internal,
            # and a line break at its end is read alike on both back ends.
            "x.local\n": True,
            "x.local\r\n": True,
            " x.local\t": True,
            "a.corp.\n": True,
            "attacker.com .corp": True,
            "attacker.com\u00a0.corp": True,
            "x.co\u00adrp": True,
            "shop.example\u200b.corp": True,
            "x.corp\t.": True,
            "x.corp\u2028": True,
        }
        subscription = hosting_records.SUBSCRIPTION
        compartment = hosting_records.COMPARTMENT
        scopes: Sequence[Tuple[Dict[str, Any], List[Optional[str]]]] = (
            (
                {
                    "azure_id": f"/subscriptions/{subscription}/resourceGroups/rg\n",
                    "properties": {"Arn": "arn:aws:ecs:eu-west-1:123456789012:service/c/s\n"},
                    "full_name": "//compute.googleapis.com/projects/demo-ledger/zones/z\n",
                    "compartment_id": compartment,
                },
                [subscription, "123456789012", "demo-ledger", compartment],
            ),
            (
                {
                    "azure_id": f"evil/subscriptions/{subscription}/x",
                    "properties": {"Arn": "arn:aws:ecs:eu-west-1:1234567890123:service/c/s"},
                    "full_name": "//iam.googleapis.com/projects/-/serviceAccounts/x",
                    "compartment_id": f"{compartment}\nand more",
                },
                [None, None, None, None],
            ),
            (
                {
                    "azure_id": f"x\n/subscriptions/{subscription}/x",
                    "properties": {"Arn": "arn:aws:s3:::bucket"},
                    "full_name": "//storage.googleapis.com/b/objects/projects/evil/x",
                    "compartment_id": "ocid1.instance.oc1.phx.abuw4ljrlsfiqw6vzzxb43vyypt4pkod",
                },
                [None, None, None, None],
            ),
            (
                {
                    "properties": {"Arn": "x\narn:aws:ecs:eu-west-1:123456789012:service/c/s"},
                    "full_name": "x\n//compute.googleapis.com/projects/demo-ledger/zones/z",
                    "compartment_id": "not an ocid",
                },
                [None, None, None, None],
            ),
        )
        on_word = kubernetes_links.LINKED_ON_WORD
        statuses: Dict[Optional[str], Optional[str]] = {
            kubernetes_links.LINKED: kubernetes_links.LINKED,
            f" {kubernetes_links.LINKED} ": kubernetes_links.LINKED,
            f"{kubernetes_links.LINKED}\n": hosting_sql.NOT_RECOGNISED,
            on_word: hosting_sql.CLUSTER_ON_WORD,
            on_word.replace("\u0027", ""): hosting_sql.NOT_RECOGNISED,
            "linked": hosting_sql.NOT_RECOGNISED,
            "Something a record said": hosting_sql.NOT_RECOGNISED,
            "": None,
            None: None,
        }
        ids = [
            "/subscriptions/s/resourceGroups/rg/providers/p/managedClusters/pay-aks",
            "/subscriptions/s/managedClusters/pay-aks/",
            "/subscriptions/s/managedClusters/pay-aks//",
            "pay-aks",
            "pay-aks/",
            "/",
            "//",
            "/" * 2000 + "x",
            "x" + "/" * 2000,
            "a/b\n",
            "a/b/\n",
            "a/b/\u2028",
            "/subscriptions/s/managedClusters/pay-\u00e4ks",
            "/subscriptions/s/managed\nClusters/pay-aks",
        ]
        rows = [
            *(cleansed({"host": host}) for host in hosts),
            *(cleansed({"extra_fields": fields}) for fields, _ in scopes),
            *(
                cleansed({"extra_fields": {"kubernetes_cluster": {"cloud_link_status": said}}})
                for said in statuses
            ),
            *(cleansed({"id": identifier}) for identifier in ids),
        ]
        host = "get_json_object(attributes_json, '$.host')"
        identifier = "get_json_object(attributes_json, '$.id')"
        expressions = (
            f"CAST({hosting_sql.public_host(rules, host)} AS STRING)",
            *(hosting_sql.account_scope(source) for source in ("Azure", "AWS", "GCP", "OCI")),
            hosting_sql.cluster_status(),
            hosting_sql.last_part(identifier),
            # The pattern this one replaced: slower on a long ID, and the same answer.
            f"regexp_extract({identifier}, '([^/]+)/*$', 1)",
        )
        answered = self.backend.evaluate(expressions, rows)
        self.assertEqual(len(answered), len(rows))
        judged = answered[: len(hosts)]
        self.assertEqual(
            {name: row[0] for name, row in zip(hosts, judged, strict=True)},
            {name: "true" if public else "false" for name, public in hosts.items()},
        )
        accounts = answered[len(hosts) : len(hosts) + len(scopes)]
        self.assertEqual(
            [[cell or None for cell in row[1:5]] for row in accounts],
            [expected for _, expected in scopes],
        )
        said_of = answered[len(hosts) + len(scopes) : -len(ids)]
        self.assertEqual([row[5] for row in said_of], list(statuses.values()))
        ends = {name: row[6:] for name, row in zip(ids, answered[-len(ids) :], strict=True)}
        for name, (found, before) in ends.items():
            if "\n" in name or not name.isascii():
                # Where a line break ends a text is not one place to both back ends.
                self.assertIsNone(found, repr(name))
            else:
                self.assertEqual(found, before, name[:40])
        self.assertEqual(
            [found or None for found, _ in list(ends.values())[:7]], ["pay-aks"] * 5 + [None] * 2
        )
        self.assertEqual([found for found, _ in list(ends.values())[7:9]], ["x", "x"])


MASKING_SECRET = f"secret('{MASKING.secret_scope}', '{MASKING.secret_key}')"
KNOWN = load_classification()
# The real value of a column, read beside its masked one in the same row.
REAL_COPY = "masking_real_"
# The SQL function that masks a text column of each kind; a kind with no
# function of its own, a cost held as text, reads as a name.
TEXT_FUNCTIONS = {
    KIND_NAME: "name",
    KIND_EMAIL: "email",
    KIND_ID: "id",
    KIND_IP: "ip",
    KIND_TEXT: "text",
}
# Texts that are no figure in ASCII digits: not a number, an infinity, a digit
# separator, the digits of two other scripts, and words.
NO_FIGURES = (
    "nan",
    "NaN",
    "inf",
    "-inf",
    "Infinity",
    "-Infinity",
    "1_000",
    "\u0661\u0662\u0663",
    "\uff11\uff12.50",
    "about 40",
)
ASCII_FIGURES = ("1234.50", "1e3", " 1234.50 ")
# Enterprise entity IDs as a column may hold them: as minted, in another case,
# and padded. None is shown in part; the case does not change the pseudonym.
MINTED = re.compile(r"ENT-[0-9a-f]{16}", re.IGNORECASE)
ENTITY_ID = "ENT-0123456789abcdef"
ENTITY_IDS_AS_TEXT = (
    ENTITY_ID,
    ENTITY_ID.upper(),
    "Ent-0123456789ABCdef",
    f" {ENTITY_ID} ",
    f"{ENTITY_ID}\t",
)
# The views whose rows hold an enterprise entity ID in the staged estate, in a
# column or inside an envelope. Written by hand.
VIEWS_WITH_ENTITY_IDS = frozenset(
    {
        "vw_canonical_entity_current",
        "vw_fact_entity_relationships_current",
        "vw_fact_entity_finops_current",
        "vw_fact_entity_exposures_current",
        "vw_fact_app_active_placement_current",
        "vw_fact_app_site_rotations_current",
        "vw_app_site_rotation_compliance",
        "vw_data_quality_exceptions",
        "vw_data_quality_entity_scorecard",
        "vw_ai_governance_current",
        "vw_it_asset_lifecycle_current",
        "vw_vr_exposure_current",
        *ENTITY_RECORDS_VIEWS,
        *DATA_FLOW_VIEWS,
        *APPLICATION_BUILD_VIEWS,
        *HOSTING_EXPOSURE_VIEWS,
        # Every view of impact and review coverage that names a thing (ADR 0077).
        impact_views.VIEW_IMPACT_CURRENT,
        impact_views.VIEW_APPLICATION_IMPACT_CURRENT,
        impact_views.VIEW_RECOVERY_OBJECTIVES_CURRENT,
        impact_views.VIEW_UNATTRIBUTED_RESOURCES_CURRENT,
        impact_views.VIEW_REVIEW_COVERAGE_CURRENT,
        # The findings and their resources; the evaluations name no entity (ADR 0079).
        architecture_views.VIEW_ARCHITECTURE_FINDINGS_CURRENT,
        architecture_views.VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT,
        # The decisions and what each governs (ADR 0084).
        decisions_sql.VIEW_APPLICATION_DECISIONS_CURRENT,
        # The scorecards, the rules failed and the capabilities (ADR 0090).
        *SCORECARD_CAPABILITY_VIEWS,
        "v_evidence_site_rotations",
        "v_evidence",
    }
)
# The finding's summary as a masked reader is served it, and as every other
# reader reads it: by the dataset's name and its entity ID.
RESTRICTED_SUMMARY = (
    "The externally hosted AI system reads RESTRICTED data of the entity in "
    "subject_id and subject_name."
)
RESTRICTED_AS_WRITTEN = re.compile(
    r"^The externally hosted AI system reads RESTRICTED data of Claims Data "
    r"\((ENT-[0-9a-f]{16})\)$"
)
_MASKING_CALL = re.compile(rf"`\w+`\.`\w+`\.`{FUNCTION_PREFIX}(\w+)`\(`(\w+)`\)")
_COST_FACTOR_CALL = re.compile(rf"`\w+`\.`\w+`\.`{FUNCTION_PREFIX}cost_factor`\(\)")
_NUMERIC_TYPE = re.compile(r"^(tinyint|smallint|int|bigint|float|double|decimal(\(.*\))?)$")


class MaskedViewCases(PublishedCases):
    """Every view the job creates and every view of the read side, as a masked
    deployment's publisher writes the rows a reader outside the unmasked group
    is served (ADR 0061): each sensitive column through the masking functions,
    each other column as it is, each row beside the real one. On a warehouse the
    functions are the ones the publisher creates, so their SQL is held to the
    engine's Python over the estate's values. DuckDB cannot run their bodies;
    there each call answers what the Python gives, and what is checked is which
    column is masked by which function, as what type."""

    pseudonyms: ClassVar[Pseudonymizer]
    functions: ClassVar[Dict[str, Callable[[str], str]]]

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.pseudonyms = Pseudonymizer(MASKING_KEY)
        cls.functions = masking_functions(cls.pseudonyms)
        if cls.backend.name != DATABRICKS:
            return
        statements = MASKING.function_statements(cls.backend.catalog, cls.backend.read_model_schema)
        if not any(MASKING_SECRET in statement for statement in statements):
            raise AssertionError("the masking functions no longer read their key with secret()")
        for statement in statements:
            cls.backend.execute(statement.replace(MASKING_SECRET, f"'{MASKING_KEY.hex()}'"))

    def runnable(
        self, select: str, schema: str, view: str, values: Optional[Dict[str, str]] = None
    ) -> Tuple[str, Dict[str, str]]:
        """``select`` as this back end runs it, with its parameters, which are
        added to ``values`` so that two statements can be run as one."""
        if self.backend.name == DATABRICKS:
            return select, {}
        names = [name for name, _ in self.backend.described(schema, view)]
        rows = self.backend.read_whole(schema, view)
        return self.answered_in_python(select, names, rows, {} if values is None else values)

    def answered_in_python(
        self,
        select: str,
        names: Sequence[str],
        rows: Sequence[Sequence[Optional[str]]],
        values: Dict[str, str],
    ) -> Tuple[str, Dict[str, str]]:
        """``select`` with each call of a masking function replaced by what
        the Python gives for each value of ``rows`` it is called with."""

        def answered(call: "re.Match[str]") -> str:
            function, column = self.functions[call.group(1)], call.group(2)
            quoted = f"`{column}`"
            index = names.index(column)
            cases = [f"WHEN {quoted} IS NULL OR {quoted} = '' THEN {quoted}"]
            for value in sorted({row[index] for row in rows if row[index]}, key=str):
                given, shown = f"masking_{len(values)}", f"masking_{len(values) + 1}"
                values[given], values[shown] = str(value), function(str(value))
                cases.append(f"WHEN {quoted} = :{given} THEN :{shown}")
            return f"CASE {' '.join(cases)} ELSE NULL END"

        factor = f"CAST({self.pseudonyms.cost_factor!r} AS DOUBLE)"
        return _COST_FACTOR_CALL.sub(factor, _MASKING_CALL.sub(answered, select)), values

    def masked_beside_real(
        self, schema: str, view: str
    ) -> Tuple[List[Tuple[str, str]], List[List[Optional[str]]]]:
        """The view's columns, and its rows with each column masked as the
        publisher masks it followed by every column's real value; no rows for a
        view with no sensitive column."""
        columns = self.backend.described(schema, view)
        copies = [(f"{REAL_COPY}{index}", kind) for index, (_, kind) in enumerate(columns)]
        listed = ", ".join(
            f"`{checked_identifier(name)}` AS `{copy}`"
            for (name, _), (copy, _) in zip(columns, copies, strict=True)
        )
        body = f"SELECT *, {listed} FROM {self.backend.relation(schema, view)}"  # noqa: S608
        known = replace(
            KNOWN, view_columns={**KNOWN.view_columns, **{copy: KIND_PLAIN for copy, _ in copies}}
        )
        select = MASKING.masked_select(
            self.backend.catalog, self.backend.read_model_schema, body, [*columns, *copies], known
        )
        if select is None:
            return columns, []
        statement, values = self.runnable(select, schema, view)
        return columns, self.backend.execute(statement, values)

    def expected(self, column: str, data_type: str, real: Optional[str]) -> Optional[str]:
        """What the masked rows hold for ``real`` of ``column``, worked out in
        Python; a cost is checked apart."""
        kind = KNOWN.column_kind(column)
        if kind == KIND_PLAIN:
            return real
        if data_type != "string":
            return None
        if not real:
            return real
        single = kind[: -len(LIST_SUFFIX)] if kind.endswith(LIST_SUFFIX) else kind
        return self.functions[TEXT_FUNCTIONS.get(single, "name")](real)

    def published_views(self) -> List[Tuple[str, str]]:
        return [(self.backend.schemas.gold, view) for view in JOB_VIEWS] + [
            (self.backend.read_model_schema, view) for view in READ_MODEL_VIEWS
        ]

    def test_every_view_serves_each_sensitive_column_masked_and_the_rest_as_it_is(self) -> None:
        compared: Dict[Tuple[str, str], int] = {}
        masked_views = 0
        views = self.published_views()
        for schema, view in views:
            columns, rows = self.masked_beside_real(schema, view)
            names = [name for name, _ in columns]
            masked_views += bool(rows)
            for row in rows:
                real = row[len(columns) :]
                for index, (column, data_type) in enumerate(columns):
                    # A column the publisher prepared a form of is served that
                    # form, masked as the prepared column's own kind says, and
                    # nothing where none was prepared: never its own value.
                    prepared_name = f"{PREPARED_PREFIX}{column}"
                    served, at = column, index
                    if prepared_name in names:
                        served, at = prepared_name, names.index(prepared_name)
                    kind = KNOWN.column_kind(column)
                    scaled = kind == KIND_COST and _NUMERIC_TYPE.match(data_type)
                    with self.subTest(view=view, column=column, real=real[index]):
                        if served == column and scaled:
                            self.assert_cost(row[index], real[index])
                        else:
                            self.assertEqual(
                                row[index], self.expected(served, columns[at][1], real[at])
                            )
                    if kind != KIND_PLAIN and real[index]:
                        compared[(view, column)] = compared.get((view, column), 0) + 1
        self.assertGreater(masked_views, 25)
        self.assertGreater(sum(compared.values()), 300)
        unread = {
            (view, column)
            for schema, view in views
            for column, _ in self.backend.described(schema, view)
            if KNOWN.column_kind(column) != KIND_PLAIN and (view, column) not in compared
        }
        # Every sensitive column of every published view is read masked beside a
        # value: the staged estate fills each one, and a new column's with it.
        self.assertEqual(unread, set())

    def test_no_hosting_or_exposure_cell_shows_what_another_of_its_row_masks(self) -> None:
        # What one column masks, no neighbour on the row may show: a name
        # masked among the entry points is not read in the path beside it.
        gold = self.backend.schemas.gold
        looked = 0
        # The same holds of the views of impact, where a path names the things
        # the columns beside it mask (ADR 0077).
        for view in (*HOSTING_EXPOSURE_VIEWS, *IMPACT_COVERAGE_VIEWS):
            columns, rows = self.masked_beside_real(gold, view)
            kinds = [KNOWN.column_kind(column) for column, _ in columns]
            for row in rows:
                served, real = row[: len(columns)], row[len(columns) :]
                for index, kind in enumerate(kinds):
                    # A word of the views' own that masking leaves as it is hides nothing.
                    if kind == KIND_PLAIN or not real[index] or served[index] == real[index]:
                        continue
                    whole = str(real[index])
                    parts = {whole, *whole.split(", ")}
                    if view in IMPACT_COVERAGE_VIEWS:
                        # A path of impact is made of identifiers alone.
                        parts.update(whole.split(" > "))
                    for part in parts:
                        looked += 1
                        for at, cell in enumerate(served):
                            with self.subTest(view=view, masked=columns[index][0], part=part):
                                self.assertNotIn(part, str(cell or ""), columns[at][0])
        self.assertGreater(looked, 40)

    def test_masked_views_join_on_the_entity_id_as_the_real_ones_do(self) -> None:
        # The enterprise entity ID is replaced, whole, by the keyed pseudonym
        # (ADR 0070): the same entity reads the same in every masked view, so
        # a join on it matches the rows the real IDs match.
        gold = self.backend.schemas.gold
        entity = "enterprise_entity_id"
        join = (
            "SELECT count(*), count(DISTINCT a.`{left}`), count(DISTINCT b.`{right}`) "  # noqa: S608
            "FROM {one} a JOIN {other} b ON a.`{left}` = b.`{right}`"
        )
        pairs = (
            (
                VIEW_ENTITY_CURRENT,
                entity,
                VIEW_RELATIONSHIPS_CURRENT,
                "source_enterprise_entity_id",
            ),
            (
                VIEW_ENTITY_CURRENT,
                entity,
                VIEW_RELATIONSHIPS_CURRENT,
                "target_enterprise_entity_id",
            ),
            (VIEW_ENTITY_CURRENT, "current_enterprise_entity_id", VIEW_EXPOSURES_CURRENT, entity),
            (VIEW_ENTITY_CURRENT, entity, VIEW_FINOPS_CURRENT, entity),
            (VIEW_ENTITY_CURRENT, entity, VIEW_DQ_EXCEPTIONS, entity),
            (
                VIEW_RELATIONSHIPS_CURRENT,
                "source_enterprise_entity_id",
                VIEW_EXPOSURES_CURRENT,
                entity,
            ),
        )
        matched = 0
        for one, left, other, right in pairs:
            values: Dict[str, str] = {}
            masked: List[str] = []
            for view in (one, other):
                body = f"SELECT * FROM {self.backend.relation(gold, view)}"  # noqa: S608
                select = MASKING.masked_select(
                    self.backend.catalog,
                    self.backend.read_model_schema,
                    body,
                    self.backend.described(gold, view),
                    KNOWN,
                )
                assert select is not None, view
                masked.append(f"({self.runnable(select, gold, view, values)[0]})")
            real = self.backend.execute(
                join.format(
                    left=left,
                    right=right,
                    one=self.backend.relation(gold, one),
                    other=self.backend.relation(gold, other),
                )
            )
            served = self.backend.execute(
                join.format(left=left, right=right, one=masked[0], other=masked[1]), values
            )
            with self.subTest(left=f"{one}.{left}", right=f"{other}.{right}"):
                self.assertEqual(served, real)
            matched += int(real[0][0] or 0)
        # The staged estate joins its entities to what is held under them.
        self.assertGreater(matched, 10)

    def test_a_cost_held_as_text_is_masked_as_the_engine_masks_what_is_no_figure(self) -> None:
        # No function scales a figure held as text: the view shows it as a name
        # (ADR 0061). The engine does the same with a text that is no figure in
        # ASCII digits, so the two agree on NaN, an infinity, a digit separator
        # and the digits of another script.
        column, copy = "actual_cost", f"{REAL_COPY}0"
        self.assertEqual(KNOWN.column_kind(column), KIND_COST)
        held = (*NO_FIGURES, *ASCII_FIGURES)
        given = {f"cost_{index}": figure for index, figure in enumerate(held)}
        body = " UNION ALL ".join(
            f"SELECT CAST(:{name} AS STRING) AS `{column}`, CAST(:{name} AS STRING) AS `{copy}`"
            for name in given
        )
        known = replace(KNOWN, view_columns={**KNOWN.view_columns, copy: KIND_PLAIN})
        select = MASKING.masked_select(
            self.backend.catalog,
            self.backend.read_model_schema,
            body,
            [(column, "string"), (copy, "string")],
            known,
        )
        assert select is not None
        self.assertIn(f"{FUNCTION_PREFIX}name`(`{column}`)", select)
        statement, values = select, dict(given)
        if self.backend.name != DATABRICKS:
            statement, values = self.answered_in_python(
                select, [column, copy], [[figure, figure] for figure in held], values
            )
        shown = {str(real): masked for masked, real in self.backend.execute(statement, values)}
        self.assertEqual(sorted(shown), sorted(held))
        for figure in held:
            with self.subTest(figure=figure):
                self.assertEqual(shown[figure], self.functions["name"](figure))
        for figure in NO_FIGURES:
            with self.subTest(figure=figure):
                self.assertEqual(shown[figure], self.pseudonyms.value(KIND_COST, figure))
        # A figure in ASCII digits the engine scales and the view names: the
        # one difference, which no published view can show, as none holds a
        # cost as text.
        for figure in ASCII_FIGURES:
            with self.subTest(figure=figure):
                self.assertNotEqual(shown[figure], self.pseudonyms.value(KIND_COST, figure))
        for schema, view in self.published_views():
            for name, data_type in self.backend.described(schema, view):
                if KNOWN.column_kind(name) == KIND_COST:
                    with self.subTest(view=view, column=name):
                        self.assertRegex(data_type, _NUMERIC_TYPE)

    def masked_evidence(self) -> Tuple[List[str], List[List[Optional[str]]]]:
        """The evidence as a masked publisher's view serves it outside the
        group: the estate's own view is an unmasked publisher's, so this is the
        masked one's query, over the same table, with the rules the estate's
        masked publisher recorded."""
        schema, table = self.backend.read_model_schema, read_surface.TABLE_EVIDENCE
        body = read_model._view(  # pyright: ignore[reportPrivateUsage]
            table, self.backend.relation(schema, table), masked=True, rules=self.estate.masked_rules
        )
        types = dict(self.backend.described(schema, table))
        names = list(read_model_tables.served_columns(table, masked=True))
        select = MASKING.masked_select(
            self.backend.catalog, schema, body, [(name, types[name]) for name in names], KNOWN
        )
        assert select is not None
        self.assertIn("`masked_content` AS `content`", select)
        statement = select
        values: Dict[str, str] = {}
        if self.backend.name != DATABRICKS:
            statement, values = self.answered_in_python(
                select, names, self.backend.execute(body), values
            )
        return names, self.backend.execute(statement, values)

    def test_no_cell_served_outside_the_group_holds_an_entity_id(self) -> None:
        # By value, whatever the column is called or classified as: an ID a
        # view answers under another column's name, or writes into a text or
        # an envelope, is found here. Every view holds rows in this estate.
        held: Set[str] = set()
        for schema, view in self.published_views():
            columns, rows = self.masked_beside_real(schema, view)
            width = len(columns)
            if view == read_surface.VIEW_EVIDENCE:
                served = repr(self.masked_evidence()[1])
                real = repr(self.backend.read_whole(schema, view))
            elif rows:
                served = repr([row[:width] for row in rows])
                real = repr([row[width:] for row in rows])
            else:
                # No sensitive column: the view is served as it is.
                served = real = repr(self.backend.read_whole(schema, view))
                self.assertGreater(len(served), 2)
            if MINTED.search(real):
                held.add(view)
            with self.subTest(view=view):
                self.assertEqual(MINTED.findall(served), [])
        self.assertEqual(held, VIEWS_WITH_ENTITY_IDS)

    def test_an_entity_id_is_masked_by_the_view_as_the_engine_masks_it(self) -> None:
        # On a warehouse this holds the SQL function to the engine's Python,
        # byte for byte, for the shape no published row may leave in part.
        column, copy = "enterprise_entity_id", f"{REAL_COPY}0"
        self.assertEqual(KNOWN.column_kind(column), KIND_ID)
        given = {f"id_{index}": value for index, value in enumerate(ENTITY_IDS_AS_TEXT)}
        body = " UNION ALL ".join(
            f"SELECT CAST(:{name} AS STRING) AS `{column}`, CAST(:{name} AS STRING) AS `{copy}`"
            for name in given
        )
        known = replace(KNOWN, view_columns={**KNOWN.view_columns, copy: KIND_PLAIN})
        select = MASKING.masked_select(
            self.backend.catalog,
            self.backend.read_model_schema,
            body,
            [(column, "string"), (copy, "string")],
            known,
        )
        assert select is not None
        self.assertIn(f"{FUNCTION_PREFIX}id`(`{column}`)", select)
        statement, values = select, dict(given)
        if self.backend.name != DATABRICKS:
            statement, values = self.answered_in_python(
                select, [column, copy], [[value, value] for value in ENTITY_IDS_AS_TEXT], values
            )
        shown = {str(real): masked for masked, real in self.backend.execute(statement, values)}
        self.assertEqual(sorted(shown), sorted(ENTITY_IDS_AS_TEXT))
        for value in ENTITY_IDS_AS_TEXT:
            with self.subTest(value=value):
                self.assertEqual(shown[value], self.pseudonyms.shown_identifier(value))
                self.assertRegex(str(shown[value]), r"^masked-[0-9a-f]{12}$")
        # One entity reads the same however its ID is cased.
        self.assertEqual(shown[ENTITY_ID.upper()], shown[ENTITY_ID])
        self.assertEqual(shown["Ent-0123456789ABCdef"], shown[ENTITY_ID])

    def test_a_finding_and_an_envelope_are_served_with_no_entity_named_in_them(self) -> None:
        gold, read = self.backend.schemas.gold, self.backend.read_model_schema
        columns, rows = self.masked_beside_real(gold, VIEW_DQ_EXCEPTIONS)
        names = [name for name, _ in columns]
        code, summary = names.index("anomaly_code"), names.index("issue_summary")
        subject, named = names.index("subject_id"), names.index("subject_name")
        restricted = [row for row in rows if row[code] == "RESTRICTED_DATA_TO_EXTERNAL_AI"]
        # The estate's pipeline raised it. Its summary names the dataset and
        # its entity for a reader of the group, and a masked reader is served
        # the sentence without them, beside their pseudonyms.
        self.assertTrue(restricted)
        for row in restricted:
            masked, unmasked = row[: len(columns)], row[len(columns) :]
            written = RESTRICTED_AS_WRITTEN.match(str(unmasked[summary]))
            assert written is not None, unmasked[summary]
            self.assertEqual((unmasked[subject], unmasked[named]), (written[1], "Claims Data"))
            self.assertEqual(masked[summary], RESTRICTED_SUMMARY)
            self.assertEqual(masked[subject], self.pseudonyms.shown_identifier(written[1]))
            self.assertEqual(masked[named], self.pseudonyms.name("Claims Data"))
            self.assertNotIn("Claims Data", repr(masked))
            self.assertNotIn(written[1], repr(masked))
        # Each envelope's masked form carries the rules it was made under, and
        # the view serves that form: the rotation's with the ID's pseudonym.
        self.assertRegex(self.estate.masked_rules, r"^[0-9a-f]{32}$")
        names, served = self.masked_evidence()
        content, masked_sha = names.index("content"), names.index("sha256")
        real = {
            str(row["evidence_id"]): str(row["content"])
            for row in self.read(read_surface.VIEW_EVIDENCE, ("evidence_id", "content"))
        }
        self.assertEqual(len(served), EVIDENCE)
        rotations = [
            row for row in served if row[names.index("category")] == site_rotation.EVIDENCE_CATEGORY
        ]
        self.assertTrue(rotations)
        for row in rotations:
            envelope = json.loads(str(row[content]))
            self.assertEqual(envelope["sha256"], row[masked_sha])
            real_ids = MINTED.findall(real[str(row[names.index("evidence_id")])])
            self.assertTrue(real_ids)
            for minted in real_ids:
                self.assertIn(self.pseudonyms.shown_identifier(minted), str(row[content]))
        # Under any other rules the view serves no masked form at all.
        other = read_model._view(  # pyright: ignore[reportPrivateUsage]
            read_surface.TABLE_EVIDENCE,
            self.backend.relation(read, read_surface.TABLE_EVIDENCE),
            masked=True,
            rules="0" * 32,
        )
        unserved = self.backend.execute(
            f"SELECT count(*), count(masked_content), count(masked_sha256) FROM ({other})"  # noqa: S608
        )
        self.assertEqual([str(cell) for cell in unserved[0]], [str(EVIDENCE), "0", "0"])
        stored = self.backend.execute(
            "SELECT count(*), count(DISTINCT masked_rules), min(masked_rules) "  # noqa: S608
            f"FROM {self.backend.relation(read, read_surface.TABLE_EVIDENCE)}"
        )
        self.assertEqual(
            [str(cell) for cell in stored[0]], [str(EVIDENCE), "1", self.estate.masked_rules]
        )

    def assert_cost(self, shown: Optional[str], real: Optional[str]) -> None:
        if real is None:
            self.assertIsNone(shown)
            return
        self.assertIsNotNone(shown)
        scaled = float(real) * self.pseudonyms.cost_factor
        # Rounded to the cent by the warehouse, half away from zero.
        self.assertAlmostEqual(float(str(shown)), scaled, delta=0.0051 + abs(scaled) * 1e-12)


class StubClient:
    """A warehouse client that reaches nothing: it keeps what it is sent, fails a
    statement that names one of ``failing``, as the real client fails one, and is
    interrupted at a schema of ``interrupted``."""

    def __init__(self, failing: Sequence[str] = (), interrupted: str = "") -> None:
        self.sent: List[Tuple[str, Dict[str, str]]] = []
        self.failing = tuple(failing)
        self.interrupted = interrupted
        self.closed = False

    def execute(
        self, statement: str, parameters: Optional[Mapping[str, str]] = None
    ) -> List[List[Any]]:
        values = dict(parameters or {})
        self.sent.append((statement, values))
        named = statement + " " + " ".join(values.values())
        if self.interrupted and statement.startswith("DROP") and self.interrupted in named:
            raise KeyboardInterrupt
        for text in self.failing:
            if text in named:
                logging.getLogger("ardoq_sync.store.sql_warehouse.SqlWarehouseClient").error(
                    "SQL statement %s ended %s (%s): %s",
                    "0000",
                    "FAILED",
                    "BAD_REQUEST",
                    "[SCHEMA_ALREADY_EXISTS] it is there. [DIVIDE_BY_ZERO] SQLSTATE: 22012",
                )
                raise StatementRefusedError("SQL statement ended FAILED (BAD_REQUEST).")
        return []

    def close(self) -> None:
        self.closed = True

    def dropped(self) -> List[str]:
        return [values["schema"] for statement, values in self.sent if statement.startswith("DROP")]


class StubWorkspace:
    host = "https://workspace.example"
    credential = None

    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


def offline_backend(client: object, workspace: Optional[StubWorkspace] = None) -> WarehouseBackend:
    """The warehouse back end over ``client``, built with no variable set and no
    network. ``client`` may be an error, which building the client then raises."""

    def built(*_: object, **__: object) -> object:
        if isinstance(client, BaseException):
            raise client
        return client

    with (
        patch.object(_sqlbackends, "setting", return_value="cat"),
        patch.object(
            _sqlbackends.Workspace, "from_environment", return_value=workspace or StubWorkspace()
        ),
        patch.object(
            _sqlbackends,
            "SqlWarehouseClient",
            side_effect=built,
        ),
        patch.object(_sqlbackends, "LiveVolume"),
    ):
        return WarehouseBackend()


class TestTheWarehouseBackEndOffline(unittest.TestCase):
    """What the warehouse back end does with its schemas and with a refusal, held
    with a client that reaches nothing."""

    def test_it_creates_its_schemas_and_drops_each_one(self) -> None:
        client = StubClient()
        backend = offline_backend(client)
        backend.open()
        self.assertEqual(len(backend.created), 7)
        self.assertEqual(backend.created, backend.all_schemas())
        backend.close()
        self.assertEqual(
            client.dropped(), [f"`cat`.`{schema}`" for schema in backend.all_schemas()]
        )
        self.assertTrue(client.closed)
        self.assertEqual(
            [statement for statement in backend.executed if statement.startswith("DROP")],
            ["DROP SCHEMA IF EXISTS IDENTIFIER(:schema) CASCADE"] * 7,
        )

    def test_a_schema_it_could_not_create_is_another_s_and_is_never_dropped(self) -> None:
        client = StubClient(failing=("_identity`",))
        backend = offline_backend(client)
        with self.assertRaises(StatementRefusedError):
            backend.open()
        self.assertEqual(backend.created, backend.all_schemas()[:2])
        backend.close()
        self.assertEqual(client.dropped(), [f"`cat`.`{schema}`" for schema in backend.created])
        self.assertFalse(any("_identity" in name for name in client.dropped()))

    def test_an_interruption_while_dropping_leaves_no_schema_untried_and_is_raised(self) -> None:
        client = StubClient(interrupted="_cleansed")
        workspace = StubWorkspace()
        backend = offline_backend(client, workspace)
        backend.open()
        with self.assertRaises(KeyboardInterrupt):
            backend.close()
        self.assertEqual(len(client.dropped()), 7)
        self.assertTrue(client.closed)
        self.assertTrue(workspace.closed)

    def test_a_schema_that_would_not_drop_is_named_after_every_other_was_tried(self) -> None:
        client = StubClient()
        backend = offline_backend(client)
        backend.open()
        client.failing = ("_gold`",)
        with self.assertRaisesRegex(AssertionError, "_gold: StatementRefusedError"):
            backend.close()
        self.assertEqual(len(client.dropped()), 7)

    def test_the_workspace_session_is_closed_when_the_client_cannot_be_built(self) -> None:
        workspace = StubWorkspace()
        with self.assertRaisesRegex(ValueError, "no client"):
            offline_backend(ValueError("no client"), workspace)
        self.assertTrue(workspace.closed)

    def test_a_refusal_is_named_as_the_warehouse_named_it_in_the_client_s_log(self) -> None:
        backend = offline_backend(StubClient(failing=("n / 0",)))
        said = backend.refusal("SELECT n / 0 FROM IDENTIFIER(:t)", {"t": "x"})
        self.assertEqual(said, "SCHEMA_ALREADY_EXISTS DIVIDE_BY_ZERO")
        with self.assertRaisesRegex(AssertionError, "ran a statement"):
            backend.refusal("SELECT 1")
        log = logging.getLogger("ardoq_sync.store.sql_warehouse.SqlWarehouseClient")
        self.assertEqual([h for h in log.handlers if type(h).__name__ == "_Said"], [])

    def test_the_model_names_a_refusal_and_fails_a_statement_that_ran(self) -> None:
        backend = published(DUCKDB).backend
        self.assertTrue(refused_as(backend.refusal("SELECT 1 / 0"), "DIVIDE_BY_ZERO"))
        with self.assertRaisesRegex(AssertionError, "ran a statement"):
            backend.refusal("SELECT 1")
        with self.assertRaises(duckdb.Error):
            backend.refusal("SELECT nosuchcolumn / 0")


class TestTheHarness(unittest.TestCase):
    """What the harness itself promises, whatever the back end."""

    def test_a_name_that_is_not_a_plain_identifier_never_reaches_a_statement(self) -> None:
        backend = published(DUCKDB).backend
        for name in ("a b", "a;DROP", "a`b", "a.b", "", "x" * 129, "a-b", "a'b"):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    checked_identifier(name)
                with self.assertRaises(ValueError):
                    backend.select(backend.schemas.gold, VIEW_FINOPS_CURRENT, (name,))
                with self.assertRaises(ValueError):
                    backend.count(name, VIEW_FINOPS_CURRENT)
                with self.assertRaises(ValueError):
                    backend.count(backend.schemas.gold, name)
        self.assertEqual(checked_identifier("04_gold_architecture"), "04_gold_architecture")

    def test_a_value_is_bound_and_not_written_into_the_statement(self) -> None:
        backend = published(DUCKDB).backend
        hostile = "x' OR '1'='1"
        rows = backend.select(
            backend.schemas.gold,
            VIEW_FINOPS_CURRENT,
            ("cost_record_id",),
            "cost_record_id = :wanted",
            wanted=hostile,
        )
        self.assertEqual(rows, [])
        self.assertEqual(backend.count(backend.schemas.gold, VIEW_FINOPS_CURRENT), 3)

    def test_a_timestamp_is_compared_to_the_millisecond_a_warehouse_answers(self) -> None:
        self.assertEqual(
            comparable("2026-11-02T06:00:00.000Z"), comparable("2026-11-02 06:00:00.000006")
        )
        self.assertEqual(
            comparable("2026-11-02T06:00:00.000Z"), comparable("2026-11-02 06:00:00+00:00")
        )
        self.assertNotEqual(
            comparable("2026-11-02T06:00:00.001Z"), comparable("2026-11-02 06:00:00")
        )

    def test_only_a_number_as_an_engine_writes_one_is_compared_as_a_number(self) -> None:
        """Python reads '007', ' 7 ' and '1_0' as numbers, and two whole numbers
        past 2 to the 53rd as one double."""
        for one, other in (
            ("007", "7"),
            (" 7 ", "7"),
            ("1_0", "10"),
            ("00e12345", "0e99999"),
            ("9007199254740993", "9007199254740992"),
            ("0.0000001", "0.0000004"),
            ("+7", "7"),
            ("0x10", "16"),
            ("inf", "Infinity"),
            ("nan", "NaN"),
        ):
            with self.subTest(one=one, other=other):
                self.assertNotEqual(comparable(one), comparable(other))
        for one, other in (
            ("7", "7.0"),
            ("1.50", "1.5"),
            ("1E2", "100"),
            ("-0.5", "-5e-1"),
            ("0.30000000000000004", "0.3"),
            ("77.08571428571427", "77.08571428571428"),
            ("1e400", "1.0e400"),
        ):
            with self.subTest(one=one, other=other):
                self.assertEqual(comparable(one), comparable(other))
        self.assertEqual(comparable("9007199254740993"), 9007199254740993)

    def test_a_number_and_a_json_value_are_compared_by_what_they_say(self) -> None:
        self.assertEqual(comparable("7"), comparable("7.0"))
        self.assertEqual(comparable('{"a":"x","b":[1,2]}'), comparable('{"b": [1, 2], "a": "x"}'))
        self.assertNotEqual(comparable("[1,2]"), comparable("[2,1]"))
        self.assertEqual(comparable("{not json"), "{not json")
        self.assertIsNone(comparable(None))

    def test_a_measure_is_compared_to_the_scale_a_warehouse_answers_a_quotient(self) -> None:
        """A warehouse answers a quotient of two decimal sums as a DECIMAL(38,9),
        rounded half up, where the model answers a double."""
        for one, other in (
            ("0.006949615", "0.00694961528915"),
            ("0.006949616", "0.0069496155"),
            ("-1.250000", "-1.2500004"),
            ("24.000000", "24.0"),
            ("7", "7.0"),
            (None, None),
        ):
            with self.subTest(one=one, other=other):
                self.assertTrue(same_measure(one, other))
                self.assertTrue(same_measure(other, one))
        for one, other in (
            ("0.006949615", "0.0069496155"),
            ("0.5", "0.54"),
            ("2", "2.4"),
            ("0.0000001", "0.0000004"),
            ("0.006949615", "6.9496155e-3"),
            ("0.006949615", None),
            ("0.006949615", "x.006949615"),
        ):
            with self.subTest(one=one, other=other):
                self.assertFalse(same_measure(one, other))
                self.assertFalse(same_measure(other, one))

    def test_a_refusal_is_named_by_its_whole_class_and_not_by_a_longer_one(self) -> None:
        """What each back end's ``refusal`` answers: the model's text begins with
        the name, and the warehouse's names are those in brackets in its log."""
        model = "INVALID_ARRAY_INDEX_IN_ELEMENT_AT: the statement reads an array. A SQL warehouse"
        self.assertTrue(refused_as(model, "INVALID_ARRAY_INDEX_IN_ELEMENT_AT"))
        self.assertFalse(refused_as(model, "INVALID_ARRAY_INDEX"))
        warehouse = "UNRESOLVED_COLUMN.WITH_SUGGESTION"
        self.assertTrue(refused_as(warehouse, "UNRESOLVED_COLUMN"))
        self.assertTrue(refused_as(warehouse, "UNRESOLVED_COLUMN.WITH_SUGGESTION"))
        self.assertFalse(refused_as(warehouse, "UNRESOLVED"))
        self.assertFalse(refused_as("INVALID_LIMIT_LIKE_EXPRESSION_X", "INVALID_LIMIT_LIKE"))
        self.assertTrue(refused_as("SCHEMA_ALREADY_EXISTS DIVIDE_BY_ZERO", "DIVIDE_BY_ZERO"))
        self.assertFalse(refused_as("", "DIVIDE_BY_ZERO"))

    def test_rows_that_differ_are_named_and_rows_in_another_order_are_not(self) -> None:
        one: Rows = [{"a": "1", "b": None}, {"a": "2", "b": "x"}]
        self.assertEqual(differing_rows(one, list(reversed(one))), "")
        said = differing_rows(one, one[:1])
        self.assertIn("2 rows against 1", said)
        self.assertIn("1 only here", said)

    def test_the_warehouse_classes_are_skipped_without_the_live_variables(self) -> None:
        skipped = getattr(TestGoldViewOnDatabricks, "__unittest_skip__", False)
        self.assertEqual(skipped, not have(*LIVE_VARIABLES))
        self.assertFalse(getattr(TestGoldViewOnDuckDb, "__unittest_skip__", False))
        self.assertEqual(getattr(TestGoldViewOnDatabricks, "backend_name", None), DATABRICKS)
        self.assertEqual(getattr(TestGoldViewOnDuckDb, "backend_name", None), DUCKDB)


@requires_workspace
class TestTheWarehouseAnswersAsTheModelDoes(unittest.TestCase):
    """The warehouse beside the DuckDB model, over the one estate: every view by
    its rows, every column the model's view has, and every measure. A difference
    is a fault of the model or its translation, to be corrected there."""

    live: ClassVar[Published]
    model: ClassVar[Published]

    @classmethod
    def setUpClass(cls) -> None:
        cls.live = published(DATABRICKS)
        cls.model = published(DUCKDB)

    def columns(self, schema: str, view: str) -> List[str]:
        model = self.model.backend
        assert isinstance(model, DuckDbBackend)
        return [name for name in model.columns(schema, view) if name not in NOT_COMPARED]

    def assert_same_rows(self, layer: str, views: Sequence[str]) -> None:
        for view in views:
            with self.subTest(view=view):
                live, model = self.live.backend, self.model.backend
                live_schema = live.schemas.gold if layer == "gold" else live.read_model_schema
                model_schema = model.schemas.gold if layer == "gold" else model.read_model_schema
                columns = self.columns(model_schema, view)
                expected = model.select(model_schema, view, columns)
                self.assertTrue(expected)
                answered = live.select(live_schema, view, columns)
                self.assertEqual(differing_rows(answered, expected), "")

    def test_every_view_the_job_creates_holds_the_model_s_rows(self) -> None:
        self.assert_same_rows("gold", JOB_VIEWS)

    def test_every_view_of_the_read_side_holds_the_model_s_rows(self) -> None:
        self.assert_same_rows("read", READ_MODEL_VIEWS)

    def test_every_measure_answers_as_the_model_s_does(self) -> None:
        live, model = self.live.backend, self.model.backend
        pairs: List[Tuple[str, str, MetricView, MetricView]] = [
            (live.schemas.gold, model.schemas.gold, mine, theirs)
            for (_, mine), (_, theirs) in zip(
                canonical_metric_views(live.catalog, live.schemas),
                canonical_metric_views(model.catalog, model.schemas),
                strict=True,
            )
        ]
        pairs.append(
            (
                live.read_model_schema,
                model.read_model_schema,
                read_model_tables.platform_sync_slo(live.catalog, live.read_model_schema),
                read_model_tables.platform_sync_slo(model.catalog, model.read_model_schema),
            )
        )
        compared: List[str] = []
        for live_schema, model_schema, mine, theirs in pairs:
            names = [measure.name for measure in mine.measures]
            answered = live.metric_measures(live_schema, mine, names)
            expected = model.metric_measures(model_schema, theirs, names)
            for name in names:
                with self.subTest(metric_view=mine.name, measure=name):
                    self.assertTrue(
                        same_measure(answered[name], expected[name]),
                        f"{answered[name]!r} against {expected[name]!r}",
                    )
                if answered[name] is not None and expected[name] is not None:
                    compared.append(f"{mine.name}.{name}")
        # No measure is compared as NULL beside NULL: the estate gives each rows.
        self.assertEqual(len(compared), CANONICAL_MEASURES + SYNC_MEASURES)


TestDeltaRefusalOnDuckDb, TestDeltaRefusalOnDatabricks = on_both_backends(DeltaRefusalCases)
TestGoldViewOnDuckDb, TestGoldViewOnDatabricks = on_both_backends(GoldViewCases)
TestStoredRowsOnDuckDb, TestStoredRowsOnDatabricks = on_both_backends(StoredRowsCases)
TestEngineStatementOnDuckDb, TestEngineStatementOnDatabricks = on_both_backends(
    EngineStatementCases
)
TestReadModelOnDuckDb, TestReadModelOnDatabricks = on_both_backends(ReadModelCases)
TestApiAndMcpReadOnDuckDb, TestApiAndMcpReadOnDatabricks = on_both_backends(ApiAndMcpReadCases)
TestExpressionOnDuckDb, TestExpressionOnDatabricks = on_both_backends(ExpressionCases)
TestMaskedViewOnDuckDb, TestMaskedViewOnDatabricks = on_both_backends(MaskedViewCases)


if __name__ == "__main__":
    unittest.main()
