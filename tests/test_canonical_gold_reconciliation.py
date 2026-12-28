"""Gold tables, FK reconciliation and redirect views."""

import re
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, Collection, Dict, List, Optional, Sequence, Tuple, cast
from unittest.mock import MagicMock

from _testsupport import as_mock

from ardoq_sync.canonical.ai_governance import VIEW_AI_GOVERNANCE_CURRENT
from ardoq_sync.canonical.exposure_and_assets import VR_ATTRIBUTES
from ardoq_sync.canonical.finops import (
    FINOPS_BACKFILL,
    FINOPS_DERIVED_CURRENT,
    FINOPS_FACT_COLUMNS,
    FINOPS_RECONCILE,
    FINOPS_RETENTION,
    FINOPS_UPSERT,
    VIEW_FINOPS_CURRENT,
)
from ardoq_sync.canonical.genie_metric_views import canonical_metric_views
from ardoq_sync.canonical.gold_reconciliation import (
    CREATE_DIM_ENTITY,
    CREATE_EXPOSURES_FACT,
    CREATE_RECONCILIATION_LOG,
    CREATE_RELATIONSHIPS_FACT,
    DIM_ENTITY_COLUMNS,
    DIM_MERGE,
    EXPOSURES_APPEND,
    EXPOSURES_FACT_COLUMNS,
    EXPOSURES_RECONCILE,
    EXPOSURES_RETENTION,
    FACT_RETENTION_DAYS,
    GOLD_VIEWS,
    HISTORY_HIGH,
    LOG_MERGE,
    RELATIONSHIPS_FACT_COLUMNS,
    RELATIONSHIPS_RECONCILE,
    RELATIONSHIPS_RETENTION,
    RELATIONSHIPS_UPSERT,
    TABLE_SEMANTICS,
    VIEW_COLUMNS,
    VIEW_ENTITY_CURRENT,
    VIEW_EXPOSURES_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
    VIEW_SEMANTICS,
    WATERMARK_READ,
    GoldReconciler,
    gold_tables,
    view_definitions,
)
from ardoq_sync.canonical.identity_resolution import XREF_COLUMNS
from ardoq_sync.canonical.layout import ACTIVE, MERGED, SOURCE_TABLE_TOKENS, STALE, CanonicalSchemas
from ardoq_sync.canonical.site_rotation_views import PLACEMENT_ATTRIBUTES
from ardoq_sync.canonical.statements import COLUMNS_READ
from ardoq_sync.canonical.survivorship import CANONICAL_ENTITY_COLUMNS, ENTITY_ATTRIBUTES
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import PROPERTY_READ, SEMANTICS_PROPERTY
from ardoq_sync.utils.exceptions import IntegrationError, ValidationError

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
RUN = "20261120T120000Z-0123abcd"
EARLIER = "20261119T120000Z-0123abcd"
_PARAMETER = re.compile(r"(?<![\w:]):([a-z_][a-z0-9_]*)")
SCHEMAS = CanonicalSchemas()


def names(columns: Sequence[Tuple[str, str]]) -> List[str]:
    return [name for name, _ in columns]


def update_clause(statement: str) -> List[str]:
    """The columns a MERGE's first UPDATE SET assigns."""
    update = statement.split("THEN UPDATE SET ", 1)[1].split(" WHEN ", 1)[0]
    return [part.split(" = ", 1)[0] for part in update.split(", ")]


# The tables the stage creates beside each source's cleansed one.
OWN_TABLES = frozenset(
    {
        "`arch`.`02_silver_cleansed`.`canonical_batches_clean`",
        "`arch`.`02_silver_cleansed`.`exposures_clean`",
        "`arch`.`02_silver_cleansed`.`finops_costs_clean`",
        "`arch`.`02_silver_cleansed`.`quarantine_items`",
        "`arch`.`03_silver_canonical`.`canonical_entity`",
        "`arch`.`03_silver_canonical`.`canonical_relationship`",
        "`arch`.`03_silver_canonical`.`entity_merge_history`",
        "`arch`.`03_silver_canonical`.`entity_xref`",
        "`arch`.`04_gold_architecture`.`dim_entity`",
        "`arch`.`04_gold_architecture`.`fact_entity_exposures`",
        "`arch`.`04_gold_architecture`.`fact_entity_finops_costs`",
        "`arch`.`04_gold_architecture`.`fact_entity_relationships`",
        "`arch`.`04_gold_architecture`.`gold_reconciliation_log`",
    }
)


class TestGoldTables(unittest.TestCase):
    def test_facts_keep_the_original_and_the_current_enterprise_id(self):
        exposures = names(EXPOSURES_FACT_COLUMNS)
        self.assertIn("original_enterprise_entity_id", exposures)
        self.assertIn("enterprise_entity_id", exposures)
        relationships = names(RELATIONSHIPS_FACT_COLUMNS)
        for end in ("source", "target"):
            self.assertIn(f"original_{end}_enterprise_entity_id", relationships)
            self.assertIn(f"{end}_enterprise_entity_id", relationships)

    def test_the_dimension_versions_the_canonical_columns(self):
        dimension = names(DIM_ENTITY_COLUMNS)
        expected = [
            n
            for n in names(CANONICAL_ENTITY_COLUMNS)
            if n not in ("last_seen_batch_id", "updated_at")
        ]
        self.assertEqual(dimension[:-3], expected)
        self.assertEqual(dimension[-3:], ["_row_hash", "__START_AT", "__END_AT"])
        self.assertIn("__START_AT TIMESTAMP NOT NULL, __END_AT TIMESTAMP)", CREATE_DIM_ENTITY)

    def test_every_gold_table_is_created_once_with_its_comment(self):
        for statement in (
            CREATE_DIM_ENTITY,
            CREATE_EXPOSURES_FACT,
            CREATE_RELATIONSHIPS_FACT,
            CREATE_RECONCILIATION_LOG,
        ):
            self.assertTrue(statement.startswith("CREATE TABLE IF NOT EXISTS IDENTIFIER(:table)"))
            self.assertIn(
                "COMMENT 'Written by ardoq-sync. Query the vw_ views instead.'", statement
            )

    def test_table_names_are_quoted_from_the_validated_layers(self):
        tables = gold_tables("arch", SCHEMAS)
        self.assertEqual(tables.dim, "`arch`.`04_gold_architecture`.`dim_entity`")
        self.assertEqual(tables.history, "`arch`.`03_silver_canonical`.`entity_merge_history`")
        self.assertEqual(tables.exposures, "`arch`.`02_silver_cleansed`.`exposures_clean`")


class TestDimension(unittest.TestCase):
    def test_a_changed_entity_is_closed_and_a_new_version_opened(self):
        self.assertIn("SELECT CAST(NULL AS STRING) AS _merge_key, h.*", DIM_MERGE)
        self.assertIn("ON t.enterprise_entity_id = s._merge_key AND t.__END_AT IS NULL", DIM_MERGE)
        self.assertIn(
            "WHEN MATCHED AND t._row_hash <> s._row_hash THEN UPDATE SET "
            "__END_AT = CAST(:valid_at AS TIMESTAMP) WHEN NOT MATCHED",
            DIM_MERGE,
        )
        self.assertTrue(
            DIM_MERGE.endswith(
                "s._row_hash, CAST(:valid_at AS TIMESTAMP), CAST(NULL AS TIMESTAMP))"
            )
        )
        self.assertNotIn("DELETE", DIM_MERGE)

    def test_the_row_hash_ignores_what_moves_every_run(self):
        hashed = DIM_MERGE.split("sha2(to_json(named_struct(", 1)[1].split(")), 256)", 1)[0]
        fields = re.findall(r"'(\w+)'", hashed)
        self.assertNotIn("last_seen_batch_id", fields)
        self.assertNotIn("updated_at", fields)
        self.assertNotIn("enterprise_entity_id", fields)
        # Vulnerability counts move with every scan and the remediation status
        # with the calendar: neither is a new version of what the entity is.
        for name in VR_ATTRIBUTES:
            self.assertNotIn(name, fields)
            self.assertIn(name, [column for column, _ in DIM_ENTITY_COLUMNS])
        # Where an entity is active moves as often: the placement ledger keeps it,
        # and neither the value nor the source that gave it opens a version.
        for name in PLACEMENT_ATTRIBUTES:
            self.assertNotIn(f"'{name}', {name}", hashed)
            self.assertIn(name, [column for column, _ in DIM_ENTITY_COLUMNS])
        unversioned = (*VR_ATTRIBUTES, *PLACEMENT_ATTRIBUTES)
        versioned = [name for name in ENTITY_ATTRIBUTES if name not in unversioned]
        for name in (*versioned, "record_status", "surviving_enterprise_id"):
            self.assertIn(f"'{name}', {name}", hashed)
        # A map has no order; sorted entries hash the same map the same way.
        self.assertIn(
            "'_attr_provenance', filter(array_sort(map_entries(_attr_provenance)), "
            "e -> e.key NOT IN ('active_state', 'hosting_site', 'hosting_unit'))",
            hashed,
        )


class TestReconciliation(unittest.TestCase):
    def test_exposures_follow_their_record_then_their_original_id_through_the_redirects(self):
        # After a steward split a record off, its exposures stayed
        # with the entity it left, which a split does not retire.
        self.assertIn(
            "coalesce(cx.enterprise_entity_id, m.surviving_enterprise_id, "
            "f.original_enterprise_entity_id)",
            EXPOSURES_RECONCILE,
        )
        self.assertIn(
            "LEFT JOIN IDENTIFIER(:xref) cx ON cx.source_system = f.source_system "
            "AND cx.source_record_id = f.source_record_id",
            EXPOSURES_RECONCILE,
        )
        self.assertEqual(
            update_clause(EXPOSURES_RECONCILE), ["enterprise_entity_id", "reconciled_at"]
        )
        self.assertIn(
            "WHEN MATCHED AND NOT (t.enterprise_entity_id <=> s.enterprise_entity_id)",
            EXPOSURES_RECONCILE,
        )

    def test_relationship_ends_follow_their_original_ids(self):
        for end in ("source", "target"):
            self.assertIn(
                f"f.original_{end}_enterprise_entity_id) AS {end}_enterprise_entity_id",
                RELATIONSHIPS_RECONCILE,
            )
        self.assertEqual(
            update_clause(RELATIONSHIPS_RECONCILE),
            [
                "source_enterprise_entity_id",
                "target_enterprise_entity_id",
                "reconciled_at",
            ],
        )

    def test_only_rows_a_recent_merge_history_event_touched_are_read(self):
        for statement in (EXPOSURES_RECONCILE, RELATIONSHIPS_RECONCILE):
            with self.subTest(statement=statement[:40]):
                self.assertIn("FROM IDENTIFIER(:history) WHERE run_id >= :watermark", statement)
                self.assertIn("LEFT SEMI JOIN (SELECT retired_enterprise_id", statement)
                self.assertIn("UNION SELECT surviving_enterprise_id", statement)

    def test_the_redirects_are_one_row_per_retired_id_with_its_final_survivor(self):
        for statement in (
            EXPOSURES_RECONCILE,
            RELATIONSHIPS_RECONCILE,
            RELATIONSHIPS_UPSERT,
            EXPOSURES_APPEND,
        ):
            self.assertIn(
                "(SELECT DISTINCT retired_enterprise_id FROM IDENTIFIER(:history) WHERE "  # noqa: S608
                "event_type = 'MERGE') h JOIN IDENTIFIER(:canonical) c ON "
                "c.enterprise_entity_id = h.retired_enterprise_id "
                f"AND c.record_status = '{MERGED}'",
                statement,
            )

    def test_original_ids_are_written_once_and_never_updated(self):
        for statement in (EXPOSURES_RECONCILE, RELATIONSHIPS_RECONCILE, RELATIONSHIPS_UPSERT):
            for column in update_clause(statement):
                self.assertFalse(column.startswith("original_"), column)

    def test_exposures_are_appended_once_per_batch_and_source(self):
        # A run's second source was dropped once its first source's
        # exposures of that run had been appended.
        self.assertIn(
            "LEFT ANTI JOIN (SELECT DISTINCT batch_id, source_system "
            "FROM IDENTIFIER(:exposures_fact)) seen ON seen.batch_id = e._ingest_batch_id "
            "AND seen.source_system = e.source_system",
            EXPOSURES_APPEND,
        )
        self.assertIn(
            "x.enterprise_entity_id, coalesce(m.surviving_enterprise_id, x.enterprise_entity_id)",
            EXPOSURES_APPEND,
        )
        # The run ID's leading UTC timestamp, without a quoted pattern literal.
        self.assertIn("'yyyyMMddHHmmss'", EXPOSURES_APPEND)

    def test_nothing_is_deleted_but_facts_past_retention(self):
        for statement in (
            DIM_MERGE,
            EXPOSURES_APPEND,
            RELATIONSHIPS_UPSERT,
            EXPOSURES_RECONCILE,
            RELATIONSHIPS_RECONCILE,
            LOG_MERGE,
        ):
            self.assertNotIn("DELETE", statement)
            self.assertNotIn("NOT MATCHED BY SOURCE", statement)
        self.assertIn("observed_at < CAST(:retain_after AS TIMESTAMP)", EXPOSURES_RETENTION)
        self.assertIn(f"record_status <> '{ACTIVE}' AND updated_at <", RELATIONSHIPS_RETENTION)


def sqlite_names(sql: str) -> str:
    """Quoted three-part names, which SQLite cannot hold, as one-part table names, and
    ``current_date()`` as SQLite spells it: without the brackets."""
    named = re.sub(r"`arch`\.`(\w+)`\.`(\w+)`", r'"\1__\2"', sql)
    return named.replace("current_date()", "current_date")


class TestRedirectViews(unittest.TestCase):
    """The view bodies, run by SQLite over a merged, chained and split history."""

    def setUp(self) -> None:
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)

        # SQLite has no arrays: a test row holds its sources as comma-separated text.
        def array_contains(held: Optional[str], value: str) -> bool:
            return value in (held or "").split(",")

        self.db.create_function("array_contains", 2, array_contains)
        # A date is held as YYYY-MM-DD text, which compares as SQLite's current_date does.
        self.db.create_function("to_date", 1, lambda value: value)  # type: ignore[misc]
        canonical = "03_silver_canonical__canonical_entity"
        attributes = ", ".join((*ENTITY_ATTRIBUTES, "contributing_sources", "_attr_provenance"))
        self.db.execute(
            f'CREATE TABLE "{canonical}" (enterprise_entity_id, record_status, '
            f"surviving_enterprise_id, {attributes})"
        )
        self.db.execute(
            'CREATE TABLE "03_silver_canonical__entity_merge_history" '
            "(retired_enterprise_id, surviving_enterprise_id, event_type, run_id)"
        )
        self.db.execute(
            f'CREATE TABLE "03_silver_canonical__entity_xref" ({", ".join(names(XREF_COLUMNS))})'
        )
        self.db.execute(
            f'CREATE TABLE "04_gold_architecture__fact_entity_exposures" '
            f"({', '.join(names(EXPOSURES_FACT_COLUMNS))})"
        )
        self.db.execute(
            f'CREATE TABLE "04_gold_architecture__fact_entity_relationships" '
            f"({', '.join(names(RELATIONSHIPS_FACT_COLUMNS))})"
        )
        self.db.execute(
            f'CREATE TABLE "04_gold_architecture__fact_entity_finops_costs" '
            f"({', '.join(names(FINOPS_FACT_COLUMNS))})"
        )
        # B merged into A; C into B, then A into D (chain collapsed by Task 3 to D);
        # E merged into F and was later restored by a split; G was never merged.
        for entity, status, survivor in (
            ("ENT-a", MERGED, "ENT-d"),
            ("ENT-b", MERGED, "ENT-d"),
            ("ENT-c", MERGED, "ENT-d"),
            ("ENT-d", ACTIVE, None),
            ("ENT-e", ACTIVE, None),
            ("ENT-f", ACTIVE, None),
            ("ENT-g", STALE, None),
        ):
            self.db.execute(
                f'INSERT INTO "{canonical}" (enterprise_entity_id, record_status, '  # noqa: S608
                "surviving_enterprise_id, canonical_name) VALUES (?, ?, ?, ?)",
                (entity, status, survivor, f"name of {entity}"),
            )
        for retired, surviving, kind in (
            ("ENT-b", "ENT-a", "MERGE"),
            ("ENT-c", "ENT-b", "MERGE"),
            ("ENT-a", "ENT-d", "MERGE"),
            ("ENT-b", "ENT-d", "MERGE"),
            ("ENT-e", "ENT-f", "MERGE"),
            ("ENT-f", "ENT-e", "SPLIT"),
        ):
            self.db.execute(
                'INSERT INTO "03_silver_canonical__entity_merge_history" VALUES (?, ?, ?, ?)',
                (retired, surviving, kind, RUN),
            )
        self.views = {
            view: sqlite_names(body) for view, body in view_definitions("arch", SCHEMAS).items()
        }

    def query(self, view: str) -> List[Tuple[Any, ...]]:
        return self.db.execute(self.views[view]).fetchall()

    def test_each_view_selects_the_columns_its_comments_describe(self) -> None:
        for view, body in self.views.items():
            with self.subTest(view=view):
                cursor = self.db.execute(body)
                self.assertEqual(tuple(d[0] for d in cursor.description), VIEW_COLUMNS[view])
                self.assertEqual(
                    tuple(c for c, _ in VIEW_SEMANTICS[view].columns), VIEW_COLUMNS[view]
                )

    def add_cost(self, fact_id: str, original: Optional[str]) -> None:
        columns = names(FINOPS_FACT_COLUMNS)
        row: Dict[str, Any] = dict.fromkeys(columns)
        row.update(
            finops_fact_id=fact_id,
            batch_id=RUN,
            original_enterprise_entity_id=original,
            enterprise_entity_id=original,
            is_unallocated=original is None,
            allocation_method="CONFIGURATION_ITEM" if original else "UNALLOCATED",
            source_system="ServiceNow",
            cost_record_id=fact_id,
            currency_code="USD",
            actual_cost=10.5,
        )
        markers = ", ".join("?" for _ in columns)
        self.db.execute(
            'INSERT INTO "04_gold_architecture__fact_entity_finops_costs" '  # noqa: S608
            f"VALUES ({markers})",
            [row[c] for c in columns],
        )

    def test_the_ai_view_holds_each_active_ai_entity_with_its_allocated_cost(self) -> None:
        canonical = '"03_silver_canonical__canonical_entity"'
        for entity, changes in (
            ("ENT-d", "ai_risk_tier = 'HIGH', contributing_sources = 'AWS,ServiceNow'"),
            ("ENT-e", "entity_type = 'aws::bedrock::agent', contributing_sources = 'AWS'"),
            ("ENT-f", "csdm_class = 'AI Digital Asset', contributing_sources = 'ServiceNow'"),
            # Stale and merged entities are left out, AI or not.
            ("ENT-g", "ai_risk_tier = 'LOW'"),
            ("ENT-a", "ai_risk_tier = 'LOW'"),
        ):
            self.db.execute(
                f"UPDATE {canonical} SET {changes} WHERE enterprise_entity_id = ?",  # noqa: S608
                (entity,),
            )
        # Two costs of ENT-d, one through a retired ID; an unallocated one; one of ENT-g.
        for fact_id, original in (("c1", "ENT-b"), ("c2", "ENT-d"), ("c3", None), ("c4", "ENT-g")):
            self.add_cost(fact_id, original)
        columns = VIEW_COLUMNS[VIEW_AI_GOVERNANCE_CURRENT]
        rows = {
            r[0]: dict(zip(columns, r, strict=True)) for r in self.query(VIEW_AI_GOVERNANCE_CURRENT)
        }
        self.assertEqual(sorted(rows), ["ENT-d", "ENT-e", "ENT-f"])
        self.assertEqual(len(self.query(VIEW_AI_GOVERNANCE_CURRENT)), 3)
        self.assertEqual(rows["ENT-d"]["actual_cost"], 21.0)
        self.assertEqual(rows["ENT-d"]["currency_code"], "USD")
        self.assertEqual(rows["ENT-d"]["has_servicenow_source"], 1)
        self.assertEqual(rows["ENT-e"]["has_servicenow_source"], 0)
        self.assertIsNone(rows["ENT-e"]["actual_cost"])
        self.assertEqual(rows["ENT-f"]["csdm_class"], "AI Digital Asset")

    def test_costs_follow_their_allocation_and_unallocated_ones_stay(self) -> None:
        for fact_id, original in (("c1", "ENT-b"), ("c2", "ENT-g"), ("c3", None), ("c4", "ENT-f")):
            self.add_cost(fact_id, original)
        rows = {r[0]: r for r in self.query(VIEW_FINOPS_CURRENT)}
        current = VIEW_COLUMNS[VIEW_FINOPS_CURRENT].index("enterprise_entity_id")
        unallocated = VIEW_COLUMNS[VIEW_FINOPS_CURRENT].index("is_unallocated")
        self.assertEqual(
            {fact_id: row[current] for fact_id, row in rows.items()},
            {"c1": "ENT-d", "c2": "ENT-g", "c3": None, "c4": "ENT-f"},
        )
        self.assertEqual(rows["c3"][unallocated], 1)

    def add_exposure(self, fact_id: str, original: Optional[str]) -> None:
        columns = names(EXPOSURES_FACT_COLUMNS)
        row: Dict[str, Any] = dict.fromkeys(columns)
        row.update(
            exposure_fact_id=fact_id,
            batch_id=RUN,
            original_enterprise_entity_id=original,
            enterprise_entity_id=original,
            source_system="AWS",
            source_record_id=fact_id,
            provider="GTI",
            intel_key="CVE-1",
        )
        markers = ", ".join("?" for _ in columns)
        self.db.execute(
            'INSERT INTO "04_gold_architecture__fact_entity_exposures" '  # noqa: S608
            f"VALUES ({markers})",
            [row[c] for c in columns],
        )

    def test_exposures_resolve_to_the_collapsed_survivor_without_a_reconcile(self):
        for fact_id, original in (
            ("x1", "ENT-c"),
            ("x2", "ENT-a"),
            ("x3", "ENT-e"),
            ("x4", "ENT-g"),
            ("x5", None),
            ("x6", "ENT-d"),
        ):
            self.add_exposure(fact_id, original)
        # A steward split x6's record off ENT-d, which kept other records: the
        # crosswalk holds it under ENT-g now.
        columns = names(XREF_COLUMNS)
        held: Dict[str, Any] = dict.fromkeys(columns)
        held.update(source_system="AWS", source_record_id="x6", enterprise_entity_id="ENT-g")
        self.db.execute(
            'INSERT INTO "03_silver_canonical__entity_xref" '  # noqa: S608
            f"VALUES ({', '.join('?' for _ in columns)})",
            [held[c] for c in columns],
        )
        rows = {row[0]: (row[3], row[4]) for row in self.query(VIEW_EXPOSURES_CURRENT)}
        self.assertEqual(
            rows,
            {
                "x1": ("ENT-d", "ENT-c"),
                "x2": ("ENT-d", "ENT-a"),
                # A split restored ENT-e, so its facts stay with it.
                "x3": ("ENT-e", "ENT-e"),
                "x4": ("ENT-g", "ENT-g"),
                "x5": (None, None),
                "x6": ("ENT-g", "ENT-d"),
            },
        )

    def test_every_id_ever_issued_has_one_current_entity(self):
        rows = self.query(VIEW_ENTITY_CURRENT)
        current = {row[0]: (row[1], row[2], row[3]) for row in rows}
        self.assertEqual(len(rows), 7)
        self.assertEqual(current["ENT-a"], ("ENT-d", ACTIVE, "name of ENT-d"))
        self.assertEqual(current["ENT-c"], ("ENT-d", ACTIVE, "name of ENT-d"))
        self.assertEqual(current["ENT-e"], ("ENT-e", ACTIVE, "name of ENT-e"))
        self.assertEqual(current["ENT-g"], ("ENT-g", STALE, "name of ENT-g"))

    def test_current_relationships_join_the_entities_their_ends_are_now(self) -> None:
        columns = names(RELATIONSHIPS_FACT_COLUMNS)
        for rel_id, source, target, status in (
            ("r1", "ENT-b", "ENT-g", ACTIVE),
            ("r2", "ENT-e", "ENT-c", ACTIVE),
            ("r3", "ENT-a", "ENT-g", STALE),
        ):
            row: Dict[str, Any] = dict.fromkeys(columns)
            row.update(
                relationship_id=rel_id,
                relationship_type="CONNECTS",
                original_source_enterprise_entity_id=source,
                original_target_enterprise_entity_id=target,
                source_enterprise_entity_id=source,
                target_enterprise_entity_id=target,
                record_status=status,
            )
            markers = ", ".join("?" for _ in columns)
            self.db.execute(
                'INSERT INTO "04_gold_architecture__fact_entity_relationships" '  # noqa: S608
                f"VALUES ({markers})",
                [row[c] for c in columns],
            )
        rows = {row[0]: (row[2], row[3]) for row in self.query(VIEW_RELATIONSHIPS_CURRENT)}
        self.assertEqual(rows, {"r1": ("ENT-d", "ENT-g"), "r2": ("ENT-e", "ENT-d")})

    def test_the_views_join_the_merge_history_and_hold_no_parameter_or_payload(self):
        for view, body in view_definitions("arch", SCHEMAS).items():
            with self.subTest(view=view):
                self.assertIn("`arch`.`03_silver_canonical`.`entity_merge_history`", body)
                self.assertEqual(_PARAMETER.findall(body), [])
                for column in ("raw_payload", "attributes_json"):
                    self.assertNotIn(column, body)
        bodies = view_definitions("arch", SCHEMAS)
        self.assertIn(
            "coalesce(cx.enterprise_entity_id, m.surviving_enterprise_id, "
            "f.original_enterprise_entity_id)",
            bodies[VIEW_EXPOSURES_CURRENT],
        )
        self.assertEqual(set(bodies), set(GOLD_VIEWS))


class FakeWarehouse:
    def __init__(
        self, results: Optional[Dict[str, List[List[Any]]]] = None, fail_on: Optional[str] = None
    ) -> None:
        self.calls: List[Tuple[str, Dict[str, str]]] = []
        self.results = results or {}
        self.fail_on = fail_on

    def execute(self, statement: str, params: Optional[Dict[str, str]] = None) -> List[List[Any]]:
        self.calls.append((statement, dict(params or {})))
        if self.fail_on is not None and statement.startswith(self.fail_on):
            raise IntegrationError("warehouse unavailable")
        return self.results.get(statement, [])

    def statements(self) -> List[str]:
        return [statement for statement, _ in self.calls]


CREATE_VIEW = "CREATE VIEW IF NOT EXISTS IDENTIFIER(:view) AS {body}"
ALTER_VIEW = "ALTER VIEW IDENTIFIER(:view) AS {body}"
METRIC_VIEW_CREATE = "CREATE VIEW IF NOT EXISTS IDENTIFIER(:view) WITH METRICS"
# Statements that describe Gold rather than write it (ardoq_sync.store.uc_semantics).
SEMANTIC_PREFIXES = (
    "SHOW TBLPROPERTIES",
    "COMMENT ON",
    "ALTER TABLE",
    "SELECT constraint_name",
    "SELECT column_name, comment",
)


def is_semantic(statement: str) -> bool:
    return statement.startswith(SEMANTIC_PREFIXES) or "SET TBLPROPERTIES" in statement


class RememberingWarehouse(FakeWarehouse):
    """Keeps the semantics fingerprint a relation was given, as Unity Catalog does."""

    def __init__(self) -> None:
        super().__init__()
        self.properties: Dict[str, str] = {}

    def execute(self, statement: str, params: Optional[Dict[str, str]] = None) -> List[List[Any]]:
        rows = super().execute(statement, params)
        relation = (params or {}).get("relation", "")
        if statement == PROPERTY_READ:
            value = self.properties.get(relation, "missing")
            # A SQL warehouse answers a view's property without its name.
            view = relation.rsplit("`", 2)[1].startswith(("vw_", "mv_"))
            return [[value]] if view else [[SEMANTICS_PROPERTY, value]]
        if "SET TBLPROPERTIES" in statement:
            self.properties[relation] = statement.rsplit("'", 2)[1]
        return rows


class LateDerived:
    """Derived views with a table that is written last of all."""

    late_stage = "late_table"
    late_views = ("vw_reads_the_late_table",)

    def __init__(self, error: Optional[Exception] = None) -> None:
        self.calls: List[str] = []
        self.began: List[str] = []
        self._error = error

    def tables(self) -> Tuple[Any, ...]:
        return ()

    def views(self) -> Tuple[Any, ...]:
        return ()

    def materialise(self) -> None:
        self.calls.append("materialise")

    def evaluate(self, run_id: str) -> None:
        self.calls.append(f"evaluate {run_id}")

    def write_late(self, run_id: str, reconciled_at: str) -> Tuple[str, ...]:
        self.calls.append(f"late {run_id}")
        self.began.append(reconciled_at)
        if self._error is not None:
            raise self._error
        return ("vw_reads_the_late_table",)


class TestGoldReconciler(unittest.TestCase):
    def make(self, warehouse: FakeWarehouse, metric_views: bool = False) -> GoldReconciler:
        reconciler = GoldReconciler(
            cast(SqlWarehouseClient, warehouse),
            "arch",
            SCHEMAS,
            clock=lambda: NOW,
            metric_views=canonical_metric_views if metric_views else None,
        )
        reconciler._audit = MagicMock()
        return reconciler

    def test_stages_run_in_order_and_the_watermark_moves_on(self):
        warehouse = FakeWarehouse({WATERMARK_READ: [[EARLIER]], HISTORY_HIGH: [[RUN]]})
        reconciler = self.make(warehouse)
        result = reconciler.reconcile(RUN)
        self.assertTrue(result.ok)
        self.assertEqual(result.history_watermark, RUN)
        writes = [
            s
            for s in warehouse.statements()
            if not s.startswith("CREATE TABLE") and not is_semantic(s)
        ]
        views = view_definitions("arch", SCHEMAS)
        # Setup reads which columns canonical_entity, dim_entity and the cost fact have.
        expected = [
            COLUMNS_READ,
            COLUMNS_READ,
            COLUMNS_READ,
            WATERMARK_READ,
            HISTORY_HIGH,
            DIM_MERGE,
            EXPOSURES_APPEND,
            RELATIONSHIPS_UPSERT,
            FINOPS_UPSERT,
            FINOPS_BACKFILL,
            FINOPS_DERIVED_CURRENT,
            EXPOSURES_RECONCILE,
            RELATIONSHIPS_RECONCILE,
            FINOPS_RECONCILE,
            EXPOSURES_RETENTION,
            RELATIONSHIPS_RETENTION,
            FINOPS_RETENTION,
        ]
        for body in views.values():
            expected += [CREATE_VIEW.format(body=body), ALTER_VIEW.format(body=body)]
        self.assertEqual(writes, [*expected, LOG_MERGE])
        params = dict(warehouse.calls)
        self.assertEqual(params[EXPOSURES_RECONCILE]["watermark"], EARLIER)
        self.assertEqual(params[LOG_MERGE]["high_watermark"], RUN)
        self.assertEqual(
            params[EXPOSURES_RETENTION]["retain_after"],
            (NOW - timedelta(days=FACT_RETENTION_DAYS)).isoformat(),
        )
        as_mock(reconciler._audit).log.assert_called_once_with(
            "canonical.gold.success", run_id=RUN, history_watermark=RUN
        )

    def test_the_first_run_reads_the_whole_history(self):
        warehouse = FakeWarehouse()
        result = self.make(warehouse).reconcile(RUN)
        params = dict(warehouse.calls)
        self.assertEqual(params[EXPOSURES_RECONCILE]["watermark"], "")
        self.assertEqual(params[LOG_MERGE]["high_watermark"], "")
        self.assertEqual(result.history_watermark, "")

    def test_each_statement_gets_exactly_the_parameters_it_names(self):
        warehouse = FakeWarehouse()
        self.make(warehouse).reconcile(RUN)
        for statement, params in warehouse.calls:
            with self.subTest(statement=statement[:50]):
                self.assertEqual(set(params), set(_PARAMETER.findall(statement)))

    def test_views_are_created_if_missing_and_altered_so_grants_survive(self):
        warehouse = FakeWarehouse()
        self.make(warehouse).reconcile(RUN)
        view_calls = [
            (s, p)
            for s, p in warehouse.calls
            if "VIEW" in s.split(" AS ", 1)[0] and not is_semantic(s)
        ]
        self.assertEqual(len(view_calls), 2 * len(GOLD_VIEWS))
        for statement, params in view_calls:
            self.assertTrue(
                statement.startswith(
                    ("CREATE VIEW IF NOT EXISTS IDENTIFIER(:view)", "ALTER VIEW IDENTIFIER(:view)")
                )
            )
            self.assertRegex(params["view"], r"^`arch`\.`04_gold_architecture`\.`vw_\w+`$")
        self.assertNotIn("CREATE OR REPLACE", " ".join(warehouse.statements()))

    def test_relations_are_described_and_the_facts_keys_name_the_canonical_entity(self):
        warehouse = FakeWarehouse()
        self.assertTrue(self.make(warehouse).reconcile(RUN).ok)
        statements = warehouse.statements()
        described = [s.split(" IS ", 1)[0] for s in statements if s.startswith("COMMENT ON TABLE")]
        expected = [f"COMMENT ON TABLE `arch`.`04_gold_architecture`.`{v}`" for v in GOLD_VIEWS]
        expected.append("COMMENT ON TABLE `arch`.`03_silver_canonical`.`canonical_entity`")
        expected += [
            f"COMMENT ON TABLE `arch`.`04_gold_architecture`.`{table}`" for table in TABLE_SEMANTICS
        ]
        self.assertEqual(described, expected)
        keys = [s for s in statements if " ADD CONSTRAINT " in s]
        self.assertEqual(len(keys), 5)
        self.assertIn("canonical_entity_pk PRIMARY KEY (enterprise_entity_id) RELY", keys[0])
        for key in keys[1:]:
            self.assertIn(
                "REFERENCES `arch`.`03_silver_canonical`.`canonical_entity` "
                "(enterprise_entity_id) NOT ENFORCED NORELY",
                key,
            )

    def test_unchanged_relations_are_neither_refreshed_nor_described_again(self):
        warehouse = RememberingWarehouse()
        reconciler = self.make(cast(FakeWarehouse, warehouse))
        reconciler.reconcile(RUN)
        first = len(warehouse.calls)
        reconciler.reconcile(RUN)
        second = [s for s, _ in warehouse.calls[first:]]
        self.assertFalse([s for s in second if s.startswith(("ALTER VIEW", "COMMENT ON"))])
        self.assertFalse([s for s in second if " ADD CONSTRAINT " in s])

    def test_a_failed_comment_never_fails_the_task_and_is_retried(self):
        warehouse = FakeWarehouse(fail_on="COMMENT ON")
        with self.assertLogs("ardoq_sync.store.uc_semantics", "ERROR"):
            result = self.make(warehouse).reconcile(RUN)
        self.assertTrue(result.ok)
        self.assertFalse([s for s in warehouse.statements() if "SET TBLPROPERTIES" in s])

    def test_metric_views_are_refreshed_after_the_views_and_before_the_log(self):
        warehouse = FakeWarehouse()
        self.assertTrue(self.make(warehouse, metric_views=True).reconcile(RUN).ok)
        statements = warehouse.statements()
        created = [
            params["view"]
            for statement, params in warehouse.calls
            if statement.startswith(METRIC_VIEW_CREATE)
        ]
        self.assertEqual(
            created,
            [relation.quoted for relation, _ in canonical_metric_views("arch", SCHEMAS)],
        )
        first = next(i for i, s in enumerate(statements) if s.startswith(METRIC_VIEW_CREATE))
        last_view = max(
            i
            for i, s in enumerate(statements)
            if s.startswith("ALTER VIEW IDENTIFIER(:view) AS SELECT")
        )
        self.assertLess(last_view, first)
        self.assertLess(first, statements.index(LOG_MERGE))

    def test_a_warehouse_without_metric_views_still_reconciles(self):
        warehouse = FakeWarehouse(fail_on=METRIC_VIEW_CREATE)
        with self.assertLogs("ardoq_sync.store.uc_semantics", "ERROR") as logs:
            result = self.make(warehouse, metric_views=True).reconcile(RUN)
        self.assertTrue(result.ok)
        self.assertIn(LOG_MERGE, warehouse.statements())
        self.assertEqual(len(logs.records), len(canonical_metric_views("arch", SCHEMAS)))

    def test_tables_are_created_once(self):
        warehouse = FakeWarehouse()
        reconciler = self.make(warehouse)
        reconciler.reconcile(RUN)
        reconciler.reconcile(RUN)
        # The Gold tables and their sources, the FinOps fact, every cleansed table,
        # Task 1's quarantine and the batch watermark log: the data quality views read them all.
        created_names = [p["table"] for s, p in warehouse.calls if s.startswith("CREATE TABLE")]
        self.assertEqual(len(created_names), len(set(created_names)))
        self.assertTrue(SOURCE_TABLE_TOKENS)
        cleansed = {f"`arch`.`02_silver_cleansed`.`{t.lower()}_clean`" for t in SOURCE_TABLE_TOKENS}
        self.assertEqual(set(created_names) - cleansed, OWN_TABLES)
        self.assertLess(cleansed, set(created_names))
        self.assertIn("`arch`.`02_silver_cleansed`.`quarantine_items`", created_names)
        self.assertIn("`arch`.`02_silver_cleansed`.`canonical_batches_clean`", created_names)

    def test_a_failure_stops_at_its_stage_and_is_audited(self):
        for prefix, stage in (
            ("MERGE INTO IDENTIFIER(:dim)", "dimension"),
            ("MERGE INTO IDENTIFIER(:exposures_fact)", "reconcile"),
            ("CREATE VIEW", "views"),
            ("SELECT max(history", "watermark"),
        ):
            warehouse = FakeWarehouse(fail_on=prefix)
            reconciler = self.make(warehouse)
            with self.subTest(stage=stage):
                result = reconciler.reconcile(RUN)
                self.assertEqual(result.failed_stage, stage)
                self.assertNotIn(LOG_MERGE, warehouse.statements())
                as_mock(reconciler._audit).log.assert_called_once_with(
                    "canonical.gold.failure", run_id=RUN, stage=stage, reason="IntegrationError"
                )

    def late(self, derived: LateDerived) -> Tuple[GoldReconciler, FakeWarehouse, List[Any]]:
        warehouse = FakeWarehouse()
        reconciler = GoldReconciler(
            cast(SqlWarehouseClient, warehouse), "arch", SCHEMAS, clock=lambda: NOW, derived=derived
        )
        reconciler._audit = MagicMock()
        masked: List[Any] = []

        def written(views: Optional[Collection[str]] = None) -> int:
            # What was done when the masked rows were written, and of which views.
            masked.append((views, LOG_MERGE in warehouse.statements(), list(derived.calls)))
            return 0

        reconciler._semantics.materialise_masked = written  # type: ignore[method-assign]
        return reconciler, warehouse, masked

    def test_a_table_written_last_is_written_after_the_run_is_logged(self):
        derived = LateDerived()
        reconciler, _, masked = self.late(derived)
        result = reconciler.reconcile(RUN)
        self.assertTrue(result.ok)
        self.assertEqual(derived.calls, ["materialise", f"evaluate {RUN}", f"late {RUN}"])
        # It is handed when the pass began, as the log was.
        self.assertEqual(derived.began, [NOW.isoformat()])
        # Every masked view before the log and the late table; then the views
        # that read the table, again.
        self.assertEqual(
            masked,
            [
                (None, False, ["materialise", f"evaluate {RUN}"]),
                (
                    ("vw_reads_the_late_table",),
                    True,
                    ["materialise", f"evaluate {RUN}", f"late {RUN}"],
                ),
            ],
        )

    def test_a_table_written_last_that_fails_stops_nothing_else_and_is_named(self):
        derived = LateDerived(IntegrationError("The warehouse stopped."))
        reconciler, warehouse, masked = self.late(derived)
        result = reconciler.reconcile(RUN)
        # The run says that it failed, and where: at no stage of another name.
        self.assertFalse(result.ok)
        self.assertEqual(result.failed_stage, "late_table")
        as_mock(reconciler._audit).log.assert_called_once_with(
            "canonical.gold.failure", run_id=RUN, stage="late_table", reason="IntegrationError"
        )
        # Data quality was read, the masked rows of every view were written
        # and the run was logged, all before the table was tried.
        self.assertEqual(derived.calls, ["materialise", f"evaluate {RUN}", f"late {RUN}"])
        # The masked rows of the views that read the table are written again
        # all the same: the run is logged now, and they are read against it.
        self.assertEqual(
            masked,
            [
                (None, False, ["materialise", f"evaluate {RUN}"]),
                (
                    ("vw_reads_the_late_table",),
                    True,
                    ["materialise", f"evaluate {RUN}", f"late {RUN}"],
                ),
            ],
        )
        self.assertIn(LOG_MERGE, warehouse.statements())

    def test_an_invalid_run_id_writes_nothing(self):
        warehouse = FakeWarehouse()
        self.assertEqual(self.make(warehouse).reconcile("run-1").failed_stage, "validate")
        self.assertEqual(warehouse.calls, [])

    def test_an_invalid_catalog_is_refused(self):
        with self.assertRaises(ValidationError):
            GoldReconciler(cast(SqlWarehouseClient, FakeWarehouse()), "Arch`x", SCHEMAS)

    def test_no_statement_writes_the_canonical_layer(self):
        warehouse = FakeWarehouse()
        self.make(warehouse).reconcile(RUN)
        for statement in warehouse.statements():
            for table in ("canonical", "relationships", "history", "xref", "exposures"):
                self.assertNotIn(f"MERGE INTO IDENTIFIER(:{table})", statement)
                self.assertNotIn(f"INSERT INTO IDENTIFIER(:{table})", statement)
                self.assertNotIn(f"DELETE FROM IDENTIFIER(:{table})", statement)  # noqa: S608


if __name__ == "__main__":
    unittest.main()
