"""Canonical survivorship and attribute provenance."""

import hashlib
import importlib
import json
import re
import sqlite3
import unittest
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, cast
from unittest.mock import MagicMock

from _fakewarehouse import connect, duckdb_snapshot, for_duckdb
from _testsupport import as_mock

from ardoq_sync.canonical.layout import (
    ACTIVE,
    CANONICAL_ATTRIBUTES,
    DEFAULT_POLICY,
    DERIVED,
    MERGED,
    NONE,
    SOURCE_TABLE_TOKENS,
    STALE,
    THREAT_INTEL_PROVIDERS,
    CanonicalSchemas,
)
from ardoq_sync.canonical.relationships import (
    CANONICAL_RELATIONSHIP_COLUMNS,
    CREATE_CANONICAL_RELATIONSHIP,
    RELATIONSHIP_MERGE,
)
from ardoq_sync.canonical.statements import (
    CHANGE_DATA_FEED_CHECK,
    CHANGE_DATA_FEED_PROPERTY,
    COLUMNS_READ,
)
from ardoq_sync.canonical.survivorship import (
    ALL_RULES,
    CANONICAL_ENTITY_COLUMNS,
    CREATE_CANONICAL_ENTITY,
    CREATE_SNAPSHOT,
    CREATE_SNAPSHOT_CANDIDATES,
    CREATE_SNAPSHOT_QUARANTINE,
    ENTITY_APPLY,
    ENTITY_ATTRIBUTES,
    ENTITY_RULES,
    FAILURE_REASON,
    MAX_RISK_SCORE,
    OWNER_EMAIL_PATTERN,
    PIPELINE_MODE,
    RISK_SCORE,
    SNAPSHOT_COLUMNS,
    WAREHOUSE_MODE,
    CanonicalSurvivorship,
    SurvivorshipPlan,
    SurvivorshipStatements,
    sql_literal,
    survivorship_tables,
)
from ardoq_sync.intel.gti import EXPLOITATION_SEVERITY
from ardoq_sync.models import OWNER_EMAIL_KEYS
from ardoq_sync.registries import RegistryManager
from ardoq_sync.registry_validator import RegistryValidationError
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.utils.exceptions import IntegrationError, ValidationError

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
RUN = "20261120T120000Z-0123abcd"
DEFAULTS = RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY
_PARAMETER = re.compile(r"(?<![\w:]):([a-z_][a-z0-9_]*)")

PLAN = SurvivorshipPlan(DEFAULTS)
STATEMENTS = SurvivorshipStatements(PLAN)


def pivot_columns(plan: SurvivorshipPlan) -> List[str]:
    return (
        ["enterprise_entity_id", "contributing_sources", "last_seen_batch_id"]
        + [rule.column(source) for rule in plan.rules for source in rule.sources]
        + [column for rule in plan.rules for column in rule.rolled_up_columns()]
    )


def pivot_row(plan: SurvivorshipPlan = PLAN, /, **values: Any) -> Dict[str, Any]:
    """A pivot row: ``values`` by column, every other source column null."""
    row: Dict[str, Any] = {name: None for name in pivot_columns(plan)}
    row.update(
        {
            "enterprise_entity_id": "ENT-00000000000000aa",
            "contributing_sources": ["ArchitectureAsCode"],
            "last_seen_batch_id": RUN,
        }
    )
    unknown = set(values) - set(row)
    if unknown:
        raise AssertionError(f"Not pivot columns: {sorted(unknown)}")
    row.update(values)
    return row


def generated_rows(plan: SurvivorshipPlan = PLAN, count: int = 60) -> List[Dict[str, Any]]:
    """Rows where a fixed, hash-chosen two in five source columns hold a value, so
    each position in a precedence list wins in some rows and loses in others."""
    criticality = ["TIER_1", "HIGH", "TIER_3", "LOW", "BOGUS"]
    sensitivity = ["RESTRICTED", "CONFIDENTIAL", "INTERNAL", "PUBLIC"]
    exploitation = [*EXPLOITATION_SEVERITY, "Unknown"]
    rows: List[Dict[str, Any]] = []
    for i in range(count):
        values: Dict[str, Any] = {}
        for column in pivot_columns(plan)[3:]:
            digest = hashlib.sha256(f"{i}:{column}".encode()).digest()
            if digest[0] % 5 >= 2:
                continue
            attribute = column.split("__", 1)[0]
            pick = digest[1]
            values[column] = (
                criticality[pick % len(criticality)]
                if attribute == "application_criticality"
                else sensitivity[pick % len(sensitivity)]
                if attribute == "data_sensitivity"
                else exploitation[pick % len(exploitation)]
                if attribute == "exploitation_state"
                else f"{column}-{i}"
            )
        # A rolled-up value comes with its rank, or not at all.
        for rule in plan.rules:
            if rule.rolled_up_columns():
                value, rank = rule.rolled_up_columns()
                values.pop(rank, None)
                if value in values:
                    values[rank] = 3 - sensitivity.index(values[value])
        rows.append(pivot_row(plan, **values))
    return rows


def snapshot_row(plan: SurvivorshipPlan, row: Mapping[str, Any]) -> Dict[str, Any]:
    return duckdb_snapshot(plan, [row])[0]


def sqlite_snapshot(
    plan: SurvivorshipPlan, rows: Sequence[Mapping[str, Any]]
) -> List[Dict[str, Any]]:
    """The snapshot projection rendered as SQL and run by SQLite over ``rows``."""
    connection = sqlite3.connect(":memory:")
    connection.create_function(
        "map",
        -1,
        lambda *a: json.dumps(dict(zip(a[::2], a[1::2], strict=True))),  # type: ignore[misc]
    )
    columns = pivot_columns(plan)
    connection.execute(f"CREATE TABLE pivot ({', '.join(columns)})")
    connection.executemany(
        f"INSERT INTO pivot VALUES ({', '.join('?' for _ in columns)})",  # noqa: S608
        [
            [json.dumps(r[c]) if c == "contributing_sources" else r[c] for c in columns]
            for r in rows
        ],
    )
    query = (
        f"SELECT {plan.snapshot_columns_sql()} FROM "  # noqa: S608
        f"(SELECT {plan.survived_sql()} FROM pivot) s"
    )
    names = [name for name, _ in SNAPSHOT_COLUMNS]
    out: List[Dict[str, Any]] = []
    for values in connection.execute(query).fetchall():
        row = dict(zip(names, cast(Tuple[Any, ...], values), strict=True))
        row["contributing_sources"] = json.loads(row["contributing_sources"])
        row["_attr_provenance"] = json.loads(row["_attr_provenance"])
        out.append(row)
    connection.close()
    return out


# The tables the stage creates beside each source's cleansed one.
OWN_TABLES = frozenset(
    {
        "`arch`.`02_silver_cleansed`.`canonical_batches_clean`",
        "`arch`.`02_silver_cleansed`.`exposures_clean`",
        "`arch`.`03_silver_canonical`.`canonical_entity_survivorship_candidates`",
        "`arch`.`03_silver_canonical`.`canonical_entity_survivorship_quarantine`",
        "`arch`.`03_silver_canonical`.`canonical_entity_survivorship`",
        "`arch`.`03_silver_canonical`.`canonical_entity`",
        "`arch`.`03_silver_canonical`.`canonical_relationship`",
        "`arch`.`03_silver_canonical`.`entity_xref`",
    }
)


class TestCanonicalTables(unittest.TestCase):
    def test_canonical_entity_has_exactly_the_specified_columns(self):
        self.assertEqual(
            CANONICAL_ENTITY_COLUMNS,
            (
                ("enterprise_entity_id", "STRING"),
                ("record_status", "STRING"),
                ("surviving_enterprise_id", "STRING"),
                ("canonical_name", "STRING"),
                ("entity_type", "STRING"),
                ("c4_level", "STRING"),
                ("region", "STRING"),
                ("owner_email", "STRING"),
                ("application_criticality", "STRING"),
                ("data_sensitivity", "STRING"),
                ("inherent_risk_score", "BIGINT"),
                ("pattern_id", "STRING"),
                ("pattern_role", "STRING"),
                ("pattern_conformance", "STRING"),
                ("exploitation_state", "STRING"),
                ("dog_tag_apm", "STRING"),
                ("dog_tag_trmp", "STRING"),
                ("csdm_class", "STRING"),
                ("csdm_domain", "STRING"),
                ("csdm_lifecycle_stage", "STRING"),
                ("csdm_lifecycle_status", "STRING"),
                ("tbm_cost_pool", "STRING"),
                ("tbm_tower", "STRING"),
                ("tbm_sub_tower", "STRING"),
                ("cost_center", "STRING"),
                ("ai_risk_tier", "STRING"),
                ("ai_approval_status", "STRING"),
                ("ai_model_family", "STRING"),
                ("ai_hosting_type", "STRING"),
                ("asset_tag", "STRING"),
                ("serial_number", "STRING"),
                ("asset_lifecycle_state", "STRING"),
                ("end_of_life_date", "STRING"),
                ("end_of_support_date", "STRING"),
                ("warranty_expiration_date", "STRING"),
                ("license_compliance_status", "STRING"),
                ("vr_remediation_status", "STRING"),
                ("vr_open_vit_count", "BIGINT"),
                ("vr_critical_vit_count", "BIGINT"),
                ("vr_overdue_sla_count", "BIGINT"),
                ("vr_max_risk_score", "BIGINT"),
                ("active_state", "STRING"),
                ("hosting_site", "STRING"),
                ("hosting_unit", "STRING"),
                ("rotation_max_interval_days", "BIGINT"),
                ("rotation_min_soak_hours", "BIGINT"),
                ("contributing_sources", "ARRAY<STRING>"),
                ("_attr_provenance", "MAP<STRING, STRING>"),
                ("first_seen_at", "TIMESTAMP"),
                ("last_seen_batch_id", "STRING"),
                ("updated_at", "TIMESTAMP"),
            ),
        )
        self.assertIn(
            "enterprise_entity_id STRING NOT NULL, record_status STRING NOT NULL, "
            "surviving_enterprise_id STRING,",
            CREATE_CANONICAL_ENTITY,
        )

    def test_every_published_table_has_change_data_feed(self):
        for statement in (CREATE_CANONICAL_ENTITY, CREATE_CANONICAL_RELATIONSHIP, CREATE_SNAPSHOT):
            with self.subTest(statement=statement[:60]):
                self.assertTrue(
                    statement.startswith("CREATE TABLE IF NOT EXISTS IDENTIFIER(:table)")
                )
                self.assertIn("TBLPROPERTIES ('delta.enableChangeDataFeed' = 'true')", statement)
        self.assertIn("failure_reason STRING NOT NULL", CREATE_SNAPSHOT_QUARANTINE)

    def test_relationships_join_two_enterprise_entities(self):
        names = [name for name, _ in CANONICAL_RELATIONSHIP_COLUMNS]
        self.assertIn("source_enterprise_entity_id", names)
        self.assertIn("target_enterprise_entity_id", names)
        for column in (
            "relationship_id STRING NOT NULL",
            "relationship_type STRING NOT NULL",
            "source_enterprise_entity_id STRING NOT NULL",
            "target_enterprise_entity_id STRING NOT NULL",
        ):
            self.assertIn(column, CREATE_CANONICAL_RELATIONSHIP)

    def test_the_snapshot_holds_every_attribute_in_canonical_order(self):
        canonical = [name for name, _ in CANONICAL_ENTITY_COLUMNS]
        snapshot = [name for name, _ in SNAPSHOT_COLUMNS]
        self.assertEqual([n for n in canonical if n in snapshot], snapshot)
        # The derived attributes sit where the survived ones they come from are read.
        self.assertEqual(
            ENTITY_ATTRIBUTES,
            (
                *CANONICAL_ATTRIBUTES[:7],
                RISK_SCORE,
                *CANONICAL_ATTRIBUTES[7:14],
                "csdm_domain",
                *CANONICAL_ATTRIBUTES[14:],
            ),
        )


class TestSurvivorshipPlan(unittest.TestCase):
    def test_the_owner_of_each_attribute_wins_it(self):
        everyone = {
            rule.column(source): f"{source}-{rule.name}"
            for rule in PLAN.rules
            for source in rule.sources
        }
        everyone.update(
            {
                "application_criticality__entrio": "TIER_2",
                "application_criticality__architectureascode": "TIER_1",
                "data_sensitivity__collibra": "CONFIDENTIAL",
                "data_sensitivity__architectureascode": "PUBLIC",
                "exploitation_state__gti": "Confirmed",
                "exploitation_state__sentinel": "Reported",
            }
        )
        row = snapshot_row(PLAN, pivot_row(**everyone))
        provenance = row["_attr_provenance"]
        for attribute, owner in (
            ("c4_level", "ArchitectureAsCode"),
            ("pattern_id", "ArchitectureAsCode"),
            ("pattern_role", "ArchitectureAsCode"),
            ("pattern_conformance", "ArchitectureAsCode"),
            ("canonical_name", "Entrio"),
            ("application_criticality", "Entrio"),
            ("data_sensitivity", "Collibra"),
            ("region", "Azure"),
            ("entity_type", "Azure"),
            ("exploitation_state", "GTI"),
        ):
            with self.subTest(attribute=attribute):
                self.assertEqual(provenance[attribute], owner)
        self.assertEqual(row["application_criticality"], "TIER_2")
        self.assertEqual(row["data_sensitivity"], "CONFIDENTIAL")
        self.assertEqual(row["exploitation_state"], "Confirmed")
        self.assertEqual(row["canonical_name"], "Entrio-canonical_name")

    def test_each_cloud_wins_physical_attributes_over_architecture(self):
        for cloud in ("Azure", "AWS", "GCP", "OCI"):
            rule = PLAN.rule("region")
            row = snapshot_row(
                PLAN,
                pivot_row(
                    **{
                        rule.column(cloud): "eastus",
                        rule.column("ArchitectureAsCode"): "westeurope",
                        PLAN.rule("entity_type").column(cloud): "vm",
                        PLAN.rule("entity_type").column("ArchitectureAsCode"): "container",
                    }
                ),
            )
            with self.subTest(cloud=cloud):
                self.assertEqual((row["region"], row["entity_type"]), ("eastus", "vm"))
                self.assertEqual(row["_attr_provenance"]["region"], cloud)
                self.assertEqual(row["_attr_provenance"]["entity_type"], cloud)

    def test_a_rolled_up_sensitivity_never_lowers_what_a_source_states(self) -> None:
        value, rank = PLAN.rule("data_sensitivity").rolled_up_columns()
        for stated, rolled, level, survives, source in (
            # Lower than what ServiceNow states: the stated value stays.
            ("CONFIDENTIAL", "INTERNAL", 1, "CONFIDENTIAL", "ServiceNow"),
            ("RESTRICTED", "PUBLIC", 0, "RESTRICTED", "ServiceNow"),
            # Equal: the source that states it keeps the value and its name.
            ("CONFIDENTIAL", "CONFIDENTIAL", 2, "CONFIDENTIAL", "ServiceNow"),
            ("MEDIUM", "Confidential data", 2, "MEDIUM", "ServiceNow"),
            # Higher: the rolled-up value survives, under Collibra's name.
            ("CONFIDENTIAL", "RESTRICTED", 3, "RESTRICTED", "Collibra"),
            ("INTERNAL", "CONFIDENTIAL", 2, "CONFIDENTIAL", "Collibra"),
            ("PUBLIC", "INTERNAL", 1, "INTERNAL", "Collibra"),
            # A stated value that is none of the model's words keeps its place
            # against every rolled-up value: what it means is not known.
            ("SENSITIVE", "PUBLIC", 0, "SENSITIVE", "ServiceNow"),
            ("HIGHLY CONFIDENTIAL", "INTERNAL", 1, "HIGHLY CONFIDENTIAL", "ServiceNow"),
            ("STRICTLY CONFIDENTIAL", "PUBLIC", 0, "STRICTLY CONFIDENTIAL", "ServiceNow"),
            ("TOP SECRET", "INTERNAL", 1, "TOP SECRET", "ServiceNow"),
            ("TOP SECRET", "RESTRICTED", 3, "TOP SECRET", "ServiceNow"),
            ("confidential", "RESTRICTED", 3, "confidential", "ServiceNow"),
            # Every word of the model is ranked.
            ("SECRET", "RESTRICTED", 3, "SECRET", "ServiceNow"),
            ("HIGH", "RESTRICTED", 3, "HIGH", "ServiceNow"),
            ("LOW", "INTERNAL", 1, "INTERNAL", "Collibra"),
            ("LOW", "PUBLIC", 0, "LOW", "ServiceNow"),
            # Nothing stated: the rolled-up value is all there is.
            (None, "INTERNAL", 1, "INTERNAL", "Collibra"),
            (None, "ODD", -1, "ODD", "Collibra"),
            # Nothing rolled up: as before.
            ("INTERNAL", None, None, "INTERNAL", "ServiceNow"),
            (None, None, None, "UNCLASSIFIED", DEFAULT_POLICY),
        ):
            with self.subTest(stated=stated, rolled=rolled):
                row = snapshot_row(
                    PLAN,
                    pivot_row(
                        **{"data_sensitivity__servicenow": stated, value: rolled, rank: level}
                    ),
                )
                self.assertEqual(row["data_sensitivity"], survives)
                self.assertEqual(row["_attr_provenance"]["data_sensitivity"], source)
        # A value stated on the Collibra asset itself keeps Collibra's precedence.
        row = snapshot_row(
            PLAN,
            pivot_row(
                data_sensitivity__collibra="INTERNAL", data_sensitivity__servicenow="RESTRICTED"
            ),
        )
        self.assertEqual(
            (row["data_sensitivity"], row["_attr_provenance"]["data_sensitivity"]),
            ("INTERNAL", "Collibra"),
        )
        # The risk score follows the value that survived.
        low = pivot_row(
            **{"data_sensitivity__servicenow": "CONFIDENTIAL", value: "INTERNAL", rank: 1}
        )
        self.assertEqual(snapshot_row(PLAN, low)["inherent_risk_score"], 20)

    def test_a_registry_without_collibra_takes_no_rolled_up_value(self) -> None:
        plan = SurvivorshipPlan({**DEFAULTS, "data_sensitivity": ["ServiceNow"]})
        self.assertEqual(plan.rule("data_sensitivity").rolled_up_columns(), ())
        self.assertNotIn("data_sensitivity__rolled_up", plan.survived_sql())
        self.assertNotIn("__rolled_up", plan.pivot_sql())
        self.assertEqual(
            [rule.name for rule in PLAN.rules if rule.rolled_up_columns()], ["data_sensitivity"]
        )

    def test_the_next_source_wins_when_the_owner_has_no_value(self):
        row = snapshot_row(
            PLAN,
            pivot_row(
                **{
                    "canonical_name__architectureascode": "Payments API",
                    "canonical_name__github": "payments-api",
                    "exploitation_state__sentinel": "Suspected",
                }
            ),
        )
        self.assertEqual(row["canonical_name"], "Payments API")
        self.assertEqual(row["_attr_provenance"]["canonical_name"], "ArchitectureAsCode")
        self.assertEqual(row["exploitation_state"], "Suspected")
        self.assertEqual(row["_attr_provenance"]["exploitation_state"], "Sentinel")

    def test_defaults_and_missing_values_are_recorded_as_such(self):
        row = snapshot_row(PLAN, pivot_row())
        provenance = row["_attr_provenance"]
        self.assertEqual(row["application_criticality"], "UNSPECIFIED")
        self.assertEqual(row["data_sensitivity"], "UNCLASSIFIED")
        self.assertEqual(provenance["application_criticality"], DEFAULT_POLICY)
        self.assertEqual(provenance["data_sensitivity"], DEFAULT_POLICY)
        self.assertIsNone(row["owner_email"])
        self.assertEqual(provenance["owner_email"], NONE)
        self.assertEqual(provenance[RISK_SCORE], DERIVED)

    def test_provenance_covers_every_attribute_on_every_row(self):
        allowed = {s for rule in PLAN.rules for s in rule.sources} | {DEFAULT_POLICY, NONE, DERIVED}
        for pivot in generated_rows():
            row = snapshot_row(PLAN, pivot)
            provenance = row["_attr_provenance"]
            self.assertEqual(tuple(provenance), ENTITY_ATTRIBUTES)
            self.assertTrue(set(provenance.values()) <= allowed)
            for rule in PLAN.rules:
                source = provenance[rule.name]
                supplied = [s for s in rule.sources if pivot[rule.column(s)] is not None]
                rolled = rule.rolled_up_columns()
                levels = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
                if rolled and pivot[rolled[0]] is not None:
                    # A rolled-up value wins only above what is stated, or alone.
                    stated = pivot[rule.column(supplied[0])] if supplied else None
                    if stated is None or pivot[rolled[1]] > levels.index(stated):
                        self.assertEqual((source, row[rule.name]), ("Collibra", pivot[rolled[0]]))
                        continue
                if supplied:
                    # The most trusted source with a value wins, and is named.
                    self.assertEqual(source, supplied[0])
                    self.assertEqual(row[rule.name], pivot[rule.column(source)])
                else:
                    self.assertEqual(source, DEFAULT_POLICY if rule.default else NONE)
                    self.assertEqual(row[rule.name], rule.default)

    def test_the_risk_score_is_derived_from_survived_attributes(self) -> None:
        cases: Tuple[Tuple[Dict[str, str], int], ...] = (
            ({}, 0),
            (
                {
                    "application_criticality__entrio": "TIER_1",
                    "data_sensitivity__collibra": "RESTRICTED",
                    "exploitation_state__gti": "Wide",
                },
                MAX_RISK_SCORE,
            ),
            (
                {
                    "application_criticality__entrio": "HIGH",
                    "data_sensitivity__collibra": "INTERNAL",
                },
                40,
            ),
            (
                {
                    "application_criticality__architectureascode": "TIER_3",
                    "exploitation_state__sentinel": "Unknown",
                },
                20,
            ),
        )
        for values, score in cases:
            with self.subTest(values=values):
                row = snapshot_row(PLAN, pivot_row(**values))
                self.assertEqual(row[RISK_SCORE], score)
                self.assertIsInstance(row[RISK_SCORE], int)

    def test_the_registry_order_decides_the_winner(self):
        plan = SurvivorshipPlan({**DEFAULTS, "canonical_name": ["GitHub", "Entrio"]})
        row = snapshot_row(
            plan,
            pivot_row(
                plan, canonical_name__entrio="Payments", canonical_name__github="payments-api"
            ),
        )
        self.assertEqual(row["canonical_name"], "payments-api")
        self.assertEqual(row["_attr_provenance"]["canonical_name"], "GitHub")

    def test_a_source_that_cannot_supply_an_attribute_is_left_out(self):
        plan = SurvivorshipPlan(
            {
                **DEFAULTS,
                "exploitation_state": ["Azure", "Sentinel"],
                "c4_level": ["GTI", "ArchitectureAsCode"],
            }
        )
        self.assertEqual(plan.rule("exploitation_state").sources, ("Sentinel",))
        self.assertEqual(plan.rule("c4_level").sources, ("ArchitectureAsCode",))

    def test_an_incomplete_or_invalid_registry_is_refused(self):
        partial = {k: v for k, v in DEFAULTS.items() if k != "owner_email"}
        for registry in (
            partial,
            {**DEFAULTS, "owner_email": ["Trello"]},
            {**DEFAULTS, RISK_SCORE: ["Entrio"]},
        ):
            with self.assertRaises(RegistryValidationError):
                SurvivorshipPlan(registry)

    def test_no_statement_takes_an_arbitrary_value(self):
        statements = (
            STATEMENTS.candidates_refresh,
            STATEMENTS.snapshot_refresh,
            STATEMENTS.quarantine_refresh,
            ENTITY_APPLY,
            RELATIONSHIP_MERGE,
        )
        for statement in statements:
            for word in ("first(", "first_value(", "any_value(", "last("):
                self.assertNotIn(word, statement.lower())


class TestNoTestOnlyCodeInTheEngine(unittest.TestCase):
    def test_shadow_ast_and_python_evaluators_are_absent(self) -> None:
        from ardoq_sync.canonical import classification, csdm, dog_tags

        for removed_module in (
            "ardoq_sync.canonical.expressions",
            "ardoq_sync.canonical.spark_protocols",
        ):
            with self.subTest(module=removed_module), self.assertRaises(ModuleNotFoundError):
                importlib.import_module(removed_module)

        for module, name in (
            (classification, "entity_class"),
            (csdm, "csdm_class_of"),
            (dog_tags, "primary_of"),
            (dog_tags, "all_of"),
        ):
            with self.subTest(name=name):
                self.assertFalse(hasattr(module, name))
        self.assertFalse(hasattr(SurvivorshipPlan, "evaluate"))


class TestSqlRenderingsAndRulesInDuckDB(unittest.TestCase):
    """DuckDB and SQLite evaluate the exact SQL generated by SurvivorshipPlan."""

    def test_duckdb_and_sqlite_give_the_same_snapshot(self):
        for registry in (
            DEFAULTS,
            {
                **DEFAULTS,
                "canonical_name": ["GitHub", "Ansible", "AWS"],
                "exploitation_state": ["Sentinel", "GTI"],
            },
        ):
            plan = SurvivorshipPlan(registry)
            rows = generated_rows(plan)
            duck = duckdb_snapshot(plan, rows)
            with self.subTest(registry=registry["canonical_name"][0]):
                self.assertEqual(sqlite_snapshot(plan, rows), duck)
                self.assertGreater(len({str(r["_attr_provenance"]) for r in duck}), 10)

    def test_unsafe_literals_are_refused(self):
        for bad in ("it's", "back\\slash"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                sql_literal(bad)

    def test_entity_rules_and_failure_reasons_evaluate_in_duckdb(self) -> None:
        conn = connect()
        self.addCleanup(conn.close)
        keys = ", ".join(f"'k{n}'" for n in range(len(ENTITY_ATTRIBUTES)))
        vals = ", ".join("'AWS'" for _ in range(len(ENTITY_ATTRIBUTES)))
        base = (
            "'ENT-1' AS enterprise_entity_id, ['AWS'] AS contributing_sources, "
            f"map([{keys}], [{vals}]) AS _attr_provenance, 40 AS inherent_risk_score, "
            "'Container' AS c4_level, CAST(NULL AS VARCHAR) AS pattern_conformance, "
            "CAST(NULL AS VARCHAR) AS ai_risk_tier, "
            "CAST(NULL AS VARCHAR) AS license_compliance_status, "
            "CAST(NULL AS VARCHAR) AS vr_remediation_status, "
            "CAST(NULL AS BIGINT) AS vr_max_risk_score, "
            "CAST(NULL AS VARCHAR) AS active_state, "
            "CAST(NULL AS BIGINT) AS rotation_max_interval_days, "
            "CAST(NULL AS BIGINT) AS rotation_min_soak_hours"
        )
        query = for_duckdb(f"SELECT ({ALL_RULES}) AS ok, {FAILURE_REASON} AS why FROM t")  # noqa: S608
        for override, expected_reason in (
            ("", None),
            ("'bad' AS enterprise_entity_id", "valid_enterprise_id"),
            ("CAST([] AS VARCHAR[]) AS contributing_sources", "has_contributing_sources"),
            ("map(['k'], ['AWS']) AS _attr_provenance", "complete_provenance"),
            ("101 AS inherent_risk_score", "risk_score_in_range"),
            ("'InvalidLevel' AS c4_level", "known_c4_level"),
            ("'InvalidConformance' AS pattern_conformance", "known_pattern_conformance"),
            ("'LOW' AS ai_risk_tier", None),
            ("'CRITICAL' AS ai_risk_tier", "known_ai_risk_tier"),
            ("'OVER_LICENSED' AS license_compliance_status", None),
            ("'UNKNOWN' AS license_compliance_status", "known_license_compliance_status"),
            ("'EXPIRED_DEFERRAL' AS vr_remediation_status", None),
            ("'OPEN' AS vr_remediation_status", "known_vr_remediation_status"),
            ("0 AS vr_max_risk_score", None),
            ("100 AS vr_max_risk_score", None),
            ("101 AS vr_max_risk_score", "vr_risk_score_in_range"),
            ("-1 AS vr_max_risk_score", "vr_risk_score_in_range"),
            ("'UNKNOWN' AS active_state", None),
            ("'RUNNING' AS active_state", "known_active_state"),
            ("3651 AS rotation_max_interval_days", "rotation_interval_in_range"),
            ("8761 AS rotation_min_soak_hours", "rotation_soak_in_range"),
        ):
            proj = f"* REPLACE ({override})" if override else "*"
            src = f"(SELECT {proj} FROM (SELECT {base}))"  # noqa: S608
            res = conn.execute(query.replace("FROM t", f"FROM {src} AS t")).fetchall()
            self.assertEqual(res, [(expected_reason is None, expected_reason)])


class TestStatements(unittest.TestCase):
    def test_the_pivot_reads_every_source_through_the_crosswalk(self):
        pivot = STATEMENTS.pivot
        for token in SOURCE_TABLE_TOKENS.values():
            self.assertIn(f"FROM IDENTIFIER(:clean_{token})", pivot)
        self.assertIn(
            "JOIN IDENTIFIER(:xref) x ON x.source_system = r.source_system "
            "AND x.source_record_id = r.source_record_id",
            pivot,
        )
        self.assertIn("array_sort(collect_set(r.source_system)) AS contributing_sources", pivot)
        self.assertIn("GROUP BY x.enterprise_entity_id", pivot)
        for provider in THREAT_INTEL_PROVIDERS:
            self.assertIn(f"ex.provider = '{provider}'", pivot)

    def test_attribute_extraction_follows_each_sources_contract(self):
        pivot = STATEMENTS.pivot
        self.assertIn(
            "coalesce(nullif(trim(get_json_object(attributes_json, "
            "'$.normalizedName')), ''), natural_name) AS canonical_name",
            pivot,
        )
        # Every other source names an entity by its cleansed natural name.
        self.assertEqual(pivot.count("'$.normalizedName'"), 1)
        tier = "nullif(trim(get_json_object(attributes_json, '$.nfr_requirements.tier')), '')"
        # No tier, or a blank one, gives no criticality rather than "TIER_".
        self.assertIn(
            f"CASE WHEN {tier} IS NOT NULL THEN concat('TIER_', upper({tier})) END", pivot
        )
        # The owner names ArdoqModelMapper reads, and only an address is an owner.
        for key in OWNER_EMAIL_KEYS:
            self.assertIn(f"'$.{key}'", pivot)
            self.assertIn(f"'$.extra_fields.{key}'", pivot)
        self.assertIn(f"RLIKE '{OWNER_EMAIL_PATTERN}'", pivot)
        # Every value read from a record is trimmed and blank is null; only the tree
        # depth an entity class is decided by is read as a number.
        self.assertNotRegex(pivot, r"(?<!trim\()get_json_object\(attributes_json, '\$\.(?!depth')")
        # A gone record gives way to its entity's present ones.
        self.assertIn("AS _is_present", pivot)
        self.assertIn("WHERE r._is_present OR r._entity_present = 0", pivot)

    def test_the_most_severe_exploitation_state_is_kept(self):
        rank = " ".join(f"WHEN '{s}' THEN {n}" for n, s in enumerate(EXPLOITATION_SEVERITY, 1))
        self.assertIn(f"CASE ex.exploitation_state {rank} ELSE 0 END", STATEMENTS.pivot)
        self.assertIn("named_struct('severity', ", STATEMENTS.pivot)
        self.assertEqual(EXPLOITATION_SEVERITY, ("Reported", "Suspected", "Confirmed", "Wide"))

    def test_failing_rows_are_quarantined_not_dropped(self):
        self.assertTrue(STATEMENTS.snapshot_refresh.endswith(f"WHERE {ALL_RULES}"))
        self.assertIn(f"WHERE NOT ({ALL_RULES})", STATEMENTS.quarantine_refresh)
        self.assertIn(f"{FAILURE_REASON} AS failure_reason", STATEMENTS.quarantine_refresh)
        for name, rule in ENTITY_RULES.items():
            # A rule is false, never null, when it fails; null would slip past both.
            self.assertTrue(rule.startswith("coalesce(") and rule.endswith(", false)"))
            self.assertIn(f"THEN '{name}'", FAILURE_REASON)

    def test_entity_apply_never_touches_merged_rows_or_status(self):
        update = ENTITY_APPLY.split("THEN UPDATE SET ", 1)[1].split(" WHEN NOT MATCHED", 1)[0]
        assigned = [part.split(" = ", 1)[0] for part in update.split(", ")]
        self.assertNotIn("record_status", assigned)
        self.assertNotIn("surviving_enterprise_id", assigned)
        self.assertNotIn("first_seen_at", assigned)
        self.assertEqual(
            set(assigned),
            {
                *ENTITY_ATTRIBUTES,
                "contributing_sources",
                "_attr_provenance",
                "last_seen_batch_id",
                "updated_at",
            },
        )
        self.assertIn(f"WHEN MATCHED AND t.record_status <> '{MERGED}' AND (", ENTITY_APPLY)
        self.assertNotIn("DELETE", ENTITY_APPLY)
        self.assertNotIn("NOT MATCHED BY SOURCE", ENTITY_APPLY)
        self.assertIn(f"s.enterprise_entity_id, '{ACTIVE}', CAST(NULL AS STRING)", ENTITY_APPLY)
        # Maps have no equality, so provenance is compared by its sorted entries.
        self.assertIn("array_sort(map_entries(t._attr_provenance))", ENTITY_APPLY)

    def test_relationships_are_marked_stale_never_deleted(self):
        self.assertNotIn("DELETE", RELATIONSHIP_MERGE)
        self.assertIn(
            f"WHEN NOT MATCHED BY SOURCE AND t.record_status = '{ACTIVE}' THEN "
            f"UPDATE SET record_status = '{STALE}'",
            RELATIONSHIP_MERGE,
        )
        self.assertIn("WHERE a.enterprise_entity_id <> b.enterprise_entity_id", RELATIONSHIP_MERGE)
        for kind in ("'CONTAINS'", "'CONNECTS'", "'REFERENCE'"):
            self.assertIn(kind, RELATIONSHIP_MERGE)
        # get() is null past an array's end, where [] fails under ANSI mode.
        self.assertIn("get(reference, 1)", RELATIONSHIP_MERGE)
        self.assertNotIn("reference[", RELATIONSHIP_MERGE)

    def test_every_parameter_is_a_table_name_or_a_timestamp(self):
        tables = survivorship_tables("arch", CanonicalSchemas()).values()
        values = {**tables, "updated_at": NOW.isoformat(), "quarantined_at": NOW.isoformat()}
        for statement in (
            STATEMENTS.candidates_refresh,
            STATEMENTS.snapshot_refresh,
            STATEMENTS.quarantine_refresh,
            ENTITY_APPLY,
            RELATIONSHIP_MERGE,
        ):
            names = set(_PARAMETER.findall(statement))
            self.assertTrue(names <= set(values), names - set(values))
            for name in names - {"updated_at", "quarantined_at"}:
                self.assertIn(f"IDENTIFIER(:{name})", statement)
        self.assertEqual(tables["canonical"], "`arch`.`03_silver_canonical`.`canonical_entity`")
        self.assertEqual(tables["clean_aws"], "`arch`.`02_silver_cleansed`.`aws_clean`")


class FakeWarehouse:
    def __init__(self, fail_on: Optional[str] = None) -> None:
        self.calls: List[Tuple[str, Dict[str, str]]] = []
        self.fail_on = fail_on

    def execute(self, statement: str, params: Optional[Dict[str, str]] = None) -> List[List[Any]]:
        self.calls.append((statement, dict(params or {})))
        if self.fail_on is not None and statement.startswith(self.fail_on):
            raise IntegrationError("warehouse unavailable")
        if statement == CHANGE_DATA_FEED_CHECK:
            return [[CHANGE_DATA_FEED_PROPERTY, "true"]]
        return []

    def statements(self) -> List[str]:
        return [statement for statement, _ in self.calls]


class TestCanonicalSurvivorship(unittest.TestCase):
    def make(self, warehouse: FakeWarehouse, pipeline_mode: bool = False) -> CanonicalSurvivorship:
        publisher = CanonicalSurvivorship(
            cast(SqlWarehouseClient, warehouse),
            "arch",
            CanonicalSchemas(),
            DEFAULTS,
            pipeline_mode=pipeline_mode,
            clock=lambda: NOW,
        )
        publisher._audit = MagicMock()
        return publisher

    def test_warehouse_mode_refreshes_the_snapshot_then_applies_it(self):
        warehouse = FakeWarehouse()
        publisher = self.make(warehouse)
        result = publisher.publish(RUN)
        self.assertTrue(result.ok)
        self.assertEqual(result.mode, WAREHOUSE_MODE)
        writes = [
            s
            for s in warehouse.statements()
            if not s.startswith(("CREATE TABLE", "SHOW TBLPROPERTIES", COLUMNS_READ))
        ]
        self.assertEqual(
            writes,
            [
                STATEMENTS.candidates_refresh,
                STATEMENTS.snapshot_refresh,
                STATEMENTS.quarantine_refresh,
                ENTITY_APPLY,
                RELATIONSHIP_MERGE,
            ],
        )
        created = [s for s in warehouse.statements() if s.startswith("CREATE TABLE")]
        self.assertIn(CREATE_SNAPSHOT_CANDIDATES, created)
        self.assertIn(CREATE_SNAPSHOT, created)
        self.assertIn(CREATE_CANONICAL_ENTITY, created)
        as_mock(publisher._audit).log.assert_called_once_with(
            "canonical.survivorship.success", run_id=RUN, mode=WAREHOUSE_MODE
        )

    def test_pipeline_mode_only_applies_the_pipelines_snapshot(self):
        warehouse = FakeWarehouse()
        result = self.make(warehouse, pipeline_mode=True).publish(RUN)
        self.assertEqual(result.mode, PIPELINE_MODE)
        writes = [
            s
            for s in warehouse.statements()
            if not s.startswith(("CREATE TABLE", "SHOW TBLPROPERTIES", COLUMNS_READ))
        ]
        self.assertEqual(writes, [ENTITY_APPLY, RELATIONSHIP_MERGE])
        # The pipeline owns its datasets; creating them here would be a second writer.
        self.assertNotIn(CREATE_SNAPSHOT_CANDIDATES, warehouse.statements())
        self.assertNotIn(CREATE_SNAPSHOT, warehouse.statements())
        self.assertNotIn(CREATE_SNAPSHOT_QUARANTINE, warehouse.statements())

    def test_each_statement_gets_exactly_the_parameters_it_names(self):
        warehouse = FakeWarehouse()
        self.make(warehouse).publish(RUN)
        for statement, params in warehouse.calls:
            self.assertEqual(set(params), set(_PARAMETER.findall(statement)))
        apply = dict(warehouse.calls)[ENTITY_APPLY]
        self.assertEqual(apply["updated_at"], NOW.isoformat())
        self.assertEqual(apply["canonical"], "`arch`.`03_silver_canonical`.`canonical_entity`")

    def test_tables_are_created_once(self):
        warehouse = FakeWarehouse()
        publisher = self.make(warehouse)
        publisher.publish(RUN)
        publisher.publish("20261121T120000Z-0123abcd")
        created = [p["table"] for s, p in warehouse.calls if s.startswith("CREATE TABLE")]
        self.assertEqual(len(created), len(set(created)))
        self.assertTrue(SOURCE_TABLE_TOKENS)
        cleansed = {f"`arch`.`02_silver_cleansed`.`{t.lower()}_clean`" for t in SOURCE_TABLE_TOKENS}
        self.assertEqual(set(created) - cleansed, OWN_TABLES)
        self.assertLess(cleansed, set(created))

    def test_a_warehouse_failure_is_reported_with_its_stage(self):
        for prefix, stage in (
            ("INSERT OVERWRITE IDENTIFIER(:candidates)", "snapshot"),
            ("INSERT OVERWRITE IDENTIFIER(:snapshot)", "snapshot"),
            ("INSERT OVERWRITE IDENTIFIER(:quarantine)", "quarantine"),
            ("MERGE INTO IDENTIFIER(:canonical)", "entities"),
            ("MERGE INTO IDENTIFIER(:relationships)", "relationships"),
            ("CREATE TABLE", "setup"),
        ):
            warehouse = FakeWarehouse(fail_on=prefix)
            publisher = self.make(warehouse)
            with self.subTest(stage=stage):
                result = publisher.publish(RUN)
                self.assertEqual(result.failed_stage, stage)
                as_mock(publisher._audit).log.assert_called_once_with(
                    "canonical.survivorship.failure",
                    run_id=RUN,
                    mode=WAREHOUSE_MODE,
                    stage=stage,
                    reason="IntegrationError",
                )

    def test_a_table_without_its_change_feed_fails_the_task_before_any_write(self):
        warehouse = FakeWarehouse()
        warehouse.execute = MagicMock(return_value=[])  # type: ignore[method-assign]
        publisher = self.make(warehouse)
        result = publisher.publish(RUN)
        self.assertEqual(result.failed_stage, "setup")
        statements = [c.args[0] for c in warehouse.execute.call_args_list]
        self.assertIn(CHANGE_DATA_FEED_CHECK, statements)
        self.assertNotIn(ENTITY_APPLY, statements)
        checked = [
            c.args[1]["table"]
            for c in warehouse.execute.call_args_list
            if c.args[0] == CHANGE_DATA_FEED_CHECK
        ]
        self.assertEqual(checked[0], "`arch`.`03_silver_canonical`.`canonical_entity`")

    def test_an_invalid_run_id_writes_nothing(self):
        warehouse = FakeWarehouse()
        result = self.make(warehouse).publish("run-1")
        self.assertEqual(result.failed_stage, "validate")
        self.assertEqual(warehouse.calls, [])

    def test_an_invalid_catalog_is_refused(self):
        with self.assertRaises(ValidationError):
            CanonicalSurvivorship(
                cast(SqlWarehouseClient, FakeWarehouse()), "Arch`x", CanonicalSchemas(), DEFAULTS
            )


if __name__ == "__main__":
    unittest.main()
