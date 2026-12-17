"""The canonical data model end to end.

Six sync runs of six sources (ArchitectureAsCode, Entrio, Collibra and Azure
records, GTI and Sentinel exposures) go through Tasks 1 to 5 with the real
ingestor, resolver, tombstone synchroniser, survivorship and Gold reconciler.
The SQL warehouse is the stateful model in ``_fakewarehouse``. Each test
asserts one item of section 4 of the blueprint, "Codebase Verification
Checklist":

1. schema separation;
2. key preservation in the crosswalk;
3. deterministic ID stability;
4. attribute-level provenance;
5. explicit survivorship;
6. Change Data Feed;
7. merge and split tombstoning through to Gold;
8. quarantine and expectations.

The runs:

- R1: every record arrives, with malformed ones.
- R2: the same records, with one renamed, run by the canonical job's steps.
- R3: two entities merge.
- R4: their survivor merges into a third, making a chain.
- R5: a steward's exclusion splits an entity.
- R6, 45 days later: one record is gone and the old batches pass retention.
"""

import copy
import hashlib
import json
import re
import unittest
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple, cast
from unittest.mock import patch

from _fakewarehouse import StatefulWarehouse
from _fakewarehouse_state import FakeVolume, json_text, result_cell, struct_json

from ardoq_sync.canonical import identity_resolution, tombstone
from ardoq_sync.canonical.bronze_silver import EXPOSURE_COLUMNS, BronzeSilverIngestor
from ardoq_sync.canonical.data_quality import (
    DATA_QUALITY_VIEWS,
    DQ_EXCEPTIONS_TABLE_SEMANTICS,
    GoldDataQuality,
    data_quality_exceptions_refresh,
)
from ardoq_sync.canonical.dq_dimensions import DQ_DIMENSIONS_TABLE
from ardoq_sync.canonical.dq_exceptions import DQ_EXCEPTIONS_TABLE, EXCEPTIONS_READ
from ardoq_sync.canonical.finops import FINOPS_FACT_TABLE, FINOPS_TABLE, VIEW_FINOPS_CURRENT
from ardoq_sync.canonical.genie_metric_views import canonical_metric_views
from ardoq_sync.canonical.gold_reconciliation import (
    DIM_ENTITY_TABLE,
    EXPOSURES_FACT_TABLE,
    GOLD_VIEWS,
    LOG_MERGE,
    RELATIONSHIPS_FACT_TABLE,
    VIEW_ENTITY_CURRENT,
    VIEW_EXPOSURES_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
    GoldReconciler,
)
from ardoq_sync.canonical.identity_clustering import MERGE, SPLIT, mint_enterprise_id
from ardoq_sync.canonical.identity_resolution import (
    EXCLUSIONS_TABLE,
    HISTORY_TABLE,
    XREF_TABLE,
    IdentityResolver,
)
from ardoq_sync.canonical.layout import (
    ACTIVE,
    DEFAULT_POLICY,
    DERIVED,
    EXECUTION_JOB,
    EXECUTION_SYNC,
    MERGED,
    NONE,
    STALE,
    CanonicalSchemas,
)
from ardoq_sync.canonical.orchestrator import (
    CANONICAL_TASKS,
    CanonicalPipelineOrchestrator,
    canonical_orchestrator,
)
from ardoq_sync.canonical.relationships import CANONICAL_RELATIONSHIP_TABLE
from ardoq_sync.canonical.settings import CanonicalSettings
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.canonical.survivorship import (
    CANDIDATES_SNAPSHOT_TABLE,
    CANONICAL_ENTITY_TABLE,
    ENTITY_ATTRIBUTES,
    QUARANTINE_TABLE,
    SNAPSHOT_TABLE,
    CanonicalSurvivorship,
    SurvivorshipPlan,
)
from ardoq_sync.canonical.tombstone import CanonicalTombstoneSynchronizer
from ardoq_sync.connectors.architecture_as_code import RISK_REGISTER_NODE_ID
from ardoq_sync.models import RISK_REGISTER_TYPE, ResourceNode
from ardoq_sync.registries import RegistryManager
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient

DEFAULTS = RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY
SCHEMAS = CanonicalSchemas()
RUNS = {
    1: ("20261101T000000Z-00000001", datetime(2026, 11, 1, tzinfo=timezone.utc)),
    2: ("20261102T000000Z-00000002", datetime(2026, 11, 2, tzinfo=timezone.utc)),
    3: ("20261103T000000Z-00000003", datetime(2026, 11, 3, tzinfo=timezone.utc)),
    4: ("20261104T000000Z-00000004", datetime(2026, 11, 4, tzinfo=timezone.utc)),
    5: ("20261105T000000Z-00000005", datetime(2026, 11, 5, tzinfo=timezone.utc)),
    6: ("20261220T000000Z-00000006", datetime(2026, 12, 20, tzinfo=timezone.utc)),
}
SCHEMA_NAMES = {
    SCHEMAS.bronze,
    SCHEMAS.silver_cleansed,
    SCHEMAS.silver_identity,
    SCHEMAS.silver_canonical,
    SCHEMAS.gold,
}


def node_id(source: str, record: str) -> str:
    return f"{source}:{record}"


def entity_of(source: str, record: str) -> str:
    return mint_enterprise_id(node_id(source, record))


def lesser(source: str, prefix: str, than: str) -> str:
    """A record ID of ``source`` whose minted ID sorts before ``than``."""
    return next(f"{prefix}-{n}" for n in range(10_000) if entity_of(source, f"{prefix}-{n}") < than)


# x, y and z become one entity over R3 and R4: y's ID sorts before x's, and z's
# before y's, so x retires into y and then y into z, a chain of two hops.
X = "az-orders"
Y = lesser("Collibra", "col-orders", entity_of("Azure", X))
Z = lesser("Entrio", "ent-orders", entity_of("Collibra", Y))
OVERSIZED = "x" * 70_000


def aac_records() -> List[object]:
    return [
        ResourceNode(
            id="aac-payments",
            name="Payments API",
            depth=2,
            source="ArchitectureAsCode",
            resource_type="web app",
            c4_level="Container",
            extra_fields={"owner_email": " Pay.Team@Example.com "},
            connections=["aac-ledger"],
            nfr_requirements={"tier": 1},
            pattern_id="PAT-WEB",
            pattern_role="frontend",
            pattern_conformance="Compliant",
        ),
        ResourceNode(
            id="aac-ledger",
            name="Ledger DB",
            depth=3,
            source="ArchitectureAsCode",
            parent_id="aac-payments",
            resource_type="database",
            c4_level="Container",
        ),
        # A conformance value the expectations refuse.
        {
            "id": "aac-legacy",
            "name": "Legacy Batch",
            "resource_type": "batch job",
            "pattern_conformance": "Maybe",
        },
        # As the sync stages an architecture element with its runtime binding.
        {
            "id": "aac-db-server",
            "name": "Ledger database server",
            "resource_type": "infra",
            "c4_level": "InfrastructureNode",
            "runtime": {"provider": "azure", "resourceId": "/SUBSCRIPTIONS/1/LEDGER-SQL"},
        },
        # The architecture's risk register: a RISK record, never matched.
        ResourceNode(
            id=RISK_REGISTER_NODE_ID,
            name="Risk Register",
            depth=0,
            source="ArchitectureAsCode",
            resource_type=RISK_REGISTER_TYPE,
        ),
    ]


def azure_records(run: int) -> List[object]:
    records: List[object] = [
        ResourceNode(
            id="az-payments",
            name="payments api",
            depth=2,
            source="Azure",
            resource_type="Web App",
            extra_fields={"region": "East US"},
        ),
        ResourceNode(
            id="az-ledger",
            name="ledger db",
            depth=2,
            source="Azure",
            resource_type="database",
            extra_fields={"region": "East US"},
        ),
        ResourceNode(id=X, name="Orders", depth=2, source="Azure", resource_type="service"),
        ResourceNode(
            id="az-ledger-sql",
            name="ledger-sql",
            depth=2,
            source="Azure",
            resource_type="microsoft.sql/servers",
            extra_fields={"azure_id": "/subscriptions/1/ledger-sql"},
        ),
    ]
    if run < 6:
        records.append(
            ResourceNode(
                id="az-cache",
                name="Cache" if run == 1 else "Cache Primary",
                depth=2,
                source="Azure",
                resource_type="redis cache",
            )
        )
    if run == 1:
        records += [
            {"size": 1},
            "not a record",
            {"id": "az-oversized", "name": "Big", "blob": OVERSIZED},
        ]
    return records


def entrio_records(run: int) -> List[object]:
    return [
        {
            "id": "ent-payments",
            "name": "Payments API",
            "normalizedName": "Payments API (Acme)",
            "resource_type": "web app",
            "application_criticality": "tier_2",
        },
        {"id": Z, "name": "Orders" if run >= 4 else "Order Hub", "resource_type": "service"},
    ]


def collibra_records(run: int) -> List[object]:
    return [
        {
            "id": "col-payments",
            "name": "Payments API",
            "resource_type": "web app",
            "data_sensitivity": "confidential",
            "owner_email": "dpo@example.com",
        },
        {"id": Y, "name": "Orders" if run >= 3 else "Order Book", "resource_type": "service"},
        # A data asset with the risk register's name and type.
        {"id": "col-risk-register", "name": "Risk Register", "resource_type": RISK_REGISTER_TYPE},
    ]


def exposures() -> Dict[str, List[Dict[str, Optional[str]]]]:
    def exposure(record: str, provider: str, key: str, state: str) -> Dict[str, Optional[str]]:
        return {
            "source_record_id": record,
            "provider": provider,
            "intel_key": key,
            "intel_kind": "vulnerability",
            "cve_id": "CVE-2026-0001",
            "exploitation_state": state,
            "match_method": "cpe",
            "matched_on": "cpe:/a:x",
        }

    return {
        "Azure": [
            exposure("az-payments", "GTI", "GTI:vuln-1", "Confirmed"),
            exposure("az-payments", "Sentinel", "Sentinel:inc-1", "Reported"),
            exposure("az-ledger", "Sentinel", "Sentinel:inc-2", "Suspected"),
            exposure(X, "GTI", "GTI:vuln-2", "Wide"),
        ]
    }


class Clock:
    def __init__(self) -> None:
        self.now = RUNS[1][1]

    def __call__(self) -> datetime:
        return self.now


def five_tasks(
    client: SqlWarehouseClient,
    store: DatabricksStore,
    catalog: str,
    schemas: CanonicalSchemas,
    clock: Clock,
    execution: str,
) -> CanonicalPipelineOrchestrator:
    """The five tasks as the product builds them, on any warehouse and volume: the
    stateful model here, a real warehouse in the live suite."""
    return CanonicalPipelineOrchestrator(
        client,
        store,
        catalog,
        schemas,
        ingestor=BronzeSilverIngestor(client, store, catalog, schemas, clock=clock),
        resolver=IdentityResolver(
            client,
            store,
            catalog,
            schemas,
            RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY,
            clock=clock,
        ),
        tombstones=CanonicalTombstoneSynchronizer(client, store, catalog, schemas, clock=clock),
        survivorship=CanonicalSurvivorship(client, catalog, schemas, DEFAULTS, clock=clock),
        gold=GoldReconciler(
            client,
            catalog,
            schemas,
            clock=clock,
            metric_views=canonical_metric_views,
            derived=GoldDataQuality(client, catalog, schemas),
        ),
        execution=execution,
    )


def batches(run: int) -> Mapping[str, List[object]]:
    """What the four sources return in ``run``."""
    return {
        "ArchitectureAsCode": aac_records(),
        "Azure": azure_records(run),
        "Entrio": entrio_records(run),
        "Collibra": collibra_records(run),
    }


class Platform:
    """The five tasks on the stateful warehouse. As in a sync, or in each step of
    the canonical job, every run builds its tasks afresh."""

    def __init__(self) -> None:
        self.clock = Clock()
        self.volume = FakeVolume()
        self.warehouse = StatefulWarehouse(SurvivorshipPlan(DEFAULTS))
        self.warehouse.volume = self.volume
        self.orchestrator = self.build(EXECUTION_SYNC)

    def build(self, execution: str) -> CanonicalPipelineOrchestrator:
        return five_tasks(
            cast(SqlWarehouseClient, self.warehouse),
            cast(DatabricksStore, self.volume),
            "arch",
            SCHEMAS,
            self.clock,
            execution,
        )

    def sync(self, run: int, job: bool = False) -> None:
        run_id, at = RUNS[run]
        self.clock.now = at
        self.orchestrator = self.build(EXECUTION_JOB if job else EXECUTION_SYNC)
        outcome = self.orchestrator.publish(run_id, batches(run), exposures())
        assert outcome.ok, outcome
        if job:
            # The canonical job: each step is its own process with its own tasks.
            for task in CANONICAL_TASKS:
                assert self.build(EXECUTION_JOB).run_task(task).ok, task
        assert self.volume.staged() == [], self.volume.staged()

    def table(self, schema: str, name: str) -> List[Dict[str, Any]]:
        return self.warehouse.rows(quoted("arch", schema, name))

    def xref(self) -> Dict[Tuple[str, str], Dict[str, Any]]:
        return {
            (r["source_system"], r["source_record_id"]): r
            for r in self.table(SCHEMAS.silver_canonical, XREF_TABLE)
        }

    def entity_id(self, source: str, record: str) -> str:
        return str(self.xref()[(source, record)]["enterprise_entity_id"])

    def canonical(self) -> Dict[str, Dict[str, Any]]:
        return {
            r["enterprise_entity_id"]: r
            for r in self.table(SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE)
        }

    def history(self) -> List[Dict[str, Any]]:
        return self.table(SCHEMAS.silver_canonical, HISTORY_TABLE)

    def view(self, name: str) -> List[Dict[str, Any]]:
        return self.warehouse.view_rows(quoted("arch", SCHEMAS.gold, name))


class EndToEnd(unittest.TestCase):
    platform: Platform
    snapshots: Dict[int, Dict[Tuple[str, str], str]]
    canonical_after: Dict[int, Dict[str, Dict[str, Any]]]
    r1_quarantine: List[str]

    @classmethod
    def setUpClass(cls) -> None:
        cls.platform = Platform()
        cls.snapshots = {}
        cls.canonical_after = {}
        for run in RUNS:
            if run == 5:
                # A steward records that the Azure and Collibra records differ.
                cls.platform.table(SCHEMAS.silver_identity, EXCLUSIONS_TABLE).append(
                    {
                        "node_id_a": node_id("Collibra", "col-payments"),
                        "node_id_b": node_id("Azure", "az-payments"),
                        "reason": "Different products",
                        "excluded_by": "steward@example.com",
                        "excluded_at": RUNS[4][1].isoformat(),
                    }
                )
            cls.platform.sync(run, job=run == 2)
            cls.snapshots[run] = {
                key: str(row["enterprise_entity_id"]) for key, row in cls.platform.xref().items()
            }
            cls.canonical_after[run] = copy.deepcopy(cls.platform.canonical())
            if run == 1:
                cls.r1_quarantine = [
                    str(r["failure_reason"])
                    for r in cls.platform.table(SCHEMAS.silver_cleansed, "quarantine_items")
                    if r["source_id"] == "Azure"
                ]

    def ids_after(self, run: int, source: str, record: str) -> str:
        return self.snapshots[run][(source, record)]


class TestSchemaSeparation(EndToEnd):
    """Checklist 1: source-aligned cleansed tables apart from canonical entities."""

    def test_every_table_is_in_its_layer_and_nothing_else_is_written(self) -> None:
        layers: Dict[str, List[str]] = {}
        for table in self.platform.warehouse.columns:
            catalog, schema, name = re.findall(r"`(\w+)`", table)
            self.assertEqual(catalog, "arch")
            layers.setdefault(schema, []).append(name)
        self.assertEqual(set(layers), SCHEMA_NAMES)
        self.assertTrue(all(n.endswith("_raw") for n in layers[SCHEMAS.bronze]))
        self.assertEqual(
            {n for n in layers[SCHEMAS.silver_cleansed] if not n.endswith("_clean")},
            {"quarantine_items"},
        )
        self.assertIn("exposures_clean", layers[SCHEMAS.silver_cleansed])
        self.assertIn("canonical_batches_clean", layers[SCHEMAS.silver_cleansed])
        self.assertIn(FINOPS_TABLE, layers[SCHEMAS.silver_cleansed])
        self.assertEqual(
            set(layers[SCHEMAS.silver_identity]),
            {
                "entity_match_candidates",
                "entity_match_exclusions",
                "entity_match_keys",
                "entity_match_scope",
                "entity_merge_event_scope",
            },
        )
        self.assertEqual(
            set(layers[SCHEMAS.silver_canonical]),
            {
                XREF_TABLE,
                HISTORY_TABLE,
                CANONICAL_ENTITY_TABLE,
                CANONICAL_RELATIONSHIP_TABLE,
                CANDIDATES_SNAPSHOT_TABLE,
                SNAPSHOT_TABLE,
                QUARANTINE_TABLE,
            },
        )
        self.assertEqual(
            set(layers[SCHEMAS.gold]),
            {
                DIM_ENTITY_TABLE,
                EXPOSURES_FACT_TABLE,
                RELATIONSHIPS_FACT_TABLE,
                FINOPS_FACT_TABLE,
                DQ_DIMENSIONS_TABLE,
                DQ_EXCEPTIONS_TABLE,
                "gold_reconciliation_log",
            },
        )
        self.assertEqual(
            {re.findall(r"`(\w+)`", v)[2] for v in self.platform.warehouse.views},
            {*GOLD_VIEWS, *DATA_QUALITY_VIEWS},
        )

    def test_a_cleansed_row_is_one_sources_record_and_a_canonical_row_spans_sources(self) -> None:
        azure = self.platform.table(SCHEMAS.silver_cleansed, "azure_clean")
        self.assertEqual({r["source_system"] for r in azure}, {"Azure"})
        payments = self.platform.canonical()[self.platform.entity_id("Azure", "az-payments")]
        self.assertGreater(len(payments["contributing_sources"]), 1)


class TestKeyPreservation(EndToEnd):
    """Checklist 2: the crosswalk maps (source_system, source_record_id) to an ID."""

    def test_every_cleansed_record_has_one_crosswalk_row_with_its_rule(self) -> None:
        xref = self.platform.xref()
        cleansed = {
            (r["source_system"], r["source_record_id"])
            for token in ("architectureascode", "azure", "entrio", "collibra")
            for r in self.platform.table(SCHEMAS.silver_cleansed, f"{token}_clean")
        }
        self.assertEqual(set(xref), cleansed)
        self.assertEqual(xref[("Azure", "az-cache")]["match_rule"], "SINGLETON")
        self.assertEqual(
            xref[("ArchitectureAsCode", "aac-ledger")]["match_rule"], "EXACT_CLEANSED_NAME_TYPE"
        )
        for row in xref.values():
            self.assertRegex(str(row["enterprise_entity_id"]), r"^ENT-[0-9a-f]{16}$")

    def test_natural_keys_and_names_are_kept_verbatim(self) -> None:
        azure = {
            r["source_record_id"]: r
            for r in self.platform.table(SCHEMAS.silver_cleansed, "azure_clean")
        }
        self.assertEqual(azure["az-payments"]["natural_name"], "payments api")
        self.assertEqual(azure["az-payments"]["entity_type"], "web app")
        self.assertIn(("Azure", "az-payments"), self.platform.xref())


class _RecordingWarehouse(StatefulWarehouse):
    """The test warehouse, remembering each ``CREATE TABLE`` it was given."""

    def __init__(self) -> None:
        super().__init__(SurvivorshipPlan(DEFAULTS))
        self.created: List[Tuple[str, str]] = []

    def execute(
        self, statement: str, params: Optional[Mapping[str, str]] = None
    ) -> List[List[Any]]:
        if statement.startswith("CREATE TABLE"):
            self.created.append((statement, (params or {}).get("table", "")))
        return super().execute(statement, params)


class TestTablesAreCreatedOncePerRun(unittest.TestCase):
    def test_the_steps_of_one_run_share_what_they_created(self) -> None:
        warehouse, volume = _RecordingWarehouse(), FakeVolume()
        warehouse.volume = volume
        settings = CanonicalSettings(
            host="https://adb-1.2.azuredatabricks.net",
            warehouse_id="warehouse",
            catalog="arch",
            schemas=SCHEMAS,
            execution=EXECUTION_SYNC,
            pipeline_id=None,
            survivorship_registry=dict(DEFAULTS),
            match_registry=dict(RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY),
            dbfs_base_path=volume.dbfs_base_path,
        )
        orchestrator = canonical_orchestrator(
            settings, cast(DatabricksStore, volume), cast(SqlWarehouseClient, warehouse)
        )
        run_id = RUNS[1][0]
        batches: Mapping[str, List[object]] = {"Azure": azure_records(1)}
        self.assertTrue(orchestrator.publish(run_id, batches, exposures()).ok)
        self.assertGreater(len(warehouse.created), 20)
        # Each step made sure of the tables it reads, and several read the same.
        repeated = sorted(
            {table for _, table in warehouse.created if warehouse.created.count((_, table)) > 1}
        )
        self.assertEqual(repeated, [])
        # A second run in the same process creates nothing again.
        before = len(warehouse.created)
        self.assertTrue(orchestrator.publish(RUNS[2][0], batches, exposures()).ok)
        self.assertEqual(len(warehouse.created), before)


class TestIdStability(EndToEnd):
    """Checklist 3: a stateful MERGE keeps IDs; a merge keeps the least existing ID."""

    def test_an_unchanged_or_renamed_record_keeps_its_id(self) -> None:
        self.assertEqual(self.snapshots[1], self.snapshots[2])
        self.assertEqual(
            self.ids_after(1, "Azure", "az-cache"), self.ids_after(2, "Azure", "az-cache")
        )
        self.assertFalse([e for e in self.platform.history() if e["run_id"] == RUNS[2][0]])

    def test_a_run_rewrites_an_unchanged_entity_only_to_say_it_was_seen(self) -> None:
        # The entity MERGE compares last_seen_batch_id with the attributes, so an
        # entity a source reported again is updated once per run and its change
        # feed row differs in nothing a consumer reads as a change.
        seen_only = {"last_seen_batch_id", "updated_at"}
        attribute_changes: Dict[int, List[str]] = {}
        for run in (2, 3, 4, 5):
            before, after = self.canonical_after[run - 1], self.canonical_after[run]
            changed: List[str] = []
            for entity_id, row in after.items():
                was = before.get(entity_id)
                if was is None:
                    continue
                differing = {column for column in row if row[column] != was.get(column)}
                if was["record_status"] == "MERGED":
                    # A merged row is Task 3's: the attribute MERGE never writes it.
                    self.assertFalse(differing & {"last_seen_batch_id", "canonical_name"})
                elif differing - seen_only:
                    changed.append(entity_id)
                else:
                    self.assertLessEqual(differing, seen_only)
            attribute_changes[run] = changed
        # Run 2 renamed one record; every other entity changed in nothing else.
        self.assertEqual(len(attribute_changes[2]), 1)
        self.assertLess(len(attribute_changes[5]), len(self.canonical_after[5]))

    def test_a_merge_keeps_the_least_existing_id(self) -> None:
        x, y = self.ids_after(2, "Azure", X), self.ids_after(2, "Collibra", Y)
        self.assertLess(y, x)
        self.assertEqual(self.ids_after(3, "Azure", X), y)
        self.assertEqual(self.ids_after(3, "Collibra", Y), y)
        z = self.ids_after(3, "Entrio", Z)
        self.assertEqual(
            {self.ids_after(4, s, r) for s, r in (("Azure", X), ("Collibra", Y), ("Entrio", Z))},
            {z},
        )

    def test_an_architecture_element_joins_its_cloud_resource_by_provider_id(self) -> None:
        xref = self.platform.xref()
        element = xref[("ArchitectureAsCode", "aac-db-server")]
        resource = xref[("Azure", "az-ledger-sql")]
        self.assertEqual(element["enterprise_entity_id"], resource["enterprise_entity_id"])
        self.assertEqual({element["match_rule"], resource["match_rule"]}, {"EXACT_NATURAL_KEY"})

    def test_a_risk_record_is_never_matched_even_when_its_name_and_type_agree(self) -> None:
        def clean(token: str, record: str) -> Dict[str, Any]:
            return next(
                r
                for r in self.platform.table(SCHEMAS.silver_cleansed, f"{token}_clean")
                if r["source_record_id"] == record
            )

        risk = clean("architectureascode", RISK_REGISTER_NODE_ID)
        asset = clean("collibra", "col-risk-register")
        self.assertEqual(
            (risk["cleansed_name"], risk["entity_type"]),
            (asset["cleansed_name"], asset["entity_type"]),
        )
        xref = self.platform.xref()
        risk_row = xref[("ArchitectureAsCode", RISK_REGISTER_NODE_ID)]
        asset_row = xref[("Collibra", "col-risk-register")]
        self.assertNotEqual(risk_row["enterprise_entity_id"], asset_row["enterprise_entity_id"])
        self.assertEqual({risk_row["match_rule"], asset_row["match_rule"]}, {"SINGLETON"})

    def test_the_first_entity_id_is_minted_from_its_least_record_key(self) -> None:
        self.assertEqual(
            self.ids_after(1, "Azure", "az-payments"),
            entity_of("ArchitectureAsCode", "aac-payments"),
        )


class TestAttributeProvenance(EndToEnd):
    """Checklist 4: _attr_provenance names the source of every winning attribute."""

    def payments(self) -> Dict[str, Any]:
        """The payments entity before R5's split, with all four of its records."""
        return self.canonical_after[4][entity_of("ArchitectureAsCode", "aac-payments")]

    def test_each_attribute_names_the_source_that_supplied_it(self) -> None:
        row = self.payments()
        provenance = row["_attr_provenance"]
        self.assertEqual(tuple(provenance), ENTITY_ATTRIBUTES)
        expected = {
            "canonical_name": ("Payments API (Acme)", "Entrio"),
            "region": ("eastus", "Azure"),
            "c4_level": ("Container", "ArchitectureAsCode"),
            "owner_email": ("pay.team@example.com", "ArchitectureAsCode"),
            "application_criticality": ("TIER_2", "Entrio"),
            "pattern_id": ("PAT-WEB", "ArchitectureAsCode"),
            "inherent_risk_score": (80, DERIVED),
        }
        for attribute, (value, source) in expected.items():
            with self.subTest(attribute=attribute):
                self.assertEqual((row[attribute], provenance[attribute]), (value, source))

    def test_every_canonical_row_carries_provenance_for_every_attribute(self) -> None:
        sources = {s for values in DEFAULTS.values() for s in values}
        for row in self.platform.canonical().values():
            provenance = row["_attr_provenance"]
            if provenance is None:
                continue
            self.assertEqual(tuple(provenance), ENTITY_ATTRIBUTES)
            self.assertTrue(set(provenance.values()) <= sources | {DEFAULT_POLICY, NONE, DERIVED})

    def test_defaults_are_marked_as_policy(self) -> None:
        ledger = self.platform.canonical()[self.platform.entity_id("Azure", "az-ledger")]
        self.assertEqual(ledger["application_criticality"], "UNSPECIFIED")
        self.assertEqual(ledger["_attr_provenance"]["application_criticality"], DEFAULT_POLICY)
        self.assertEqual(ledger["_attr_provenance"]["exploitation_state"], "Sentinel")


class TestSurvivorship(EndToEnd):
    """Checklist 5: precedence per column from the registry, never FIRST()."""

    def test_the_owner_of_each_attribute_wins_it(self) -> None:
        row = self.canonical_after[4][self.ids_after(4, "Entrio", "ent-payments")]
        provenance = row["_attr_provenance"]
        self.assertEqual(
            row["contributing_sources"], ["ArchitectureAsCode", "Azure", "Collibra", "Entrio"]
        )
        # Clouds own place and type, Collibra sensitivity, GTI exploitation over Sentinel.
        self.assertEqual((row["entity_type"], provenance["entity_type"]), ("web app", "Azure"))
        self.assertEqual(
            (row["data_sensitivity"], provenance["data_sensitivity"]), ("CONFIDENTIAL", "Collibra")
        )
        self.assertEqual(
            (row["exploitation_state"], provenance["exploitation_state"]), ("Confirmed", "GTI")
        )
        # AaC declares tier 1 and Entrio tier 2; the registry puts Entrio first.
        self.assertEqual(DEFAULTS["application_criticality"][0], "Entrio")
        self.assertEqual(row["application_criticality"], "TIER_2")

    def test_after_the_split_each_side_survives_from_its_own_records(self) -> None:
        collibra = self.platform.canonical()[self.ids_after(5, "Collibra", "col-payments")]
        azure = self.platform.canonical()[self.ids_after(5, "Azure", "az-payments")]
        self.assertEqual(collibra["data_sensitivity"], "CONFIDENTIAL")
        self.assertNotIn("Azure", collibra["contributing_sources"])
        self.assertNotIn("Collibra", azure["contributing_sources"])
        self.assertEqual(azure["_attr_provenance"]["region"], "Azure")

    def test_no_statement_takes_an_arbitrary_row(self) -> None:
        for statement in self.platform.warehouse.executed:
            for word in ("first(", "any_value(", "first_value("):
                self.assertNotIn(word, statement.lower())


class TestTaskFiveDataQuality(EndToEnd):
    """The end-to-end run had no data quality views, exceptions table
    or metric views in Task 5."""

    def test_task_5_writes_the_exceptions_after_the_views_and_reads_them_after(self) -> None:
        executed = self.platform.warehouse.executed
        refresh = data_quality_exceptions_refresh("arch", SCHEMAS)
        rewrites = [i for i, s in enumerate(executed) if s == refresh]
        # Once a Task 5 run, before the run is logged.
        self.assertEqual(len(rewrites), executed.count(LOG_MERGE))
        last_rewrite = rewrites[-1]
        last_view = max(
            i for i, s in enumerate(executed[:last_rewrite]) if s.startswith("ALTER VIEW")
        )
        self.assertLess(last_view, last_rewrite)
        self.assertLess(last_rewrite, len(executed) - 1 - executed[::-1].index(EXCEPTIONS_READ))
        table = quoted("arch", SCHEMAS.gold, DQ_EXCEPTIONS_TABLE)
        self.assertIn(table, self.platform.warehouse.columns)
        self.assertEqual(
            self.platform.warehouse.views[
                quoted("arch", SCHEMAS.gold, "vw_data_quality_exceptions")
            ].rsplit(" FROM ", 1)[1],
            table,
        )
        self.assertIn(table, self.platform.warehouse.semantics)
        described = [c for c in self.platform.warehouse.comments if table in c]
        comment = DQ_EXCEPTIONS_TABLE_SEMANTICS.comment
        self.assertTrue(any(comment.split(";")[0] in c for c in described))
        dims_table = quoted("arch", SCHEMAS.gold, DQ_DIMENSIONS_TABLE)
        self.assertEqual(
            self.platform.warehouse.views[
                quoted("arch", SCHEMAS.gold, "vw_data_quality_dimension_scores")
            ].rsplit(" FROM ", 1)[1],
            dims_table,
        )
        self.assertTrue(self.platform.table(SCHEMAS.gold, DQ_DIMENSIONS_TABLE))
        self.assertEqual(
            len(self.platform.view("vw_data_quality_dimension_scores")),
            len(self.platform.table(SCHEMAS.gold, DQ_DIMENSIONS_TABLE)),
        )

    def test_the_governed_metric_views_are_created_in_gold(self) -> None:
        created = set(self.platform.warehouse.metric_views)
        expected = {relation.quoted for relation, _ in canonical_metric_views("arch", SCHEMAS)}
        self.assertTrue(expected)
        self.assertEqual(created, expected)


class TestRemediatedExposures(unittest.TestCase):
    """Every retained batch counted, so a remediated vulnerability
    kept its entity exploited for the 35 days exposures_clean keeps a batch."""

    def state_after(self, platform: Platform, run: int, found: Mapping[str, Any]) -> Any:
        run_id, at = RUNS[run]
        platform.clock.now = at
        batches: Mapping[str, List[object]] = {
            "ArchitectureAsCode": aac_records(),
            "Azure": azure_records(run),
            "Entrio": entrio_records(run),
            "Collibra": collibra_records(run),
        }
        platform.orchestrator = platform.build(EXECUTION_SYNC)
        assert platform.orchestrator.publish(run_id, batches, found).ok
        canonical = platform.canonical()
        return {
            record: canonical[platform.entity_id("Azure", record)]["exploitation_state"]
            for record in ("az-payments", X)
        }

    def test_only_each_sources_newest_exposure_batch_counts(self) -> None:
        platform = Platform()
        first = exposures()
        self.assertEqual(
            self.state_after(platform, 1, first), {"az-payments": "Confirmed", X: "Wide"}
        )
        remediated = {
            "Azure": [e for e in first["Azure"] if e["source_record_id"] != "az-payments"]
        }
        self.assertEqual(
            self.state_after(platform, 2, remediated), {"az-payments": None, X: "Wide"}
        )
        # An empty batch, as a clean intelligence check stages it, clears the rest.
        self.assertEqual(
            self.state_after(platform, 3, {"Azure": []}), {"az-payments": None, X: None}
        )


class TestChangeDataFeed(EndToEnd):
    """Checklist 6: delta.enableChangeDataFeed on the canonical tables."""

    def test_the_canonical_tables_have_change_data_feed(self) -> None:
        flags = {
            re.findall(r"`(\w+)`", t)[2]: on
            for t, on in self.platform.warehouse.change_data_feed.items()
        }
        for table in (
            XREF_TABLE,
            HISTORY_TABLE,
            CANONICAL_ENTITY_TABLE,
            CANONICAL_RELATIONSHIP_TABLE,
            SNAPSHOT_TABLE,
        ):
            self.assertTrue(flags[table], table)
        self.assertFalse(flags["azure_raw"])
        self.assertFalse(flags[DIM_ENTITY_TABLE])

    def test_a_canonical_table_without_it_stops_the_run_before_its_writes(self) -> None:
        platform = Platform()
        platform.sync(1)
        canonical = quoted("arch", SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE)
        platform.warehouse.change_data_feed[canonical] = False
        run_id, at = RUNS[2]
        platform.clock.now = at
        outcome = platform.build(EXECUTION_SYNC).publish(run_id, {"Azure": azure_records(2)})
        self.assertEqual(outcome.failed, "canonical_tombstone_sync")
        self.assertEqual([t.task for t in outcome.tasks][-1], "canonical_tombstone_sync")


class TestTombstones(EndToEnd):
    """Checklist 7: MERGED rows, collapsed chains, history, exclusions and Gold keys."""

    def chain(self) -> Tuple[str, str, str]:
        return (
            self.ids_after(2, "Azure", X),
            self.ids_after(2, "Collibra", Y),
            self.ids_after(2, "Entrio", Z),
        )

    def test_retired_ids_are_merged_with_the_end_of_their_chain(self) -> None:
        x, y, z = self.chain()
        canonical = self.platform.canonical()
        for retired in (x, y):
            self.assertEqual(canonical[retired]["record_status"], MERGED)
            self.assertEqual(canonical[retired]["surviving_enterprise_id"], z)
        self.assertEqual(canonical[z]["record_status"], ACTIVE)
        merges = [
            (e["retired_enterprise_id"], e["surviving_enterprise_id"], e["run_id"])
            for e in self.platform.history()
            if e["event_type"] == MERGE
        ]
        self.assertIn((x, y, RUNS[3][0]), merges)
        self.assertIn((y, z, RUNS[4][0]), merges)

    def test_a_steward_exclusion_splits_the_entity(self) -> None:
        payments = entity_of("ArchitectureAsCode", "aac-payments")
        self.assertEqual(self.ids_after(5, "ArchitectureAsCode", "aac-payments"), payments)
        azure, collibra = (
            self.ids_after(5, "Azure", "az-payments"),
            self.ids_after(5, "Collibra", "col-payments"),
        )
        self.assertNotEqual(azure, collibra)
        self.assertIn(payments, (azure, collibra))
        splits = [
            e
            for e in self.platform.history()
            if e["event_type"] == SPLIT and e["run_id"] == RUNS[5][0]
        ]
        self.assertEqual(len(splits), 1)
        self.assertEqual(splits[0]["retired_enterprise_id"], payments)

    def test_gold_facts_and_views_never_name_a_retired_id(self) -> None:
        x, _, z = self.chain()
        facts = [
            f
            for f in self.platform.table(SCHEMAS.gold, EXPOSURES_FACT_TABLE)
            if f["source_record_id"] == X
        ]
        self.assertEqual(
            {f["original_enterprise_entity_id"] for f in facts if f["batch_id"] == RUNS[1][0]}, {x}
        )
        self.assertEqual({f["enterprise_entity_id"] for f in facts}, {z})
        view = [r for r in self.platform.view(VIEW_EXPOSURES_CURRENT) if r["source_record_id"] == X]
        self.assertEqual({r["enterprise_entity_id"] for r in view}, {z})
        self.assertEqual(len(view), len(facts))
        current = {
            r["enterprise_entity_id"]: r["current_enterprise_entity_id"]
            for r in self.platform.view(VIEW_ENTITY_CURRENT)
        }
        self.assertEqual(current[x], z)
        self.assertEqual(len(current), len(self.platform.canonical()))
        merged = {i for i, r in self.platform.canonical().items() if r["record_status"] == MERGED}
        for row in self.platform.view(VIEW_RELATIONSHIPS_CURRENT):
            self.assertNotIn(row["source_enterprise_entity_id"], merged)
            self.assertNotIn(row["target_enterprise_entity_id"], merged)

    def test_relationships_and_the_dimension_follow_the_canonical_layer(self) -> None:
        payments = entity_of("ArchitectureAsCode", "aac-payments")
        ledger = self.platform.entity_id("ArchitectureAsCode", "aac-ledger")
        kinds = {
            r["relationship_type"]
            for r in self.platform.view(VIEW_RELATIONSHIPS_CURRENT)
            if r["source_enterprise_entity_id"] == payments
            and r["target_enterprise_entity_id"] == ledger
        }
        self.assertEqual(kinds, {"CONTAINS", "CONNECTS"})
        cache = self.ids_after(1, "Azure", "az-cache")
        versions = [
            r
            for r in self.platform.table(SCHEMAS.gold, DIM_ENTITY_TABLE)
            if r["enterprise_entity_id"] == cache
        ]
        names = [v["canonical_name"] for v in sorted(versions, key=lambda v: v["__START_AT"])]
        # Renamed in R2 and stale in R6: three versions, one of them open.
        self.assertEqual(names[:2], ["Cache", "Cache Primary"])
        self.assertEqual([v["record_status"] for v in versions if v["__END_AT"] is None], [STALE])

    def test_a_record_gone_from_its_source_leaves_its_entity_stale_not_deleted(self) -> None:
        cache = self.ids_after(1, "Azure", "az-cache")
        self.assertEqual(self.platform.canonical()[cache]["record_status"], STALE)
        statuses = {r["record_status"] for r in self.platform.canonical().values()}
        self.assertLessEqual(statuses, {ACTIVE, MERGED, STALE})

    def test_exclusions_are_the_stewards_table(self) -> None:
        exclusions = self.platform.table(SCHEMAS.silver_identity, EXCLUSIONS_TABLE)
        self.assertEqual(len(exclusions), 1)


class TestQuarantine(EndToEnd):
    """Checklist 8: malformed records quarantined with a reason, never dropped."""

    def test_every_malformed_record_is_kept_with_its_failure_reason(self) -> None:
        quarantine = [
            r
            for r in self.platform.table(SCHEMAS.silver_cleansed, "quarantine_items")
            if r["source_id"] == "Azure"
        ]
        # R1's quarantine rows passed retention in R6; R6 had none.
        self.assertEqual(quarantine, [])
        reasons = self.r1_quarantine
        self.assertEqual(len(reasons), 3)
        self.assertTrue(all(reason for reason in reasons))

    def test_a_row_that_breaks_an_expectation_is_quarantined_not_applied(self) -> None:
        legacy = self.platform.entity_id("ArchitectureAsCode", "aac-legacy")
        quarantined = {
            r["enterprise_entity_id"]: r["failure_reason"]
            for r in self.platform.table(SCHEMAS.silver_canonical, QUARANTINE_TABLE)
        }
        self.assertEqual(quarantined[legacy], "known_pattern_conformance")
        # Task 3 inserted it ACTIVE with no attributes, so it
        # reached the Gold views as a live entity.
        self.assertNotIn(legacy, self.platform.canonical())
        self.assertNotIn(
            legacy,
            {
                r["enterprise_entity_id"]
                for r in self.platform.table(SCHEMAS.silver_canonical, SNAPSHOT_TABLE)
            },
        )

    def test_retention_removes_only_batches_older_than_35_days(self) -> None:
        bronze = self.platform.table(SCHEMAS.bronze, "azure_raw")
        self.assertEqual({r["_ingest_batch_id"] for r in bronze}, {RUNS[6][0]})
        facts = self.platform.table(SCHEMAS.gold, EXPOSURES_FACT_TABLE)
        self.assertEqual({f["batch_id"] for f in facts}, {r for r, _ in RUNS.values()})


class TestFirstRunQuarantine(unittest.TestCase):
    """Checklist 8, as R1 leaves it: Bronze keeps every record, quarantine the bad ones."""

    def test_bronze_has_every_record_and_quarantine_the_unusable_ones(self) -> None:
        platform = Platform()
        platform.sync(1)
        bronze = platform.table(SCHEMAS.bronze, "azure_raw")
        self.assertEqual(len(bronze), len(azure_records(1)))
        quarantine = platform.table(SCHEMAS.silver_cleansed, "quarantine_items")
        self.assertEqual(len(quarantine), 3)
        self.assertTrue(all(row["failure_reason"] and row["raw_payload"] for row in quarantine))
        oversized = [r for r in quarantine if r["raw_record_id"] == "az-oversized"]
        self.assertEqual(len(oversized), 1)
        cleansed = {
            r["source_record_id"] for r in platform.table(SCHEMAS.silver_cleansed, "azure_clean")
        }
        self.assertNotIn("az-oversized", cleansed)


class TestQuarantinedUpdateKeepsItsRecordPresent(unittest.TestCase):
    """A record whose update is set aside is still in its source."""

    def setUp(self) -> None:
        self.platform = Platform()
        self.ingestor = BronzeSilverIngestor(
            cast(SqlWarehouseClient, self.platform.warehouse),
            cast(DatabricksStore, self.platform.volume),
            "arch",
            SCHEMAS,
            clock=self.platform.clock,
        )
        first: List[object] = [{"id": "vm-1", "name": "web"}, {"id": "vm-2", "name": "db"}]
        self.assertTrue(self.ingestor.ingest("Azure", RUNS[1][0], first).ok)

    def clean(self) -> Dict[str, Dict[str, Any]]:
        rows = self.platform.table(SCHEMAS.silver_cleansed, "azure_clean")
        return {str(r["source_record_id"]): r for r in rows}

    def test_its_cleansed_row_is_stamped_with_the_run_and_keeps_its_content(self) -> None:
        before = self.clean()["vm-1"]["content_hash"]
        second: List[object] = [{"id": "vm-1", "name": "web", "blob": OVERSIZED * 20}]
        self.assertTrue(self.ingestor.ingest("Azure", RUNS[2][0], second).ok)
        clean = self.clean()
        self.assertEqual(clean["vm-1"]["_ingest_batch_id"], RUNS[2][0])
        self.assertEqual(clean["vm-1"]["content_hash"], before)
        # A record the run did not carry at all is left on its old batch.
        self.assertEqual(clean["vm-2"]["_ingest_batch_id"], RUNS[1][0])

    def test_a_record_repeated_with_different_content_is_not_stamped(self) -> None:
        second: List[object] = [{"id": "vm-1", "name": "web"}, {"id": "vm-1", "name": "other"}]
        self.assertTrue(self.ingestor.ingest("Azure", RUNS[2][0], second).ok)
        self.assertEqual(self.clean()["vm-1"]["_ingest_batch_id"], RUNS[1][0])


class TestRewrittenTablesFollowTheirColumns(unittest.TestCase):
    """A table an earlier release created is rewritten by column name, once it has
    gained the columns added since."""

    WORK_TABLES = (
        (SCHEMAS.silver_identity, identity_resolution.KEYS_TABLE, "match_key"),
        (SCHEMAS.silver_identity, identity_resolution.SCOPE_TABLE, "enterprise_entity_id"),
        (SCHEMAS.silver_identity, tombstone.MERGE_SCOPE_TABLE, "surviving_held"),
        (SCHEMAS.gold, DQ_EXCEPTIONS_TABLE, "remediation_action"),
    )

    def test_a_table_lacking_a_column_gains_it_before_its_rewrite(self) -> None:
        platform = Platform()
        platform.sync(1)
        for schema, name, column in self.WORK_TABLES:
            platform.warehouse.columns[quoted("arch", schema, name)].remove(column)
        platform.sync(2)
        for schema, name, column in self.WORK_TABLES:
            with self.subTest(table=name):
                table = quoted("arch", schema, name)
                self.assertIn(column, platform.warehouse.columns[table])

    def test_every_rewrite_names_its_target_columns(self) -> None:
        statements = {
            identity_resolution.KEYS_TABLE: (
                identity_resolution.KEYS_REFRESH,
                identity_resolution.KEY_COLUMNS,
            ),
            identity_resolution.SCOPE_TABLE: (
                identity_resolution.SCOPE_REFRESH,
                identity_resolution.SCOPE_COLUMNS,
            ),
            tombstone.MERGE_SCOPE_TABLE: (
                tombstone.MERGE_SCOPE_REFRESH,
                tombstone.MERGE_SCOPE_COLUMNS,
            ),
        }
        for name, (statement, columns) in statements.items():
            with self.subTest(table=name):
                listed = ", ".join(column for column, _ in columns)
                self.assertRegex(statement, r"^INSERT OVERWRITE IDENTIFIER\(:\w+\) \(")
                self.assertIn(f") ({listed}) SELECT ", statement)


class TestTheWarehouseModelAnswersAsDatabricksDoes(unittest.TestCase):
    """The in-memory warehouse returns, hashes and unnests as the real one does, so
    a task that passes on it is not passing on a kinder engine."""

    def test_every_result_cell_is_text_or_null(self) -> None:
        platform = Platform()
        answered: List[List[List[Any]]] = []
        run = platform.warehouse.execute

        def execute(statement: str, params: Any = None) -> List[List[Any]]:
            rows = run(statement, params)
            answered.append(rows)
            return rows

        with patch.object(platform.warehouse, "execute", side_effect=execute):
            platform.sync(1)
            platform.sync(2, job=True)
        cells = [cell for rows in answered for row in rows for cell in row]
        self.assertGreater(len(cells), 100)
        self.assertEqual({type(cell) for cell in cells} - {str, type(None)}, set())
        self.assertEqual(result_cell(True), "true")
        self.assertEqual(result_cell(7), "7")
        self.assertEqual(result_cell(["a", None]), '["a",null]')

    def test_a_struct_is_hashed_as_its_json_without_its_null_fields(self) -> None:
        self.assertEqual(
            struct_json({"a": "x", "b": None, "c": "caf\u00e9", "d": 2}),
            '{"a":"x","c":"caf\u00e9","d":2}',
        )
        platform = Platform()
        platform.sync(1)
        exposure = platform.table(SCHEMAS.silver_cleansed, "exposures_clean")[0]
        expected = hashlib.sha256(
            json.dumps(
                {
                    name: exposure[name]
                    for name, _ in EXPOSURE_COLUMNS
                    if exposure[name] is not None
                },
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        ).hexdigest()
        facts = {f["exposure_fact_id"] for f in platform.table(SCHEMAS.gold, EXPOSURES_FACT_TABLE)}
        self.assertIn(expected, facts)

    def test_a_null_element_of_an_array_joins_nothing(self) -> None:
        self.assertIsNone(json_text(None))
        self.assertEqual(json_text({"a": 1}), '{"a":1}')
        platform = Platform()
        run_id, at = RUNS[1]
        platform.clock.now = at
        records: List[object] = [
            {"id": "a", "name": "A", "depth": 2, "source": "Azure", "connections": [None, "b"]},
            {"id": "b", "name": "B", "depth": 2, "source": "Azure", "connections": []},
        ]
        self.assertTrue(platform.orchestrator.publish(run_id, {"Azure": records}).ok)
        linked = [
            r
            for r in platform.table(SCHEMAS.silver_canonical, CANONICAL_RELATIONSHIP_TABLE)
            if r["relationship_type"] == "CONNECTS"
        ]
        self.assertEqual(len(linked), 1)
        self.assertEqual(linked[0]["target_enterprise_entity_id"], platform.entity_id("Azure", "b"))


class TestEmptySourceAndFinopsAging(unittest.TestCase):
    """An onboarded source or FinOps feed returning [] advances its watermark so its
    entities age to STALE after 7 days and stale current FinOps spend is cleared,
    while an excluded/unaccepted source keeps its entities ACTIVE."""

    def test_empty_accepted_source_ages_to_stale_and_clears_finops_while_excluded_does_not(
        self,
    ) -> None:
        from ardoq_sync.csdm import BUSINESS_APPLICATION_TYPE

        platform = Platform()
        run1_id = "20261101T000000Z-00000001"
        platform.clock.now = datetime(2026, 11, 1, tzinfo=timezone.utc)
        snow_app: Dict[str, Any] = {
            "id": "servicenow-app-77",
            "name": "Ledger Core",
            "depth": 2,
            "resource_type": BUSINESS_APPLICATION_TYPE,
            "extra_fields": {"dog_tag_apm": "APM00077"},
        }
        finops_rows: List[object] = [
            {
                "record_id": "cost-77",
                "fiscal_period": "2026-11",
                "currency_code": "USD",
                "actual_cost": "450.00",
                "dog_tag_apm": "APM00077",
            }
        ]
        r1 = platform.build(EXECUTION_SYNC).publish(
            run1_id,
            {
                "Azure": [{"id": "az-retired", "name": "Temp VM", "resource_type": "vm"}],
                "AWS": [{"id": "aws-withheld", "name": "Breaker VM", "resource_type": "vm"}],
                "ServiceNow": [snow_app],
            },
            finops={"ServiceNow": finops_rows},
        )
        self.assertTrue(r1.ok)
        az_id = platform.entity_id("Azure", "az-retired")
        aws_id = platform.entity_id("AWS", "aws-withheld")
        snow_id = platform.entity_id("ServiceNow", "servicenow-app-77")
        self.assertEqual(platform.canonical()[az_id]["record_status"], ACTIVE)
        self.assertEqual(platform.canonical()[aws_id]["record_status"], ACTIVE)
        self.assertEqual(len(platform.view(VIEW_FINOPS_CURRENT)), 1)
        self.assertEqual(platform.view(VIEW_FINOPS_CURRENT)[0]["enterprise_entity_id"], snow_id)

        # 9 days later (>= 7-day grace window), run via EXECUTION_JOB staging + job steps:
        # Azure legitimately returns [], ServiceNow FinOps legitimately returns [],
        # while AWS is withheld by the sync circuit breaker (absent from batches).
        run2_id = "20261110T000000Z-00000002"
        platform.clock.now = datetime(2026, 11, 10, tzinfo=timezone.utc)
        stager = platform.build(EXECUTION_JOB)
        staged_outcome = stager.publish(
            run2_id,
            {"Azure": [], "ServiceNow": [snow_app]},
            finops={"ServiceNow": []},
        )
        self.assertTrue(staged_outcome.ok)
        for task in CANONICAL_TASKS:
            self.assertTrue(platform.build(EXECUTION_JOB).run_task(task).ok, task)

        canonical = platform.canonical()
        self.assertEqual(canonical[az_id]["record_status"], STALE)
        self.assertEqual(canonical[snow_id]["record_status"], ACTIVE)
        # AWS was excluded/unaccepted in Run 2, so its entity stays ACTIVE.
        self.assertEqual(canonical[aws_id]["record_status"], ACTIVE)
        # An empty cost read says nothing about earlier costs: the Gold rows stay
        # until no run has reported them for 400 days (ADR 0023).
        self.assertEqual(len(platform.table(SCHEMAS.gold, FINOPS_FACT_TABLE)), 1)
        self.assertEqual(
            [row["enterprise_entity_id"] for row in platform.view(VIEW_FINOPS_CURRENT)],
            [snow_id],
        )


if __name__ == "__main__":
    unittest.main()
