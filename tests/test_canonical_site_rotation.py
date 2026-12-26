"""Where a workload is active, and how often it must move, in the canonical model
(ADR 0033), executed by DuckDB: the five survived attributes, who may supply them
and their types, the three expectations that quarantine an entity, a table created
before them gaining them by ALTER TABLE, and a change of placement opening no new
version of the entity dimension. The scenarios run the real five tasks on the
stateful warehouse of ``_fakewarehouse``.

Then the two ledgers Task 5 keeps of them: the placement of each application's
active workloads, the moves told from two placements, the soak of each move, the
signed envelope written before its rows, retention and re-pointing."""

import itertools
import json
import re
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple, cast
from unittest import mock

from _fakewarehouse import eval_cleansed_sql
from _fakewarehouse_state import result_cell
from test_canonical_ai_governance import AiScenario
from test_canonical_resolution_scenarios import DEFAULTS, SCHEMAS, START, Records
from test_canonical_servicenow import ServiceNowScenario, cloud, snow, system
from test_canonical_survivorship import PLAN, pivot_row, snapshot_row

from ardoq_sync import csdm, default_registries
from ardoq_sync.canonical import site_rotation as ledger
from ardoq_sync.canonical import site_rotation_moves as told
from ardoq_sync.canonical import site_rotation_upkeep as upkeep
from ardoq_sync.canonical import site_rotation_views as rotation
from ardoq_sync.canonical.bronze_silver import BronzeSilverIngestor
from ardoq_sync.canonical.data_quality import GoldDataQuality
from ardoq_sync.canonical.dq_exceptions import DQ_EXCEPTIONS_TABLE, EXCEPTIONS_REFRESH_OPENING
from ardoq_sync.canonical.genie_metric_views import site_rotation_metric_view
from ardoq_sync.canonical.gold_reconciliation import DIM_ENTITY_TABLE, LOG_MERGE, GoldReconciler
from ardoq_sync.canonical.identity_resolution import IdentityResolver
from ardoq_sync.canonical.identity_tables import EVOLVED_ATTRIBUTES
from ardoq_sync.canonical.layout import CANONICAL_ATTRIBUTES, EXECUTION_SYNC
from ardoq_sync.canonical.orchestrator import (
    CanonicalPipelineOrchestrator,
    DerivedChain,
    PublishOutcome,
)
from ardoq_sync.canonical.statements import COLUMN_COMMENTS, quoted
from ardoq_sync.canonical.survivorship import (
    CANONICAL_ENTITY_COLUMNS,
    CANONICAL_ENTITY_TABLE,
    ENTITY_ATTRIBUTES,
    ENTITY_RULES,
    QUARANTINE_TABLE,
    SNAPSHOT_COLUMNS,
    CanonicalSurvivorship,
    attribute_extraction,
    survived_extraction,
)
from ardoq_sync.canonical.tombstone import CanonicalTombstoneSynchronizer
from ardoq_sync.models import ResourceNode
from ardoq_sync.setting_parsers import RotationBounds
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.evidence import build_envelope, verify_envelope
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import Relation
from ardoq_sync.sync import rotation_posture as posture
from ardoq_sync.utils.exceptions import IntegrationError

PLACED: Dict[str, Any] = {
    "active_state": "active",
    "hosting_site": "eu-west-1",
    "hosting_unit": "eu-west-1a",
}


def extracted(name: str, value: Any, source: str = "aws") -> Any:
    document: Mapping[str, Any] = {} if value is None else {"extra_fields": {name: value}}
    return eval_cleansed_sql(
        attribute_extraction(source, name), [{"attributes_json": json.dumps(document)}]
    )[0]


class TestTheAttributes(unittest.TestCase):
    def test_the_five_are_the_last_canonical_attributes(self) -> None:
        self.assertEqual(
            rotation.ROTATION_ATTRIBUTES,
            (
                "active_state",
                "hosting_site",
                "hosting_unit",
                "rotation_max_interval_days",
                "rotation_min_soak_hours",
            ),
        )
        self.assertEqual(CANONICAL_ATTRIBUTES[-5:], rotation.ROTATION_ATTRIBUTES)
        self.assertEqual(ENTITY_ATTRIBUTES[-5:], rotation.ROTATION_ATTRIBUTES)
        self.assertEqual(EVOLVED_ATTRIBUTES[-5:], rotation.ROTATION_ATTRIBUTES)

    def test_the_names_and_states_are_the_ones_the_connectors_write(self) -> None:
        self.assertEqual(rotation.PLACEMENT_ATTRIBUTES, default_registries.PLACEMENT_ATTRIBUTES)
        self.assertEqual(rotation.ACTIVE_STATES, csdm.ACTIVE_STATES)
        self.assertEqual(set(rotation.ACTIVE_STATES), {"ACTIVE", "STANDBY", "STOPPED", "UNKNOWN"})

    def test_the_two_declared_bounds_are_bigint_and_the_rest_strings(self) -> None:
        for columns in (CANONICAL_ENTITY_COLUMNS, SNAPSHOT_COLUMNS):
            types = dict(columns)
            for name in rotation.ROTATION_ATTRIBUTES:
                with self.subTest(attribute=name):
                    expected = "BIGINT" if name in rotation.DECLARED_ATTRIBUTES else "STRING"
                    self.assertEqual(types[name], expected)

    def test_each_attribute_has_its_default_precedence(self) -> None:
        discovering = ["Azure", "AWS", "GCP", "OCI", "VMware", "Kubernetes", "Ansible", "IBM_ACE"]
        discovering.append("ServiceNow")
        self.assertEqual(list(rotation.PLACEMENT_SOURCES), discovering)
        for name in rotation.PLACEMENT_ATTRIBUTES:
            with self.subTest(attribute=name):
                self.assertEqual(DEFAULTS[name], discovering)
                self.assertEqual(list(PLAN.rule(name).sources), discovering)
                self.assertNotIn("ArchitectureAsCode", DEFAULTS[name])
        for name in rotation.DECLARED_ATTRIBUTES:
            with self.subTest(attribute=name):
                self.assertEqual(DEFAULTS[name], ["ArchitectureAsCode"])
                self.assertEqual(list(PLAN.rule(name).sources), list(rotation.DECLARED_SOURCES))

    def test_servicenow_is_the_last_source_of_a_region(self) -> None:
        self.assertEqual(DEFAULTS["region"][-1], "ServiceNow")
        self.assertEqual(
            DEFAULTS["region"][:-1],
            ["Azure", "AWS", "GCP", "OCI", "VMware", "Ansible", "IBM_ACE", "IBM_B2BI"]
            + ["ArchitectureAsCode", "Kubernetes"],
        )
        rule = PLAN.rule("region")
        both = snapshot_row(
            PLAN,
            pivot_row(**{rule.column("ArchitectureAsCode"): "eu", rule.column("ServiceNow"): "x"}),
        )
        alone = snapshot_row(PLAN, pivot_row(**{rule.column("ServiceNow"): "londondc1"}))
        self.assertEqual(
            (both["region"], both["_attr_provenance"]["region"]), ("eu", "ArchitectureAsCode")
        )
        self.assertEqual(
            (alone["region"], alone["_attr_provenance"]["region"]), ("londondc1", "ServiceNow")
        )

    def test_each_attribute_is_described(self) -> None:
        for name in rotation.ROTATION_ATTRIBUTES:
            with self.subTest(attribute=name):
                self.assertEqual(COLUMN_COMMENTS[name], rotation.ATTRIBUTE_COMMENTS[name])
                self.assertTrue(COLUMN_COMMENTS[name].isascii())


class TestExtraction(unittest.TestCase):
    def test_a_state_is_upper_cased_and_a_site_or_unit_cut_to_its_length(self) -> None:
        self.assertEqual(extracted("active_state", "standby"), "STANDBY")
        self.assertIsNone(extracted("active_state", None))
        self.assertIsNone(extracted("active_state", "  "))
        for name in ("hosting_site", "hosting_unit"):
            self.assertEqual(extracted(name, "eu-west-1a"), "eu-west-1a")
            self.assertEqual(extracted(name, "z" * 300), "z" * rotation.MAX_TEXT_LENGTH)

    def test_a_declared_bound_is_a_whole_number_or_null(self) -> None:
        for name in rotation.DECLARED_ATTRIBUTES:
            self.assertEqual(extracted(name, 180, "architectureascode"), 180)
            self.assertEqual(extracted(name, "24", "architectureascode"), 24)
            self.assertIsNone(extracted(name, "soon", "architectureascode"))
            self.assertIsNone(extracted(name, None, "architectureascode"))

    def test_a_declared_element_never_supplies_where_it_is_active(self) -> None:
        # Hydration gives a bound element its resource's placement, for Ardoq.
        for name, value in PLACED.items():
            with self.subTest(attribute=name):
                self.assertIsNone(extracted(name, value, "architectureascode"))
                self.assertIsNotNone(extracted(name, value, "vmware"))

    def test_a_servicenow_region_is_its_site_written_as_a_region(self) -> None:
        def region(document: Mapping[str, Any]) -> Any:
            return eval_cleansed_sql(
                survived_extraction("servicenow", "region"),
                [{"attributes_json": json.dumps(document), "region": "cleansed"}],
            )[0]

        self.assertEqual(region({"extra_fields": {"hosting_site": "London DC1"}}), "londondc1")
        # Without the site the flag adds, the CMDB supplies no region.
        self.assertIsNone(region({"extra_fields": {"location": "London DC1"}}))
        self.assertIsNone(region({}))
        self.assertEqual(survived_extraction("aws", "region"), "region")

    def test_data_quality_compares_the_region_a_cmdb_record_reports(self) -> None:
        # The consistency checks read what they read before the site was: a site is
        # not a region another source could disagree with.
        self.assertEqual(attribute_extraction("servicenow", "region"), "region")
        for token in ("aws", "vmware", "servicenow", "architectureascode"):
            for name in ("owner_email", "application_criticality", "dog_tag_apm"):
                with self.subTest(token=token, name=name):
                    self.assertEqual(
                        attribute_extraction(token, name), survived_extraction(token, name)
                    )


class TestSurvivedEntity(unittest.TestCase):
    scenario: AiScenario

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = AiScenario()
        cls.scenario.sync(
            0,
            {
                "AWS": [cloud("aws-1", "i-0aaa", **PLACED)],
                "ServiceNow": [
                    snow(
                        "rack-host",
                        "cmdb_ci_server",
                        active_state="STANDBY",
                        hosting_site="London DC1",
                        hosting_unit="Rack 12",
                    )
                ],
                "ArchitectureAsCode": [
                    system(
                        "payments",
                        rotation_max_interval_days=180,
                        rotation_min_soak_hours="24",
                        **PLACED,
                    )
                ],
            },
        )

    def test_a_discovered_resource_says_where_it_is_active(self) -> None:
        item = self.scenario.canonical("AWS", "aws-1")
        self.assertEqual(
            (item["active_state"], item["hosting_site"], item["hosting_unit"]),
            ("ACTIVE", "eu-west-1", "eu-west-1a"),
        )
        for name in rotation.PLACEMENT_ATTRIBUTES:
            self.assertEqual(item["_attr_provenance"][name], "AWS")
        for name in rotation.DECLARED_ATTRIBUTES:
            self.assertIsNone(item[name])
            self.assertEqual(item["_attr_provenance"][name], "NONE")

    def test_a_cmdb_item_supplies_its_placement_and_its_site_as_its_region(self) -> None:
        item = self.scenario.canonical("ServiceNow", "servicenow-rack-host")
        self.assertEqual(
            (item["active_state"], item["hosting_site"], item["hosting_unit"], item["region"]),
            ("STANDBY", "London DC1", "Rack 12", "londondc1"),
        )
        for name in (*rotation.PLACEMENT_ATTRIBUTES, "region"):
            self.assertEqual(item["_attr_provenance"][name], "ServiceNow")

    def test_a_declared_element_supplies_its_bounds_and_no_placement(self) -> None:
        item = self.scenario.canonical("ArchitectureAsCode", system("payments").id)
        self.assertEqual(
            (item["rotation_max_interval_days"], item["rotation_min_soak_hours"]), (180, 24)
        )
        for name in rotation.DECLARED_ATTRIBUTES:
            self.assertEqual(item["_attr_provenance"][name], "ArchitectureAsCode")
        for name in rotation.PLACEMENT_ATTRIBUTES:
            self.assertIsNone(item[name])
            self.assertEqual(item["_attr_provenance"][name], "NONE")


class TestQuarantine(unittest.TestCase):
    def test_each_rule_is_an_expectation_on_every_row(self) -> None:
        for name in rotation.ROTATION_RULES:
            self.assertEqual(ENTITY_RULES[name], rotation.ROTATION_RULES[name])
        self.assertEqual(
            set(rotation.ROTATION_RULES),
            {"known_active_state", "rotation_interval_in_range", "rotation_soak_in_range"},
        )

    def test_a_value_outside_its_range_quarantines_the_entity(self) -> None:
        cases: Tuple[Tuple[str, List[object], str], ...] = (
            ("AWS", [cloud("aws-1", "i-0aaa", active_state="draining")], "known_active_state"),
            (
                "ArchitectureAsCode",
                [system("a", rotation_max_interval_days=0)],
                "rotation_interval_in_range",
            ),
            (
                "ArchitectureAsCode",
                [system("a", rotation_max_interval_days=3651)],
                "rotation_interval_in_range",
            ),
            (
                "ArchitectureAsCode",
                [system("a", rotation_min_soak_hours=-1)],
                "rotation_soak_in_range",
            ),
            (
                "ArchitectureAsCode",
                [system("a", rotation_min_soak_hours=8761)],
                "rotation_soak_in_range",
            ),
        )
        for source, records, rule in cases:
            with self.subTest(rule=rule, record=records):
                scenario = AiScenario()
                scenario.sync(0, {source: records})
                quarantined = scenario.table(SCHEMAS.silver_canonical, QUARANTINE_TABLE)
                self.assertEqual(len(quarantined), 1, quarantined)
                self.assertEqual(quarantined[0]["failure_reason"], rule)
                self.assertEqual(
                    scenario.table(SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE), []
                )

    def test_each_state_and_the_bounds_survive(self) -> None:
        scenario = AiScenario()
        scenario.sync(
            0,
            {
                "AWS": [
                    cloud(f"aws-{state}", f"i-{n}", active_state=state)
                    for n, state in enumerate(rotation.ACTIVE_STATES)
                ],
                "ArchitectureAsCode": [
                    system("low", rotation_max_interval_days=1, rotation_min_soak_hours=0),
                    system("high", rotation_max_interval_days=3650, rotation_min_soak_hours=8760),
                ],
            },
        )
        self.assertEqual(scenario.table(SCHEMAS.silver_canonical, QUARANTINE_TABLE), [])
        self.assertEqual(
            len(scenario.table(SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE)),
            len(rotation.ACTIVE_STATES) + 2,
        )


class TestSchemaEvolution(unittest.TestCase):
    def test_a_table_created_before_the_attributes_gains_them(self) -> None:
        scenario = AiScenario()
        canonical = quoted("arch", SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE)
        old = tuple(c for c in CANONICAL_ENTITY_COLUMNS if c[0] not in rotation.ROTATION_ATTRIBUTES)
        scenario.warehouse.execute(
            "CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) ("
            + ", ".join(f"{name} {kind}" for name, kind in old)
            + ") COMMENT 'old' TBLPROPERTIES ('delta.enableChangeDataFeed' = 'true')",
            {"table": canonical},
        )
        kept: Dict[str, Any] = {name: None for name, _ in old}
        kept.update(enterprise_entity_id="ent-old", canonical_name="Old", record_status="ACTIVE")
        scenario.warehouse.tables[canonical].append(kept)
        scenario.warehouse._dirty_from_python.add(canonical)  # pyright: ignore[reportPrivateUsage]
        scenario.sync(0, {"AWS": [cloud("aws-1", "i-0aaa", **PLACED)]})
        self.assertEqual(
            scenario.warehouse.columns[canonical][len(old) :], list(rotation.ROTATION_ATTRIBUTES)
        )
        before = next(
            r
            for r in scenario.table(SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE)
            if r["enterprise_entity_id"] == "ent-old"
        )
        self.assertEqual(before["canonical_name"], "Old")
        self.assertEqual([before[name] for name in rotation.ROTATION_ATTRIBUTES], [None] * 5)
        self.assertEqual(scenario.canonical("AWS", "aws-1")["hosting_unit"], "eu-west-1a")


class TestTheDimensionKeepsNoHistoryOfPlacement(unittest.TestCase):
    def versions(self, scenario: AiScenario, entity: str) -> List[Dict[str, Any]]:
        return [
            r
            for r in scenario.table(SCHEMAS.gold, DIM_ENTITY_TABLE)
            if r["enterprise_entity_id"] == entity
        ]

    def test_a_move_a_new_state_and_a_lost_reading_open_no_version(self) -> None:
        scenario = AiScenario()
        scenario.sync(0, {"AWS": [cloud("aws-1", "i-0aaa", **PLACED)]})
        entity = scenario.entity("AWS", "aws-1")
        self.assertEqual(len(self.versions(scenario, entity)), 1)
        moved = dict(PLACED, active_state="STANDBY", hosting_unit="eu-west-1b")
        scenario.sync(1, {"AWS": [cloud("aws-1", "i-0aaa", **moved)]})
        self.assertEqual(scenario.canonical("AWS", "aws-1")["hosting_unit"], "eu-west-1b")
        self.assertEqual(scenario.canonical("AWS", "aws-1")["active_state"], "STANDBY")
        self.assertEqual(len(self.versions(scenario, entity)), 1)
        # The source no longer says where: the provenance of the three changes too.
        scenario.sync(2, {"AWS": [cloud("aws-1", "i-0aaa")]})
        current = scenario.canonical("AWS", "aws-1")
        self.assertEqual(current["_attr_provenance"]["hosting_unit"], "NONE")
        self.assertEqual(len(self.versions(scenario, entity)), 1)

    def test_a_declared_bound_and_any_other_attribute_still_open_one(self) -> None:
        scenario = AiScenario()
        scenario.sync(0, {"ArchitectureAsCode": [system("payments")]})
        entity = scenario.entity("ArchitectureAsCode", system("payments").id)
        scenario.sync(
            1, {"ArchitectureAsCode": [system("payments", rotation_max_interval_days=90)]}
        )
        versions = self.versions(scenario, entity)
        self.assertEqual(len(versions), 2)
        self.assertEqual(
            sorted(str(v["rotation_max_interval_days"]) for v in versions), ["90", "None"]
        )


# --- The ledgers ----------------------------------------------------------

SIGNING_KEY = "k" * 32
APP = "APM00001"
HOUR = 1 / 24


def batch(hours: float) -> str:
    return (START + timedelta(hours=hours)).strftime("%Y%m%dT%H%M%SZ") + "-0123abcd"


def when(hours: float) -> str:
    """The time of ``batch(hours)`` as the stand-in holds a timestamp in a table."""
    return (START + timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%S")


def answered(hours: float) -> str:
    """The time of ``batch(hours)`` as a SQL warehouse answers a timestamp in a
    result, which is the text the engine reads back and writes into evidence."""
    return (START + timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def application(tag: str = APP, **extra: Any) -> ResourceNode:
    return snow(
        f"app-{tag}",
        "BusinessApplication",
        dog_tag_apm=tag,
        csdm_class="Business Application",
        **extra,
    )


def workload(
    record: str,
    site: Optional[str],
    unit: Optional[str] = None,
    state: str = "active",
    tag: Optional[str] = APP,
) -> ResourceNode:
    """An AWS instance: a cloud workload, so its site is a region."""
    placement = {"active_state": state, "hosting_site": site, "hosting_unit": unit}
    extra = {"dog_tag_apm": tag, **placement}
    return cloud(record, f"i-{record}", **{k: v for k, v in extra.items() if v is not None})


def machine(record: str, unit: str, site: str = "DC1", tag: str = APP) -> ResourceNode:
    """A virtual machine vCenter reports: its unit names a cluster and an ESXi host."""
    return ResourceNode(
        id=f"vmware-{record}",
        name=record,
        depth=3,
        source="VMware",
        resource_type="VMwareVirtualMachine",
        extra_fields={
            "vmware_id": record,
            "dog_tag_apm": tag,
            "active_state": "ACTIVE",
            "hosting_site": site,
            "hosting_unit": unit,
        },
    )


class EvidenceFiles:
    """An evidence store in memory: real envelopes, written once and read back."""

    def __init__(self, statements: List[str]) -> None:
        self.files: Dict[str, str] = {}
        self.failing = False
        # The statements the warehouse had run when each envelope was written.
        self.written_after: List[int] = []
        self._statements = statements

    def write_evidence(
        self, category: str, source: str, content: Dict[str, Any], signing_key: Optional[str] = None
    ) -> str:
        if self.failing:
            raise IntegrationError("Storage Error: the volume is read-only.")
        created = datetime(2026, 11, 1, tzinfo=timezone.utc) + timedelta(seconds=len(self.files))
        envelope = build_envelope(category, source, content, created, signing_key)
        name = f"{len(self.files):04d}_{envelope['sha256'][:12]}.json"
        path = f"/Volumes/arch/evidence/{category}/{name}"
        self.files[path] = json.dumps(envelope, sort_keys=True)
        self.written_after.append(len(self._statements))
        return path

    def read_evidence(self, path: str) -> str:
        return self.files[path]

    def envelopes(self, category: str = ledger.EVIDENCE_CATEGORY) -> List[Dict[str, Any]]:
        held = [json.loads(text) for text in self.files.values()]
        return [envelope for envelope in held if envelope["category"] == category]


class RotationScenario(ServiceNowScenario):
    """The five tasks with Task 5's ledgers, a batch at any hour after the start."""

    # Whether Task 5 also writes the data quality findings.
    quality = False

    def __init__(
        self, signing_key: Optional[str] = SIGNING_KEY, bounds: Optional[RotationBounds] = None
    ) -> None:
        super().__init__()
        self.files = EvidenceFiles(self.warehouse.executed)
        self.store: Optional[EvidenceFiles] = self.files
        self.signing_key = signing_key
        self.bounds = bounds or RotationBounds()

    def ledger(self) -> ledger.SiteRotationLedger:
        client = cast(SqlWarehouseClient, self.warehouse)
        return ledger.SiteRotationLedger(
            client, "arch", SCHEMAS, self.store, self.signing_key, self.bounds
        )

    def at(
        self, hours: float, batches: Records, finops: Optional[Records] = None
    ) -> PublishOutcome:
        self.now = START + timedelta(hours=hours)
        client = cast(SqlWarehouseClient, self.warehouse)
        store = cast(DatabricksStore, self.volume)
        self.resolver = IdentityResolver(
            client, store, "arch", SCHEMAS, self.match_registry, clock=self.clock
        )
        kept = self.ledger()
        orchestrator = CanonicalPipelineOrchestrator(
            client,
            store,
            "arch",
            SCHEMAS,
            ingestor=BronzeSilverIngestor(client, store, "arch", SCHEMAS, clock=self.clock),
            resolver=self.resolver,
            tombstones=CanonicalTombstoneSynchronizer(
                client, store, "arch", SCHEMAS, clock=self.clock
            ),
            survivorship=CanonicalSurvivorship(client, "arch", SCHEMAS, DEFAULTS, clock=self.clock),
            gold=GoldReconciler(
                client,
                "arch",
                SCHEMAS,
                clock=self.clock,
                derived=(
                    DerivedChain(kept, GoldDataQuality(client, "arch", SCHEMAS, rotation=True))
                    if self.quality
                    else DerivedChain(kept)
                ),
                ledger=kept,
            ),
            execution=EXECUTION_SYNC,
        )
        return orchestrator.publish(batch(hours), batches, finops=finops)

    def run(self, hours: float, *workloads: ResourceNode) -> None:
        """A batch of the application and ``workloads``, by their sources."""
        batches: Dict[str, List[object]] = {"ServiceNow": [application()]}
        for node in workloads:
            batches.setdefault(node.source, []).append(node)
        outcome = self.at(hours, batches)
        assert outcome.ok, outcome

    def placement(self, hours: Optional[float] = None) -> List[Dict[str, Any]]:
        rows = self.table(SCHEMAS.gold, rotation.PLACEMENT_TABLE)
        return [r for r in rows if hours is None or r["batch_id"] == batch(hours)]

    def rotations(self) -> List[Dict[str, Any]]:
        rows = self.table(SCHEMAS.gold, rotation.ROTATIONS_TABLE)
        return sorted(rows, key=lambda r: (r["observed_at"], r["to_site"], str(r["to_unit"])))

    def moved(self) -> List[Tuple[str, Optional[str], Optional[str]]]:
        return [(r["rotation_type"], r["from_site"], r["to_site"]) for r in self.rotations()]


class TestPlacement(unittest.TestCase):
    scenario: RotationScenario

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = RotationScenario()
        rack = snow(
            "rack-host",
            "cmdb_ci_server",
            dog_tag_apm=APP,
            active_state="ACTIVE",
            hosting_site="London DC1",
            hosting_unit="Rack 12",
        )
        cls.scenario.run(
            0,
            workload("w1", "eu-west-1", "eu-west-1a"),
            workload("standby", "eu-west-2", state="standby"),
            workload("stopped", "eu-west-2", state="stopped"),
            workload("unknown", "eu-west-2", state="unknown"),
            workload("untagged", "eu-west-2", tag=None),
            workload("nowhere", None),
            machine("vm-1", "cluster-a/esx-01.corp (host-11)"),
            machine("vm-2", "esx-02.corp (host-12)"),
            rack,
        )

    def rows(self) -> Dict[str, Dict[str, Any]]:
        names = {
            self.scenario.entity(source, record): record
            for source, record in (
                ("AWS", "w1"),
                ("VMware", "vmware-vm-1"),
                ("VMware", "vmware-vm-2"),
                ("ServiceNow", "servicenow-rack-host"),
            )
        }
        return {
            names.get(row["workload_enterprise_entity_id"], "?"): row
            for row in self.scenario.placement()
        }

    def test_both_ledgers_are_created_with_their_columns(self) -> None:
        for name, columns in (
            (rotation.PLACEMENT_TABLE, ledger.PLACEMENT_COLUMNS),
            (rotation.ROTATIONS_TABLE, ledger.ROTATION_COLUMNS),
        ):
            table = quoted("arch", SCHEMAS.gold, name)
            self.assertEqual(self.scenario.warehouse.columns[table], [c for c, _ in columns])
            for column, _ in columns:
                self.assertIn(column, ledger.COLUMN_COMMENTS)

    def test_each_active_workload_of_the_application_has_one_row(self) -> None:
        rows = self.rows()
        self.assertEqual(sorted(rows), ["servicenow-rack-host", "vmware-vm-1", "vmware-vm-2", "w1"])
        app = self.scenario.entity("ServiceNow", f"servicenow-app-{APP}")
        for row in rows.values():
            self.assertEqual(
                (row["batch_id"], row["dog_tag_apm"], row["app_enterprise_entity_id"]),
                (batch(0), APP, app),
            )
            self.assertEqual(row["observed_at"], when(0))
            self.assertIsNone(row["reconciled_at"])
            self.assertRegex(row["placement_id"], "^[0-9a-f]{64}$")
        self.assertEqual(len({row["placement_id"] for row in rows.values()}), 4)

    def test_a_cloud_site_is_a_region_and_any_other_a_datacenter(self) -> None:
        rows = self.rows()
        found = {
            name: (row["source_system"], row["site_id"], row["site_kind"])
            for name, row in rows.items()
        }
        self.assertEqual(
            found,
            {
                "w1": ("AWS", "eu-west-1", "REGION"),
                "vmware-vm-1": ("VMware", "DC1", "DATACENTER"),
                "vmware-vm-2": ("VMware", "DC1", "DATACENTER"),
                "servicenow-rack-host": ("ServiceNow", "London DC1", "DATACENTER"),
            },
        )

    def test_the_zone_and_the_host_are_read_from_the_unit(self) -> None:
        # A rack, like a machine of Ansible or IBM ACE, is no zone: one added or
        # replaced is not a move.
        rows = self.rows()
        found = {
            name: (row["zone_id"], row["esxi_host_id"], row["esxi_host_name"])
            for name, row in rows.items()
        }
        self.assertEqual(
            found,
            {
                "w1": ("eu-west-1a", None, None),
                "vmware-vm-1": ("cluster-a", "host-11", "esx-01.corp"),
                "vmware-vm-2": (None, "host-12", "esx-02.corp"),
                "servicenow-rack-host": (None, None, None),
            },
        )
        self.assertEqual({row["active_state"] for row in rows.values()}, {"ACTIVE"})

    def test_a_batch_reconciled_again_adds_no_row(self) -> None:
        before = len(self.scenario.placement())
        self.scenario.ledger().reconcile(batch(0), START)
        self.assertEqual(len(self.scenario.placement()), before)
        self.assertEqual(self.scenario.rotations(), [])
        self.assertEqual(self.scenario.files.envelopes(), [])


A, B, C = ("eu-west-1",), ("eu-west-2",), ("eu-west-3",)


def stated(*sites: str, source: str = "aws") -> str:
    """A ``stated_sites`` value: ``source`` gave a state at each of ``sites``."""
    return json.dumps({"sites": [f"{source}|{site}" for site in sites]})


def regions(
    counts: Mapping[Tuple[str, ...], int],
    held: Mapping[Tuple[str, ...], int] = {},
    sites: Tuple[str, ...] = ("eu-west-1", "eu-west-2", "eu-west-3"),
    unknown: Mapping[Tuple[str, ...], int] = {},
    switched: Mapping[Tuple[str, ...], int] = {},
) -> told.Placed:
    """An application active at the regions ``counts`` names, with the workloads of
    each the other batch also held, those of each whose state is not known, those of
    each the other batch holds as another source read them, and the regions the
    sources gave a state at."""
    rows = [
        [APP, "ENT-app", "b0", site, "REGION", None, None, "aws", n, held.get((site,), 0)]
        + [n - unknown.get((site,), 0), n - switched.get((site,), 0), stated(*sites)]
        for (site,), n in counts.items()
    ]
    return told.placed(rows).get(APP, told.Placed())


def changes(cur: Mapping[Tuple[str, ...], int], prev: Mapping[Tuple[str, ...], int]) -> Any:
    return told.changes(regions(cur), regions(prev), 0)


class TestTellingMoves(unittest.TestCase):
    def test_an_unchanged_set_and_a_first_or_an_empty_one_are_no_move(self) -> None:
        self.assertEqual(changes({A: 2, B: 1}, {A: 1, B: 5}), [])
        self.assertEqual(changes({A: 2}, {}), [])
        self.assertEqual(changes({}, {A: 2}), [])

    def test_a_new_member_is_a_move_from_the_one_that_left(self) -> None:
        self.assertEqual(changes({B: 1}, {A: 1}), [(A, B)])
        # Two left: from the one that held the most workloads, then by name.
        self.assertEqual(changes({C: 1}, {A: 1, B: 4}), [(B, C)])
        self.assertEqual(changes({C: 1}, {A: 2, B: 2}), [(A, C)])

    def test_a_new_member_with_none_gone_is_a_move_from_the_fullest(self) -> None:
        self.assertEqual(changes({A: 1, B: 3, C: 1}, {A: 1, B: 3}), [(B, C)])

    def test_a_drain_is_a_move_to_the_fullest_that_remains(self) -> None:
        self.assertEqual(changes({B: 2, C: 5}, {A: 1, B: 2, C: 1}), [(A, C)])

    def test_a_site_the_sources_only_now_reach_is_no_move(self) -> None:
        # A region, an account, a source or a source that failed: read for the first time.
        before = regions({A: 1}, sites=("eu-west-1",))
        self.assertEqual(told.changes(regions({A: 1, B: 1}), before, 0), [])
        self.assertEqual(told.changes(regions({B: 1}, sites=("eu-west-2",)), before, 0), [])
        # Seen to leave the region it held, it moved: the new region counts with it.
        self.assertEqual(told.changes(regions({B: 1}), before, 0), [(A, B)])
        # Once a source gave a state there, standby or stopped, reaching it is a move.
        self.assertEqual(told.changes(regions({A: 1, B: 1}), regions({A: 1}), 0), [(A, B)])

    def test_a_site_the_sources_no_longer_state_is_not_left(self) -> None:
        # The flag off for a source read again, or a source that lost its states.
        after = regions({A: 1}, sites=("eu-west-1",))
        self.assertEqual(told.changes(after, regions({A: 1, B: 1}), 0), [])
        self.assertEqual(told.changes(regions({A: 1}), regions({A: 1, B: 1}), 0), [(B, A)])

    def test_a_site_only_now_reached_beside_a_drain_is_not_its_destination(self) -> None:
        # One region drains while a source reports another for the first time: the
        # drain goes to the region that remains, not to the one only now reached.
        before = regions({A: 1, B: 1}, sites=("eu-west-1", "eu-west-2"))
        self.assertEqual(told.changes(regions({B: 1, C: 1}), before, 0), [(A, B)])
        # With every earlier region left, the one only now reached is where it went.
        self.assertEqual(told.changes(regions({C: 1}), before, 0), [(A, C)])

    def test_a_workload_that_moved_is_a_move_whatever_the_sources_reach(self) -> None:
        cur = regions({B: 1}, held={B: 1}, sites=("eu-west-2",))
        prev = regions({A: 1}, held={A: 1}, sites=("eu-west-1",))
        self.assertEqual(told.changes(cur, prev, 0), [(A, B)])

    def test_a_site_held_only_by_workloads_another_source_read_is_neither_left_nor_reached(
        self,
    ) -> None:
        # Two entities placed apart turned out to be one, read by another source now:
        # the site it is not at is not left, though a source still gives a state there.
        prev = regions({A: 1, B: 1}, switched={A: 1, B: 1})
        self.assertEqual(told.changes(regions({B: 1}, switched={B: 1}), prev, 0), [])
        self.assertEqual(
            told.changes(regions({A: 1, B: 1}, switched={B: 1}), regions({A: 1}), 0), []
        )
        # A workload the same source reads leaves it as before.
        self.assertEqual(
            told.changes(regions({B: 1}), regions({A: 1, B: 1}, switched={B: 1}), 0), [(A, B)]
        )

    def test_a_site_two_sources_place_is_a_region_whichever_row_comes_first(self) -> None:
        sites = stated("eu-west-1", "eu-west-2")
        first = [APP, "ENT-app", "b1", "eu-west-1", "REGION", None, None, "aws", 1, 1, 1, 1, sites]
        second = [*first[:4], "DATACENTER", None, None, "ServiceNow", *first[8:]]
        prior = [APP, "ENT-app", "b0", "eu-west-2", "REGION", None, None, "aws", 2, 2, 2, 2, sites]
        before = told.placed([prior])[APP]
        found: Set[Tuple[str, str]] = set()
        for order in ((first, second), (second, first)):
            _, rows = told.moves(APP, told.placed(list(order))[APP], before, 4)
            found |= {(r["rotation_type"], r["rotation_id"]) for r in rows}
        self.assertEqual([kind for kind, _ in found], ["REGION_FAILOVER"])

    def test_below_the_sites_only_the_sites_active_in_both_are_compared(self) -> None:
        before = self.placed(("DC1", "DATACENTER", "cluster-a", "host-11", 2), sites=("DC1",))
        # A datacenter only now reached, with its own cluster and host: no move at all.
        after = self.placed(
            ("DC1", "DATACENTER", "cluster-a", "host-11", 2),
            ("DC2", "DATACENTER", "cluster-b", "host-21", 1),
        )
        self.assertEqual(told.moves(APP, after, before, 4), (None, []))

    def placed(
        self,
        *rows: Tuple[str, str, Optional[str], Optional[str], int],
        sites: Tuple[str, ...] = ("DC1", "DC2", "eu-west-1"),
    ) -> told.Placed:
        held = [
            [APP, "ENT-app", "b0", *row[:4], "vmware", row[4], 0, row[4], row[4]]
            + [stated(*sites, source="vmware")]
            for row in rows
        ]
        return told.placed(held)[APP]

    def test_only_the_first_level_that_changed_is_told(self) -> None:
        before = self.placed(("DC1", "DATACENTER", "cluster-a", "host-11", 2))
        site = self.placed(("DC2", "DATACENTER", "cluster-b", "host-21", 2))
        zone = self.placed(("DC1", "DATACENTER", "cluster-b", "host-21", 2))
        host = self.placed(("DC1", "DATACENTER", "cluster-a", "host-12", 2))
        expected = (
            (site, 0, "DATACENTER_SWITCHOVER", (None, None)),
            (zone, 1, "ZONE_ROTATION", ("cluster-a", "cluster-b")),
            (host, 2, "ESXI_HOST_ROTATION", ("host-11", "host-12")),
        )
        for cur, level, kind, units in expected:
            with self.subTest(kind=kind):
                found, rows = told.moves(APP, cur, before, 4)
                self.assertEqual(found, level)
                self.assertEqual([r["rotation_type"] for r in rows], [kind])
                self.assertEqual((rows[0]["from_unit"], rows[0]["to_unit"]), units)
                self.assertEqual(tuple(rows[0]), told.MOVE_NAMES)
                self.assertEqual(
                    (rows[0]["prior_batch_id"], rows[0]["active_workload_count"]), ("b0", 2)
                )
        self.assertEqual(told.moves(APP, before, before, 4), (None, []))

    def test_the_kind_of_a_site_move_is_its_destination(self) -> None:
        before = self.placed(("DC1", "DATACENTER", None, None, 1))
        cloud_site = self.placed(("eu-west-1", "REGION", "eu-west-1a", None, 1))
        _, rows = told.moves(APP, cloud_site, before, 0)
        self.assertEqual(rows[0]["rotation_type"], "REGION_FAILOVER")
        self.assertEqual((rows[0]["site_kind"], rows[0]["min_soak_hours"]), ("REGION", 0))

    def test_the_row_id_is_a_digest_of_the_move_and_the_batch_it_is_told_from(self) -> None:
        before = regions({A: 1})
        after = regions({B: 1})
        first = told.moves(APP, after, before, 4)[1][0]["rotation_id"]
        self.assertRegex(first, "^[0-9a-f]{64}$")
        # Whichever batch finds it, a move from the same placement is the same move.
        self.assertEqual(told.moves(APP, after, before, 4)[1][0]["rotation_id"], first)
        earlier = regions({A: 1})
        earlier.batch = "b9"
        self.assertNotEqual(told.moves(APP, after, earlier, 4)[1][0]["rotation_id"], first)
        self.assertNotEqual(told.moves("APM00002", after, before, 4)[1][0]["rotation_id"], first)

    def test_a_stated_sites_value_that_cannot_be_read_states_nothing(self) -> None:
        for value in (None, "not json", "[]", '{"sites": "eu-west-1"}', '{"other": []}'):
            with self.subTest(value=value):
                row = [APP, "ENT-app", "b0", "eu-west-1", "REGION", None, None, "aws", 1, 0, 1, 1]
                row.append(value)
                self.assertEqual(told.placed([row])[APP].stated, frozenset())


class TestRecordedMoves(unittest.TestCase):
    def test_a_site_its_drain_and_its_restoration_are_two_moves(self) -> None:
        scenario = RotationScenario()
        one, two = "eu-west-1", "eu-west-2"
        scenario.run(0, workload("w1", one), workload("w2", one))
        self.assertEqual(scenario.moved(), [])
        scenario.run(4, workload("w1", one), workload("w2", one))
        self.assertEqual(scenario.moved(), [])
        # A second site beside the first, the first drained, then restored: the
        # drain is the first move going on, not a move of its own.
        scenario.run(8, workload("w1", two), workload("w2", one))
        scenario.run(12, workload("w1", two), workload("w2", two))
        scenario.run(16, workload("w1", two), workload("w2", one))
        kind = "REGION_FAILOVER"
        self.assertEqual(scenario.moved(), [(kind, one, two), (kind, two, one)])
        rows = scenario.rotations()
        self.assertEqual([r["active_workload_count"] for r in rows], [1, 1])
        self.assertEqual([r["batch_id"] for r in rows], [batch(8), batch(16)])
        self.assertEqual([r["prior_batch_id"] for r in rows], [batch(4), batch(12)])
        # The first ran at its destination until the second: confirmed, then frozen.
        self.assertEqual((rows[0]["soak_duration_hours"], rows[0]["soak_batch_count"]), (8.0, 3))
        self.assertEqual(rows[0]["soak_frozen_at"], when(16))
        app = scenario.entity("ServiceNow", f"servicenow-app-{APP}")
        self.assertEqual({r["app_enterprise_entity_id"] for r in rows}, {app})
        self.assertEqual({r["dog_tag_apm"] for r in rows}, {APP})

    def failing(self, scenario: RotationScenario, failed: str) -> Any:
        real = scenario.warehouse.execute

        def execute(statement: str, *args: Any, **kwargs: Any) -> Any:
            if statement == failed:
                raise IntegrationError("Warehouse Error: the statement timed out.")
            return real(statement, *args, **kwargs)

        return mock.patch.object(scenario.warehouse, "execute", side_effect=execute)

    def test_a_batch_whose_moves_failed_is_finished_before_the_next_is_compared(self) -> None:
        one, two = "eu-west-1", "eu-west-2"
        kind = "REGION_FAILOVER"
        for later, expected in (
            (two, [(kind, one, two)]),
            (one, [(kind, one, two), (kind, two, one)]),
        ):
            with self.subTest(later=later):
                scenario = ComplianceScenario()
                scenario.run(0, workload("w1", one))
                moved = {"ServiceNow": [application()], "AWS": [workload("w1", two)]}
                with (
                    self.failing(scenario, ledger.ROTATIONS_INSERT),
                    self.assertLogs("ardoq_sync.canonical.gold_reconciliation", "ERROR"),
                ):
                    self.assertFalse(scenario.at(4, moved).ok)
                # The placement is written first: the batch is held, its move is not.
                self.assertEqual((len(scenario.placement(4)), scenario.rotations()), (1, []))
                scenario.run(8, workload("w1", later))
                rows = scenario.rotations()
                self.assertEqual(scenario.moved(), expected)
                self.assertEqual(rows[0]["batch_id"], batch(4))
                if later == two:
                    self.assertEqual(
                        (rows[0]["soak_duration_hours"], rows[0]["soak_frozen_at"]), (4.0, None)
                    )
                    self.assertEqual(
                        [
                            f
                            for f in scenario.findings()
                            if f[0] == rotation.UNCONFIRMED_SHORT_SOAK_ROTATION
                        ],
                        [],
                    )
                else:
                    # The failback is a row of its own, told from the failed batch.
                    self.assertEqual(
                        (rows[1]["batch_id"], rows[1]["prior_batch_id"]), (batch(8), batch(4))
                    )
                    self.assertEqual(
                        (rows[0]["soak_duration_hours"], rows[0]["soak_frozen_at"]), (0.0, when(8))
                    )

    def test_every_batch_placed_since_the_last_finished_is_finished_oldest_first(
        self,
    ) -> None:
        scenario = RotationScenario()
        one, two = "eu-west-1", "eu-west-2"
        scenario.run(0, workload("w1", one))
        for hours, site in ((4, two), (8, one)):
            moved = {"ServiceNow": [application()], "AWS": [workload("w1", site)]}
            with (
                self.failing(scenario, ledger.ROTATIONS_INSERT),
                self.assertLogs("ardoq_sync.canonical.gold_reconciliation", "ERROR"),
            ):
                self.assertFalse(scenario.at(hours, moved).ok)
        self.assertEqual((len(scenario.placement(8)), scenario.rotations()), (1, []))
        scenario.run(12, workload("w1", one))
        kind = "REGION_FAILOVER"
        # Both failed batches are finished, each as of its own placement: the
        # switchover and the failback are both kept.
        self.assertEqual(scenario.moved(), [(kind, one, two), (kind, two, one)])
        rows = scenario.rotations()
        self.assertEqual([r["batch_id"] for r in rows], [batch(4), batch(8)])
        self.assertEqual([r["prior_batch_id"] for r in rows], [batch(0), batch(4)])
        self.assertEqual(
            (rows[0]["soak_duration_hours"], rows[0]["soak_frozen_at"]), (0.0, when(8))
        )
        self.assertEqual((rows[1]["soak_duration_hours"], rows[1]["soak_frozen_at"]), (4.0, None))

    def test_a_workload_read_in_a_transitional_state_keeps_its_place(self) -> None:
        scenario = ComplianceScenario()
        one, two = "eu-west-1", "eu-west-2"
        # A standby beside it makes the region one a source gives a state at.
        spare = workload("s1", one, state="standby")
        scenario.run(0, workload("w1", one), workload("w2", two), spare)
        # A database during its backup, or a machine while it starts.
        scenario.run(4, workload("w1", one, state="unknown"), workload("w2", two), spare)
        held = {(r["site_id"], r["active_state"]) for r in scenario.placement(4)}
        self.assertEqual(held, {(one, "UNKNOWN"), (two, "ACTIVE")})
        scenario.run(8, workload("w1", one), workload("w2", two), spare)
        # Unknown where the batch before did not hold it: it takes no place.
        found = workload("w3", "eu-west-3", state="unknown")
        scenario.run(12, workload("w1", one), workload("w2", two), spare, found)
        self.assertEqual(len(scenario.placement(12)), 2)
        self.assertEqual(scenario.moved(), [])
        self.assertEqual(scenario.compliance()[APP]["rotation_compliance_status"], "NEVER_ROTATED")

    def test_a_cmdb_item_added_or_replaced_in_another_rack_is_no_move(self) -> None:
        def server(record: str, unit: str) -> ResourceNode:
            return snow(
                record,
                "cmdb_ci_server",
                dog_tag_apm=APP,
                active_state="ACTIVE",
                hosting_site="London DC1",
                hosting_unit=unit,
            )

        scenario = RotationScenario()
        scenario.run(0, server("s1", "Rack 12"))
        scenario.run(4, server("s1", "Rack 12"), server("s2", "Rack 14"))
        scenario.run(8, server("s2", "Rack 15"))
        self.assertEqual({r["zone_id"] for r in scenario.placement()}, {None})
        self.assertEqual(scenario.moved(), [])

    def test_each_isolation_exercise_of_an_active_active_application_is_two_rows(self) -> None:
        scenario = RotationScenario()
        one, two = "eu-west-1", "eu-west-2"
        isolated = (workload("w1", one, state="stopped"), workload("w2", two))
        both = (workload("w1", one), workload("w2", two))
        for hours, placed in enumerate((both, isolated, both, isolated, both)):
            scenario.run(4 * hours, *placed)
        kind = "REGION_FAILOVER"
        self.assertEqual(
            scenario.moved(),
            [(kind, one, two), (kind, two, one), (kind, one, two), (kind, two, one)],
        )

    def test_a_soak_whose_freeze_failed_is_frozen_when_the_batch_is_finished(self) -> None:
        scenario = RotationScenario()
        scenario.run(0, workload("w1", "eu-west-1"))
        scenario.run(4, workload("w1", "eu-west-2"))
        moved = {"ServiceNow": [application()], "AWS": [workload("w1", "eu-west-3")]}
        with (
            self.failing(scenario, upkeep.SOAK_FREEZE),
            self.assertLogs("ardoq_sync.canonical.gold_reconciliation", "ERROR"),
        ):
            self.assertFalse(scenario.at(8, moved).ok)
        scenario.run(12, workload("w1", "eu-west-3"))
        rows = {r["to_site"]: r for r in scenario.rotations()}
        first, second = rows["eu-west-2"], rows["eu-west-3"]
        self.assertEqual((first["soak_duration_hours"], first["soak_frozen_at"]), (0.0, when(8)))
        self.assertEqual((second["soak_duration_hours"], second["soak_frozen_at"]), (4.0, None))
        # Every envelope that froze the first holds the figures the ledger keeps.
        held = [
            (s["rotation_id"], s["last_confirmed_at"], s["soak_duration_hours"])
            for e in scenario.files.envelopes()
            for s in e["content"]["soak_confirmations"]
        ]
        self.assertEqual(set(held), {(first["rotation_id"], answered(4), 0.0)})

    def test_a_staged_failover_keeps_the_soak_of_its_first_move(self) -> None:
        scenario = RotationScenario()
        one, two = "eu-west-1", "eu-west-2"
        scenario.run(0, workload("w1", one), workload("w2", one))
        # The destination takes over beside the origin, then the origin drains.
        scenario.run(4, workload("w1", two), workload("w2", one))
        scenario.run(8, workload("w1", two), workload("w2", two))
        scenario.run(12, workload("w1", two), workload("w2", two))
        rows = scenario.rotations()
        self.assertEqual([r["to_site"] for r in rows], [two])
        self.assertEqual([r["soak_frozen_at"] for r in rows], [None])
        self.assertEqual([r["soak_duration_hours"] for r in rows], [8.0])
        # A move away from the destination freezes it.
        scenario.run(16, workload("w1", one), workload("w2", one))
        self.assertEqual([r["soak_frozen_at"] for r in scenario.rotations()], [when(16), None])

    def test_a_staged_switchover_and_a_staged_failback_are_two_rows(self) -> None:
        scenario = RotationScenario()
        one, two = "eu-west-1", "eu-west-2"
        for hours, first, second in ((0, one, one), (4, two, one), (8, two, two), (12, one, two)):
            scenario.run(hours, workload("w1", first), workload("w2", second))
        scenario.run(16, workload("w1", one), workload("w2", one))
        scenario.run(20, workload("w1", one), workload("w2", one))
        kind = "REGION_FAILOVER"
        self.assertEqual(scenario.moved(), [(kind, one, two), (kind, two, one)])
        rows = scenario.rotations()
        # The switchover held until the failback took over beside it.
        self.assertEqual([r["soak_duration_hours"] for r in rows], [8.0, 8.0])
        self.assertEqual([r["soak_frozen_at"] for r in rows], [when(12), None])

    def test_a_datacenter_a_zone_and_a_host_each_have_their_kind(self) -> None:
        scenario = RotationScenario()
        scenario.run(
            0, workload("w1", "eu-west-1", "eu-west-1a"), machine("vm", "cl-a/esx-1 (host-1)")
        )
        scenario.run(
            4, workload("w1", "eu-west-1", "eu-west-1a"), machine("vm", "cl-a/esx-2 (host-2)")
        )
        # The zone and the host both change: the zone is the higher level.
        scenario.run(
            8, workload("w1", "eu-west-1", "eu-west-1b"), machine("vm", "cl-a/esx-3 (host-3)")
        )
        # The site, the zone and the host all change.
        scenario.run(
            12,
            workload("w1", "eu-west-1", "eu-west-1b"),
            machine("vm", "cl-b/esx-9 (host-9)", "DC2"),
        )
        found = [
            (r["rotation_type"], r["from_site"], r["from_unit"], r["to_site"], r["to_unit"])
            for r in scenario.rotations()
        ]
        self.assertEqual(
            found,
            [
                ("ESXI_HOST_ROTATION", "DC1", "host-1", "DC1", "host-2"),
                ("ZONE_ROTATION", "eu-west-1", "eu-west-1a", "eu-west-1", "eu-west-1b"),
                ("DATACENTER_SWITCHOVER", "DC1", None, "DC2", None),
            ],
        )
        self.assertEqual(
            [r["site_kind"] for r in scenario.rotations()], ["DATACENTER", "REGION", "DATACENTER"]
        )

    def test_a_batch_without_the_application_is_skipped_over(self) -> None:
        scenario = RotationScenario()
        scenario.run(0, workload("w1", "eu-west-1"))
        scenario.run(4, workload("w1", "eu-west-1", state="stopped"))
        self.assertEqual(scenario.placement(4), [])
        scenario.run(8, workload("w1", "eu-west-2"))
        (row,) = scenario.rotations()
        self.assertEqual(
            (row["from_site"], row["to_site"], row["prior_batch_id"]),
            ("eu-west-1", "eu-west-2", batch(0)),
        )

    def test_a_batch_reconciled_again_writes_no_second_row_or_envelope(self) -> None:
        scenario = RotationScenario()
        scenario.run(0, workload("w1", "eu-west-1"))
        scenario.run(4, workload("w1", "eu-west-2"))
        before = (scenario.rotations(), len(scenario.placement()), len(scenario.files.files))
        scenario.ledger().reconcile(batch(4), START + timedelta(hours=5))
        self.assertEqual(
            (scenario.rotations(), len(scenario.placement()), len(scenario.files.files)), before
        )

    def test_a_batch_replayed_after_a_later_one_is_not_placed(self) -> None:
        scenario = RotationScenario()
        scenario.run(0, workload("w1", "eu-west-1"))
        scenario.run(8, workload("w1", "eu-west-2"))
        with mock.patch("ardoq_sync.canonical.site_rotation.AuditLogger") as audit:
            scenario.ledger().reconcile(batch(4), START + timedelta(hours=9))
        audit.return_value.log.assert_called_once_with(
            "canonical.rotation.skipped", run_id=batch(4), reason="late"
        )
        self.assertEqual(scenario.placement(4), [])
        self.assertEqual(len(scenario.rotations()), 1)

    def test_a_batch_whose_upkeep_failed_is_finished_by_the_next_and_only_once(self) -> None:
        scenario = RotationScenario()
        one, two = "eu-west-1", "eu-west-2"
        scenario.run(0, workload("w1", one))
        moved = {"ServiceNow": [application()], "AWS": [workload("w1", two)]}
        with (
            self.failing(scenario, upkeep.PLACEMENT_REPOINT),
            self.assertLogs("ardoq_sync.canonical.gold_reconciliation", "ERROR"),
        ):
            self.assertFalse(scenario.at(4, moved).ok)
        self.assertEqual((len(scenario.placement(4)), scenario.rotations()), (1, []))
        scenario.run(8, workload("w1", one))
        kind = "REGION_FAILOVER"
        self.assertEqual(scenario.moved(), [(kind, one, two), (kind, two, one)])
        self.assertEqual([r["batch_id"] for r in scenario.rotations()], [batch(4), batch(8)])
        # The batch that finished it was logged: the next finishes only itself.
        with mock.patch("ardoq_sync.canonical.site_rotation.AuditLogger") as audit:
            scenario.run(12, workload("w1", one))
        recorded = [
            call.kwargs["run_id"]
            for call in audit.return_value.log.call_args_list
            if call.args[0] == "canonical.rotation.recorded"
        ]
        self.assertEqual(recorded, [batch(12)])

    def test_a_batch_finished_again_after_a_merge_records_its_move_once(self) -> None:
        one, two, three = "eu-west-1", "eu-west-2", "eu-central-1"

        def estate(site: str, state: str, bound: bool) -> Records:
            extra: Dict[str, Any] = {"runtime_bindings": ["aws|i-w9"]} if bound else {}
            item = snow(
                "s3",
                "cmdb_ci_vm_instance",
                dog_tag_apm=APP,
                active_state=state,
                hosting_site=three,
                **extra,
            )
            spare = workload("w9", three, state="stopped", tag=None)
            return {"ServiceNow": [application(), item], "AWS": [workload("w1", site), spare]}

        scenario = RotationScenario()
        self.assertTrue(scenario.at(0, estate(one, "ACTIVE", False)).ok)
        # The moves are written; the run fails before it is logged.
        with (
            self.failing(scenario, LOG_MERGE),
            self.assertLogs("ardoq_sync.canonical.gold_reconciliation", "ERROR"),
        ):
            self.assertFalse(scenario.at(4, estate(two, "STOPPED", False)).ok)
        self.assertEqual(scenario.moved(), [("REGION_FAILOVER", three, two)])
        # The next run merges the item with an instance, then finishes batch 4.
        self.assertTrue(scenario.at(8, estate(two, "STOPPED", True)).ok)
        self.assertEqual(scenario.moved(), [("REGION_FAILOVER", three, two)])
        self.assertEqual(len(scenario.files.envelopes()), 1)

    def test_a_move_a_merge_gives_another_origin_before_it_is_finished_is_not_told_twice(
        self,
    ) -> None:
        one, two, three = "eu-west-1", "eu-west-2", "eu-west-3"

        def estate(bound: bool) -> Records:
            extra: Dict[str, Any] = {"runtime_bindings": ["aws|i-w1"]} if bound else {}
            item = snow(
                "s3",
                "cmdb_ci_vm_instance",
                dog_tag_apm=APP,
                active_state="ACTIVE",
                hosting_site=two,
                **extra,
            )
            aws = [workload("w1", one, state="stopped"), workload("w2", two)]
            return {"ServiceNow": [application(), item], "AWS": aws}

        scenario = RotationScenario()
        first = {"ServiceNow": [application()], "AWS": [workload("w1", one), workload("w2", three)]}
        self.assertTrue(scenario.at(0, first).ok)
        # Both regions are left; the move is told from the first of them.
        with (
            self.failing(scenario, LOG_MERGE),
            self.assertLogs("ardoq_sync.canonical.gold_reconciliation", "ERROR"),
        ):
            self.assertFalse(scenario.at(4, estate(False)).ok)
        self.assertEqual(scenario.moved(), [("REGION_FAILOVER", one, two)])
        # The next run merges the item with w1, so w1 is read by another source in
        # batch 4 and its region no longer counts as left: the move batch 4 finds
        # again comes from the other region, and is the one it recorded.
        self.assertTrue(scenario.at(8, estate(True)).ok)
        self.assertEqual(scenario.moved(), [("REGION_FAILOVER", one, two)])
        self.assertEqual(len(scenario.files.envelopes()), 1)

    def test_a_batch_finished_again_after_a_merge_tells_no_move_at_another_level(self) -> None:
        def estate(zone: str, state: str, bound: bool) -> Records:
            extra: Dict[str, Any] = {"runtime_bindings": ["aws|i-w1"]} if bound else {}
            item = snow(
                "s3",
                "cmdb_ci_vm_instance",
                dog_tag_apm=APP,
                active_state=state,
                hosting_site="London DC1",
                **extra,
            )
            return {"ServiceNow": [application(), item], "AWS": [workload("w1", "eu-west-1", zone)]}

        scenario = RotationScenario()
        self.assertTrue(scenario.at(0, estate("eu-west-1a", "ACTIVE", False)).ok)
        with (
            self.failing(scenario, LOG_MERGE),
            self.assertLogs("ardoq_sync.canonical.gold_reconciliation", "ERROR"),
        ):
            self.assertFalse(scenario.at(4, estate("eu-west-1b", "STOPPED", False)).ok)
        told = [("REGION_FAILOVER", "London DC1", "eu-west-1")]
        self.assertEqual(scenario.moved(), told)
        # Once the item is w1, batch 4 left no site but moved zone: the move it
        # recorded stands, and it is not told at a second level.
        self.assertTrue(scenario.at(8, estate("eu-west-1b", "STOPPED", True)).ok)
        self.assertEqual(
            scenario.entity("AWS", "w1"), scenario.entity("ServiceNow", "servicenow-s3")
        )
        self.assertEqual(scenario.moved(), told)
        self.assertEqual(len(scenario.files.envelopes()), 1)

    def test_a_move_found_again_as_a_drain_from_where_it_came_is_told_once(self) -> None:
        def estate(gone: bool, bound: bool) -> Records:
            extra: Dict[str, Any] = {"runtime_bindings": ["aws|i-w1"]} if bound else {}
            item = snow(
                "s3",
                "cmdb_ci_vm_instance",
                dog_tag_apm=APP,
                active_state="ACTIVE" if gone else "STOPPED",
                hosting_site="eu-west-2",
                **extra,
            )
            state = "stopped" if gone else "active"
            left = [workload(name, "eu-west-1", state=state) for name in ("w1", "w5")]
            return {
                "ServiceNow": [application(), item],
                "AWS": [*left, workload("w2", "eu-west-3")],
            }

        scenario = RotationScenario()
        self.assertTrue(scenario.at(0, estate(False, False)).ok)
        with (
            self.failing(scenario, LOG_MERGE),
            self.assertLogs("ardoq_sync.canonical.gold_reconciliation", "ERROR"),
        ):
            self.assertFalse(scenario.at(4, estate(True, False)).ok)
        told = [("DATACENTER_SWITCHOVER", "eu-west-1", "eu-west-2")]
        self.assertEqual(scenario.moved(), told)
        # Once the item is w1, batch 4 finds a drain from eu-west-1 to eu-west-3: the
        # move it recorded from there.
        self.assertTrue(scenario.at(8, estate(True, True)).ok)
        self.assertEqual(scenario.moved(), told)
        self.assertEqual(len(scenario.files.envelopes()), 1)

    def test_a_batch_finished_again_after_a_merge_writes_no_move_it_did_not_record(self) -> None:
        def estate(gone: bool, bound: bool) -> Records:
            extra: Dict[str, Any] = {"runtime_bindings": ["aws|i-w1"]} if bound else {}
            item = snow(
                "s3",
                "cmdb_ci_vm_instance",
                dog_tag_apm=APP,
                active_state="ACTIVE" if gone else "STOPPED",
                hosting_site="eu-west-2",
                **extra,
            )
            state = "stopped" if gone else "active"
            return {
                "ServiceNow": [application(), item],
                "AWS": [
                    workload("w1", "eu-west-1", state=state),
                    workload("w5", "eu-west-4", state=state),
                    workload("w2", "eu-west-3"),
                ],
            }

        scenario = RotationScenario()
        self.assertTrue(scenario.at(0, estate(False, False)).ok)
        with (
            self.failing(scenario, LOG_MERGE),
            self.assertLogs("ardoq_sync.canonical.gold_reconciliation", "ERROR"),
        ):
            self.assertFalse(scenario.at(4, estate(True, False)).ok)
        told = [("DATACENTER_SWITCHOVER", "eu-west-1", "eu-west-2")]
        self.assertEqual(scenario.moved(), told)
        # Once the item is w1, batch 4 finds a drain from eu-west-4, which its move
        # never named: it recorded the application's move, and writes it no other.
        self.assertTrue(scenario.at(8, estate(True, True)).ok)
        self.assertEqual(scenario.moved(), told)
        self.assertEqual(len(scenario.files.envelopes()), 1)
        self.assertEqual(scenario.rotations()[0]["soak_duration_hours"], 0.0)

    def test_the_soaks_of_a_batch_finished_again_after_a_merge_follow_its_move(self) -> None:
        def estate(third: str, gone: bool, bound: bool) -> Records:
            extra: Dict[str, Any] = {"runtime_bindings": ["aws|i-w1"]} if bound else {}
            item = snow(
                "s3",
                "cmdb_ci_vm_instance",
                dog_tag_apm=APP,
                active_state="ACTIVE" if gone else "STOPPED",
                hosting_site="eu-west-2",
                **extra,
            )
            state = "stopped" if gone else "active"
            left = [workload(name, "eu-west-1", state=state) for name in ("w1", "w5")]
            return {
                "ServiceNow": [application(), item],
                "AWS": [*left, workload("w2", "eu-west-3", state=third)],
            }

        scenario = RotationScenario()
        self.assertTrue(scenario.at(0, estate("standby", False, False)).ok)
        for hours in (4, 8):
            self.assertTrue(scenario.at(hours, estate("active", False, False)).ok)
        # Batch 12 records the move to eu-west-2 and fails before it freezes the
        # soak of the move to eu-west-3.
        with (
            self.failing(scenario, upkeep.SOAK_FREEZE),
            self.assertLogs("ardoq_sync.canonical.gold_reconciliation", "ERROR"),
        ):
            self.assertFalse(scenario.at(12, estate("active", True, False)).ok)
        # Once the item is w1, batch 12 finds a drain to eu-west-3 in place of the
        # move it recorded: the soak ends as that move ended it.
        self.assertTrue(scenario.at(16, estate("active", True, True)).ok)
        first, second = scenario.rotations()
        self.assertEqual((first["to_site"], second["to_site"]), ("eu-west-3", "eu-west-2"))
        self.assertEqual((first["soak_duration_hours"], first["soak_frozen_at"]), (8.0, when(12)))
        self.assertIsNotNone(first["soak_evidence_id"])

    def test_a_soak_ends_when_a_batch_finished_again_finds_its_move_no_more(self) -> None:
        one, three = "eu-west-1", "eu-west-3"
        spare = snow(
            "s9", "cmdb_ci_server", dog_tag_apm=APP, active_state="STOPPED", hosting_site="Paris DC"
        )

        def estate(hours: int) -> Records:
            state = "stopped" if hours >= 8 else "active"
            extra: Dict[str, Any] = {"runtime_bindings": ["aws|i-w2"]} if hours >= 12 else {}
            item = snow(
                "s3",
                "cmdb_ci_vm_instance",
                dog_tag_apm=APP,
                active_state="ACTIVE",
                hosting_site="Paris DC",
                **extra,
            )
            return {
                "ServiceNow": [application(), spare, *([item] if hours >= 8 else [])],
                "AWS": [
                    workload("w1", one, state=state),
                    workload("w2", one, state=state),
                    workload("w3", three, state="standby" if hours == 0 else "active"),
                ],
            }

        scenario = RotationScenario()
        for hours in (0, 4):
            self.assertTrue(scenario.at(hours, estate(hours)).ok)
        with (
            self.failing(scenario, upkeep.SOAK_FREEZE),
            self.assertLogs("ardoq_sync.canonical.gold_reconciliation", "ERROR"),
        ):
            self.assertFalse(scenario.at(8, estate(8)).ok)
        # Once the item is w2, which is stopped, batch 8 finds a drain to
        # eu-west-3: the move to Paris DC it recorded still ends the soak before it.
        self.assertTrue(scenario.at(12, estate(12)).ok)
        first = scenario.rotations()[0]
        self.assertEqual((first["from_site"], first["to_site"]), (one, three))
        self.assertEqual((first["soak_duration_hours"], first["soak_frozen_at"]), (4.0, when(8)))

    def test_a_soak_ends_when_a_batch_finished_again_finds_no_move_at_all(self) -> None:
        one, three = "eu-west-1", "eu-west-3"
        spare = snow(
            "s9", "cmdb_ci_server", dog_tag_apm=APP, active_state="STOPPED", hosting_site="Paris DC"
        )

        def estate(hours: int) -> Records:
            extra: Dict[str, Any] = {"runtime_bindings": ["aws|i-w3"]} if hours >= 12 else {}
            item = snow(
                "s3",
                "cmdb_ci_vm_instance",
                dog_tag_apm=APP,
                active_state="ACTIVE",
                hosting_site="Paris DC",
                **extra,
            )
            return {
                "ServiceNow": [application(), spare, *([item] if hours >= 8 else [])],
                "AWS": [
                    workload("w1", one),
                    workload("w3", three, state="standby" if hours == 0 else "active"),
                ],
            }

        scenario = RotationScenario()
        for hours in (0, 4):
            self.assertTrue(scenario.at(hours, estate(hours)).ok)
        with (
            self.failing(scenario, upkeep.SOAK_FREEZE),
            self.assertLogs("ardoq_sync.canonical.gold_reconciliation", "ERROR"),
        ):
            self.assertFalse(scenario.at(8, estate(8)).ok)
        told = [("REGION_FAILOVER", one, three), ("DATACENTER_SWITCHOVER", one, "Paris DC")]
        self.assertEqual(scenario.moved(), told)
        # Once the item is w3, which AWS reads at eu-west-3, batch 8 reached no
        # site: the move to Paris DC it recorded still ends the soak before it.
        self.assertTrue(scenario.at(12, estate(12)).ok)
        self.assertEqual(
            scenario.entity("AWS", "w3"), scenario.entity("ServiceNow", "servicenow-s3")
        )
        self.assertEqual(scenario.moved(), told)
        first = scenario.rotations()[0]
        self.assertEqual((first["soak_duration_hours"], first["soak_frozen_at"]), (4.0, when(8)))

    def test_a_move_a_batch_recorded_and_finds_no_more_is_still_its_move(self) -> None:
        here = {APP: regions({B: 1})}
        row = ["r9", batch(4), APP, "REGION_FAILOVER", "eu-west-1", None, "Paris DC", None]
        levels, new = upkeep.recorded_moves({}, {APP: [row]}, batch(4), here, here)
        self.assertEqual((levels, new), ({APP: (0, frozenset({("Paris DC",)}), False)}, []))
        # A row another batch recorded, or an application the batch holds nowhere,
        # is no move of this one.
        self.assertEqual(upkeep.recorded_moves({}, {APP: [row]}, batch(8), here, here), ({}, []))
        self.assertEqual(upkeep.recorded_moves({}, {APP: [row]}, batch(4), {}, here), ({}, []))

    def test_the_moves_of_an_application_are_never_split(self) -> None:
        def row(tag: str, number: int) -> Dict[str, Any]:
            return {"dog_tag_apm": tag, "rotation_id": f"{tag}-{number}"}

        new = [row("a", 1), row("b", 1), row("b", 2), row("c", 1), row("c", 2), row("c", 3)]
        ends = [{"rotation_id": str(number)} for number in range(5)]
        split = upkeep.parts(new, ends, 2)
        self.assertEqual(
            [[r["rotation_id"] for r in part] for part, _ in split],
            [
                ["a-1"],
                ["b-1", "b-2"],
                ["c-1", "c-2", "c-3"],
            ],
        )
        self.assertEqual([len(ended) for _, ended in split], [2, 2, 1])
        self.assertEqual(upkeep.parts(new[:1], [], 2), [(new[:1], [])])
        self.assertEqual(upkeep.parts([], ends[:1], 2), [([], ends[:1])])
        self.assertEqual(upkeep.parts([], [], 2), [])

    def test_each_soak_a_batch_freezes_is_confirmed_by_its_own_statement(self) -> None:
        tags = ("APM00001", "APM00002")

        def estate(hours: int) -> Records:
            zone = "eu-west-1a" if hours == 0 else "eu-west-1b"
            state = "stopped" if hours < 8 else "active"
            aws = [
                node
                for tag in tags
                for node in (
                    workload(f"w-{tag}", "eu-west-1", zone, tag=tag),
                    workload(f"x-{tag}", "eu-west-2", state=state, tag=tag),
                )
            ]
            return {"ServiceNow": [application(tag) for tag in tags], "AWS": aws}

        scenario = RotationScenario()
        for hours in (0, 4):
            self.assertTrue(scenario.at(hours, estate(hours)).ok)
        sent: List[Mapping[str, str]] = []
        real = scenario.warehouse.execute

        def execute(statement: str, *args: Any, **kwargs: Any) -> Any:
            if statement == upkeep.SOAK_FREEZE:
                sent.append(args[0])
            return real(statement, *args, **kwargs)

        with (
            mock.patch.object(ledger, "CHUNK_ROWS", 1),
            mock.patch.object(scenario.warehouse, "execute", side_effect=execute),
        ):
            self.assertTrue(scenario.at(8, estate(8)).ok)
        # Each of the two zone soaks the site moves end is confirmed, then frozen,
        # by the statement that names it and by no other.
        self.assertEqual(len(sent), 2)
        for parameters in sent:
            self.assertEqual(json.loads(parameters["held"]), json.loads(parameters["ids"]))
        frozen = [r["soak_duration_hours"] for r in scenario.rotations() if r["soak_frozen_at"]]
        self.assertEqual(frozen, [4.0, 4.0])

    def test_a_drain_beside_an_open_soak_leaves_it_open(self) -> None:
        scenario = RotationScenario()
        one, two, three = "eu-west-1", "eu-west-2", "eu-west-3"
        first = (workload("w1", one), workload("w2", one))
        scenario.run(0, *first, workload("w3", two), workload("w4", three, state="standby"))
        scenario.run(4, *first, workload("w3", two), workload("w4", three))
        for hours in (8, 12):
            scenario.run(hours, *first, workload("w3", two, state="stopped"), workload("w4", three))
        kind = "REGION_FAILOVER"
        self.assertEqual(scenario.moved(), [(kind, one, three), (kind, two, one)])
        figures = [(r["soak_duration_hours"], r["soak_frozen_at"]) for r in scenario.rotations()]
        self.assertEqual(figures, [(8.0, None), (4.0, None)])

    def test_a_drain_of_another_site_leaves_the_soak_of_a_zone_open(self) -> None:
        scenario = RotationScenario()
        one, two = "eu-west-1", "eu-west-2"
        other = workload("w2", two, "eu-west-2a")
        scenario.run(0, workload("w1", one, "eu-west-1a"), other)
        scenario.run(4, workload("w1", one, "eu-west-1b"), other)
        stopped = workload("w2", two, "eu-west-2a", state="stopped")
        for hours in (5, 9):
            scenario.run(hours, workload("w1", one, "eu-west-1b"), stopped)
        found = [
            (r["rotation_type"], r["to_unit"], r["soak_duration_hours"], r["soak_frozen_at"])
            for r in scenario.rotations()
        ]
        self.assertEqual(
            found,
            [("ZONE_ROTATION", "eu-west-1b", 5.0, None), ("REGION_FAILOVER", None, 4.0, None)],
        )

    def test_a_drain_of_a_moves_origin_is_a_move_once_its_destination_left_too(self) -> None:
        scenario = RotationScenario()
        one, two, three = "eu-west-1", "eu-west-2", "eu-west-3"
        origin = (workload("w1", one), workload("w2", one), workload("w3", three))
        scenario.run(0, *origin, workload("w4", two, state="standby"))
        scenario.run(4, *origin, workload("w4", two))
        gone = [
            workload(record, site, state="stopped")
            for record, site in (("w1", one), ("w2", one), ("w4", two))
        ]
        scenario.run(8, *gone, workload("w3", three))
        kind = "REGION_FAILOVER"
        self.assertEqual(
            scenario.moved(), [(kind, one, two), (kind, one, three), (kind, two, three)]
        )

    def test_the_moves_of_one_application_stage_nothing_for_another(self) -> None:
        scenario = RotationScenario()
        other = "APM00002"
        one, two, three = "eu-west-1", "eu-west-2", "eu-west-3"
        both = [workload("w1", one), workload("w2", two)]
        isolated = [workload("w1", one, state="stopped"), workload("w2", two)]
        stopped = workload("x1", one, state="stopped", tag=other)
        steps = (
            (both, workload("x1", one, tag=other)),
            (isolated, stopped),
            (both, stopped),
            (isolated, workload("x1", three, tag=other)),
        )
        spare = workload("x9", three, state="standby", tag=other)
        for step, (first, second) in enumerate(steps):
            batches: Records = {
                "ServiceNow": [application(), application(other)],
                "AWS": [*first, second, spare],
            }
            self.assertTrue(scenario.at(4 * step, batches).ok)
        found = [
            (r["dog_tag_apm"], r["from_site"], r["to_site"], r["prior_batch_id"])
            for r in scenario.rotations()
        ]
        self.assertEqual(
            found,
            [
                (APP, one, two, batch(0)),
                (APP, two, one, batch(4)),
                (APP, one, two, batch(8)),
                (other, one, three, batch(0)),
            ],
        )


def vm_item(record: str, state: str = "ACTIVE", bound: bool = True) -> ResourceNode:
    """The CMDB item of a virtual machine in London DC1, bound or not to instance w1."""
    extra: Dict[str, Any] = {"runtime_bindings": ["aws|i-w1"]} if bound else {}
    return snow(
        record,
        "cmdb_ci_vm_instance",
        dog_tag_apm=APP,
        active_state=state,
        hosting_site="London DC1",
        **extra,
    )


class TestTheHeldPlace(unittest.TestCase):
    """A workload whose state is not known keeps the place of its own row in the
    batch before, where it was active, for that one batch."""

    def test_it_keeps_the_zone_it_was_active_in(self) -> None:
        one = "eu-west-1"
        for later, expected in (("eu-west-1a", []), ("eu-west-1b", [("ZONE_ROTATION", one, one)])):
            with self.subTest(later=later):
                scenario = RotationScenario()
                scenario.run(0, workload("w1", one, "eu-west-1a"))
                # Read while it fails over to another zone: it is where it was active.
                scenario.run(4, workload("w1", one, "eu-west-1b", state="unknown"))
                held = [(r["zone_id"], r["active_state"]) for r in scenario.placement(4)]
                self.assertEqual(held, [("eu-west-1a", "UNKNOWN")])
                scenario.run(8, workload("w1", one, later))
                self.assertEqual(scenario.moved(), expected)
        # The move is told by the batch that found it active there.
        (row,) = scenario.rotations()
        self.assertEqual(
            (row["from_unit"], row["to_unit"], row["batch_id"]),
            ("eu-west-1a", "eu-west-1b", batch(8)),
        )

    def test_a_cmdb_item_keeps_the_datacenter_it_was_active_in(self) -> None:
        def server(record: str, site: str, state: str) -> ResourceNode:
            return snow(
                record, "cmdb_ci_server", dog_tag_apm=APP, active_state=state, hosting_site=site
            )

        scenario = RotationScenario()
        scenario.run(0, server("s1", "DC1", "ACTIVE"), server("s2", "DC2", "ACTIVE"))
        scenario.run(4, server("s1", "DC2", "UNKNOWN"), server("s2", "DC2", "ACTIVE"))
        held = sorted((r["site_id"], r["active_state"]) for r in scenario.placement(4))
        self.assertEqual(held, [("DC1", "UNKNOWN"), ("DC2", "ACTIVE")])
        self.assertEqual(scenario.moved(), [])

    def test_it_keeps_the_source_and_the_kind_of_its_own_row(self) -> None:
        # The instance gives no state; the CMDB item of it reads it unknown.
        stateless = cloud("w1", "i-w1", dog_tag_apm=APP, hosting_site="eu-west-1")
        for record in ("ec2", "vm6"):
            with self.subTest(record=record):
                scenario = RotationScenario()
                scenario.run(0, workload("w1", "eu-west-1"), vm_item(record))
                scenario.run(4, stateless, vm_item(record, "UNKNOWN"))
                held = [
                    (r["source_system"], r["site_kind"], r["site_id"], r["active_state"])
                    for r in scenario.placement(4)
                ]
                self.assertEqual(held, [("AWS", "REGION", "eu-west-1", "UNKNOWN")])
                self.assertEqual(scenario.moved(), [])

    def test_one_a_batch_between_did_not_place_takes_no_place(self) -> None:
        scenario = ComplianceScenario()
        other = "APM00002"
        for hours, state in ((0, "active"), (4, "stopped"), (8, "unknown")):
            batches: Records = {
                "ServiceNow": [application(), application(other)],
                "AWS": [
                    workload("w1", "eu-west-1", state=state),
                    workload("x1", "eu-west-1", tag=other),
                ],
            }
            self.assertTrue(scenario.at(hours, batches).ok)
        self.assertEqual([r for r in scenario.placement(8) if r["dog_tag_apm"] == APP], [])
        status = scenario.compliance()[APP]["rotation_compliance_status"]
        self.assertEqual(status, rotation.NO_ACTIVE_WORKLOAD)

    def test_one_a_merge_joined_to_another_entity_keeps_only_its_own_place(self) -> None:
        # Placed apart from its CMDB item, or not at all, then bound to it while it
        # cannot be read: it keeps the place of a row of its own and of no other.
        expected = {
            ("active", "ec2"): [],
            ("active", "vm6"): [],
            ("stopped", "ec2"): [],
            ("stopped", "vm6"): [("ServiceNow", "London DC1")],
        }
        for (first, record), held in expected.items():
            with self.subTest(instance=first, record=record):
                scenario = RotationScenario()
                scenario.run(
                    0, workload("w1", "eu-west-1", state=first), vm_item(record, bound=False)
                )
                scenario.run(4, workload("w1", "eu-west-1", state="unknown"), vm_item(record))
                kept = [(r["source_system"], r["site_id"]) for r in scenario.placement(4)]
                self.assertEqual(kept, held)
                for hours in (8, 12):
                    scenario.run(hours, workload("w1", "eu-west-1"), vm_item(record))
                self.assertEqual(scenario.moved(), [])

    def test_one_its_source_lists_no_more_keeps_its_place_for_one_batch(self) -> None:
        one, two, other = "eu-west-1", "eu-west-2", "APM00002"
        scenario = RotationScenario()

        def run(hours: int, *mine: ResourceNode) -> List[Tuple[str, str]]:
            estate: Records = {
                "ServiceNow": [application(), application(other)],
                "AWS": [*mine, workload("x1", one, tag=other)],
            }
            self.assertTrue(scenario.at(hours, estate).ok)
            return [
                (r["site_id"], r["active_state"])
                for r in scenario.placement(hours)
                if r["dog_tag_apm"] == APP
            ]

        self.assertEqual(run(0, workload("w1", one)), [(one, "ACTIVE")])
        self.assertEqual(run(4, workload("w1", two)), [(two, "ACTIVE")])
        # AWS is synced and lists w1 no more: the entity keeps the state it last
        # had, which the batch did not read.
        self.assertEqual(run(8), [(two, "UNKNOWN")])
        self.assertEqual(run(12), [])
        (moved,) = [r for r in scenario.rotations() if r["dog_tag_apm"] == APP]
        self.assertEqual((moved["soak_duration_hours"], moved["soak_batch_count"]), (0.0, 1))
        self.assertIsNone(moved["soak_frozen_at"])

    def test_one_its_source_lists_no_more_is_not_read_through_another_source(self) -> None:
        one, two, other = "eu-west-1", "eu-west-2", "APM00002"
        scenario = RotationScenario()
        beside = workload("x1", one, tag=other)

        def run(hours: int, aws: Optional[List[object]], items: List[object]) -> None:
            estate: Dict[str, List[object]] = {
                "ServiceNow": [application(), application(other), *items]
            }
            if aws is not None:
                estate["AWS"] = aws
            self.assertTrue(scenario.at(hours, estate).ok)

        run(0, [workload("w1", two), beside], [vm_item("vm6")])
        run(4, [workload("w1", one), beside], [vm_item("vm6")])
        # AWS is synced and lists w1 no more; the CMDB item bound to it is listed.
        run(8, [beside], [vm_item("vm6")])
        # AWS is not synced and the CMDB lists the item no more: the entity has
        # the state AWS last gave it again, and the CMDB's newer batch.
        for hours in (12, 16):
            run(hours, None, [])
        mine = [
            (r["batch_id"], r["site_id"], r["active_state"])
            for r in scenario.placement()
            if r["dog_tag_apm"] == APP and r["batch_id"] > batch(8)
        ]
        self.assertNotIn("ACTIVE", [state for _, _, state in mine])
        (moved,) = [r for r in scenario.rotations() if r["dog_tag_apm"] == APP]
        self.assertEqual((moved["soak_duration_hours"], moved["soak_batch_count"]), (0.0, 1))

    def test_one_survivorship_quarantines_is_still_listed(self) -> None:
        one, two = "eu-west-1", "eu-west-2"
        scenario = RotationScenario()
        aws = (workload("w1", one), workload("w1s", one, state="stopped"), workload("w2", two))

        def item(**extra: Any) -> ResourceNode:
            return snow(
                "ec2",
                "cmdb_ci_vm_instance",
                runtime_bindings=["aws|i-w1"],
                dog_tag_apm=APP,
                **extra,
            )

        # The item bound to w1 holds a value survivorship refuses in two batches,
        # so the entity keeps the batch it last survived in while AWS lists it on.
        for hours, extra in ((0, {}), (4, {}), (8, {"vr_remediation_status": "Open"})):
            scenario.run(hours, *aws, item(**extra))
        scenario.run(12, *aws, item(vr_remediation_status="Open"))
        scenario.run(16, *aws, item())
        for hours in (8, 12, 16):
            self.assertEqual(
                sorted((r["site_id"], r["active_state"]) for r in scenario.placement(hours)),
                [(one, "ACTIVE"), (two, "ACTIVE")],
            )
        self.assertEqual(scenario.rotations(), [])
        self.assertEqual(scenario.files.envelopes(), [])

    def test_one_its_source_lists_no_more_gives_its_site_no_state(self) -> None:
        one, two, other = "eu-west-1", "eu-west-2", "APM00002"
        scenario = RotationScenario()
        kept = workload("w2", two)

        def run(hours: int, *mine: ResourceNode) -> None:
            estate: Records = {
                "ServiceNow": [application(), application(other)],
                "AWS": [*mine, workload("x1", one, tag=other)],
            }
            self.assertTrue(scenario.at(hours, estate).ok)

        for hours in (0, 4):
            run(hours, workload("w1", one), kept)
        # AWS lists w1 no more: no source gives a state at its site, so the site
        # is not seen to be left and no drain is told.
        for hours in (8, 12, 16):
            run(hours, kept)
        (row,) = [r for r in scenario.placement(12) if r["dog_tag_apm"] == APP]
        self.assertEqual(json.loads(row["stated_sites"]), {"sites": [f"AWS|{two}"]})
        self.assertEqual([r for r in scenario.rotations() if r["dog_tag_apm"] == APP], [])

    def test_a_batch_of_costs_a_source_logged_is_no_batch_of_records(self) -> None:
        one = "eu-west-1"
        scenario = RotationScenario()
        for hours in (0, 4):
            scenario.run(hours, workload("w1", one))
        # AWS's records were not synced; only its costs were.
        for hours in (8, 12):
            estate: Records = {"ServiceNow": [application()]}
            self.assertTrue(scenario.at(hours, estate, finops={"AWS": []}).ok)
            self.assertEqual(
                [(r["site_id"], r["active_state"]) for r in scenario.placement(hours)],
                [(one, "ACTIVE")],
            )

    def test_one_kept_at_a_destination_is_not_counted_active_there(self) -> None:
        one, two = "eu-west-1", "eu-west-2"
        scenario = RotationScenario()
        scenario.run(0, workload("w1", one), workload("w2", two), workload("w3", two))
        held = workload("w2", two, state="unknown")
        scenario.run(4, workload("w1", one, state="stopped"), held, workload("w3", two))
        (moved,) = scenario.rotations()
        self.assertEqual((moved["from_site"], moved["to_site"]), (one, two))
        self.assertEqual(moved["active_workload_count"], 1)
        (signed,) = scenario.files.envelopes()
        self.assertEqual(signed["content"]["rotations"][0]["active_workload_count"], 1)

    def test_one_a_source_reads_active_and_none_gives_a_site_for_stays(self) -> None:
        site = "eu-west-1"
        item = snow(
            "ec2",
            "cmdb_ci_vm_instance",
            runtime_bindings=["aws|i-w1"],
            dog_tag_apm=APP,
            active_state="ACTIVE",
        )
        first, second = workload("w1", site, "eu-west-1a"), workload("w3", site, "eu-west-1b")
        # AWS lists w1 no more, for one batch or for good; the item bound to it has
        # no location and still reads it active.
        for back in (True, False):
            scenario = RotationScenario()
            for hours in (0, 4):
                scenario.run(hours, first, second, item)
            scenario.run(8, second, item)
            for hours in (12, 16):
                scenario.run(hours, *((first,) if back else ()), second, item)
            self.assertEqual(
                sorted(
                    (r["source_system"], r["zone_id"], r["active_state"])
                    for r in scenario.placement(8)
                ),
                [("AWS", "eu-west-1a", "ACTIVE"), ("AWS", "eu-west-1b", "ACTIVE")],
            )
            self.assertEqual(len(scenario.placement(16)), 2)
            self.assertEqual(scenario.rotations(), [])
            self.assertEqual(scenario.files.envelopes(), [])

    def test_one_kept_without_a_site_is_kept_under_the_source_of_its_row(self) -> None:
        one, two, other = "eu-west-1", "eu-west-2", "APM00002"

        def item(**extra: Any) -> ResourceNode:
            return snow(
                "ec2",
                "cmdb_ci_vm_instance",
                runtime_bindings=["aws|i-w1"],
                dog_tag_apm=APP,
                active_state="ACTIVE",
                **extra,
            )

        def run(scenario: RotationScenario, hours: int, *nodes: ResourceNode) -> None:
            estate: Dict[str, List[object]] = {
                "ServiceNow": [application(), application(other)],
                "AWS": [workload("x1", one, "eu-west-1c", tag=other)],
            }
            for node in nodes:
                estate[node.source].append(node)
            self.assertTrue(scenario.at(hours, estate).ok)

        def moved(scenario: RotationScenario) -> List[Tuple[str, Optional[str], Optional[str]]]:
            return [
                (r["rotation_type"], r["from_site"], r["to_site"])
                for r in scenario.rotations()
                if r["dog_tag_apm"] == APP
            ]

        # AWS lists w1 no more for a batch and then lists it in another region: a
        # failover, told from the site its own row held.
        scenario = RotationScenario()
        for hours in (0, 4):
            run(scenario, hours, workload("w1", one, "eu-west-1a"), item())
        run(scenario, 8, item())
        for hours in (12, 16):
            run(scenario, hours, workload("w1", two, "eu-west-2a"), item())
        self.assertEqual(moved(scenario), [("REGION_FAILOVER", one, two)])
        # The item is given a location while AWS lists w1 no more: the CMDB reads
        # it now, which is a change of source and no move.
        scenario = RotationScenario()
        for hours in (0, 4):
            run(scenario, hours, workload("w1", one, "eu-west-1a"), item())
        run(scenario, 8, item())
        for hours in (12, 16):
            run(scenario, hours, item(hosting_site="London DC1"))
        self.assertEqual(moved(scenario), [])
        self.assertEqual(scenario.files.envelopes(), [])

    def test_one_no_source_gives_a_state_for_keeps_its_place_for_one_batch(self) -> None:
        one, two = "eu-west-1", "eu-west-2"
        # The item bound to w1 gives no state; with or without a site of its own.
        for extra in ({}, {"hosting_site": "London DC1"}):
            item = snow(
                "ec2",
                "cmdb_ci_vm_instance",
                runtime_bindings=["aws|i-w1"],
                dog_tag_apm=APP,
                **extra,
            )
            idle = workload("w1s", one, state="stopped")
            scenario = RotationScenario()
            for hours in (0, 4):
                scenario.run(hours, workload("w1", one), idle, workload("w2", two), item)
            for hours in (8, 12):
                scenario.run(hours, idle, workload("w2", two), item)
            held = [r for r in scenario.placement(8) if r["active_state"] == "UNKNOWN"]
            self.assertEqual([(r["source_system"], r["site_id"]) for r in held], [("AWS", one)])
            self.assertEqual([r["site_id"] for r in scenario.placement(12)], [two])

    def test_one_whose_site_another_source_gives_keeps_its_state_unsynced(self) -> None:
        item = snow(
            "vm6",
            "cmdb_ci_vm_instance",
            dog_tag_apm=APP,
            hosting_site="London DC1",
            runtime_bindings=["aws|i-w1"],
        )
        scenario = RotationScenario()
        for hours in (0, 4):
            scenario.run(hours, workload("w1", None), item)
        # AWS, which gives the state, is not synced; the CMDB, which gives the site, is.
        for hours in (8, 12):
            self.assertTrue(scenario.at(hours, {"ServiceNow": [application(), item]}).ok)
            self.assertEqual(
                [
                    (r["source_system"], r["site_id"], r["active_state"])
                    for r in scenario.placement(hours)
                ],
                [("AWS", "London DC1", "ACTIVE")],
            )

    def test_one_of_a_source_that_was_not_synced_keeps_its_state(self) -> None:
        one, two = "eu-west-1", "eu-west-2"
        scenario = RotationScenario()
        scenario.run(0, workload("w1", one))
        scenario.run(4, workload("w1", two))
        self.assertTrue(scenario.at(8, {"ServiceNow": [application()]}).ok)
        self.assertEqual(
            [(r["site_id"], r["active_state"]) for r in scenario.placement(8)], [(two, "ACTIVE")]
        )
        self.assertEqual(scenario.rotations()[0]["soak_duration_hours"], 4.0)

    def test_one_a_merge_joined_a_row_of_unknown_state_to_keeps_no_place(self) -> None:
        # The item was held where it was active; then bound to w1 while w1 cannot be
        # read: the batch before holds two rows of the entity, so it keeps neither.
        for record in ("ec2", "vm6"):
            with self.subTest(record=record):
                scenario = RotationScenario()
                for hours, first, state, bound in (
                    (0, "active", "ACTIVE", False),
                    (4, "active", "UNKNOWN", False),
                    (8, "unknown", "UNKNOWN", True),
                ):
                    item = vm_item(record, state, bound=bound)
                    scenario.run(hours, workload("w1", "eu-west-1", state=first), item)
                held = [(r["source_system"], r["active_state"]) for r in scenario.placement(4)]
                self.assertIn(("ServiceNow", "UNKNOWN"), held)
                self.assertEqual(scenario.placement(8), [])
                self.assertEqual(scenario.moved(), [])

    def test_a_second_batch_of_unknown_state_in_a_row_takes_no_place(self) -> None:
        scenario = ComplianceScenario()
        other = "APM00002"
        one = "eu-west-1"
        for hours, state in ((0, "active"), (4, "unknown"), (8, "unknown")):
            batches: Records = {
                "ServiceNow": [application(), application(other)],
                "AWS": [workload("w1", one, state=state), workload("x1", one, tag=other)],
            }
            self.assertTrue(scenario.at(hours, batches).ok)
        placed = [
            [r["active_state"] for r in scenario.placement(hours) if r["dog_tag_apm"] == APP]
            for hours in (0, 4, 8)
        ]
        self.assertEqual(placed, [["ACTIVE"], ["UNKNOWN"], []])
        self.assertEqual(scenario.moved(), [])
        status = scenario.compliance()[APP]["rotation_compliance_status"]
        self.assertEqual(status, rotation.NO_ACTIVE_WORKLOAD)

    def test_one_the_batch_before_held_standing_by_takes_no_place(self) -> None:
        scenario = RotationScenario()
        one, two = "eu-west-1", "eu-west-2"
        scenario.run(0, workload("w1", one), workload("w2", two))
        scenario.run(4, workload("w1", one), workload("w2", two, state="standby"))
        scenario.run(8, workload("w1", one), workload("w2", two, state="unknown"))
        self.assertEqual([r["site_id"] for r in scenario.placement(8)], [one])
        self.assertEqual(scenario.moved(), [("REGION_FAILOVER", two, one)])

    def test_a_site_only_one_of_unknown_state_was_read_at_was_not_reached(self) -> None:
        scenario = RotationScenario()
        one, two = "eu-west-1", "eu-west-2"
        scenario.run(0, workload("w1", one), workload("w2", two, state="unknown"))
        scenario.run(4, workload("w1", one), workload("w2", two))
        self.assertEqual(scenario.moved(), [])

    def test_a_destination_kept_only_by_one_of_unknown_state_is_not_confirmed(self) -> None:
        scenario = RotationScenario()
        one, two = "eu-west-1", "eu-west-2"
        scenario.run(0, workload("w1", one))
        scenario.run(4, workload("w1", two))
        scenario.run(8, workload("w1", two, state="unknown"))
        (row,) = scenario.rotations()
        self.assertEqual(
            (row["soak_duration_hours"], row["soak_batch_count"], row["soak_frozen_at"]),
            (0.0, 1, None),
        )


class TestMergedWorkloads(unittest.TestCase):
    """Sources that turn out to describe one workload, and a source that starts or
    stops reading it, change who reads it, not where it runs."""

    item = {"dog_tag_apm": APP, "active_state": "ACTIVE", "hosting_site": "London DC1"}

    def test_entities_placed_at_two_sites_that_merge_are_no_move(self) -> None:
        # A server stopped in the datacenter keeps it one a source gives a state at.
        stopped = snow(
            "s2",
            "cmdb_ci_server",
            dog_tag_apm=APP,
            active_state="STOPPED",
            hosting_site="London DC1",
        )
        # The entity with the lower ID survives: first the instance's, then the item's.
        for (record, survivor), others in itertools.product(
            (("ec2", "AWS"), ("vm6", "ServiceNow")), ((), (stopped,))
        ):
            with self.subTest(survivor=survivor, stated=bool(others)):
                scenario = RotationScenario()
                apart = snow(record, "cmdb_ci_vm_instance", **self.item)
                bound = snow(
                    record, "cmdb_ci_vm_instance", runtime_bindings=["aws|i-w1"], **self.item
                )
                for hours, item in ((0, apart), (4, apart), (8, bound), (12, bound)):
                    scenario.run(hours, workload("w1", "eu-west-1"), item, *others)
                entity = scenario.entity("AWS", "w1")
                self.assertEqual(entity, scenario.entity("ServiceNow", f"servicenow-{record}"))
                self.assertEqual(scenario.moved(), [])
                rows = scenario.placement(0)
                self.assertEqual({r["workload_enterprise_entity_id"] for r in rows}, {entity})
                # Each row keeps the entity it was written for.
                originals = {r["original_workload_enterprise_entity_id"] for r in rows}
                self.assertEqual(len(originals), 2)
                self.assertIn(entity, originals)

    def test_a_source_that_starts_or_stops_reading_a_workload_moves_nothing(self) -> None:
        # The CMDB placed the item alone; then the instance it names is read.
        for record in ("ec2", "vm6"):
            with self.subTest(record=record):
                scenario = RotationScenario()
                scenario.run(0, vm_item(record, bound=False))
                for hours in (4, 8):
                    scenario.run(hours, workload("w1", "eu-west-1"), vm_item(record))
                self.assertEqual(scenario.moved(), [])
        # vCenter connected, then no longer listing the machine the item names.
        bound = snow("vm7", "cmdb_ci_vm_instance", runtime_bindings=["vmware|vm-7"], **self.item)
        guest = machine("vm-7", "cluster-a/esx-01.corp (host-11)")
        other = machine("vm-8", "cluster-a/esx-02.corp (host-12)", tag="APM00009")
        scenario = RotationScenario()
        for hours, read in ((0, ()), (4, (guest, other)), (8, (other,))):
            scenario.run(hours, bound, *read)
        sources = [
            {r["source_system"] for r in scenario.placement(h) if r["dog_tag_apm"] == APP}
            for h in (0, 4, 8)
        ]
        self.assertEqual(sources, [{"ServiceNow"}, {"VMware"}, {"ServiceNow"}])
        self.assertEqual(scenario.moved(), [])

    def test_a_change_of_source_beside_a_move_of_another_workload_reaches_nothing(self) -> None:
        # The machine is read by another source, under another name of its site, in
        # the batch another workload of the application moves: only that move is told.
        bound = snow("vm7", "cmdb_ci_vm_instance", runtime_bindings=["vmware|vm-7"], **self.item)
        guest = machine("vm-7", "cluster-a/esx-01.corp (host-11)")
        for case, (first, then) in {
            "connected": ((bound,), (bound, guest)),
            "no longer listed": ((bound, guest), (bound,)),
        }.items():
            with self.subTest(case=case):
                scenario = RotationScenario()
                scenario.run(0, workload("w1", "eu-west-1"), *first)
                scenario.run(4, workload("w1", "eu-west-2"), *then)
                moved = [("REGION_FAILOVER", "eu-west-1", "eu-west-2")]
                self.assertEqual(scenario.moved(), moved)

        def server(site: str) -> ResourceNode:
            return snow(
                "srv2", "cmdb_ci_server", dog_tag_apm=APP, active_state="ACTIVE", hosting_site=site
            )

        # An application only the CMDB placed: one item now read by vCenter, one moved.
        scenario = RotationScenario()
        scenario.run(0, bound, server("Paris DC"))
        scenario.run(4, bound, server("Frankfurt DC"), guest)
        moved = [("DATACENTER_SWITCHOVER", "Paris DC", "Frankfurt DC")]
        self.assertEqual(scenario.moved(), moved)

    def test_a_site_only_a_change_of_source_reaches_is_none_when_the_rest_stop(self) -> None:
        # Every other workload stops, and the machine still running is read by vCenter
        # under its own name of the datacenter: the application went nowhere.
        bound = snow("vm7", "cmdb_ci_vm_instance", runtime_bindings=["vmware|vm-7"], **self.item)
        guest = machine("vm-7", "cluster-a/esx-01.corp (host-11)")

        def server(state: str) -> ResourceNode:
            return snow(
                "srv2",
                "cmdb_ci_server",
                dog_tag_apm=APP,
                active_state=state,
                hosting_site="London DC1",
            )

        scenario = RotationScenario()
        scenario.run(0, workload("w1", "eu-west-1"), bound, server("ACTIVE"))
        scenario.run(
            4, workload("w1", "eu-west-1", state="stopped"), bound, server("STOPPED"), guest
        )
        self.assertEqual({r["site_id"] for r in scenario.placement(4)}, {"DC1"})
        self.assertEqual(scenario.moved(), [])

    def test_a_change_of_source_beside_a_move_of_another_cluster_reaches_none(self) -> None:
        item = {**self.item, "hosting_site": "DC1"}
        bound = snow("vm2", "cmdb_ci_vm_instance", runtime_bindings=["vmware|vm-2"], **item)
        scenario = RotationScenario()
        scenario.run(0, machine("vm-1", "cl-a/esx-1 (host-1)"), bound)
        scenario.run(
            4, machine("vm-1", "cl-c/esx-5 (host-5)"), machine("vm-2", "cl-b/esx-3 (host-3)"), bound
        )
        moved = [(r["rotation_type"], r["from_unit"], r["to_unit"]) for r in scenario.rotations()]
        self.assertEqual(moved, [("ZONE_ROTATION", "cl-a", "cl-c")])

    def test_a_move_the_same_source_reads_in_the_batch_of_a_merge_is_told(self) -> None:
        for record in ("ec2", "vm6"):
            with self.subTest(record=record):
                # Placed apart from its CMDB item, then bound to it as it moves.
                scenario = RotationScenario()
                scenario.run(0, workload("w1", "eu-west-1"), vm_item(record, bound=False))
                scenario.run(4, workload("w1", "eu-west-2"), vm_item(record))
                entity = scenario.entity("AWS", "w1")
                self.assertEqual(entity, scenario.entity("ServiceNow", f"servicenow-{record}"))
                moved = [("REGION_FAILOVER", "eu-west-1", "eu-west-2")]
                self.assertEqual(scenario.moved(), moved)

    def test_a_rack_the_cmdb_gives_a_cloud_workload_is_no_zone(self) -> None:
        scenario = RotationScenario()
        for hours, rack in ((0, "Rack 12"), (4, "Rack 14")):
            bound = snow(
                "ec2",
                "cmdb_ci_vm_instance",
                runtime_bindings=["aws|i-w1"],
                hosting_unit=rack,
                **self.item,
            )
            scenario.run(hours, workload("w1", "eu-west-1"), bound)
        placed = {(r["site_id"], r["zone_id"]) for r in scenario.placement()}
        self.assertEqual(placed, {("eu-west-1", None)})
        self.assertEqual(scenario.moved(), [])


class TestSoak(unittest.TestCase):
    scenario: RotationScenario
    states: List[Dict[str, Any]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = RotationScenario()
        cls.states = []
        steps: Tuple[Tuple[float, str, str], ...] = (
            (0, "eu-west-1", "active"),
            (2, "eu-west-2", "active"),  # the cutover, seen by a targeted run
            (6, "eu-west-2", "active"),  # still there four hours later
            (10, "eu-west-1", "active"),  # the failback
            (14, "eu-west-1", "active"),
            (18, "eu-west-1", "stopped"),  # nothing of the application is active
            (22, "eu-west-1", "active"),
        )
        for hours, site, state in steps:
            cls.scenario.run(hours, workload("w1", site, state=state))
            cls.states.append({r["to_site"]: dict(r) for r in cls.scenario.rotations()})

    def soak(self, step: int, site: str) -> Tuple[Any, ...]:
        row = self.states[step][site]
        return (
            row["soak_duration_hours"],
            row["soak_batch_count"],
            row["last_confirmed_at"],
            row["soak_frozen_at"],
        )

    def test_a_move_starts_with_no_soak(self) -> None:
        self.assertEqual(self.soak(1, "eu-west-2"), (0.0, 1, when(2), None))
        self.assertEqual(self.states[1]["eu-west-2"]["min_soak_hours"], 4)
        self.assertIsNone(self.states[1]["eu-west-2"]["soak_evidence_id"])

    def test_two_runs_four_hours_apart_are_a_soak_of_four_hours(self) -> None:
        self.assertEqual(self.soak(2, "eu-west-2"), (4.0, 2, when(6), None))

    def test_a_later_move_freezes_the_soak_at_its_last_confirmation(self) -> None:
        self.assertEqual(self.soak(3, "eu-west-2"), (4.0, 2, when(6), when(10)))
        self.assertEqual(self.soak(3, "eu-west-1"), (0.0, 1, when(10), None))
        frozen = self.states[3]["eu-west-2"]
        self.assertEqual(frozen["soak_evidence_id"], self.states[3]["eu-west-1"]["evidence_id"])
        self.assertNotEqual(frozen["soak_evidence_id"], frozen["evidence_id"])

    def test_a_batch_in_which_the_application_runs_nowhere_leaves_the_soak(self) -> None:
        self.assertEqual(self.soak(4, "eu-west-1"), (4.0, 2, when(14), None))
        self.assertEqual(self.soak(5, "eu-west-1"), (4.0, 2, when(14), None))
        # Back at its destination, the next batch confirms it again.
        self.assertEqual(self.soak(6, "eu-west-1"), (12.0, 3, when(22), None))

    def test_a_frozen_row_never_changes_again(self) -> None:
        for later in self.states[4:]:
            self.assertEqual(later["eu-west-2"], self.states[3]["eu-west-2"])
        # Coming back to the same site is no move: the set was only empty between.
        self.assertEqual(len(self.states[6]), 2)

    def test_a_batch_out_of_order_lowers_nothing(self) -> None:
        scenario = RotationScenario()
        scenario.run(0, workload("w1", "eu-west-1"))
        scenario.run(2, workload("w1", "eu-west-2"))
        scenario.run(6, workload("w1", "eu-west-2"))
        before = scenario.rotations()
        scenario.ledger().reconcile(batch(4), START + timedelta(hours=7))
        scenario.ledger().reconcile(batch(2), START + timedelta(hours=7))
        self.assertEqual(scenario.rotations(), before)
        self.assertEqual(before[0]["soak_duration_hours"], 4.0)

    def test_a_declared_minimum_is_the_one_recorded(self) -> None:
        scenario = RotationScenario(bounds=RotationBounds(min_soak_hours=12))
        scenario.run(0, workload("w1", "eu-west-1"))
        scenario.run(4, workload("w1", "eu-west-2"))
        self.assertEqual(scenario.rotations()[0]["min_soak_hours"], 12)
        declared: Records = {
            "ServiceNow": [application()],
            "ArchitectureAsCode": [system("orders", dog_tag_apm=APP, rotation_min_soak_hours=0)],
            "AWS": [workload("w1", "eu-west-1")],
        }
        self.assertTrue(scenario.at(8, declared).ok)
        # The application is still the CMDB's entity, not the declared system's.
        app = scenario.entity("ServiceNow", f"servicenow-app-{APP}")
        self.assertEqual({r["app_enterprise_entity_id"] for r in scenario.rotations()}, {app})
        self.assertEqual([r["min_soak_hours"] for r in scenario.rotations()], [12, 0])


class TestSoakRules(unittest.TestCase):
    """``soaks`` on one open rotation to eu-west-2, observed at t0 and confirmed at t4,
    by a batch at t8 that would make its soak 8 hours."""

    def told(self, cur: Mapping[str, told.Placed], moved: Any = None, due: int = 1) -> Any:
        row = ("r1", "REGION_FAILOVER", APP, "eu-west-2", None, "t0", "t4", 4.0, 2, 8.0, "t8", due)
        return upkeep.soaks([row], cur, moved or {})

    def frozen(self, last: str, hours: float, count: int) -> List[Dict[str, Any]]:
        return [
            {
                "rotation_id": "r1",
                "dog_tag_apm": APP,
                "observed_at": "t0",
                "last_confirmed_at": last,
                "soak_duration_hours": hours,
                "soak_batch_count": count,
            }
        ]

    def test_a_soak_is_confirmed_while_its_destination_is_active(self) -> None:
        self.assertEqual(self.told({APP: regions({B: 1})}), ([], ["r1"], []))
        # Staged: a move at its level to the same destination; or one at a lower level.
        for moved in (
            (0, frozenset({B}), False),
            (1, frozenset({("eu-west-2", "b")}), False),
        ):
            self.assertEqual(self.told({APP: regions({B: 1})}, {APP: moved}), ([], ["r1"], []))

    def test_a_batch_that_confirmed_it_or_runs_the_application_nowhere_leaves_it(self) -> None:
        self.assertEqual(self.told({APP: regions({B: 1})}, due=0), ([], [], []))
        self.assertEqual(self.told({}), ([], [], []))

    def test_a_destination_the_sources_give_no_state_at_leaves_it(self) -> None:
        self.assertEqual(self.told({APP: regions({A: 1}, sites=("eu-west-1",))}), ([], [], []))

    def test_a_destination_held_only_by_workloads_of_unknown_state_confirms_nothing(
        self,
    ) -> None:
        self.assertEqual(self.told({APP: regions({B: 1}, unknown={B: 1})}), ([], [], []))
        # Superseded, it is frozen at its last confirmation, not confirmed first.
        here = {APP: regions({B: 1, C: 1}, unknown={B: 1})}
        moved = {APP: (0, frozenset({C}), False)}
        self.assertEqual(self.told(here, moved), (self.frozen("t4", 4.0, 2), [], []))

    def test_a_destination_seen_to_be_no_longer_active_freezes_it(self) -> None:
        self.assertEqual(self.told({APP: regions({A: 1})}), (self.frozen("t4", 4.0, 2), [], []))

    def test_the_hours_of_a_frozen_soak_are_a_finite_number_or_the_batch_fails(self) -> None:
        def frozen_at(hours: object) -> Any:
            row = (
                "r1",
                "REGION_FAILOVER",
                APP,
                "eu-west-2",
                None,
                "t0",
                "t4",
                hours,
                2,
                8,
                "t8",
                1,
            )
            return upkeep.soaks([row], {APP: regions({A: 1})}, {})[0][0]["soak_duration_hours"]

        # A statement's JSON result gives the hours as text.
        for hours in ("4.0", " 4 ", "4e0", 4, 4.0):
            with self.subTest(hours=repr(hours)):
                kept: object = frozen_at(hours)
                self.assertEqual(kept, 4.0)
                self.assertIsInstance(kept, float)
        # ``float`` read the first five, and the soak was recorded with them.
        for held in ("nan", "inf", "4_0", "\u0664", float("nan"), "about four", "", None):
            with self.subTest(held=repr(held)):
                with self.assertRaises(ValueError) as refused:
                    frozen_at(held)
                self.assertEqual(str(refused.exception), "soak hours is not a finite number")

    def test_a_superseded_soak_is_confirmed_first_when_still_active(self) -> None:
        here, elsewhere = {APP: regions({B: 1, C: 1})}, {APP: regions({C: 1})}
        moved = {APP: (0, frozenset({C}), False)}
        self.assertEqual(self.told(here, moved), (self.frozen("t8", 8.0, 3), [], ["r1"]))
        self.assertEqual(self.told(elsewhere, moved), (self.frozen("t4", 4.0, 2), [], []))


class TestEnvelope(unittest.TestCase):
    def moved(self, **options: Any) -> RotationScenario:
        scenario = RotationScenario(**options)
        scenario.run(0, workload("w1", "eu-west-1"))
        scenario.run(4, workload("w1", "eu-west-2"))
        return scenario

    def test_one_signed_envelope_holds_the_moves_of_the_batch(self) -> None:
        scenario = self.moved()
        (envelope,) = scenario.files.envelopes()
        self.assertEqual(
            (envelope["category"], envelope["source"]), ("site_rotation", "GoldSiteRotation")
        )
        content = verify_envelope(envelope, SIGNING_KEY, "site_rotation")
        self.assertIsNotNone(envelope["hmacSha256"])
        self.assertEqual(
            sorted(content),
            [
                "batch_id",
                "observed_at",
                "retention_days",
                "rotations",
                "schema",
                "soak_confirmations",
            ],
        )
        self.assertEqual(
            (content["schema"], content["batch_id"], content["retention_days"]),
            ("ardoq-sync.site_rotation/v1", batch(4), 2555),
        )
        self.assertEqual(content["observed_at"], (START + timedelta(hours=4)).isoformat())
        self.assertEqual(content["soak_confirmations"], [])
        (held,) = content["rotations"]
        (row,) = scenario.rotations()
        self.assertEqual(tuple(sorted(held)), tuple(sorted(told.MOVE_NAMES)))
        for name in told.MOVE_NAMES:
            self.assertEqual(held[name], row[name])

    def test_each_row_names_the_envelope_and_its_digest(self) -> None:
        scenario = self.moved()
        (path,) = scenario.files.files
        (envelope,) = scenario.files.envelopes()
        (row,) = scenario.rotations()
        self.assertEqual(row["evidence_id"], Path(path).stem)
        self.assertEqual(row["evidence_sha256"], envelope["sha256"])

    def test_the_envelope_is_written_before_any_row_of_the_batch(self) -> None:
        scenario = self.moved()
        (written_after,) = scenario.files.written_after
        statements = scenario.warehouse.executed
        inserted = statements.index(ledger.ROTATIONS_INSERT)
        self.assertLessEqual(written_after, inserted)
        # The placement of the batch is appended first of all, before its proof.
        placed = max(i for i, text in enumerate(statements) if text == told.PLACEMENT_APPEND)
        self.assertLess(placed, written_after)
        scenario.run(8, workload("w1", "eu-west-1"))
        self.assertLessEqual(scenario.files.written_after[1], statements.index(upkeep.SOAK_FREEZE))

    def test_a_frozen_soak_is_held_with_its_final_figures(self) -> None:
        scenario = self.moved()
        scenario.run(8, workload("w1", "eu-west-2"))
        scenario.run(12, workload("w1", "eu-west-1"))
        self.assertEqual(len(scenario.files.envelopes()), 2)
        content = scenario.files.envelopes()[1]["content"]
        row, back = scenario.rotations()
        self.assertEqual([r["rotation_id"] for r in content["rotations"]], [back["rotation_id"]])
        self.assertEqual(
            content["soak_confirmations"],
            [
                {
                    "rotation_id": row["rotation_id"],
                    "dog_tag_apm": APP,
                    "observed_at": answered(4),
                    "last_confirmed_at": answered(8),
                    "soak_duration_hours": 4.0,
                    "soak_batch_count": 2,
                }
            ],
        )
        self.assertEqual(row["soak_evidence_id"], Path(list(scenario.files.files)[1]).stem)

    def test_it_holds_no_address_credential_or_payload(self) -> None:
        scenario = self.moved()
        text = "\n".join(scenario.files.files.values())
        self.assertIsNone(re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text))
        for word in ("attributes_json", "password", "token", "secret", SIGNING_KEY):
            self.assertNotIn(word, text)

    def test_a_batch_with_no_move_and_no_frozen_soak_writes_none(self) -> None:
        scenario = RotationScenario()
        scenario.run(0, workload("w1", "eu-west-1"))
        scenario.run(4, workload("w1", "eu-west-1"))
        self.assertEqual(scenario.files.files, {})
        scenario.run(8, workload("w1", "eu-west-2"))
        scenario.run(12, workload("w1", "eu-west-2"))
        self.assertEqual(len(scenario.files.files), 1)

    def test_without_a_key_or_a_store_neither_ledger_is_written(self) -> None:
        cases: Tuple[Tuple[Optional[str], bool], ...] = (
            (None, True),
            ("", True),
            (SIGNING_KEY, False),
        )
        for key, held in cases:
            with self.subTest(key=key, held=held):
                scenario = RotationScenario(signing_key=key)
                if not held:
                    scenario.store = None
                with (
                    mock.patch("ardoq_sync.canonical.site_rotation.AuditLogger") as audit,
                    self.assertLogs("ardoq_sync.canonical.site_rotation", "ERROR"),
                ):
                    scenario.run(0, workload("w1", "eu-west-1"))
                    scenario.run(4, workload("w1", "eu-west-2"))
                self.assertEqual(
                    audit.return_value.log.call_args_list,
                    [
                        mock.call("canonical.rotation.skipped", run_id=batch(h), reason="unsigned")
                        for h in (0, 4)
                    ],
                )
                self.assertEqual((scenario.placement(), scenario.rotations()), ([], []))
                self.assertEqual(scenario.files.files, {})

    def test_with_no_state_anywhere_a_missing_key_is_not_an_error(self) -> None:
        scenario = RotationScenario(signing_key=None)
        with (
            mock.patch("ardoq_sync.canonical.site_rotation.AuditLogger") as audit,
            self.assertNoLogs("ardoq_sync.canonical.site_rotation", "ERROR"),
        ):
            self.assertTrue(scenario.at(0, {"AWS": [cloud("w1", "i-w1", dog_tag_apm=APP)]}).ok)
        audit.return_value.log.assert_not_called()

    def test_a_failed_write_fails_the_stage_and_the_move_is_recorded_later(self) -> None:
        scenario = RotationScenario()
        scenario.run(0, workload("w1", "eu-west-1"))
        scenario.files.failing = True
        moved = {"ServiceNow": [application()], "AWS": [workload("w1", "eu-west-2")]}
        with self.assertLogs("ardoq_sync.canonical.gold_reconciliation", "ERROR") as logs:
            outcome = scenario.at(4, moved)
        self.assertFalse(outcome.ok)
        self.assertIn("failed at rotation", "\n".join(logs.output))
        # The placement was written first; no row of a move is written without its proof.
        self.assertEqual((scenario.rotations(), len(scenario.placement(4))), ([], 1))
        scenario.files.failing = False
        # The same batch again, or the next one, finishes it: the move is its own.
        for again, hours in ((True, 4), (False, 8)):
            with self.subTest(again=again):
                retried = RotationScenario()
                retried.run(0, workload("w1", "eu-west-1"))
                retried.files.failing = True
                with self.assertLogs("ardoq_sync.canonical.gold_reconciliation", "ERROR"):
                    retried.at(4, moved)
                retried.files.failing = False
                if again:
                    retried.ledger().reconcile(batch(4), START + timedelta(hours=5))
                else:
                    retried.run(8, workload("w1", "eu-west-2"))
                (row,) = retried.rotations()
                self.assertEqual(
                    (row["from_site"], row["to_site"], row["batch_id"], row["soak_duration_hours"]),
                    ("eu-west-1", "eu-west-2", batch(4), hours - 4.0),
                )

    def test_an_envelope_that_cannot_be_read_back_fails_the_stage(self) -> None:
        scenario = RotationScenario()
        scenario.run(0, workload("w1", "eu-west-1"))
        moved = {"ServiceNow": [application()], "AWS": [workload("w1", "eu-west-2")]}
        for text in ("not json", "{}", "[]"):
            with (
                self.subTest(text=text),
                mock.patch.object(EvidenceFiles, "read_evidence", return_value=text),
                self.assertLogs("ardoq_sync.canonical.gold_reconciliation", "ERROR"),
            ):
                self.assertFalse(scenario.at(4, moved).ok)
                self.assertEqual(scenario.rotations(), [])

    def test_a_busy_batch_is_split_into_envelopes_of_bounded_size(self) -> None:
        scenario = RotationScenario()
        tags = [f"APM{n:05d}" for n in range(1, 4)]

        def estate(site: str) -> Records:
            return {
                "ServiceNow": [application(tag) for tag in tags],
                "AWS": [workload(f"w-{tag}", site, tag=tag) for tag in tags],
            }

        self.assertTrue(scenario.at(0, estate("eu-west-1")).ok)
        with mock.patch.object(ledger, "CHUNK_ROWS", 2):
            self.assertTrue(scenario.at(4, estate("eu-west-2")).ok)
        held = [len(e["content"]["rotations"]) for e in scenario.files.envelopes()]
        self.assertEqual(held, [2, 1])
        by_envelope = {
            Path(path).stem: json.loads(text) for path, text in scenario.files.files.items()
        }
        for row in scenario.rotations():
            content = by_envelope[row["evidence_id"]]["content"]
            self.assertIn(row["rotation_id"], [r["rotation_id"] for r in content["rotations"]])
            self.assertEqual(row["evidence_sha256"], by_envelope[row["evidence_id"]]["sha256"])


class TestSigningWithoutAStore(unittest.TestCase):
    def test_an_envelope_is_refused_rather_than_written_nowhere(self) -> None:
        scenario = RotationScenario()
        scenario.store = None
        with self.assertRaises(IntegrationError):
            scenario.ledger()._sign({"run_id": "b1"}, [], [])


class TestRetentionAndRepointing(unittest.TestCase):
    def test_only_rows_older_than_the_rotation_retention_are_deleted(self) -> None:
        scenario = RotationScenario(bounds=RotationBounds(retention_days=365))
        day = 24
        one, two = "eu-west-1", "eu-west-2"
        scenario.run(0, workload("w1", one, "a"))
        scenario.run(1 * day, workload("w1", two, "a"))
        scenario.run(2 * day, workload("w1", one, "a"))
        scenario.run(3 * day, workload("w1", one, "b"))
        # Past the 35-day and the 400-day windows of the other facts: all stay.
        scenario.run(364 * day, workload("w1", one, "b"))
        self.assertEqual(len(scenario.placement()), 5)
        self.assertEqual(len(scenario.rotations()), 3)
        scenario.run(366 * day + 1, workload("w1", one, "b"))
        # The first placement stays: the compliance view counts days from it.
        self.assertEqual(len(scenario.placement(0)), 1)
        self.assertEqual(scenario.placement(1 * day), [])
        self.assertEqual(len(scenario.placement(2 * day)), 1)
        self.assertEqual(len(scenario.rotations()), 2)
        scenario.run(400 * day, workload("w1", one, "b"))
        # Older than the retention, the newest site move and the newest move stay.
        kept = [(r["rotation_type"], r["to_site"]) for r in scenario.rotations()]
        self.assertEqual(kept, [("REGION_FAILOVER", one), ("ZONE_ROTATION", one)])
        self.assertEqual(
            sorted({r["batch_id"] for r in scenario.placement()}),
            sorted({batch(0), batch(364 * day), batch(366 * day + 1), batch(400 * day)}),
        )

    def test_an_application_back_after_the_retention_starts_a_new_baseline(self) -> None:
        scenario = ComplianceScenario(bounds=RotationBounds(retention_days=365))
        day = 24
        scenario.run(0, workload("w1", "eu-west-1"))
        # No batch for longer than the retention: nothing is compared with the last.
        scenario.run(400 * day, workload("w1", "eu-west-2"))
        self.assertEqual(scenario.moved(), [])
        self.assertEqual(scenario.placement(0), [])
        self.assertEqual(len(scenario.placement(400 * day)), 1)
        self.assertEqual(scenario.compliance()[APP]["first_observed_at"], when(400 * day))

    def test_an_application_gone_for_longer_than_the_retention_goes_whole(self) -> None:
        scenario = RotationScenario(bounds=RotationBounds(retention_days=365))
        day = 24
        scenario.run(0, workload("w1", "eu-west-1"))
        scenario.run(1 * day, workload("w1", "eu-west-2"))
        scenario.run(2 * day, workload("w1", "eu-west-2", state="stopped"))
        self.assertEqual(len(scenario.rotations()), 1)
        scenario.run(300 * day, workload("w1", "eu-west-2", state="stopped"))
        self.assertEqual(len(scenario.placement()), 2)
        self.assertEqual(len(scenario.rotations()), 1)
        # Its last placement is older than the retention: its first and its last
        # move are no longer what any view counts days from.
        scenario.run(400 * day, workload("w1", "eu-west-2", state="stopped"))
        self.assertEqual(scenario.placement(), [])
        self.assertEqual(scenario.rotations(), [])

    def test_a_batch_reconciled_again_after_later_ones_removes_nothing(self) -> None:
        scenario = RotationScenario(bounds=RotationBounds(retention_days=365))
        one, two = "eu-west-1", "eu-west-2"
        for days, site, state in ((0, one, "active"), (10, two, "active"), (11, two, "stopped")):
            scenario.run(24 * days, workload("w1", site, state=state))
        for days in (200, 500):
            scenario.run(24 * days, workload("w1", two))
        before = (scenario.placement(), scenario.rotations())
        # Day 200 replayed on day 501: retention as of day 200 would remove the first
        # placement and the soak the later batches count from.
        scenario.ledger().reconcile(batch(24 * 200), START + timedelta(days=501))
        self.assertEqual((scenario.placement(), scenario.rotations()), before)

    def test_the_default_retention_is_seven_years(self) -> None:
        self.assertEqual(RotationBounds().retention_days, 2555)
        self.assertIn(":rotation_retain_after", upkeep.PLACEMENT_RETENTION)
        self.assertIn(":rotation_retain_after", upkeep.ROTATIONS_RETENTION)
        self.assertNotIn(
            ":retain_after", "".join(upkeep.UPKEEP).replace(":rotation_retain_after", "")
        )

    def test_a_longer_soak_than_every_later_one_is_kept_past_the_retention(self) -> None:
        scenario = RotationScenario(bounds=RotationBounds(retention_days=1))
        steps = ((0, "eu-west-1"), (4, "eu-west-2"), (28, "eu-west-2"), (29, "eu-west-1"))
        for hours, site in (*steps, (30, "eu-west-2"), (31, "eu-west-3"), (54, "eu-west-3")):
            scenario.run(hours, workload("w1", site))
        # Older than a day: the 24-hour soak stays, as no later one is as long; the
        # move back at 29, whose soak is shorter than one after it, goes. What is
        # within the day stays.
        kept = [(r["to_site"], r["soak_duration_hours"]) for r in scenario.rotations()]
        self.assertEqual(kept, [("eu-west-2", 24.0), ("eu-west-2", 0.0), ("eu-west-3", 23.0)])

    def test_a_soak_that_may_still_grow_is_kept_past_the_retention(self) -> None:
        scenario = RotationScenario(bounds=RotationBounds(retention_days=1))
        scenario.run(0, machine("vm", "cl-a/esx-1 (host-1)"))
        scenario.run(4, machine("vm", "cl-b/esx-1 (host-1)"))
        scenario.run(20, machine("vm", "cl-b/esx-1 (host-1)"))
        # A later move of host, below the zone, leaves the zone's soak open.
        scenario.run(30, machine("vm", "cl-b/esx-2 (host-2)"))
        scenario.run(31, machine("vm", "cl-b/esx-2 (host-2)"))
        kept = [
            (r["rotation_type"], r["soak_duration_hours"], r["soak_frozen_at"])
            for r in scenario.rotations()
        ]
        self.assertEqual(kept, [("ZONE_ROTATION", 27.0, None), ("ESXI_HOST_ROTATION", 1.0, None)])

    def test_rows_that_name_a_merged_entity_follow_it_to_the_survivor(self) -> None:
        scenario = RotationScenario()
        item = {"dog_tag_apm": APP, "active_state": "ACTIVE", "hosting_site": "eu-west-1"}
        scenario.run(0, workload("w1", "eu-west-1"), snow("ec2", "cmdb_ci_vm_instance", **item))
        first = {r["workload_enterprise_entity_id"] for r in scenario.placement(0)}
        self.assertEqual(len(first), 2)
        # The CMDB item now names the instance: the two are one entity.
        scenario.run(
            4,
            workload("w1", "eu-west-1"),
            snow("ec2", "cmdb_ci_vm_instance", runtime_bindings=["aws|i-w1"], **item),
        )
        survivor = scenario.entity("AWS", "w1")
        self.assertEqual(scenario.entity("ServiceNow", "servicenow-ec2"), survivor)
        rows = scenario.placement(0)
        self.assertEqual({r["workload_enterprise_entity_id"] for r in rows}, {survivor})
        moved = [r for r in rows if r["reconciled_at"] is not None]
        self.assertEqual(len(moved), 1)
        self.assertEqual(len(rows), 2)
        self.assertEqual(len({r["placement_id"] for r in rows}), 2)

    def test_nothing_else_updates_or_deletes_a_ledger_row(self) -> None:
        changing = [
            name
            for module in (ledger, told, upkeep)
            for name, value in vars(module).items()
            if isinstance(value, str)
            and name.isupper()
            and value.lstrip().split(" ", 1)[0] in ("UPDATE", "MERGE", "DELETE")
        ]
        self.assertEqual(
            sorted(set(changing)),
            [
                "PLACEMENT_REPOINT",
                "PLACEMENT_RETENTION",
                "ROTATIONS_REPOINT",
                "ROTATIONS_RETENTION",
                "SOAK_CONFIRM",
                "SOAK_FREEZE",
            ],
        )
        self.assertIn("soak_frozen_at IS NULL", upkeep.SOAK_FREEZE)
        self.assertIn("soak_frozen_at IS NULL", upkeep.SOAK_CONFIRM)
        for statement in (upkeep.PLACEMENT_REPOINT, upkeep.ROTATIONS_REPOINT):
            updated = statement.split("UPDATE SET ", 1)[1]
            self.assertRegex(updated, r"^(\w*enterprise_entity_id = s\.\w+, )+reconciled_at = ")


# --- The views, the findings and the metric view --------------------------


# Read once: a run that crosses the hour still places and expects the same batches.
_NOW = datetime.now(timezone.utc)


def ago(days: float, hours: float = 0) -> float:
    """The hour of a batch ``days`` before today: the compliance view counts its
    days from the current date, so its batches are placed against the real one."""
    since = (_NOW - START).total_seconds() / 3600
    return float(int(since - days * 24 + hours))


def tag(number: int) -> str:
    return f"APM{number:05d}"


COMPLIANT_APP, STILL_APP, NEVER_APP, SHORT_APP, SOON_APP = (tag(n) for n in range(1, 6))
IDLE_APP, MINOR_APP, DECLARED_APP, HOST_APP, BOUNCED_APP = (tag(n) for n in range(6, 11))
# Days before today, and hours after that, of each batch.
STEPS: Tuple[Tuple[float, float], ...] = ((200, 0), (160, 0), (160, 5), (10, 0), (10, 5), (1, 0))
LATER = (1, 5)
# The batches a check names: the first, the one of the moves, the last the idle
# application is in, and the newest.
FIRST_STEP, MOVE_STEP, IDLE_STEP, NEWEST_STEP = STEPS[0], STEPS[3], STEPS[4], STEPS[-1]


def estate(step: int) -> Records:
    """Ten applications at batch ``step``: each is seeded for one status or finding."""
    tiers = {MINOR_APP: "TIER_3", DECLARED_APP: "TIER_3", NEVER_APP: "TIER_2"}
    west, north = "eu-west-1", "eu-north-1"
    return {
        "ServiceNow": [
            application(tag(n), application_criticality=tiers.get(tag(n), "TIER_1"))
            for n in range(1, 11)
        ],
        "ArchitectureAsCode": [
            system(
                "billing",
                dog_tag_apm=DECLARED_APP,
                rotation_max_interval_days=90,
                rotation_min_soak_hours=1,
            )
        ],
        "AWS": [
            workload("w1", north if step >= 3 else west, tag=COMPLIANT_APP),
            workload("w3", west, tag=NEVER_APP),
            workload("w4", north if step >= 5 else west, tag=SHORT_APP),
            workload("w5", north if step >= 1 else west, tag=SOON_APP),
            workload("w6", west, state="stopped" if step >= 5 else "active", tag=IDLE_APP),
            workload("w7", west, tag=MINOR_APP),
            workload("w8", west, tag=DECLARED_APP),
            # There and back within five hours: the first move never soaks.
            workload("w10", north if step == 1 else west, tag=BOUNCED_APP),
        ],
        "VMware": [
            machine("vm-2", "cluster-a/esx-01.corp (host-11)", tag=STILL_APP),
            machine(
                "vm-9",
                "cluster-a/esx-02.corp (host-12)"
                if step >= 3
                else "cluster-a/esx-01.corp (host-11)",
                tag=HOST_APP,
            ),
        ],
    }


class TestDataQualityBesideTheLedgers(unittest.TestCase):
    """Only a scenario that reads a finding has Task 5 write them (``quality``);
    this one has it written over a history of the plain scenarios, so that the
    ledgers and data quality are still run together where no finding is read."""

    @staticmethod
    def written(scenario: RotationScenario) -> List[str]:
        return [
            statement
            for statement in scenario.warehouse.executed
            if statement.startswith(EXCEPTIONS_REFRESH_OPENING)
        ]

    def test_the_findings_are_written_beside_a_move_a_drain_and_a_restoration(self) -> None:
        scenario = RotationScenario()
        scenario.quality = True
        one, two = "eu-west-1", "eu-west-2"
        histories = (
            (workload("w1", one), workload("w2", one)),
            (workload("w1", two), workload("w2", one)),
            (workload("w1", two), workload("w2", two)),
            (workload("w1", two), workload("w2", one)),
        )
        for index, workloads in enumerate(histories):
            scenario.run(4 * index, *workloads)
            self.assertEqual(len(self.written(scenario)), index + 1)
        kind = "REGION_FAILOVER"
        self.assertEqual(scenario.moved(), [(kind, one, two), (kind, two, one)])
        self.assertTrue(scenario.table(SCHEMAS.gold, DQ_EXCEPTIONS_TABLE))

    def test_a_scenario_that_reads_no_finding_has_none_written(self) -> None:
        self.assertFalse(RotationScenario.quality)
        self.assertTrue(ComplianceScenario.quality)
        scenario = RotationScenario()
        scenario.run(0, workload("w1", "eu-west-1"))
        self.assertEqual(self.written(scenario), [])
        self.assertEqual(len(scenario.placement(0)), 1)


class ComplianceScenario(RotationScenario):
    quality = True

    def gold(self, view: str) -> List[Dict[str, Any]]:
        return self.warehouse.view_rows(quoted("arch", SCHEMAS.gold, view))

    def compliance(self) -> Dict[str, Dict[str, Any]]:
        return {r["dog_tag_apm"]: r for r in self.gold(rotation.VIEW_COMPLIANCE)}

    def findings(self) -> List[Tuple[str, str]]:
        rows = self.table(SCHEMAS.gold, DQ_EXCEPTIONS_TABLE)
        return sorted(
            (r["anomaly_code"], r["dog_tag"])
            for r in rows
            if r["anomaly_code"] in rotation.ROTATION_ANOMALY_CODES
        )

    def measure(self, name: str) -> float:
        _, view = site_rotation_metric_view("arch", SCHEMAS)
        expression = next(m.expr for m in view.measures if m.name == name)
        self.gold(view.source.name)
        statement = f"SELECT {expression} FROM {view.source.quoted}"  # noqa: S608
        return float(self.warehouse.execute(statement)[0][0])


class TestComplianceAndFindings(unittest.TestCase):
    scenario: ComplianceScenario
    rows: Dict[str, Dict[str, Any]]
    reported: List[Dict[str, Any]]
    counted: Dict[str, float]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = ComplianceScenario()
        for step, (days, hours) in enumerate(STEPS):
            outcome = cls.scenario.at(ago(days, hours), estate(step))
            assert outcome.ok, outcome
        cls.rows = cls.scenario.compliance()
        cls.reported = [
            r
            for r in cls.scenario.table(SCHEMAS.gold, DQ_EXCEPTIONS_TABLE)
            if r["anomaly_code"] in rotation.ROTATION_ANOMALY_CODES
        ]
        names = [m.name for m in site_rotation_metric_view("arch", SCHEMAS)[1].measures]
        cls.counted = {name: cls.scenario.measure(name) for name in names}

    def test_each_application_has_one_row_with_its_columns(self) -> None:
        self.assertEqual(sorted(self.rows), [tag(n) for n in range(1, 11)])
        self.assertEqual(len(self.scenario.gold(rotation.VIEW_COMPLIANCE)), 10)
        for row in self.rows.values():
            self.assertEqual(tuple(row), rotation.COMPLIANCE_COLUMNS)
        app = self.scenario.entity("ServiceNow", f"servicenow-app-{DECLARED_APP}")
        self.assertEqual(self.rows[DECLARED_APP]["enterprise_entity_id"], app)
        # Its workload count is of the latest run, not of a move as the ledger's is.
        comments = dict(ledger.VIEW_SEMANTICS[rotation.VIEW_COMPLIANCE].columns)
        self.assertIn("placed in that run", comments["active_workload_count"])
        self.assertNotEqual(
            comments["active_workload_count"], ledger.COLUMN_COMMENTS["active_workload_count"]
        )

    def test_a_site_a_cloud_source_places_is_a_region_whatever_else_places_it(self) -> None:
        scenario = ComplianceScenario()
        item = snow(
            "s9", "cmdb_ci_server", dog_tag_apm=APP, active_state="ACTIVE", hosting_site="eu-west-1"
        )
        for hours in (0, 4):
            records: Records = {
                "ServiceNow": [application(), item],
                "AWS": [workload("w1", "eu-west-1")],
            }
            self.assertTrue(scenario.at(hours, records).ok)
        self.assertEqual({r["site_kind"] for r in scenario.placement(4)}, {"REGION", "DATACENTER"})
        row = scenario.compliance()[APP]
        self.assertEqual((row["active_sites"], row["active_site_kind"]), ("eu-west-1", "REGION"))

    def test_each_status_is_the_first_that_applies(self) -> None:
        self.assertEqual(
            rotation.COMPLIANCE_STATUSES,
            (
                "NO_ACTIVE_WORKLOAD",
                "OVERDUE",
                "NEVER_ROTATED",
                "SOAK_INSUFFICIENT",
                "DUE_SOON",
                "COMPLIANT",
            ),
        )
        self.assertEqual(
            {app: row["rotation_compliance_status"] for app, row in self.rows.items()},
            {
                COMPLIANT_APP: "COMPLIANT",
                STILL_APP: "OVERDUE",
                NEVER_APP: "NEVER_ROTATED",
                SHORT_APP: "SOAK_INSUFFICIENT",
                SOON_APP: "DUE_SOON",
                # Overdue too, had a workload of it been active.
                IDLE_APP: "NO_ACTIVE_WORKLOAD",
                MINOR_APP: "NEVER_ROTATED",
                DECLARED_APP: "OVERDUE",
                HOST_APP: "OVERDUE",
                BOUNCED_APP: "DUE_SOON",
            },
        )

    def test_the_interval_and_the_soak_are_declared_or_by_tier(self) -> None:
        bounds = {
            app: (row["sla_days"], row["min_soak_hours"], row["in_rotation_scope"])
            for app, row in self.rows.items()
        }
        self.assertEqual(bounds[COMPLIANT_APP], (180, 4, True))
        self.assertEqual(bounds[NEVER_APP], (365, 4, True))
        self.assertEqual(bounds[MINOR_APP], (365, 4, False))
        # A declared interval puts an application of any tier in scope.
        self.assertEqual(bounds[DECLARED_APP], (90, 1, True))
        tuned = ComplianceScenario(bounds=RotationBounds(2555, 400, 200, 6))
        tuned.run(ago(3), workload("w1", "eu-west-1"))
        row = tuned.compliance()[APP]
        self.assertEqual((row["sla_days"], row["min_soak_hours"]), (400, 6))

    def test_the_posture_step_reads_the_view_it_stamps_from(self) -> None:
        self.scenario.gold(rotation.VIEW_COMPLIANCE)
        view = Relation("arch", SCHEMAS.gold, posture.VIEW_COMPLIANCE)
        reader = posture.RotationPosture(
            lambda: cast(SqlWarehouseClient, self.scenario.warehouse), view
        )
        # The view counts days to the moment it is read, so a read on each side of
        # midnight differs by one: the two are taken again until no day turned
        # between them.
        rows = self.scenario.compliance()
        summaries = reader.summaries()
        for _ in range(2):
            if rows == self.scenario.compliance():
                break
            rows = self.scenario.compliance()
            summaries = reader.summaries()
        assert summaries is not None
        self.assertEqual(sorted(summaries), sorted(rows))
        for tag, row in rows.items():
            with self.subTest(application=tag):
                rotated = row["last_rotation_at"]
                expected = {
                    "active_sites": row["active_sites"],
                    "active_hosts": row["active_hosts"],
                    "last_rotation_at": (
                        None if rotated is None else result_cell(datetime.fromisoformat(rotated))
                    ),
                    "rotation_compliance_status": row["rotation_compliance_status"],
                    "days_since_last_rotation": row["days_since_last_rotation"],
                    # Whether the view holds the application to an interval,
                    # which the scorecard reads (ADR 0050).
                    posture.IN_ROTATION_SCOPE: row["in_rotation_scope"],
                }
                self.assertIsInstance(row["in_rotation_scope"], bool)
                self.assertEqual(
                    dict(summaries[tag]), {k: v for k, v in expected.items() if v is not None}
                )

    def test_of_two_site_moves_at_one_time_the_later_named_is_the_last(self) -> None:
        scenario = ComplianceScenario()
        scenario.run(ago(3), workload("w1", "eu-west-1"), machine("vm1", "cl-a/esx-1 (h1)"))
        scenario.run(
            ago(2), workload("w1", "eu-west-2"), machine("vm1", "cl-b/esx-2 (h2)", site="DC2")
        )
        kinds = sorted(kind for kind, _, _ in scenario.moved())
        self.assertEqual(kinds, [rotation.DATACENTER_SWITCHOVER, rotation.REGION_FAILOVER])
        row = scenario.compliance()[APP]
        self.assertEqual(row["last_rotation_at"], when(ago(2)))
        self.assertEqual(row["last_rotation_type"], rotation.REGION_FAILOVER)
        self.assertEqual(row["active_site_kind"], rotation.MIXED)

    def test_it_says_where_the_application_runs_and_when_it_moved(self) -> None:
        moved, still, host = (self.rows[a] for a in (COMPLIANT_APP, STILL_APP, HOST_APP))
        self.assertEqual(
            (moved["active_sites"], moved["active_site_kind"], moved["active_workload_count"]),
            ("eu-north-1", "REGION", 1),
        )
        self.assertEqual(moved["last_rotation_at"], when(ago(*MOVE_STEP)))
        self.assertEqual(moved["last_rotation_type"], rotation.REGION_FAILOVER)
        self.assertEqual(moved["first_observed_at"], when(ago(*FIRST_STEP)))
        self.assertIn(moved["days_since_last_rotation"], (9, 10, 11))
        self.assertFalse(moved["has_esxi_workload"])
        self.assertIsNone(moved["active_hosts"])
        self.assertEqual(
            (still["active_sites"], still["active_site_kind"], still["active_hosts"]),
            ("DC1", "DATACENTER", "esx-01.corp"),
        )
        self.assertTrue(still["has_esxi_workload"])
        self.assertIsNone(still["last_rotation_at"])
        self.assertIn(still["days_since_last_rotation"], (199, 200, 201))
        # A move of host is no rotation of site, yet it is the last move of any kind.
        self.assertIsNone(host["last_rotation_at"])
        self.assertEqual(host["last_host_rotation_at"], when(ago(*MOVE_STEP)))
        self.assertIn(host["days_since_last_host_rotation"], (9, 10, 11))
        self.assertEqual(host["active_hosts"], "esx-02.corp")
        idle = self.rows[IDLE_APP]
        self.assertEqual((idle["active_sites"], idle["active_workload_count"]), (None, 0))

    def test_the_placement_view_holds_the_latest_batch_of_each_application(self) -> None:
        rows = self.scenario.gold(rotation.VIEW_PLACEMENT_CURRENT)
        self.assertEqual(tuple(rows[0]), ledger.VIEW_COLUMNS[rotation.VIEW_PLACEMENT_CURRENT])
        # The upkeep columns of the ledger stay out of the view.
        upkeep_only = {"stated_sites", "reconciled_at", "original_workload_enterprise_entity_id"}
        names = tuple(name for name, _ in ledger.PLACEMENT_COLUMNS if name not in upkeep_only)
        self.assertEqual(tuple(rows[0]), names)
        latest = {r["dog_tag_apm"]: r["batch_id"] for r in rows}
        self.assertEqual(len(rows), 10)
        self.assertEqual(latest[IDLE_APP], batch(ago(*IDLE_STEP)))
        self.assertEqual(
            {b for app, b in latest.items() if app != IDLE_APP}, {batch(ago(*NEWEST_STEP))}
        )

    def test_the_rotation_view_says_whether_each_soak_is_open_and_met(self) -> None:
        rows = self.scenario.gold(rotation.VIEW_ROTATIONS_CURRENT)
        self.assertEqual(tuple(rows[0]), ledger.VIEW_COLUMNS[rotation.VIEW_ROTATIONS_CURRENT])
        self.assertEqual(len(rows), 6)
        soaks = {
            (r["dog_tag_apm"], r["to_site"], r["rotation_type"]): (r["soak_open"], r["soak_met"])
            for r in rows
        }
        region = rotation.REGION_FAILOVER
        self.assertEqual(soaks[(COMPLIANT_APP, "eu-north-1", region)], (True, True))
        self.assertEqual(soaks[(SHORT_APP, "eu-north-1", region)], (True, False))
        self.assertEqual(soaks[(BOUNCED_APP, "eu-north-1", region)], (False, False))
        self.assertEqual(soaks[(BOUNCED_APP, "eu-west-1", region)], (True, True))
        self.assertEqual(soaks[(HOST_APP, "DC1", rotation.ESXI_HOST_ROTATION)], (True, True))

    def test_each_finding_is_reported_for_its_application_and_no_other(self) -> None:
        self.assertEqual(
            self.scenario.findings(),
            [
                (rotation.OVERDUE_APP_SITE_ROTATION, STILL_APP),
                (rotation.OVERDUE_APP_SITE_ROTATION, DECLARED_APP),
                (rotation.OVERDUE_APP_SITE_ROTATION, HOST_APP),
                # Its virtual machine changed host ten days ago: only the site is overdue.
                (rotation.OVERDUE_ESXI_HOST_ROTATION, STILL_APP),
                (rotation.UNCONFIRMED_SHORT_SOAK_ROTATION, BOUNCED_APP),
            ],
        )

    def test_each_finding_names_the_application_a_field_and_constant_text(self) -> None:
        expected = {
            rotation.OVERDUE_APP_SITE_ROTATION: ("timeliness", "HIGH", "days_since_last_rotation"),
            rotation.OVERDUE_ESXI_HOST_ROTATION: (
                "timeliness",
                "MEDIUM",
                "days_since_last_host_rotation",
            ),
            rotation.UNCONFIRMED_SHORT_SOAK_ROTATION: ("validity", "MEDIUM", "soak_duration_hours"),
        }
        self.assertEqual(len({r["exception_id"] for r in self.reported}), len(self.reported))
        for row in self.reported:
            with self.subTest(code=row["anomaly_code"], application=row["dog_tag"]):
                self.assertEqual(
                    (row["dama_dimension"], row["severity"], row["field_name"]),
                    expected[row["anomaly_code"]],
                )
                app = self.scenario.entity("ServiceNow", f"servicenow-app-{row['dog_tag']}")
                self.assertEqual(row["enterprise_entity_id"], app)
                self.assertEqual(row["canonical_name"], self.rows[row["dog_tag"]]["canonical_name"])
                self.assertIsNone(row["source_system"])
                self.assertIsNone(row["source_record_id"])
                self.assertTrue(row["remediation_action"])
                for word in ("eu-", "DC1", "esx", "host-1", "202"):
                    self.assertNotIn(word, row["issue_summary"])
        summaries = {r["anomaly_code"]: r["issue_summary"] for r in self.reported}
        self.assertEqual(len(summaries), 3)

    def test_each_measure_equals_the_seeded_count(self) -> None:
        self.assertEqual(self.counted["applications"], 10)
        self.assertEqual(self.counted["overdue_applications"], 3)
        self.assertEqual(self.counted["compliant_applications"], 1)
        self.assertEqual(self.counted["never_rotated_applications"], 2)
        days = [float(r["days_since_last_rotation"]) for r in self.rows.values()]
        self.assertAlmostEqual(
            self.counted["average_days_since_last_rotation"], sum(days) / len(days), places=6
        )


class TestASoakThatIsMet(unittest.TestCase):
    def test_a_row_names_the_first_twenty_sites_and_hosts_sorted(self) -> None:
        scenario = ComplianceScenario()
        clouds = [workload(f"w{n}", f"site-{n:02d}") for n in range(24, -1, -1)]
        machines = [machine(f"vm{n}", f"cl-a/esx-{n:02d} (host-{n:02d})") for n in range(22)]
        scenario.run(ago(2), *clouds, *machines)
        row = scenario.compliance()[APP]
        sites = ["DC1", *(f"site-{n:02d}" for n in range(19))]
        self.assertEqual(row["active_sites"], ", ".join(sites))
        self.assertEqual(row["active_hosts"], ", ".join(f"esx-{n:02d}" for n in range(20)))
        self.assertEqual(row["active_workload_count"], 47)

    def test_it_turns_soak_insufficient_into_compliant(self) -> None:
        scenario = ComplianceScenario()
        scenario.run(ago(40), workload("w1", "eu-west-1"))
        scenario.run(ago(2), workload("w1", "eu-north-1"))
        row = scenario.compliance()[APP]
        self.assertEqual(row["rotation_compliance_status"], "SOAK_INSUFFICIENT")
        self.assertEqual(float(row["last_rotation_soak_hours"]), 0.0)
        both: Records = {
            "ServiceNow": [application(application_criticality="TIER_1")],
            "AWS": [workload("w1", "eu-north-1")],
        }
        self.assertTrue(scenario.at(ago(2, 2), both).ok)
        row = scenario.compliance()[APP]
        self.assertEqual(row["rotation_compliance_status"], "SOAK_INSUFFICIENT")
        self.assertEqual(float(row["last_rotation_soak_hours"]), 2.0)
        self.assertTrue(scenario.at(ago(2, 4), both).ok)
        row = scenario.compliance()[APP]
        self.assertEqual(row["rotation_compliance_status"], "COMPLIANT")
        self.assertEqual(float(row["last_rotation_soak_hours"]), 4.0)
        self.assertEqual(scenario.measure("compliant_applications"), 1)
        self.assertEqual(scenario.findings(), [])


if __name__ == "__main__":
    unittest.main()
