"""Where a workload is active, and how often it must move, in the canonical model
(ADR 0033), executed by DuckDB: the five survived attributes, who may supply them
and their types, the three expectations that quarantine an entity, a table created
before them gaining them by ALTER TABLE, and a change of placement opening no new
version of the entity dimension. The scenarios run the real five tasks on the
stateful warehouse of ``_fakewarehouse``.

Then the two ledgers Task 5 keeps of them: the placement of each application's
active workloads, the moves told from two placements, the soak of each move, the
signed envelope written before its rows, retention and re-pointing."""

import importlib
import json
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple, cast
from unittest import mock

from _fakewarehouse import eval_cleansed_sql
from test_canonical_ai_governance import AiScenario
from test_canonical_resolution_scenarios import DEFAULTS, SCHEMAS, START, Records
from test_canonical_servicenow import ServiceNowScenario, cloud, snow, system
from test_canonical_survivorship import PLAN, pivot_row, snapshot_row

from ardoq_sync import csdm, default_registries
from ardoq_sync.canonical import site_rotation as ledger
from ardoq_sync.canonical import site_rotation_moves as told
from ardoq_sync.canonical import site_rotation_views as rotation
from ardoq_sync.canonical.bronze_silver import BronzeSilverIngestor
from ardoq_sync.canonical.data_quality import GoldDataQuality
from ardoq_sync.canonical.dq_exceptions import DQ_EXCEPTIONS_TABLE
from ardoq_sync.canonical.genie_metric_views import site_rotation_metric_view
from ardoq_sync.canonical.gold_reconciliation import DIM_ENTITY_TABLE, GoldReconciler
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

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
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
        discovering = ["Azure", "AWS", "GCP", "OCI", "VMware", "Ansible", "IBM_ACE", "ServiceNow"]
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
            + ["ArchitectureAsCode"],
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

    def test_the_bootstrap_validates_the_same_attributes(self) -> None:
        sys.path.insert(0, str(SCRIPTS))
        self.addCleanup(sys.path.remove, str(SCRIPTS))
        validators = importlib.import_module("_bootstrap_validators")
        self.assertEqual(validators.CANONICAL_ATTRIBUTES, CANONICAL_ATTRIBUTES)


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
    """The time of ``batch(hours)`` as the warehouse returns a timestamp."""
    return (START + timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%S")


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

    def at(self, hours: float, batches: Records) -> PublishOutcome:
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
                derived=DerivedChain(kept, GoldDataQuality(client, "arch", SCHEMAS, rotation=True)),
                ledger=kept,
            ),
            execution=EXECUTION_SYNC,
        )
        return orchestrator.publish(batch(hours), batches)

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
                self.assertIn(column, told.LEDGER_COLUMN_COMMENTS)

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
                "servicenow-rack-host": ("Rack 12", None, None),
            },
        )

    def test_a_batch_reconciled_again_adds_no_row(self) -> None:
        before = len(self.scenario.placement())
        self.scenario.ledger().reconcile(batch(0), START)
        self.assertEqual(len(self.scenario.placement()), before)
        self.assertEqual(self.scenario.rotations(), [])
        self.assertEqual(self.scenario.files.envelopes(), [])


A, B, C = ("eu-west-1",), ("eu-west-2",), ("eu-west-3",)


class TestTellingMoves(unittest.TestCase):
    def test_an_unchanged_set_and_a_first_or_an_empty_one_are_no_move(self) -> None:
        self.assertEqual(told.changes({A: 2, B: 1}, {A: 1, B: 5}), [])
        self.assertEqual(told.changes({A: 2}, {}), [])
        self.assertEqual(told.changes({}, {A: 2}), [])

    def test_a_new_member_is_a_move_from_the_one_that_left(self) -> None:
        self.assertEqual(told.changes({B: 1}, {A: 1}), [(A, B)])
        # Two left: from the one that held the most workloads, then by name.
        self.assertEqual(told.changes({C: 1}, {A: 1, B: 4}), [(B, C)])
        self.assertEqual(told.changes({C: 1}, {A: 2, B: 2}), [(A, C)])

    def test_a_new_member_with_none_gone_is_a_move_from_the_fullest(self) -> None:
        self.assertEqual(told.changes({A: 1, B: 3, C: 1}, {A: 1, B: 3}), [(B, C)])

    def test_a_drain_is_a_move_to_the_fullest_that_remains(self) -> None:
        self.assertEqual(told.changes({B: 2, C: 5}, {A: 1, B: 2, C: 1}), [(A, C)])

    def placed(self, *rows: Tuple[str, str, Optional[str], Optional[str], int]) -> told.Placed:
        return told.placed([[APP, "ENT-app", "b0", *row] for row in rows])[APP]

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
        before = self.placed(("eu-west-1", "REGION", None, None, 1))
        after = self.placed(("eu-west-2", "REGION", None, None, 1))
        first = told.moves(APP, after, before, 4)[1][0]["rotation_id"]
        self.assertRegex(first, "^[0-9a-f]{64}$")
        # Whichever batch finds it, a move from the same placement is the same move.
        self.assertEqual(told.moves(APP, after, before, 4)[1][0]["rotation_id"], first)
        earlier = told.placed([[APP, "ENT-app", "b9", "eu-west-1", "REGION", None, None, 1]])
        self.assertNotEqual(told.moves(APP, after, earlier[APP], 4)[1][0]["rotation_id"], first)
        other = told.placed([["APM00002", "ENT-app", "b0", "eu-west-1", "REGION", None, None, 1]])
        self.assertNotEqual(
            told.moves("APM00002", after, other["APM00002"], 4)[1][0]["rotation_id"], first
        )


class TestRecordedMoves(unittest.TestCase):
    def test_a_site_a_drain_and_its_restoration_are_each_one_move(self) -> None:
        scenario = RotationScenario()
        one, two = "eu-west-1", "eu-west-2"
        scenario.run(0, workload("w1", one), workload("w2", one))
        self.assertEqual(scenario.moved(), [])
        scenario.run(4, workload("w1", one), workload("w2", one))
        self.assertEqual(scenario.moved(), [])
        # A second site beside the first, the first drained, then restored.
        scenario.run(8, workload("w1", two), workload("w2", one))
        scenario.run(12, workload("w1", two), workload("w2", two))
        scenario.run(16, workload("w1", two), workload("w2", one))
        kind = "REGION_FAILOVER"
        self.assertEqual(scenario.moved(), [(kind, one, two), (kind, one, two), (kind, two, one)])
        rows = scenario.rotations()
        self.assertEqual([r["active_workload_count"] for r in rows], [1, 2, 1])
        self.assertEqual([r["batch_id"] for r in rows], [batch(8), batch(12), batch(16)])
        self.assertEqual([r["prior_batch_id"] for r in rows], [batch(4), batch(8), batch(12)])
        app = scenario.entity("ServiceNow", f"servicenow-app-{APP}")
        self.assertEqual({r["app_enterprise_entity_id"] for r in rows}, {app})
        self.assertEqual({r["dog_tag_apm"] for r in rows}, {APP})

    def test_a_move_whose_placement_failed_is_recorded_once(self) -> None:
        scenario = ComplianceScenario()
        scenario.run(0, workload("w1", "eu-west-1"))
        real = scenario.warehouse.execute

        def failing(statement: str, *args: Any, **kwargs: Any) -> Any:
            if statement == told.PLACEMENT_APPEND:
                raise IntegrationError("Warehouse Error: the statement timed out.")
            return real(statement, *args, **kwargs)

        moved = {"ServiceNow": [application()], "AWS": [workload("w1", "eu-west-2")]}
        with (
            mock.patch.object(scenario.warehouse, "execute", side_effect=failing),
            self.assertLogs("ardoq_sync.canonical.gold_reconciliation", "ERROR"),
        ):
            self.assertFalse(scenario.at(4, moved).ok)
        self.assertEqual(scenario.placement(4), [])
        # The next batch finds the same move from the same placement: one row.
        scenario.run(8, workload("w1", "eu-west-2"))
        scenario.run(12, workload("w1", "eu-west-2"))
        rows = scenario.rotations()
        self.assertEqual(scenario.moved(), [("REGION_FAILOVER", "eu-west-1", "eu-west-2")])
        self.assertEqual((rows[0]["batch_id"], rows[0]["soak_frozen_at"]), (batch(4), None))
        self.assertEqual(rows[0]["soak_duration_hours"], 8.0)
        self.assertEqual(
            [f for f in scenario.findings() if f[0] == rotation.UNCONFIRMED_SHORT_SOAK_ROTATION],
            [],
        )

    def test_a_staged_failover_keeps_the_soak_of_its_first_move(self) -> None:
        scenario = RotationScenario()
        one, two = "eu-west-1", "eu-west-2"
        scenario.run(0, workload("w1", one), workload("w2", one))
        # The destination takes over beside the origin, then the origin drains.
        scenario.run(4, workload("w1", two), workload("w2", one))
        scenario.run(8, workload("w1", two), workload("w2", two))
        scenario.run(12, workload("w1", two), workload("w2", two))
        rows = scenario.rotations()
        self.assertEqual([r["to_site"] for r in rows], [two, two])
        self.assertEqual([r["soak_frozen_at"] for r in rows], [None, None])
        self.assertEqual([r["soak_duration_hours"] for r in rows], [8.0, 4.0])
        # A move away from the destination freezes both.
        scenario.run(16, workload("w1", one), workload("w2", one))
        self.assertTrue(all(r["soak_frozen_at"] for r in scenario.rotations()[:2]))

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

    def test_a_destination_that_is_no_longer_active_freezes_the_soak(self) -> None:
        self.assertEqual(self.soak(4, "eu-west-1"), (4.0, 2, when(14), None))
        self.assertEqual(self.soak(5, "eu-west-1"), (4.0, 2, when(14), when(18)))

    def test_a_frozen_row_never_changes_again(self) -> None:
        for site, frozen_at in (("eu-west-2", 3), ("eu-west-1", 5)):
            for later in self.states[frozen_at + 1 :]:
                self.assertEqual(later[site], self.states[frozen_at][site])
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
        # The placement of the batch is appended last of all.
        placed = max(i for i, text in enumerate(statements) if text == told.PLACEMENT_APPEND)
        self.assertLess(inserted, placed)
        scenario.run(8, workload("w1", "eu-west-1"))
        self.assertLessEqual(scenario.files.written_after[1], statements.index(ledger.SOAK_FREEZE))

    def test_a_frozen_soak_is_held_with_its_final_figures(self) -> None:
        scenario = self.moved()
        scenario.run(8, workload("w1", "eu-west-2"))
        scenario.run(12, workload("w1", "eu-west-2", state="stopped"))
        self.assertEqual(len(scenario.files.envelopes()), 2)
        content = scenario.files.envelopes()[1]["content"]
        self.assertEqual(content["rotations"], [])
        (row,) = scenario.rotations()
        self.assertEqual(
            content["soak_confirmations"],
            [
                {
                    "rotation_id": row["rotation_id"],
                    "dog_tag_apm": APP,
                    "observed_at": when(4),
                    "last_confirmed_at": when(8),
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
        self.assertEqual((scenario.rotations(), scenario.placement(4)), ([], []))
        scenario.files.failing = False
        # The same batch again, or the next one: either records the move.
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
                    (row["from_site"], row["to_site"], row["batch_id"]),
                    ("eu-west-1", "eu-west-2", batch(hours)),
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

    def test_the_default_retention_is_seven_years(self) -> None:
        self.assertEqual(RotationBounds().retention_days, 2555)
        self.assertIn(":rotation_retain_after", told.PLACEMENT_RETENTION)
        self.assertIn(":rotation_retain_after", told.ROTATIONS_RETENTION)
        self.assertNotIn(
            ":retain_after", "".join(ledger.UPKEEP).replace(":rotation_retain_after", "")
        )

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
            for module in (ledger, told)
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
        self.assertIn("soak_frozen_at IS NULL", ledger.SOAK_FREEZE)
        self.assertIn("soak_frozen_at IS NULL", ledger.SOAK_CONFIRM)
        for statement in (ledger.PLACEMENT_REPOINT, ledger.ROTATIONS_REPOINT):
            updated = statement.split("UPDATE SET ", 1)[1]
            self.assertRegex(updated, r"^(\w*enterprise_entity_id = s\.\w+, )+reconciled_at = ")


# --- The views, the findings and the metric view --------------------------


def ago(days: float, hours: float = 0) -> float:
    """The hour of a batch ``days`` before today: the compliance view counts its
    days from the current date, so its batches are placed against the real one."""
    since = (datetime.now(timezone.utc) - START).total_seconds() / 3600
    return float(int(since - days * 24 + hours))


def tag(number: int) -> str:
    return f"APM{number:05d}"


COMPLIANT_APP, STILL_APP, NEVER_APP, SHORT_APP, SOON_APP = (tag(n) for n in range(1, 6))
IDLE_APP, MINOR_APP, DECLARED_APP, HOST_APP, BOUNCED_APP = (tag(n) for n in range(6, 11))
# Days before today, and hours after that, of each batch.
STEPS: Tuple[Tuple[float, float], ...] = ((200, 0), (160, 0), (160, 5), (10, 0), (10, 5), (1, 0))
LATER = (1, 5)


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


class ComplianceScenario(RotationScenario):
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
        summaries = reader.summaries()
        assert summaries is not None
        self.assertEqual(sorted(summaries), sorted(self.rows))
        for tag, row in self.rows.items():
            with self.subTest(application=tag):
                rotated = row["last_rotation_at"]
                expected = {
                    "active_sites": row["active_sites"],
                    "active_hosts": row["active_hosts"],
                    "last_rotation_at": None if rotated is None else str(rotated),
                    "rotation_compliance_status": row["rotation_compliance_status"],
                    "days_since_last_rotation": row["days_since_last_rotation"],
                }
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
        self.assertEqual(moved["last_rotation_at"], when(ago(*STEPS[3])))
        self.assertEqual(moved["last_rotation_type"], rotation.REGION_FAILOVER)
        self.assertEqual(moved["first_observed_at"], when(ago(*STEPS[0])))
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
        self.assertEqual(host["last_host_rotation_at"], when(ago(*STEPS[3])))
        self.assertIn(host["days_since_last_host_rotation"], (9, 10, 11))
        self.assertEqual(host["active_hosts"], "esx-02.corp")
        idle = self.rows[IDLE_APP]
        self.assertEqual((idle["active_sites"], idle["active_workload_count"]), (None, 0))

    def test_the_placement_view_holds_the_latest_batch_of_each_application(self) -> None:
        rows = self.scenario.gold(rotation.VIEW_PLACEMENT_CURRENT)
        self.assertEqual(tuple(rows[0]), ledger.VIEW_COLUMNS[rotation.VIEW_PLACEMENT_CURRENT])
        latest = {r["dog_tag_apm"]: r["batch_id"] for r in rows}
        self.assertEqual(len(rows), 10)
        self.assertEqual(latest[IDLE_APP], batch(ago(*STEPS[4])))
        self.assertEqual(
            {b for app, b in latest.items() if app != IDLE_APP}, {batch(ago(*STEPS[5]))}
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
