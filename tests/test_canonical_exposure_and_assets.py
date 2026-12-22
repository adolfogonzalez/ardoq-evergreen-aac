"""IT asset life cycle and vulnerability exposure in the canonical model (ADR 0032),
executed by DuckDB: the twelve survived attributes, who owns them and their types,
the three expectations that quarantine an entity, a table created before them
gaining them by ALTER TABLE, the six findings, each for its seeded case only, the
two Gold views and the measures of the two posture metric views. The scenarios run
the real five tasks on the stateful warehouse of ``_fakewarehouse``."""

import importlib
import json
import sys
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

import duckdb
import sqlglot
from _fakewarehouse import eval_cleansed_sql
from test_canonical_ai_governance import AiScenario
from test_canonical_resolution_scenarios import DEFAULTS, SCHEMAS
from test_canonical_servicenow import cloud, snow
from test_canonical_survivorship import PLAN, pivot_row, snapshot_row

from ardoq_sync.canonical import exposure_and_assets as ea
from ardoq_sync.canonical.dq_exceptions import ANOMALY_CODES
from ardoq_sync.canonical.genie_metric_views import (
    it_asset_lifecycle_metric_view,
    vr_exposure_metric_view,
)
from ardoq_sync.canonical.identity_tables import EVOLVED_ATTRIBUTES
from ardoq_sync.canonical.layout import CANONICAL_ATTRIBUTES
from ardoq_sync.canonical.statements import COLUMN_COMMENTS, quoted
from ardoq_sync.canonical.survivorship import (
    CANONICAL_ENTITY_COLUMNS,
    CANONICAL_ENTITY_TABLE,
    ENTITY_ATTRIBUTES,
    ENTITY_RULES,
    QUARANTINE_TABLE,
    SNAPSHOT_COLUMNS,
    attribute_extraction,
)
from ardoq_sync.connectors.servicenow_licensing import COMPLIANCE_STATUSES
from ardoq_sync.connectors.servicenow_vr import REMEDIATION_STATUSES
from ardoq_sync.csdm import HARDWARE_ASSET_TYPE
from ardoq_sync.models import ResourceNode
from ardoq_sync.store.uc_semantics import MetricView, Relation

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
ITEM_FIELDS: Dict[str, Any] = {
    "asset_tag": "P1000123",
    "serial_number": "CZ1234ABCD",
    "asset_lifecycle_state": "in_use",
    "end_of_life_date": "2026-01-31",
    "end_of_support_date": "2027-06-30 00:00:00",
    "warranty_expiration_date": "2025-12-31",
    "license_compliance_status": "non_compliant",
    "vr_remediation_status": "past_due_ttr",
    "vr_open_vit_count": 4,
    "vr_critical_vit_count": 1,
    "vr_overdue_sla_count": "2",
    "vr_max_risk_score": 92,
}
SURVIVED: Dict[str, Any] = {
    "asset_tag": "P1000123",
    "serial_number": "CZ1234ABCD",
    "asset_lifecycle_state": "IN_USE",
    "end_of_life_date": "2026-01-31",
    "end_of_support_date": "2027-06-30",
    "warranty_expiration_date": "2025-12-31",
    "license_compliance_status": "NON_COMPLIANT",
    "vr_remediation_status": "PAST_DUE_TTR",
    "vr_open_vit_count": 4,
    "vr_critical_vit_count": 1,
    "vr_overdue_sla_count": 2,
    "vr_max_risk_score": 92,
}


def host(name: str, serial: str, **extra: Any) -> ResourceNode:
    return ResourceNode(
        id=f"ansible-{name}",
        name=name,
        depth=2,
        source="Ansible",
        resource_type="AWXHost",
        extra_fields={"serial_number": serial, **extra},
    )


def extracted(name: str, value: Any, source: str = "servicenow") -> Any:
    document: Mapping[str, Any] = {} if value is None else {"extra_fields": {name: value}}
    return eval_cleansed_sql(
        attribute_extraction(source, name), [{"attributes_json": json.dumps(document)}]
    )[0]


ATTRIBUTE_NAMES = frozenset(
    {
        "asset_lifecycle_state",
        "asset_tag",
        "end_of_life_date",
        "end_of_support_date",
        "license_compliance_status",
        "serial_number",
        "vr_critical_vit_count",
        "vr_max_risk_score",
        "vr_open_vit_count",
        "vr_overdue_sla_count",
        "vr_remediation_status",
        "warranty_expiration_date",
    }
)


class TestTheAttributes(unittest.TestCase):
    def test_they_follow_the_ai_attributes_in_canonical_order(self) -> None:
        self.assertEqual(sorted(ea.EXPOSURE_AND_ASSET_ATTRIBUTES), sorted(ATTRIBUTE_NAMES))
        self.assertEqual(
            ea.EXPOSURE_AND_ASSET_ATTRIBUTES, (*ea.ASSET_ATTRIBUTES, *ea.VR_ATTRIBUTES)
        )
        # The five rotation attributes follow them (ADR 0033).
        self.assertEqual(CANONICAL_ATTRIBUTES[-17:-5], ea.EXPOSURE_AND_ASSET_ATTRIBUTES)
        self.assertEqual(ENTITY_ATTRIBUTES[-17:-5], ea.EXPOSURE_AND_ASSET_ATTRIBUTES)
        self.assertEqual(EVOLVED_ATTRIBUTES[-17:-5], ea.EXPOSURE_AND_ASSET_ATTRIBUTES)
        self.assertEqual(set(SURVIVED), set(ea.EXPOSURE_AND_ASSET_ATTRIBUTES))
        self.assertTrue(all(name.startswith("vr_") for name in ea.VR_ATTRIBUTES))
        self.assertFalse([name for name in ea.ASSET_ATTRIBUTES if name.startswith("vr_")])

    def test_the_four_counts_are_bigint_and_the_rest_strings(self) -> None:
        for columns in (CANONICAL_ENTITY_COLUMNS, SNAPSHOT_COLUMNS):
            types = dict(columns)
            for name in ea.EXPOSURE_AND_ASSET_ATTRIBUTES:
                with self.subTest(attribute=name):
                    expected = "BIGINT" if name in ea.COUNT_ATTRIBUTES else "STRING"
                    self.assertEqual(types[name], expected)
        self.assertEqual(
            ea.COUNT_ATTRIBUTES,
            (
                "vr_open_vit_count",
                "vr_critical_vit_count",
                "vr_overdue_sla_count",
                "vr_max_risk_score",
            ),
        )

    def test_each_attribute_has_its_default_precedence(self) -> None:
        servicenow = ["ServiceNow"]
        expected = {
            **{name: servicenow for name in ea.VR_ATTRIBUTES},
            "asset_tag": servicenow,
            "asset_lifecycle_state": servicenow,
            "warranty_expiration_date": servicenow,
            "license_compliance_status": servicenow,
            "end_of_life_date": ["ServiceNow", "ArchitectureAsCode"],
            "end_of_support_date": ["ServiceNow", "ArchitectureAsCode"],
            "serial_number": ["ServiceNow", "Ansible"],
        }
        for name, sources in expected.items():
            with self.subTest(attribute=name):
                self.assertEqual(DEFAULTS[name], sources)
                self.assertEqual(list(PLAN.rule(name).sources), sources)

    def test_each_attribute_is_described(self) -> None:
        for name in ea.EXPOSURE_AND_ASSET_ATTRIBUTES:
            with self.subTest(attribute=name):
                self.assertEqual(COLUMN_COMMENTS[name], ea.ATTRIBUTE_COMMENTS[name])
                self.assertTrue(COLUMN_COMMENTS[name].isascii())

    def test_the_bootstrap_validates_the_same_attributes(self) -> None:
        sys.path.insert(0, str(SCRIPTS))
        self.addCleanup(sys.path.remove, str(SCRIPTS))
        validators = importlib.import_module("_bootstrap_validators")
        self.assertEqual(validators.CANONICAL_ATTRIBUTES, CANONICAL_ATTRIBUTES)

    def test_the_vocabularies_are_the_connectors(self) -> None:
        self.assertEqual(ea.COMPLIANCE_STATUSES, COMPLIANCE_STATUSES)
        self.assertEqual(ea.REMEDIATION_STATUSES, REMEDIATION_STATUSES)
        self.assertEqual(ea.MAX_VR_RISK_SCORE, 100)


class TestExtraction(unittest.TestCase):
    def test_a_date_is_its_first_ten_characters_or_null(self) -> None:
        for value, expected in (
            ("2027-01-31", "2027-01-31"),
            ("2027-01-31 00:00:00", "2027-01-31"),
            ("2027-01-31T08:00:00Z", "2027-01-31"),
            (" 2027-01-31 ", "2027-01-31"),
            ("31/01/2027", None),
            ("2027-1-5", None),
            ("2027-02-30", None),
            ("2027-13-01", None),
            ("tomorrow", None),
            ("", None),
            (None, None),
        ):
            for name in ea.DATE_ATTRIBUTES:
                with self.subTest(attribute=name, value=value):
                    self.assertEqual(extracted(name, value), expected)

    def test_a_count_is_a_whole_number_or_null(self) -> None:
        for value, expected in ((4, 4), ("7", 7), (" 0 ", 0), ("many", None), ("", None)):
            for name in ea.COUNT_ATTRIBUTES:
                with self.subTest(attribute=name, value=value):
                    self.assertEqual(extracted(name, value), expected)

    def test_a_status_is_upper_cased_and_text_is_kept(self) -> None:
        self.assertEqual(extracted("asset_lifecycle_state", " in_stock "), "IN_STOCK")
        self.assertEqual(extracted("license_compliance_status", "Over_Licensed"), "OVER_LICENSED")
        self.assertEqual(extracted("vr_remediation_status", "clean"), "CLEAN")
        self.assertEqual(extracted("asset_tag", " P1000123 "), "P1000123")
        self.assertEqual(extracted("serial_number", "cz1234abcd"), "cz1234abcd")
        self.assertIsNone(extracted("asset_tag", "  "))

    def test_every_source_reads_the_attributes_the_same_way(self) -> None:
        for name in ea.EXPOSURE_AND_ASSET_ATTRIBUTES:
            with self.subTest(attribute=name):
                self.assertEqual(
                    attribute_extraction("ansible", name), attribute_extraction("servicenow", name)
                )


class TestPrecedence(unittest.TestCase):
    def test_the_serial_number_of_the_cmdb_beats_ansible_s(self) -> None:
        rule = PLAN.rule("serial_number")
        self.assertEqual(rule.sources, ("ServiceNow", "Ansible"))
        cases: Tuple[Tuple[Dict[str, str], Optional[str], str], ...] = (
            ({"ServiceNow": "S1", "Ansible": "A1"}, "S1", "ServiceNow"),
            ({"Ansible": "A1"}, "A1", "Ansible"),
            ({}, None, "NONE"),
        )
        for values, expected, source in cases:
            with self.subTest(sources=sorted(values)):
                survived = snapshot_row(
                    PLAN, pivot_row(**{rule.column(s): v for s, v in values.items()})
                )
                self.assertEqual(survived["serial_number"], expected)
                self.assertEqual(survived["_attr_provenance"]["serial_number"], source)

    def test_a_declared_support_date_fills_only_what_the_cmdb_leaves(self) -> None:
        for name in ("end_of_life_date", "end_of_support_date"):
            rule = PLAN.rule(name)
            both = snapshot_row(
                PLAN,
                pivot_row(
                    **{
                        rule.column("ServiceNow"): "2026-01-31",
                        rule.column("ArchitectureAsCode"): "2030-01-31",
                    }
                ),
            )
            declared = snapshot_row(
                PLAN, pivot_row(**{rule.column("ArchitectureAsCode"): "2030-01-31"})
            )
            with self.subTest(attribute=name):
                self.assertEqual(
                    (both[name], both["_attr_provenance"][name]), ("2026-01-31", "ServiceNow")
                )
                self.assertEqual(
                    (declared[name], declared["_attr_provenance"][name]),
                    ("2030-01-31", "ArchitectureAsCode"),
                )


class TestSurvivedEntity(unittest.TestCase):
    scenario: AiScenario

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = AiScenario()
        cls.scenario.sync(
            0,
            {
                "ServiceNow": [snow("esx", "cmdb_ci_esx_server", **ITEM_FIELDS)],
                "Ansible": [host("esx-01", "CZ1234ABCD", asset_tag="ignored")],
            },
        )

    def test_the_twelve_attributes_survive_with_their_source(self) -> None:
        item = self.scenario.canonical("ServiceNow", "servicenow-esx")
        self.assertEqual(item, self.scenario.canonical("Ansible", "ansible-esx-01"))
        self.assertEqual({name: item[name] for name in SURVIVED}, SURVIVED)
        for name in ea.EXPOSURE_AND_ASSET_ATTRIBUTES:
            with self.subTest(attribute=name):
                self.assertEqual(item["_attr_provenance"][name], "ServiceNow")
        for name in ea.COUNT_ATTRIBUTES:
            self.assertIsInstance(item[name], int)

    def test_an_entity_with_none_of_them_holds_nulls_with_no_source(self) -> None:
        scenario = AiScenario()
        scenario.sync(0, {"ServiceNow": [snow("crm", "BusinessApplication")]})
        crm = scenario.canonical("ServiceNow", "servicenow-crm")
        for name in ea.EXPOSURE_AND_ASSET_ATTRIBUTES:
            with self.subTest(attribute=name):
                self.assertIsNone(crm[name])
                self.assertEqual(crm["_attr_provenance"][name], "NONE")


class TestQuarantine(unittest.TestCase):
    def test_each_rule_is_an_expectation_on_every_row(self) -> None:
        for name in ea.EXPOSURE_AND_ASSET_RULES:
            self.assertEqual(ENTITY_RULES[name], ea.EXPOSURE_AND_ASSET_RULES[name])
        self.assertEqual(
            set(ea.EXPOSURE_AND_ASSET_RULES),
            {
                "known_license_compliance_status",
                "known_vr_remediation_status",
                "vr_risk_score_in_range",
            },
        )

    def test_a_value_outside_the_vocabulary_quarantines_the_entity(self) -> None:
        for fields, rule in (
            ({"license_compliance_status": "Partially"}, "known_license_compliance_status"),
            ({"vr_remediation_status": "Open"}, "known_vr_remediation_status"),
            ({"vr_max_risk_score": 101}, "vr_risk_score_in_range"),
            ({"vr_max_risk_score": -5}, "vr_risk_score_in_range"),
        ):
            with self.subTest(rule=rule, fields=fields):
                scenario = AiScenario()
                scenario.sync(0, {"ServiceNow": [snow("odd", "cmdb_ci_server", **fields)]})
                quarantined = scenario.table(SCHEMAS.silver_canonical, QUARANTINE_TABLE)
                self.assertEqual(len(quarantined), 1, quarantined)
                self.assertEqual(quarantined[0]["failure_reason"], rule)
                self.assertEqual(
                    scenario.table(SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE), []
                )

    def test_a_known_value_and_the_bounds_survive(self) -> None:
        scenario = AiScenario()
        scenario.sync(
            0,
            {
                "ServiceNow": [
                    snow(f"ok-{status}", "cmdb_ci_server", license_compliance_status=status)
                    for status in COMPLIANCE_STATUSES
                ]
                + [
                    snow(f"vr-{status}", "cmdb_ci_server", vr_remediation_status=status)
                    for status in REMEDIATION_STATUSES
                ]
                + [
                    snow("low", "cmdb_ci_server", vr_max_risk_score=0),
                    snow("high", "cmdb_ci_server", vr_max_risk_score="100"),
                    snow("words", "cmdb_ci_server", vr_max_risk_score="severe"),
                ]
            },
        )
        self.assertEqual(scenario.table(SCHEMAS.silver_canonical, QUARANTINE_TABLE), [])
        self.assertEqual(
            len(scenario.table(SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE)),
            len(COMPLIANCE_STATUSES) + len(REMEDIATION_STATUSES) + 3,
        )
        self.assertIsNone(scenario.canonical("ServiceNow", "servicenow-words")["vr_max_risk_score"])


class TestSchemaEvolution(unittest.TestCase):
    def test_a_table_created_before_the_attributes_gains_them(self) -> None:
        scenario = AiScenario()
        canonical = quoted("arch", SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE)
        old = tuple(
            c for c in CANONICAL_ENTITY_COLUMNS if c[0] not in ea.EXPOSURE_AND_ASSET_ATTRIBUTES
        )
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
        scenario.sync(0, {"ServiceNow": [snow("esx", "cmdb_ci_esx_server", **ITEM_FIELDS)]})
        self.assertEqual(
            scenario.warehouse.columns[canonical][len(old) :],
            list(ea.EXPOSURE_AND_ASSET_ATTRIBUTES),
        )
        before = next(
            r
            for r in scenario.table(SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE)
            if r["enterprise_entity_id"] == "ent-old"
        )
        self.assertEqual(before["canonical_name"], "Old")
        self.assertEqual([before[name] for name in ea.EXPOSURE_AND_ASSET_ATTRIBUTES], [None] * 12)
        item = scenario.canonical("ServiceNow", "servicenow-esx")
        self.assertEqual(item["vr_max_risk_score"], 92)


PAST = "2020-01-31"
FUTURE = "2099-12-31"
MetricViewOf = Callable[[str, Any], Tuple[Relation, MetricView]]


def estate() -> Dict[str, List[object]]:
    """Each finding's case and a near miss beside it."""
    return {
        "ServiceNow": [
            # Retired, yet AWS still runs it; its past end of life is no EOL finding.
            snow(
                "zombie",
                "cmdb_ci_server",
                asset_lifecycle_state="Retired",
                end_of_life_date=PAST,
                runtime_bindings=["aws|i-0zombie"],
            ),
            # Disposed and discovered by nothing: no finding.
            snow("gone", "cmdb_ci_server", asset_lifecycle_state="DISPOSED", end_of_life_date=PAST),
            snow("old", "cmdb_ci_server", asset_lifecycle_state="In_Use", end_of_life_date=PAST),
            snow(
                "unsupported",
                "cmdb_ci_server",
                end_of_life_date=FUTURE,
                end_of_support_date="2021-06-30",
                warranty_expiration_date=PAST,
            ),
            snow(
                "current",
                "cmdb_ci_server",
                asset_tag="P1",
                end_of_life_date=FUTURE,
                end_of_support_date=FUTURE,
                warranty_expiration_date=FUTURE,
            ),
            snow("spare", HARDWARE_ASSET_TYPE, asset_tag="P2", asset_lifecycle_state="IN_STOCK"),
            snow("sold", HARDWARE_ASSET_TYPE, asset_tag="P3", asset_lifecycle_state="DISPOSED"),
            snow("short", "TechnologyProduct", license_compliance_status="NON_COMPLIANT"),
            snow("spare-seats", "TechnologyProduct", license_compliance_status="OVER_LICENSED"),
            snow(
                "critical",
                "cmdb_ci_server",
                vr_remediation_status="PAST_DUE_TTR",
                vr_open_vit_count=3,
                vr_critical_vit_count=1,
                vr_overdue_sla_count=2,
                vr_max_risk_score=90,
                end_of_support_date=PAST,
            ),
            snow(
                "tier-one",
                "cmdb_ci_server",
                application_criticality="Tier_1",
                vr_remediation_status="PAST_DUE_TTR",
                vr_open_vit_count=1,
                vr_critical_vit_count=0,
                vr_overdue_sla_count=1,
            ),
            snow(
                "routine",
                "cmdb_ci_server",
                vr_remediation_status="PAST_DUE_TTR",
                vr_open_vit_count=1,
                vr_critical_vit_count=0,
                vr_overdue_sla_count=1,
            ),
            snow(
                "deferred",
                "cmdb_ci_server",
                vr_remediation_status="EXPIRED_DEFERRAL",
                vr_open_vit_count=2,
                vr_critical_vit_count=1,
                vr_overdue_sla_count=0,
                end_of_life_date=FUTURE,
            ),
            # Any discovered item has a serial number, with every product off.
            snow(
                "clean",
                "cmdb_ci_server",
                serial_number="CZ9999WXYZ",
                vr_remediation_status="CLEAN",
                vr_open_vit_count=0,
            ),
        ],
        "AWS": [cloud("aws-i-0zombie", "i-0zombie")],
    }


class AssetScenario(AiScenario):
    def gold(self, view: str) -> List[Dict[str, Any]]:
        return self.warehouse.view_rows(quoted("arch", SCHEMAS.gold, view))

    def measure(self, of: MetricViewOf, name: str) -> Any:  # type: ignore[override]
        """A measure of a posture metric view, evaluated over its source view."""
        _, view = of("arch", SCHEMAS)
        expression = next(m.expr for m in view.measures if m.name == name)
        self.gold(view.source.name)
        return self.warehouse.execute(
            f"SELECT {expression} FROM {view.source.quoted}"  # noqa: S608
        )[0][0]


class TestFindingsAndViews(unittest.TestCase):
    scenario: AssetScenario

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = AssetScenario()
        cls.scenario.sync(0, estate())

    def entity(self, sys_id: str) -> str:
        return self.scenario.entity("ServiceNow", f"servicenow-{sys_id}")

    def found(self, code: str) -> Dict[str, Optional[str]]:
        return {
            str(r["enterprise_entity_id"]): r["field_name"] for r in self.scenario.findings(code)
        }

    def test_zombie_hardware_is_retired_or_disposed_and_still_discovered(self) -> None:
        self.assertEqual(self.entity("zombie"), self.scenario.entity("AWS", "aws-i-0zombie"))
        self.assertEqual(
            self.found(ea.ZOMBIE_DISPOSED_HARDWARE),
            {self.entity("zombie"): "asset_lifecycle_state"},
        )

    def test_a_hardware_asset_without_a_ci_is_reported_unless_disposed(self) -> None:
        found = self.scenario.findings(ea.HARDWARE_ASSET_WITHOUT_CI)
        self.assertEqual([r["source_record_id"] for r in found], ["servicenow-spare"])
        self.assertEqual(found[0]["source_system"], "ServiceNow")
        self.assertEqual(found[0]["field_name"], "cmdb_ci")

    def test_only_a_non_compliant_product_is_unlicensed_exposure(self) -> None:
        self.assertEqual(
            self.found(ea.UNLICENSED_SOFTWARE_EXPOSURE),
            {self.entity("short"): "license_compliance_status"},
        )

    def test_an_asset_in_use_past_end_of_life_or_support_is_reported(self) -> None:
        self.assertEqual(
            self.found(ea.EOL_ASSET_IN_PROD),
            {
                self.entity("old"): "end_of_life_date",
                self.entity("unsupported"): "end_of_support_date",
                self.entity("critical"): "end_of_support_date",
            },
        )

    def test_overdue_items_count_on_a_critical_or_tier_one_entity_only(self) -> None:
        self.assertEqual(
            self.found(ea.OVERDUE_CRITICAL_VULNERABILITY),
            {
                self.entity("critical"): "vr_overdue_sla_count",
                self.entity("tier-one"): "vr_overdue_sla_count",
            },
        )

    def test_an_expired_deferral_is_reported(self) -> None:
        self.assertEqual(
            self.found(ea.EXPIRED_VULNERABILITY_DEFERRAL),
            {self.entity("deferred"): "vr_remediation_status"},
        )

    def test_each_finding_has_its_dimension_severity_and_a_constant_summary(self) -> None:
        dimensions = {
            ea.ZOMBIE_DISPOSED_HARDWARE: ("accuracy", "HIGH"),
            ea.HARDWARE_ASSET_WITHOUT_CI: ("completeness", "MEDIUM"),
            ea.UNLICENSED_SOFTWARE_EXPOSURE: ("validity", "HIGH"),
            ea.EOL_ASSET_IN_PROD: ("timeliness", "HIGH"),
            ea.OVERDUE_CRITICAL_VULNERABILITY: ("timeliness", "HIGH"),
            ea.EXPIRED_VULNERABILITY_DEFERRAL: ("validity", "HIGH"),
        }
        self.assertEqual(tuple(dimensions), ea.EXPOSURE_AND_ASSET_ANOMALY_CODES)
        # One run of the registry, in their own order, wherever a later family
        # of findings is added after them; no code is listed twice.
        first = ANOMALY_CODES.index(ea.EXPOSURE_AND_ASSET_ANOMALY_CODES[0])
        self.assertEqual(
            ANOMALY_CODES[first : first + len(dimensions)], ea.EXPOSURE_AND_ASSET_ANOMALY_CODES
        )
        self.assertEqual(len(set(ANOMALY_CODES)), len(ANOMALY_CODES))
        for code, (dimension, severity) in dimensions.items():
            rows = self.scenario.findings(code)
            self.assertTrue(rows, code)
            self.assertEqual(len({r["issue_summary"] for r in rows}), 1, code)
            for row in rows:
                with self.subTest(code=code, entity=row["enterprise_entity_id"]):
                    self.assertEqual(
                        (row["dama_dimension"], row["severity"]), (dimension, severity)
                    )
                    self.assertTrue(row["remediation_action"])
                    text = " ".join(str(v) for v in row.values() if v is not None)
                    for detail in ("CVE-", "92", "CZ1234", "P1", "P2", "2020-01-31", "{"):
                        self.assertNotIn(detail, str(row["issue_summary"]))
                    self.assertNotIn("attributes_json", text)

    def test_the_asset_view_holds_each_entity_with_an_asset_attribute_once(self) -> None:
        rows = {
            r["enterprise_entity_id"]: r
            for r in self.scenario.gold(ea.VIEW_IT_ASSET_LIFECYCLE_CURRENT)
        }
        self.assertEqual(list(next(iter(rows.values()))), list(ea.VIEW_IT_ASSET_LIFECYCLE_COLUMNS))
        self.assertFalse([c for c in ea.VIEW_IT_ASSET_LIFECYCLE_COLUMNS if c.startswith("vr_")])
        expected = {
            self.entity(name)
            for name in (
                "zombie",
                "gone",
                "old",
                "unsupported",
                "current",
                "spare",
                "sold",
                "short",
                "spare-seats",
                "critical",
                "deferred",
            )
        }
        self.assertEqual(set(rows), expected)
        self.assertNotIn(self.entity("routine"), rows)
        # A serial number alone is no asset attribute: the CMDB gives one to every
        # discovered item, whether or not asset management is read.
        self.assertNotIn(self.entity("clean"), rows)
        zombie, unsupported = rows[self.entity("zombie")], rows[self.entity("unsupported")]
        self.assertEqual(
            (zombie["is_disposed_discovered"], zombie["is_past_end_of_life"]), (True, True)
        )
        self.assertFalse(rows[self.entity("gone")]["is_disposed_discovered"])
        self.assertEqual(
            (
                unsupported["is_past_end_of_life"],
                unsupported["is_past_end_of_support"],
                unsupported["is_warranty_expired"],
            ),
            (False, True, True),
        )
        self.assertEqual(rows[self.entity("old")]["asset_lifecycle_state"], "IN_USE")

    def test_the_exposure_view_holds_each_entity_with_a_remediation_status(self) -> None:
        rows = {
            r["enterprise_entity_id"]: r for r in self.scenario.gold(ea.VIEW_VR_EXPOSURE_CURRENT)
        }
        self.assertEqual(list(next(iter(rows.values()))), list(ea.VIEW_VR_EXPOSURE_COLUMNS))
        self.assertEqual(
            set(rows),
            {self.entity(n) for n in ("critical", "tier-one", "routine", "deferred", "clean")},
        )
        self.assertTrue(rows[self.entity("critical")]["is_unpatchable"])
        # A critical item on a supported entity is no unpatchable exposure.
        self.assertFalse(rows[self.entity("deferred")]["is_unpatchable"])
        self.assertEqual(rows[self.entity("critical")]["vr_max_risk_score"], 90)

    def test_the_asset_measures_equal_the_seeded_counts(self) -> None:
        def measure(name: str) -> int:
            return int(self.scenario.measure(it_asset_lifecycle_metric_view, name))

        self.assertEqual(measure("tracked_assets"), 11)
        # zombie, gone and old; the others are in the future or unset.
        self.assertEqual(measure("assets_past_end_of_life"), 3)
        self.assertEqual(measure("assets_past_end_of_support"), 2)
        self.assertEqual(measure("assets_with_expired_warranty"), 1)
        self.assertEqual(
            measure("disposed_assets_still_discovered"),
            len(self.found(ea.ZOMBIE_DISPOSED_HARDWARE)),
        )
        self.assertEqual(measure("disposed_assets_still_discovered"), 1)
        self.assertEqual(
            measure("non_compliant_software_products"),
            len(self.found(ea.UNLICENSED_SOFTWARE_EXPOSURE)),
        )

    def test_the_exposure_measures_equal_the_seeded_counts(self) -> None:
        def measure(name: str) -> int:
            return int(self.scenario.measure(vr_exposure_metric_view, name))

        self.assertEqual(measure("entities_with_open_vulnerable_items"), 4)
        self.assertEqual(measure("open_vulnerable_items"), 7)
        self.assertEqual(measure("critical_vulnerable_items"), 2)
        self.assertEqual(measure("entities_past_remediation_target"), 3)
        self.assertEqual(
            measure("entities_with_expired_deferral"),
            len(self.found(ea.EXPIRED_VULNERABILITY_DEFERRAL)),
        )
        self.assertEqual(measure("unpatchable_exposures"), 1)


class TestPredicates(unittest.TestCase):
    """The overdue predicate over each way an entity counts as critical."""

    def evaluate(self, sql: str, **row: Any) -> bool:
        columns = ", ".join(f"? AS {name}" for name in row)
        query = f"SELECT {sql} FROM (SELECT {columns})"  # noqa: S608
        statement = sqlglot.transpile(query, read="databricks", write="duckdb")[0]
        return bool(duckdb.execute(statement, list(row.values())).fetchall()[0][0])

    def row(self, **changes: Any) -> Dict[str, Any]:
        return {
            "vr_overdue_sla_count": 1,
            "vr_critical_vit_count": 0,
            "exploitation_state": None,
            "application_criticality": None,
            **changes,
        }

    def test_an_overdue_item_counts_on_a_critical_exploited_or_tier_one_entity(self) -> None:
        sql = ea.overdue_critical_sql()
        for changes, expected in (
            ({}, False),
            ({"vr_critical_vit_count": 1}, True),
            ({"exploitation_state": "Confirmed"}, True),
            ({"exploitation_state": "Wide"}, True),
            ({"exploitation_state": "Suspected"}, False),
            ({"application_criticality": "TIER_1"}, True),
            ({"application_criticality": "CRITICAL"}, True),
            ({"application_criticality": "TIER_2"}, False),
            ({"vr_overdue_sla_count": 0, "vr_critical_vit_count": 5}, False),
            ({"vr_overdue_sla_count": None, "vr_critical_vit_count": 5}, False),
        ):
            with self.subTest(changes=changes):
                self.assertIs(self.evaluate(sql, **self.row(**changes)), expected)

    def test_a_date_is_past_only_when_before_today(self) -> None:
        for value, expected in ((PAST, True), (FUTURE, False), (None, False)):
            with self.subTest(value=value):
                self.assertIs(self.evaluate(ea.past_sql("d"), d=value), expected)


if __name__ == "__main__":
    unittest.main()
