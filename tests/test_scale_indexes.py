"""Lookups a large model repeats are answered from an index built once: a
diagram's relationships and levels, the technology catalogue, the policy
exceptions of a rule, and the sync's own fields of a component type. Each walked
its whole input again for every view, technology, violation or node."""

import unittest
from datetime import date
from pathlib import Path
from typing import List, Optional
from unittest.mock import patch

from _testsupport import ConfigSandbox, make_node
from test_field_model import TYPE_ID, context

from ardoq_sync.architecture import diagrams, manifest_parser, policy_rules
from ardoq_sync.architecture.c4 import (
    CatalogEntry,
    CatalogIndex,
    PolicyException,
    catalog_entry_for,
)
from ardoq_sync.architecture.policy_config import (
    RULE_NAMING,
    RULE_RESILIENCY,
    PolicyReport,
    Violation,
)
from ardoq_sync.architecture.policy_engine import _apply_exceptions, evaluate
from ardoq_sync.architecture.technology import Technology
from ardoq_sync.config import Config
from ardoq_sync.connectors import architecture_as_code
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.sync.field_model import workspace_fields
from ardoq_sync.sync.mapper import ArdoqModelMapper

EXAMPLE_REPOSITORY = Path(__file__).resolve().parents[1] / "examples" / "architecture-repository"
TODAY = date(2026, 11, 1)
POSTGRES = "cpe:2.3:a:postgresql:postgresql:16.0:*:*:*:*:*:*:*"


def entry(name: str, status: str = "approved", cpe: Optional[str] = None) -> CatalogEntry:
    return CatalogEntry(name=name, status=status, path="10-standards/tech.yaml", cpe=cpe)


class ExampleModelCase(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.parsed = ArchitectureAsCodeConnector(
            str(EXAMPLE_REPOSITORY), "ws", today=TODAY
        ).load_manifest()


class TestDiagramModel(ExampleModelCase):
    def test_the_relationships_are_read_once_for_every_view(self) -> None:
        model = diagrams._Model(self.parsed)
        self.assertIs(model.relationships(), model.relationships())
        declared = sum(len(r.get("relationships", [])) for r in self.parsed.records)
        self.assertEqual(len(model.relationships()), declared)
        specs = [spec for spec in diagrams._view_specs(model) if spec.root is None]
        self.assertGreater(len(specs), 1)
        with patch.object(diagrams, "label_text", side_effect=AssertionError("read again")):
            for spec in specs:
                diagrams._view_relationships(model, spec.inner, spec.boundary, spec.context)

    def test_the_elements_of_a_level_are_those_a_walk_of_the_model_finds(self) -> None:
        model = diagrams._Model(self.parsed)
        levels = {model.level(element) for element in model.ids} - {None}
        self.assertTrue(levels)
        for level in sorted(str(found) for found in levels):
            with self.subTest(level=level):
                walked = [e for e in model.ids if model.level(e) == level]
                self.assertEqual(model.of_level(level), walked)
                for parent in model.children:
                    self.assertEqual(
                        model.of_level(level, parent),
                        [e for e in model.children[parent] if model.level(e) == level],
                    )

    def test_a_caller_cannot_change_what_the_next_view_reads(self) -> None:
        model = diagrams._Model(self.parsed)
        model.of_level(diagrams._CONTEXT).clear()
        self.assertTrue(model.of_level(diagrams._CONTEXT))


class TestCatalogIndex(unittest.TestCase):
    def test_the_first_entry_of_a_product_and_of_a_name_stands(self) -> None:
        first, second = entry("PostgreSQL", cpe=POSTGRES), entry("Postgres 16", cpe=POSTGRES)
        named, renamed = entry("Redis"), entry("redis", "deprecated")
        index = CatalogIndex.of([first, second, named, renamed])
        self.assertIs(index.by_product[("a", "postgresql", "postgresql")], first)
        self.assertIs(index.by_name["redis"], named)

    def test_an_index_answers_as_the_catalogue_it_was_built_from(self) -> None:
        catalog = [
            entry("PostgreSQL", cpe=POSTGRES),
            entry("Redis"),
            entry("redis", "deprecated"),
            entry("Kafka", "retired", "not a cpe"),
        ]
        index = CatalogIndex.of(catalog)
        technologies = [
            Technology(name="Postgres", cpe=POSTGRES),
            Technology(name="PostgreSQL"),
            Technology(name="REDIS"),
            Technology(name="Kafka"),
            Technology(name="Redis", cpe="cpe:2.3:a:redis:redis:7.0:*:*:*:*:*:*:*"),
            Technology(name="Redis", cpe="cpe:2.3:a:evilcorp:backdoor:1.0:*:*:*:*:*:*:*"),
            Technology(name="Unknown"),
        ]
        found = [catalog_entry_for(index, technology) for technology in technologies]
        self.assertEqual(found, [catalog_entry_for(catalog, t) for t in technologies])
        self.assertEqual(
            [e.name if e else None for e in found],
            ["PostgreSQL", "PostgreSQL", "Redis", "Kafka", "Redis", None, None],
        )


class TestCatalogueIsIndexedOnce(ExampleModelCase):
    def test_the_rule_and_the_usage_each_index_the_catalogue_once(self) -> None:
        self.assertGreater(sum(len(t) for t in self.parsed.technologies.values()), 1)
        for module, run in (
            (policy_rules, lambda: evaluate(self.parsed, TODAY)),
            (manifest_parser, lambda: architecture_as_code.catalogue_usage(self.parsed)),
        ):
            with (
                self.subTest(module=module.__name__),
                patch.object(module, "CatalogIndex", wraps=CatalogIndex) as index,
            ):
                self.assertTrue(run())
                self.assertEqual(index.of.call_count, 1)


class TestExceptionsByRule(unittest.TestCase):
    def waive(self, violations: List[Violation], exceptions: List[PolicyException]) -> PolicyReport:
        report = PolicyReport(violations=list(violations))
        _apply_exceptions(report, exceptions, TODAY)
        return report

    def exception(self, rule: str, element: Optional[str] = None, reason: str = "planned"):
        return PolicyException(rule, reason, date(2027, 1, 1), "ea", element)

    def test_a_violation_is_waived_by_the_first_exception_to_its_own_rule(self) -> None:
        violation = Violation(RULE_RESILIENCY, "error", "no RTO", "orders")
        other_rule = self.exception(RULE_NAMING, "orders")
        model_wide = self.exception(RULE_RESILIENCY, reason="model-wide")
        for_element = self.exception(RULE_RESILIENCY, "orders", "for the element")
        report = self.waive([violation], [other_rule, model_wide, for_element])
        self.assertEqual(report.violations, [])
        self.assertEqual(report.waived, [(violation, model_wide)])

    def test_an_exception_to_another_rule_or_element_waives_nothing(self) -> None:
        violation = Violation(RULE_RESILIENCY, "error", "no RTO", "orders")
        report = self.waive(
            [violation],
            [self.exception(RULE_NAMING), self.exception(RULE_RESILIENCY, "payments")],
        )
        self.assertEqual((report.violations, report.waived), ([violation], []))

    def test_a_model_wide_exception_cannot_waive_what_needs_the_element_named(self) -> None:
        violation = Violation(
            RULE_RESILIENCY, "error", "no RTO", "orders", element_waiver_only=True
        )
        model_wide = self.exception(RULE_RESILIENCY)
        self.assertEqual(self.waive([violation], [model_wide]).violations, [violation])
        named = self.exception(RULE_RESILIENCY, "orders")
        self.assertEqual(self.waive([violation], [model_wide, named]).waived, [(violation, named)])


class TestOwnedFieldsOfAType(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {"cost": "Cost_Center", "sys_id": "SysID"}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        Config.ARDOQ_COMPONENT_TYPE_ID = TYPE_ID
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = TYPE_ID
        self.mapper = ArdoqModelMapper()
        self.mapper.set_workspace_fields(workspace_fields(context(["Cost_Center", "SysID"])))

    def cleared(self) -> List[str]:
        (operation,) = self.mapper.build_ops([make_node()], "ws-1")
        fields = operation["data"]["customFields"]
        return sorted(name for name, value in fields.items() if value is None)

    def test_the_owned_fields_are_worked_out_once_for_a_type(self) -> None:
        nodes = [make_node(f"n{i}", f"Node {i}") for i in range(50)]
        with patch.object(
            ArdoqModelMapper, "owned_fields", wraps=ArdoqModelMapper.owned_fields
        ) as owned:
            operations = self.mapper.build_ops(nodes, "ws-1")
        self.assertEqual(owned.call_count, 1)
        for operation in operations:
            fields = operation["data"]["customFields"]
            self.assertIsNone(fields["Cost_Center"])
            self.assertIsNone(fields["SysID"])

    def test_other_settings_or_workspace_fields_start_it_again(self) -> None:
        self.assertEqual(self.cleared(), ["Cost_Center", "SysID"])
        Config.ATTRIBUTE_REGISTRY = {"cost": "Cost_Center"}
        self.assertEqual(self.cleared(), ["Cost_Center"])
        Config.ATTRIBUTE_REGISTRY = {"cost": "Cost_Center", "sys_id": "SysID"}
        self.assertEqual(self.cleared(), ["Cost_Center", "SysID"])
        self.mapper.set_workspace_fields(workspace_fields(context(["SysID"])))
        with self.assertLogs("ardoq_sync.sync.mapper.ArdoqModelMapper", "WARNING"):
            self.assertEqual(self.cleared(), ["SysID"])


if __name__ == "__main__":
    unittest.main()
