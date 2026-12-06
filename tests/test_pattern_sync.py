"""Publishing reference patterns, pattern attributes and ConformsTo references to Ardoq."""

import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List

from _testsupport import ConfigSandbox, make_node, repository_with_library, stored

from ardoq_sync.config import Config
from ardoq_sync.connectors.architecture_as_code import (
    ArchitectureAsCodeConnector,
    component_node_id,
)
from ardoq_sync.models import PATTERN_BUILDING_BLOCK_TYPE, PATTERN_TYPE, pattern_node_id
from ardoq_sync.sync.mapper import CONFORMS_TO_DESCRIPTION, MAX_BATCH_ID_LENGTH, ArdoqModelMapper

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
PATTERN_REGISTRY = {
    "pattern_id": "Reference_Pattern_ID",
    "pattern_role": "Pattern_Role",
    "pattern_conformance": "Resiliency_Compliance_Status",
}


def references(ops: List[Dict[str, Any]], description: str = CONFORMS_TO_DESCRIPTION):
    return [
        op["data"]
        for op in ops
        if op["type"] == "reference" and op["data"]["description"] == description
    ]


class PatternSyncCase(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        Config.ARDOQ_REFERENCE_TYPE_CONFORMS_TO = "ConformsTo"
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-fallback"
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = dict(PATTERN_REGISTRY)
        Config.REFERENCE_PATTERNS_PATH = str(EXAMPLES / "reference-architectures")
        self.mapper = ArdoqModelMapper()


class TestPatternNodeIds(ConfigSandbox):
    def test_ids_are_stable_distinct_and_fit_a_batch_id(self):
        long_id = "p" * 100
        ids = {
            pattern_node_id(long_id),
            pattern_node_id(long_id, "r" * 64),
            pattern_node_id(long_id, "other"),
        }
        self.assertEqual(len(ids), 3)
        self.assertEqual(pattern_node_id("web", "app"), pattern_node_id("web", "app"))
        self.assertTrue(all(len(i) <= MAX_BATCH_ID_LENGTH for i in ids))


class TestMapper(PatternSyncCase):
    def solution_tree(self, **solution: Any):
        pattern = make_node(pattern_node_id("web"), "Web", resource_type=PATTERN_TYPE)
        block = make_node(
            pattern_node_id("web", "app"),
            "Web: app",
            depth=1,
            parent_id=pattern.id,
            resource_type=PATTERN_BUILDING_BLOCK_TYPE,
        )
        system = make_node(
            "shop", "Shop", pattern_id="web", pattern_conformance="Compliant", **solution
        )
        app = make_node(
            "api",
            "API",
            depth=1,
            parent_id="shop",
            pattern_id="web",
            pattern_role="app",
            pattern_conformance="Compliant",
        )
        return [pattern, block, system, app]

    def test_pattern_attributes_map_through_the_registry(self):
        ops = self.mapper.build_ops(self.solution_tree(), "ws")
        api = next(stored(op["data"]) for op in ops if op.get("batchId") == "api")
        self.assertEqual(
            (api["Reference_Pattern_ID"], api["Pattern_Role"], api["Resiliency_Compliance_Status"]),
            ("web", "app", "Compliant"),
        )
        shop = next(stored(op["data"]) for op in ops if op.get("batchId") == "shop")
        self.assertNotIn("Pattern_Role", shop)

    def test_unmapped_pattern_attributes_are_not_published_and_warn(self):
        Config.ATTRIBUTE_REGISTRY = {}
        with self.assertLogs("ardoq_sync.sync.mapper.ArdoqModelMapper", "WARNING") as logs:
            ops = self.mapper.build_ops(self.solution_tree(), "ws")
        api = next(stored(op["data"]) for op in ops if op.get("batchId") == "api")
        self.assertNotIn("Reference_Pattern_ID", api)
        self.assertIn("no ATTRIBUTE_REGISTRY entry", "".join(logs.output))

    def test_conforms_to_references_target_the_building_block_and_the_pattern(self):
        ops = self.mapper.build_ops(self.solution_tree(), "ws")
        self.assertEqual(
            sorted((r["source"], r["target"]) for r in references(ops)),
            [
                ("api", pattern_node_id("web", "app")),
                ("shop", pattern_node_id("web")),
            ],
        )
        reference = references(ops)[0]
        self.assertEqual(
            (reference["type"], reference["description"], reference["rootWorkspace"]),
            ("ConformsTo", "ConformsTo", "ws"),
        )
        # Each reference follows both of its endpoints, so it lands in their chunk.
        defined: set[str] = set()
        for op in ops:
            if op["type"] == "component":
                defined.add(op["batchId"])
            else:
                self.assertLessEqual({op["data"]["source"], op["data"]["target"]}, defined)

    def test_an_unconfigured_reference_type_skips_references_with_a_warning(self):
        Config.ARDOQ_REFERENCE_TYPE_CONFORMS_TO = None
        with self.assertLogs("ardoq_sync.sync.mapper.ArdoqModelMapper", "WARNING") as logs:
            ops = self.mapper.build_ops(self.solution_tree(), "ws")
        self.assertEqual(references(ops), [])
        self.assertEqual(len([op for op in ops if op["type"] == "component"]), 4)
        self.assertIn(
            "ARDOQ_REFERENCE_TYPE_CONFORMS_TO is not configured; skipped 2", "".join(logs.output)
        )

    def test_references_to_unpublished_patterns_are_pruned(self):
        tree = self.solution_tree()[2:]
        with self.assertLogs("ardoq_sync.sync.mapper.ArdoqModelMapper", "WARNING") as logs:
            ops = self.mapper.build_ops(tree, "ws")
        self.assertEqual(references(ops), [])
        self.assertIn("Pruned 2 reference(s)", "".join(logs.output))

    def test_nodes_without_pattern_attributes_get_no_reference(self):
        ops = self.mapper.build_ops([make_node("plain", "Plain")], "ws")
        self.assertEqual(references(ops), [])


class TestConnectorPublishesPatterns(PatternSyncCase):
    def connector(self):
        return ArchitectureAsCodeConnector(str(EXAMPLES / "architecture-repository"), "ws")

    def test_example_publishes_both_patterns_their_blocks_and_bindings(self):
        nodes = {node.id: node for node in self.connector().fetch_resource_tree()}
        root = nodes[pattern_node_id("resilient-web-api")]
        self.assertEqual(
            (root.resource_type, root.name, root.depth), (PATTERN_TYPE, "Resilient web API", 0)
        )
        self.assertEqual(root.extra_fields["pattern_version"], "1.0.0")
        blocks = [n for n in nodes.values() if n.parent_id == root.id]
        self.assertEqual(
            sorted(b.extra_fields["pattern_role"] for b in blocks),
            ["api_gateway", "app_service", "cache", "database"],
        )
        self.assertTrue(all(b.resource_type == PATTERN_BUILDING_BLOCK_TYPE for b in blocks))
        self.assertIn(pattern_node_id("three-tier-web"), nodes)
        controller = nodes[component_node_id("order-controller")]
        self.assertEqual(
            (controller.pattern_id, controller.pattern_role, controller.pattern_conformance),
            ("resilient-web-api", "app_service", "Compliant"),
        )
        portal = nodes[component_node_id("customer-portal")]
        self.assertEqual(
            (portal.pattern_id, portal.pattern_role), ("three-tier-web", "web_frontend")
        )
        self.assertIsNone(nodes[component_node_id("payment-adapter")].pattern_id)

    def test_the_innermost_solution_wins_where_solutions_overlap(self):
        nodes = {node.id: node for node in self.connector().fetch_resource_tree()}
        # customer-api is three-tier-web's application and itself implements
        # resilient-web-api; customer-database fills a role in both.
        api = nodes[component_node_id("customer-api")]
        self.assertEqual((api.pattern_id, api.pattern_role), ("resilient-web-api", None))
        database = nodes[component_node_id("customer-database")]
        self.assertEqual(
            (database.pattern_id, database.pattern_role), ("resilient-web-api", "database")
        )

    def test_the_solution_publishes_its_score_and_rto_through_the_registry(self):
        Config.ATTRIBUTE_REGISTRY = {
            **PATTERN_REGISTRY,
            "pattern_resiliency_score": "Resiliency_Score",
            "pattern_rto_minutes": "RTO_Minutes",
        }
        nodes = self.connector().fetch_resource_tree()
        ops = self.mapper.build_ops(nodes, "ws")
        by_batch = {op["batchId"]: stored(op["data"]) for op in ops if op["type"] == "component"}
        solution = by_batch[component_node_id("customer-api")]
        self.assertEqual((solution["Resiliency_Score"], solution["RTO_Minutes"]), (100, 30))
        element = by_batch[component_node_id("order-controller")]
        self.assertNotIn("Resiliency_Score", element)

    def test_example_batch_carries_one_conforms_to_reference_per_binding(self):
        ops = self.mapper.build_ops(self.connector().fetch_resource_tree(), "ws")
        # Two solutions plus portal, gateway, controller, cache and database.
        self.assertEqual(len(references(ops)), 7)

    def test_the_policy_patterns_dir_supplies_the_library_when_none_is_configured(self):
        Config.REFERENCE_PATTERNS_PATH = None
        repository = repository_with_library(self)
        nodes = ArchitectureAsCodeConnector(str(repository), "ws").fetch_resource_tree()
        self.assertTrue([n for n in nodes if n.resource_type == PATTERN_TYPE])
        api = next(n for n in nodes if n.id == component_node_id("customer-api"))
        self.assertEqual(api.pattern_conformance, "Compliant")

    def test_an_unreadable_library_leaves_the_status_unset_and_publishes_no_pattern(self):
        temp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, temp, ignore_errors=True)
        Config.REFERENCE_PATTERNS_PATH = os.path.join(temp, "missing")
        with self.assertLogs("ardoq_sync.audit", "INFO"):
            nodes = self.connector().fetch_resource_tree()
        self.assertFalse([n for n in nodes if n.resource_type == PATTERN_TYPE])
        api = next(n for n in nodes if n.id == component_node_id("customer-api"))
        self.assertEqual((api.pattern_id, api.pattern_conformance), ("resilient-web-api", None))

    def test_an_element_bound_by_two_solutions_at_one_depth_keeps_its_first_binding(self):
        manifest = {
            "schemaVersion": 2,
            "components": [
                {
                    "id": "a",
                    "name": "A",
                    "type": "S",
                    "implementsPattern": {"id": "p", "roleBindings": {"shared": "app"}},
                },
                {
                    "id": "b",
                    "name": "B",
                    "type": "S",
                    "implementsPattern": {"id": "p", "roleBindings": {"shared": "db"}},
                },
                {"id": "shared", "name": "Shared", "type": "T"},
            ],
        }
        connector = ArchitectureAsCodeConnector("unused.json", "ws")
        parsed = connector.parse_manifest(manifest)
        with self.assertLogs("ardoq_sync.connectors.architecture_as_code", "WARNING"):
            assignments = connector._pattern_assignments(parsed, None)
        self.assertEqual(assignments["shared"], ("p", "app", None, None, None))
        self.assertEqual(assignments["b"], ("p", None, None, None, None))
