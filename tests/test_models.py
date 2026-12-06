import json
import unittest
from dataclasses import asdict
from typing import Any, Dict, Tuple

from _testsupport import make_node

from ardoq_sync.models import (
    MAX_HIERARCHY_DEPTH,
    MAX_QUALIFIED_NAME_LENGTH,
    C4Level,
    qualify_duplicate_names,
)


class TestDepthBounds(unittest.TestCase):
    def test_bounds_are_inclusive(self):
        make_node(depth=0)
        make_node(depth=MAX_HIERARCHY_DEPTH)

    def test_out_of_range_depth_is_rejected(self):
        for depth in (-1, MAX_HIERARCHY_DEPTH + 1):
            with self.subTest(depth=depth), self.assertRaises(ValueError):
                make_node(depth=depth)

    def test_non_integer_depth_is_rejected(self) -> None:
        invalid: Tuple[Any, ...] = (True, 1.0, "1", None)
        for depth in invalid:
            with self.subTest(depth=depth), self.assertRaises(ValueError):
                make_node(depth=depth)

    def test_validate_depth_catches_later_mutation(self):
        node = make_node()
        node.depth = MAX_HIERARCHY_DEPTH + 1
        with self.assertRaises(ValueError):
            node.validate_depth()


class TestPatternFields(unittest.TestCase):
    def test_default_to_none_for_existing_connectors(self):
        node = make_node()
        self.assertEqual(
            (node.pattern_id, node.pattern_role, node.pattern_conformance), (None, None, None)
        )
        self.assertIsNone(asdict(node)["pattern_id"])

    def test_accepts_a_bound_and_assessed_node(self):
        node = make_node(
            pattern_id="three-tier-web", pattern_role="api_gateway", pattern_conformance="Compliant"
        )
        self.assertEqual(node.pattern_conformance, "Compliant")
        for value in ("Non-Compliant", "Exempt"):
            make_node(pattern_id="three-tier-web", pattern_conformance=value)

    def test_score_and_rto_are_bounded_integers_on_a_pattern_node(self) -> None:
        node = make_node(pattern_id="web", pattern_resiliency_score=85, pattern_rto_minutes=30)
        self.assertEqual(
            node.pattern_fields(),
            {
                "pattern_id": "web",
                "pattern_resiliency_score": 85,
                "pattern_rto_minutes": 30,
            },
        )
        invalid: Tuple[Dict[str, Any], ...] = (
            {"pattern_resiliency_score": 101},
            {"pattern_resiliency_score": True},
            {"pattern_rto_minutes": -1},
            {"pattern_rto_minutes": "30"},
        )
        for kwargs in invalid:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                make_node(pattern_id="web", **kwargs)
        with self.assertRaises(ValueError):
            make_node(pattern_rto_minutes=30)

    def test_rejects_inconsistent_values(self) -> None:
        cases: Dict[str, Dict[str, Any]] = {
            "unknown status": {"pattern_id": "p", "pattern_conformance": "Conformant"},
            "role without pattern": {"pattern_role": "api_gateway"},
            "status without pattern": {"pattern_conformance": "Compliant"},
            "empty pattern": {"pattern_id": ""},
            "non-string role": {"pattern_id": "p", "pattern_role": 3},
        }
        for name, kwargs in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                make_node(**kwargs)


class TestC4Level(unittest.TestCase):
    def test_defaults_to_none_for_operational_inventory(self):
        self.assertIsNone(make_node().c4_level)

    def test_enum_is_stored_as_plain_string(self):
        node = make_node(c4_level=C4Level.CONTAINER)
        self.assertIs(type(node.c4_level), str)
        self.assertEqual(node.c4_level, "Container")

    def test_all_levels_accepted_as_strings(self):
        for level in C4Level:
            with self.subTest(level=level):
                self.assertEqual(make_node(c4_level=level.value).c4_level, level.value)

    def test_unknown_level_is_rejected(self):
        for value in ("Deployment", "container", ""):
            with self.subTest(value=value), self.assertRaises(ValueError):
                make_node(c4_level=value)

    def test_node_with_governance_fields_serialises_to_json(self):
        node = make_node(
            c4_level=C4Level.DEPLOYMENT_NODE,
            nfr_requirements={"multiZone": True, "rtoMinutes": 60},
            security_interfaces=[{"type": "api", "protocol": "https", "tlp": "AMBER"}],
        )
        payload = json.loads(json.dumps(asdict(node)))
        self.assertEqual(payload["c4_level"], "DeploymentNode")
        self.assertEqual(payload["nfr_requirements"]["rtoMinutes"], 60)


class TestQualifyDuplicateNames(unittest.TestCase):
    """Ardoq matches an upsert on name and workspace, so a tree's names must differ."""

    def _tree(self):
        return [
            make_node("server", "srv"),
            make_node("app-a", "App A", 1, parent_id="server"),
            make_node("app-b", "App B", 1, parent_id="server"),
            make_node("flow-a", "main", 2, parent_id="app-a"),
            make_node("flow-b", "main", 2, parent_id="app-b"),
            make_node("node-a", "HTTP Input", 3, parent_id="flow-a"),
            make_node("node-b", "HTTP Input", 3, parent_id="flow-b"),
            make_node("node-c", "MQ Output", 3, parent_id="flow-a"),
        ]

    def test_a_tree_without_duplicates_is_left_alone(self):
        nodes = [make_node("a", "A"), make_node("b", "B", 1, parent_id="a")]
        self.assertEqual(qualify_duplicate_names(nodes), 0)
        self.assertEqual([n.name for n in nodes], ["A", "B"])

    def test_nodes_that_share_a_name_are_told_apart_by_their_parent(self):
        nodes = self._tree()
        self.assertEqual(qualify_duplicate_names(nodes), 4)
        self.assertEqual(
            {n.id: n.name for n in nodes},
            {
                "server": "srv",
                "app-a": "App A",
                "app-b": "App B",
                "flow-a": "main (App A)",
                "flow-b": "main (App B)",
                "node-a": "HTTP Input (main (App A))",
                "node-b": "HTTP Input (main (App B))",
                "node-c": "MQ Output",
            },
        )
        self.assertEqual(len({n.name for n in nodes}), len(nodes))

    def test_renaming_twice_changes_nothing_more(self):
        nodes = self._tree()
        qualify_duplicate_names(nodes)
        names = [n.name for n in nodes]
        self.assertEqual(qualify_duplicate_names(nodes), 0)
        self.assertEqual([n.name for n in nodes], names)

    def test_names_do_not_depend_on_the_order_of_the_nodes(self):
        forwards, backwards = self._tree(), list(reversed(self._tree()))
        qualify_duplicate_names(forwards)
        qualify_duplicate_names(backwards)
        self.assertEqual({n.id: n.name for n in forwards}, {n.id: n.name for n in backwards})

    def test_roots_and_same_named_siblings_get_a_digest_of_their_id(self):
        nodes = [
            make_node("r1", "default"),
            make_node("r2", "default"),
            make_node("s1", "subnet", 1, parent_id="r1"),
            make_node("s2", "subnet", 1, parent_id="r1"),
        ]
        qualify_duplicate_names(nodes)
        names = [n.name for n in nodes]
        self.assertEqual(len(set(names)), 4)
        for name in names:
            self.assertRegex(name, r" \[[0-9a-f]{8}\]$")

    def test_a_node_listed_twice_is_one_node_and_keeps_its_name(self):
        nodes = [make_node("t1", "SQL Injection"), make_node("t1", "SQL Injection")]
        self.assertEqual(qualify_duplicate_names(nodes), 0)

    def test_a_qualified_name_never_takes_a_name_already_in_the_tree(self):
        nodes = [
            make_node("p", "P"),
            make_node("a", "X", 1, parent_id="p"),
            make_node("q", "Q"),
            make_node("b", "X", 1, parent_id="q"),
            make_node("c", "X (P)", 1, parent_id="q"),
        ]
        qualify_duplicate_names(nodes)
        self.assertEqual(len({n.name for n in nodes}), len(nodes))
        self.assertEqual(nodes[4].name, "X (P)")

    def test_qualified_names_are_bounded_and_stay_distinct(self):
        nodes = [
            make_node("p1", "P" * 300),
            make_node("p2", "Q" * 300),
            make_node("a", "leaf", 1, parent_id="p1"),
            make_node("b", "leaf", 1, parent_id="p2"),
        ]
        qualify_duplicate_names(nodes)
        leaves = [nodes[2].name, nodes[3].name]
        self.assertEqual(len(set(leaves)), 2)
        self.assertTrue(all(len(name) <= MAX_QUALIFIED_NAME_LENGTH for name in leaves))


if __name__ == "__main__":
    unittest.main()
