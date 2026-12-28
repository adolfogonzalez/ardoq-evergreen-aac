"""What an architecture file declares a relationship to carry (ADR 0074): the
flow block of a manifest's relationship, the flow of a CALM governance
decorator, and the list each element's node hands the canonical model. A file
that declares none gives the tree it always gave."""

import copy
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

from _calm_support import (
    MAIN,
    CalmCase,
    Json,
    architecture,
    connects,
    decorator,
    flow,
    shop_nodes,
    shop_relationships,
    transition,
)
from _testsupport import ConfigSandbox

from ardoq_sync.architecture import c4, calm_decorators, pr_policy
from ardoq_sync.architecture.c4 import C4Error
from ardoq_sync.connectors.architecture_as_code import (
    ArchitectureAsCodeConnector,
    ArchitectureManifestError,
    component_node_id,
)
from ardoq_sync.data_flows import rules as flow_rules
from ardoq_sync.data_flows.rules import (
    DECLARED_CONNECTIONS_FIELD,
    DECLARED_FLOWS_FIELD,
    FLOW_KEYS,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
BLOCK: Dict[str, str] = {
    "data": "Orders",
    "sensitivity": "CONFIDENTIAL",
    "style": "event",
    "protocol": "AMQP",
    "authentication": "mTLS",
    "purpose": "Tell billing of an order",
}


def manifest(relationship: Json) -> Json:
    return {
        "schemaVersion": 2,
        "components": [
            {
                "id": "orders",
                "name": "Orders",
                "type": "Application",
                "relationships": [relationship],
            },
            {"id": "billing", "name": "Billing", "type": "Application"},
        ],
    }


def tree(path: str) -> Dict[str, ResourceNode]:
    connector = ArchitectureAsCodeConnector(
        path, "ws", enforce_risk_policy=False, settings=EngineSettings()
    )
    return {node.id: node for node in connector.fetch_resource_tree()}


def flows(node: ResourceNode) -> List[Dict[str, str]]:
    declared: List[Dict[str, str]] = node.extra_fields.get(DECLARED_FLOWS_FIELD, [])
    return declared


class ManifestCase(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = os.path.join(folder.name, "architecture.json")

    def read(self, document: Json) -> Dict[str, ResourceNode]:
        with open(self.path, "w", encoding="utf-8") as handle:
            json.dump(document, handle)
        return tree(self.path)


class TestAManifestRelationship(ManifestCase):
    def test_a_flow_block_reaches_the_node_as_a_declared_flow(self) -> None:
        nodes = self.read(manifest({"target": "billing", "typeId": "Uses", "flow": BLOCK}))
        orders = nodes[component_node_id("orders")]
        self.assertEqual(
            flows(orders),
            [{"target": component_node_id("billing"), "type": "Uses", **BLOCK}],
        )
        # The relationship is the one it was: the block is no part of it.
        self.assertEqual(orders.relationships, [(component_node_id("billing"), "Uses")])
        self.assertNotIn(DECLARED_FLOWS_FIELD, nodes[component_node_id("billing")].extra_fields)

    def test_a_block_may_hold_any_of_its_keys_and_a_numbered_type_is_text(self) -> None:
        nodes = self.read(
            manifest({"target": "billing", "typeId": 14, "flow": {"protocol": " SFTP "}})
        )
        self.assertEqual(
            flows(nodes[component_node_id("orders")]),
            [{"target": component_node_id("billing"), "type": "14", "protocol": "SFTP"}],
        )

    def test_a_relationship_without_a_block_gives_the_node_it_always_gave(self) -> None:
        plain = self.read(manifest({"target": "billing", "typeId": "Uses"}))
        declared = self.read(manifest({"target": "billing", "typeId": "Uses", "flow": BLOCK}))
        self.assertEqual(set(plain), set(declared))
        for node in plain.values():
            self.assertNotIn(DECLARED_FLOWS_FIELD, node.extra_fields)
            # A type alone does not say that the two connect.
            self.assertNotIn(DECLARED_CONNECTIONS_FIELD, node.extra_fields)
        orders = component_node_id("orders")
        stripped = copy.deepcopy(declared[orders])
        del stripped.extra_fields[DECLARED_FLOWS_FIELD]
        self.assertEqual(stripped, plain[orders])
        self.assertEqual(
            {key: node for key, node in declared.items() if key != orders},
            {key: node for key, node in plain.items() if key != orders},
        )

    def test_what_is_no_block_is_refused_and_named(self) -> None:
        cases: List[Any] = [
            ({}, "not empty"),
            ("AMQP", "not empty"),
            ({"sender": "orders"}, "unsupported keys"),
            ({"style": "carrier"}, "must be one of"),
            ({"sensitivity": "confidential"}, "must be one of"),
            ({"protocol": ""}, "line of text"),
            ({"purpose": 7}, "line of text"),
        ]
        for block, words in cases:
            with self.subTest(block=block), self.assertRaises(ArchitectureManifestError) as raised:
                self.read(manifest({"target": "billing", "typeId": "Uses", "flow": block}))
            self.assertIn(words, str(raised.exception))
            self.assertIn("from 'orders' to 'billing'", str(raised.exception))

    def test_the_closed_lists_name_the_key(self) -> None:
        self.assertEqual(c4.RELATIONSHIP_KEYS, {"target", "typeId", "flow"})
        self.assertEqual(calm_decorators.GOVERNANCE_RELATIONSHIP_KEYS, {"referenceType", "flow"})
        # A flow is no security setting: a pull request that adds one changes
        # governance data alone.
        governance = pr_policy._NON_SECURITY_DECORATOR_KEYS[calm_decorators.GOVERNANCE]
        self.assertIn("flow", governance)
        self.assertEqual(c4.FLOW_KEY, "flow")
        self.assertEqual(
            FLOW_KEYS,
            ("data", "sensitivity", "style", "protocol", "authentication", "purpose", "direction"),
        )

    def test_a_block_may_say_which_way_the_data_moves(self) -> None:
        orders, billing = component_node_id("orders"), component_node_id("billing")
        for direction in flow_rules.FLOW_DIRECTIONS:
            block = {"data": "Orders", "direction": direction}
            nodes = self.read(manifest({"target": "billing", "typeId": "Uses", "flow": block}))
            with self.subTest(direction=direction):
                self.assertEqual(
                    flows(nodes[orders]), [{"target": billing, "type": "Uses", **block}]
                )
                # The relationship keeps its own ends whichever way the data moves.
                self.assertEqual(nodes[orders].relationships, [(billing, "Uses")])
        # A block that names none holds none, as every file written before does.
        plain = self.read(manifest({"target": "billing", "typeId": "Uses", "flow": BLOCK}))
        self.assertNotIn(flow_rules.FLOW_DIRECTION_KEY, flows(plain[orders])[0])
        with self.assertRaises(ArchitectureManifestError) as raised:
            self.read(
                manifest({"target": "billing", "typeId": "Uses", "flow": {"direction": "back"}})
            )
        self.assertIn("must be one of ['both', 'from_to', 'to_from']", str(raised.exception))

    def test_one_reference_may_not_carry_two_blocks(self) -> None:
        def twice(first: Json, second: Json) -> Json:
            document = manifest(first)
            document["components"][0]["relationships"].append(second)
            return document

        one: Json = {"target": "billing", "typeId": "Uses", "flow": {"data": "Orders"}}
        other: Json = {"target": "billing", "typeId": "Uses", "flow": {"data": "Refunds"}}
        for second in (other, dict(one)):
            with (
                self.subTest(second=second),
                self.assertRaises(ArchitectureManifestError) as raised,
            ):
                self.read(twice(one, second))
            self.assertIn("declares more than one flow; declare one", str(raised.exception))
            self.assertIn("from 'orders' to 'billing' of type 'Uses'", str(raised.exception))
        # Another type to the same target is another reference, and so is the
        # same type to another target: each may declare its own.
        nodes = self.read(twice(one, {**other, "typeId": "Integrates With"}))
        self.assertEqual(
            [(step["type"], step["data"]) for step in flows(nodes[component_node_id("orders")])],
            [("Uses", "Orders"), ("Integrates With", "Refunds")],
        )
        document = twice(one, {"target": "ledger", "typeId": "Uses", "flow": {"data": "Refunds"}})
        document["components"].append({"id": "ledger", "name": "Ledger", "type": "Application"})
        self.assertEqual(len(flows(self.read(document)[component_node_id("orders")])), 2)
        # A numbered type and its text are one reference.
        with self.assertRaises(ArchitectureManifestError):
            self.read(twice({**one, "typeId": 14}, {**other, "typeId": "14"}))


class TestACalmDecorator(CalmCase):
    def relationships(self, *decorators: Json, document: Optional[Json] = None) -> List[Json]:
        self.bundle(document, *decorators)
        found: List[Json] = self.record(self.parse(), "api")["relationships"]
        return found

    def test_a_flow_on_a_relationship_is_declared_with_its_own_protocol(self) -> None:
        declared = decorator(
            "edge-flow", "governance", ["api-to-db"], {"flow": {"data": "Orders", "style": "batch"}}
        )
        self.assertEqual(
            self.relationships(declared),
            [
                {
                    "target": "db",
                    "typeId": "Uses",
                    # The architecture says the protocol: the decorator need not.
                    "flow": {"data": "Orders", "style": "batch", "protocol": "JDBC"},
                }
            ],
        )

    def test_a_protocol_the_decorator_states_is_the_one_kept(self) -> None:
        declared = decorator(
            "edge-flow",
            "governance",
            ["api-to-db"],
            {"referenceType": "Integrates With", "flow": {"protocol": "TDS"}},
        )
        self.assertEqual(
            self.relationships(declared),
            [{"target": "db", "typeId": "Integrates With", "flow": {"protocol": "TDS"}}],
        )

    def test_a_decorator_may_say_which_way_the_data_moves(self) -> None:
        declared = decorator(
            "edge-flow", "governance", ["api-to-db"], {"flow": {"direction": "to_from"}}
        )
        self.assertEqual(
            self.relationships(declared),
            [
                {
                    "target": "db",
                    "typeId": "Uses",
                    "flow": {"protocol": "JDBC", "direction": "to_from"},
                }
            ],
        )
        self.bundle(
            None, decorator("edge-flow", "governance", ["api-to-db"], {"flow": {"direction": "up"}})
        )
        with self.assertRaises(ArchitectureManifestError) as raised:
            self.parse()
        self.assertIn("must be one of", str(raised.exception))

    def test_two_decorators_may_set_the_type_and_the_flow_and_no_two_the_flow(self) -> None:
        typed = decorator("edge-type", "governance", ["api-to-db"], {"referenceType": "Reads"})
        declared = decorator("edge-flow", "governance", ["api-to-db"], {"flow": {"data": "Orders"}})
        self.assertEqual(
            self.relationships(typed, declared),
            [{"target": "db", "typeId": "Reads", "flow": {"data": "Orders", "protocol": "JDBC"}}],
        )
        again = decorator("edge-flow-2", "governance", ["api-to-db"], {"flow": {"data": "Other"}})
        self.bundle(None, again)
        with self.assertRaises(ArchitectureManifestError) as raised:
            self.parse()
        self.assertIn("both set flow on 'api-to-db'", str(raised.exception))

    def test_a_flow_on_a_calm_flow_is_declared_of_each_step_it_crosses(self) -> None:
        document = architecture(
            flows=[
                flow(
                    "checkout",
                    transition("customer-uses-api", 1),
                    transition("api-to-db", 2),
                )
            ]
        )
        declared = decorator(
            "checkout-flow", "governance", ["checkout"], {"flow": {"data": "A basket"}}
        )
        self.bundle(document, declared)
        parsed = self.parse()
        self.assertEqual(
            self.record(parsed, "api")["relationships"],
            [
                {
                    "target": "db",
                    "typeId": "Flows To",
                    "flow": {"data": "A basket", "protocol": "JDBC"},
                },
                {"target": "db", "typeId": "Uses"},
            ],
        )
        # An actor's step has no protocol to take.
        self.assertEqual(
            self.record(parsed, "customer")["relationships"],
            [
                {"target": "api", "typeId": "Flows To", "flow": {"data": "A basket"}},
                {"target": "api", "typeId": "Uses"},
            ],
        )
        nodes = tree(self.root)
        self.assertEqual(
            flows(nodes[component_node_id("api")]),
            [
                {
                    "target": component_node_id("db"),
                    "type": "Flows To",
                    "data": "A basket",
                    "protocol": "JDBC",
                }
            ],
        )

    def test_two_relationships_that_are_one_reference_may_not_carry_two_flows(self) -> None:
        document = architecture(
            relationships=[*shop_relationships(), connects("api-to-db-2", "api", "db")]
        )
        first = decorator("flow-1", "governance", ["api-to-db"], {"flow": {"data": "Orders"}})
        second = decorator("flow-2", "governance", ["api-to-db-2"], {"flow": {"data": "Stock"}})
        self.bundle(document, first, second)
        with self.assertRaises((C4Error, ArchitectureManifestError)) as raised:
            self.parse()
        self.assertIn("declared to carry different flows", str(raised.exception))
        self.assertIn("'api-to-db' and 'api-to-db-2'", str(raised.exception))
        # The same flow twice is one flow.
        same = decorator(
            "flow-2",
            "governance",
            ["api-to-db-2"],
            {"flow": {"data": "Orders", "protocol": "JDBC"}},
        )
        self.bundle(document, first, same)
        self.assertEqual(
            self.record(self.parse(), "api")["relationships"],
            [{"target": "db", "typeId": "Uses", "flow": {"data": "Orders", "protocol": "JDBC"}}],
        )

    def test_what_is_no_flow_is_refused_and_named(self) -> None:
        cases: List[Any] = [
            ({"flow": {}}, "not empty"),
            ({"flow": {"style": "carrier"}}, "must be one of"),
            ({"flow": {"sender": "api"}}, "unsupported keys"),
            ({"referenceType": ""}, "Ardoq reference type"),
            ({"flow": {"data": "x"}, "label": "y"}, "label"),
        ]
        for data, words in cases:
            self.bundle(None, decorator("d", "governance", ["api-to-db"], data))
            with self.subTest(data=data), self.assertRaises(ArchitectureManifestError) as raised:
                self.parse()
            self.assertIn(words, str(raised.exception))

    def test_a_flow_on_a_structural_relationship_or_a_node_is_refused(self) -> None:
        self.bundle(None, decorator("d", "governance", ["shop-parts"], {"flow": {"data": "x"}}))
        with self.assertRaises(ArchitectureManifestError) as raised:
            self.parse()
        self.assertIn("applies only to connects and interacts", str(raised.exception))
        self.bundle(None, decorator("d", "governance", ["api"], {"flow": {"data": "x"}}))
        with self.assertRaises(ArchitectureManifestError) as raised:
            self.parse()
        self.assertIn("flow", str(raised.exception))

    def test_the_architecture_file_stays_plain_calm(self) -> None:
        # Nothing is added to the architecture: the decorator alone says it.
        declared = decorator("edge-flow", "governance", ["api-to-db"], {"flow": {"data": "Orders"}})
        self.bundle(None, declared)
        written = json.loads(Path(self.root, MAIN).read_text("utf-8"))
        self.assertEqual(written, architecture())
        self.assertEqual(shop_nodes(), written["nodes"])


def connected(node: ResourceNode) -> List[Dict[str, str]]:
    declared: List[Dict[str, str]] = node.extra_fields.get(DECLARED_CONNECTIONS_FIELD, [])
    return declared


class TestAConnectionNoFlowCovers(CalmCase):
    """A CALM file's connects and interacts, less those a flow crosses or a
    decorator says a flow of (ADR 0083)."""

    def declared(self, document: Optional[Json], *decorators: Json) -> Dict[str, List[Json]]:
        self.bundle(document, *decorators)
        return {
            node.name: found
            for node in tree(self.root).values()
            if (found := [dict(item) for item in connected(node)])
        }

    def test_a_connection_is_declared_with_the_protocol_it_states(self) -> None:
        # The parts of a system are no connection of it.
        self.assertEqual(
            self.declared(None),
            {
                "Customer": [{"target": component_node_id("api"), "type": "Uses"}],
                "Api": [{"target": component_node_id("db"), "type": "Uses", "protocol": "JDBC"}],
            },
        )

    def test_a_relationship_a_flow_crosses_is_a_flow_and_no_connection(self) -> None:
        crossing = [flow("order", transition("api-to-db", 1))]
        self.assertEqual(set(self.declared(architecture(flows=crossing))), {"Customer"})
        # A decorator that says what it carries declares the flow of it.
        block = decorator("edge", "governance", ["api-to-db"], {"flow": {"data": "Orders"}})
        self.assertEqual(set(self.declared(None, block)), {"Customer"})

    def test_a_second_connection_of_two_nodes_is_not_covered_by_the_flow_of_the_first(
        self,
    ) -> None:
        document = architecture(
            relationships=[*shop_relationships(), connects("files", "api", "db", protocol="SFTP")],
            flows=[flow("order", transition("customer-uses-api", 1), transition("api-to-db", 2))],
        )
        self.assertEqual(
            self.declared(document),
            {"Api": [{"target": component_node_id("db"), "type": "Uses", "protocol": "SFTP"}]},
        )

    def test_a_decorated_type_is_the_type_of_the_connection(self) -> None:
        typed = decorator("edge", "governance", ["api-to-db"], {"referenceType": "Reads"})
        self.assertEqual(self.declared(None, typed)["Api"][0]["type"], "Reads")


class TestTheExamples(unittest.TestCase):
    def test_the_calm_example_declares_one_connection_no_flow_covers(self) -> None:
        nodes = tree(str(EXAMPLES / "calm-architecture"))
        self.assertEqual(
            [
                (node.name, nodes[item["target"]].name, item.get("protocol"))
                for node in nodes.values()
                for item in connected(node)
            ],
            [("Payments API", "Payments Cache", "TCP")],
        )

    def test_the_calm_example_without_its_flow_decorator_is_the_tree_it_was(self) -> None:
        example = EXAMPLES / "calm-architecture"
        with tempfile.TemporaryDirectory() as folder:
            copied = Path(folder, "calm-architecture")
            shutil.copytree(example, copied)
            # The reference patterns are found beside the example.
            shutil.copytree(
                EXAMPLES / "reference-architectures", Path(folder, "reference-architectures")
            )
            with_flows = tree(str(copied))
            os.remove(copied / "decorators" / "governance-card-payment-flow.json")
            without = tree(str(copied))
        self.assertEqual(list(with_flows), list(without))
        declaring = {key for key, node in with_flows.items() if flows(node)}
        self.assertEqual(
            declaring,
            {component_node_id(name) for name in ("customer", "payments-gateway", "payments-api")},
        )
        for key, node in with_flows.items():
            stripped = copy.deepcopy(node)
            stripped.extra_fields.pop(DECLARED_FLOWS_FIELD, None)
            self.assertEqual(stripped, without[key], key)
            self.assertNotIn(DECLARED_FLOWS_FIELD, without[key].extra_fields)

    def test_the_calm_example_declares_each_step_with_its_protocol(self) -> None:
        nodes = tree(str(EXAMPLES / "calm-architecture"))
        declared = {
            (node.name, nodes[step["target"]].name): step
            for node in nodes.values()
            for step in flows(node)
        }
        self.assertEqual(
            {pair: step.get("protocol") for pair, step in declared.items()},
            {
                ("Customer", "Payments Gateway"): None,
                ("Payments Gateway", "Payments API"): "HTTPS",
                ("Payments API", "Payments Database"): "JDBC",
                ("Payments API", "Card Network"): "mTLS",
            },
        )
        rules = flow_rules.load_rules()
        for step in declared.values():
            self.assertEqual(step["type"], "Flows To")
            self.assertIn(step["sensitivity"], rules.sensitivities)
            self.assertIn(step["style"], rules.styles)

    def test_the_manifest_example_declares_one_flow(self) -> None:
        nodes = tree(str(EXAMPLES / "architecture-repository"))
        declared = [(node.name, step) for node in nodes.values() for step in flows(node)]
        self.assertEqual(len(declared), 1)
        name, step = declared[0]
        self.assertEqual(name, "Customer Portal")
        self.assertEqual(nodes[step["target"]].name, "Customer API")
        self.assertEqual((step["type"], step["protocol"]), ("Uses", "HTTPS"))
        # The portal asks and the interface answers: the data moves both ways,
        # and the file says so.
        self.assertEqual(step["direction"], flow_rules.FLOW_BOTH)
