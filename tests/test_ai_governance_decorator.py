"""The ``ardoq-sync/ai-governance`` decorator and the ``aiGovernance`` component
key it becomes: one closed key list, one validator, no network (ADR 0030)."""

from typing import Any, Dict, List

from _calm_support import CalmCase, architecture, decorator, node

from ardoq_sync.architecture import ai_governance as ai
from ardoq_sync.architecture.c4 import C4Error
from ardoq_sync.architecture.manifest_parser import (
    ArchitectureManifestError,
    canonical_bindings,
    component_node_id,
    declared_fields,
    parse_manifest_document,
)
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.engine_settings import EngineSettings

FULL: Dict[str, Any] = {
    "aiSystemId": "AIS-0042",
    "modelProductTrmp": "TRMP70001",
    "aiRiskTier": "High",
    "approvalStatus": "Approved",
    "guardrailsRequired": True,
    "humanInTheLoop": True,
    "groundingDatasets": ["corpus"],
    "mcpServers": [
        {"name": "claims-tools", "authentication": "OAuth2", "elementId": "tools"},
        {"name": "search", "authentication": "mTLS"},
    ],
}


def manifest(governance: Any, **agent: Any) -> Dict[str, Any]:
    return {
        "schemaVersion": 2,
        "components": [
            {
                "id": "agent",
                "name": "Agent",
                "type": "Service",
                "aiGovernance": governance,
                **agent,
            },
            {"id": "corpus", "name": "Corpus", "type": "Dataset"},
            {"id": "tools", "name": "Tools", "type": "Service"},
        ],
    }


def nodes() -> List[Dict[str, Any]]:
    return [node("agent"), node("corpus", "database"), node("tools")]


class NativeManifestTest(CalmCase):
    def test_every_key_is_read(self) -> None:
        parsed = parse_manifest_document(manifest(FULL))
        declared = parsed.ai_governance["agent"]
        self.assertEqual(declared.to_dict(), FULL)
        self.assertEqual(
            declared.fields(),
            {"ai_risk_tier": "HIGH", "ai_approval_status": "APPROVED", "ai_system_id": "AIS-0042"},
        )
        self.assertTrue(all(server.authenticated for server in declared.mcp_servers))
        self.assertEqual(
            canonical_bindings(parsed)[component_node_id("agent")][ai.GROUNDED_ON_KEY],
            [component_node_id("corpus")],
        )
        self.assertNotIn(component_node_id("corpus"), canonical_bindings(parsed))

    def test_one_key_is_enough_and_sets_only_its_field(self) -> None:
        parsed = parse_manifest_document(manifest({"aiRiskTier": "Low"}))
        self.assertEqual(parsed.ai_governance["agent"].fields(), {"ai_risk_tier": "LOW"})
        self.assertEqual(parsed.ai_governance["agent"].to_dict(), {"aiRiskTier": "Low"})
        self.assertEqual(canonical_bindings(parsed), {})
        self.assertEqual(
            declared_fields({"owner": "a@example.com"}, parsed.ai_governance["agent"]),
            {"owner": "a@example.com", "ai_risk_tier": "LOW"},
        )

    def test_the_fields_reach_the_element_s_node(self) -> None:
        path = self.write("manifest.json", manifest(FULL))
        connector = ArchitectureAsCodeConnector(
            path, "ws", enforce_risk_policy=False, settings=EngineSettings()
        )
        tree = {n.id: n for n in connector.fetch_resource_tree()}
        fields = tree[component_node_id("agent")].extra_fields
        self.assertEqual(fields["ai_risk_tier"], "HIGH")
        self.assertEqual(fields["ai_approval_status"], "APPROVED")
        self.assertEqual(fields["ai_system_id"], "AIS-0042")
        self.assertNotIn("ai_risk_tier", tree[component_node_id("corpus")].extra_fields)
        self.assertEqual(
            connector.last_canonical_bindings[component_node_id("agent")][ai.GROUNDED_ON_KEY],
            [component_node_id("corpus")],
        )

    def test_a_none_authentication_is_read_as_unauthenticated(self) -> None:
        for label in (
            "none",
            "None",
            " NONE"[1:],
            "no",
            "N/A",
            "anonymous",
            "open",
            "Unauthenticated",
        ):
            self.assertFalse(ai.McpServer("s", label).authenticated)
        for label in ("OAuth2", "mTLS", "API key", "Entra ID"):
            self.assertTrue(ai.McpServer("s", label).authenticated)

    def test_every_refusal_names_its_key(self) -> None:
        many = [f"d{n}" for n in range(101)]
        cases = {
            "unsupported": {"aiRiskTier": "High", "vendor": "x"},
            "must set at least one": {},
            "aiGovernance": "High",
            "aiSystemId": {"aiSystemId": ""},
            "aiSystemId ": {"aiSystemId": "x" * 201},
            "modelProductTrmp": {"modelProductTrmp": "APM00001"},
            "modelProductTrmp ": {"modelProductTrmp": 7},
            "aiRiskTier": {"aiRiskTier": "Critical"},
            "aiRiskTier ": {"aiRiskTier": "high"},
            "approvalStatus": {"approvalStatus": "Maybe"},
            "guardrailsRequired": {"guardrailsRequired": "yes"},
            "humanInTheLoop": {"humanInTheLoop": 1},
            "groundingDatasets": {"groundingDatasets": "corpus"},
            "groundingDatasets[0]": {"groundingDatasets": ["absent"]},
            "names an element twice": {"groundingDatasets": ["corpus", "corpus"]},
            "names the element itself": {"groundingDatasets": ["agent"]},
            "at most 100 element IDs": {"groundingDatasets": many},
            "mcpServers": {"mcpServers": {"name": "x"}},
            "mcpServers[0]": {"mcpServers": ["x"]},
            "mcpServers[0].name": {"mcpServers": [{"authentication": "OAuth2"}]},
            "mcpServers[0].authentication": {"mcpServers": [{"name": "s"}]},
            "mcpServers[0].authentication ": {
                "mcpServers": [{"name": "s", "authentication": "<x>"}]
            },
            "mcpServers[0].elementId": {
                "mcpServers": [{"name": "s", "authentication": "OAuth2", "elementId": "absent"}]
            },
            "mcpServers[0] ": {"mcpServers": [{"name": "s", "authentication": "a", "url": "x"}]},
            "declared twice": {
                "mcpServers": [
                    {"name": "s", "authentication": "OAuth2"},
                    {"name": "s", "authentication": "mTLS"},
                ]
            },
            "at most 100 MCP servers": {
                "mcpServers": [{"name": f"s{n}", "authentication": "OAuth2"} for n in range(101)]
            },
        }
        for expected, governance in cases.items():
            with self.subTest(expected=expected):
                with self.assertRaises(ArchitectureManifestError) as caught:
                    parse_manifest_document(manifest(governance))
                self.assertIn(expected.strip(), str(caught.exception))
                self.assertIn("'agent'", str(caught.exception))

    def test_the_bounds_themselves_are_accepted(self) -> None:
        document = manifest({"groundingDatasets": [f"d{n}" for n in range(100)]})
        document["components"] += [
            {"id": f"d{n}", "name": f"D{n}", "type": "Dataset"} for n in range(100)
        ]
        self.assertEqual(
            len(parse_manifest_document(document).ai_governance["agent"].grounding_datasets), 100
        )
        servers = [{"name": f"s{n}", "authentication": "OAuth2"} for n in range(100)]
        parsed = parse_manifest_document(manifest({"mcpServers": servers}))
        self.assertEqual(len(parsed.ai_governance["agent"].mcp_servers), 100)

    def test_a_direct_field_may_not_contradict_the_declaration(self) -> None:
        with self.assertRaises(ArchitectureManifestError) as caught:
            parse_manifest_document(
                manifest({"aiRiskTier": "High"}, fields={"ai_risk_tier": "LOW"})
            )
        self.assertIn("ai_risk_tier", str(caught.exception))
        agreeing = parse_manifest_document(
            manifest({"aiRiskTier": "High"}, fields={"ai_risk_tier": "HIGH"})
        )
        self.assertEqual(agreeing.ai_governance["agent"].risk_tier, "High")
        # The field may be written as the declaration writes it.
        parse_manifest_document(manifest({"aiRiskTier": "High"}, fields={"ai_risk_tier": "High"}))

    def test_a_governance_field_needs_a_declaration_behind_it(self) -> None:
        # Fields are free-form: without this an element would carry a tier or a status
        # the closed vocabulary and the policy rule never saw.
        for name, value in (
            ("ai_risk_tier", "HIGH"),
            ("ai_approval_status", "APPROVED"),
            ("ai_system_id", "AIS-1"),
            ("ai_model_family", "Aurora"),
        ):
            with self.subTest(name=name):
                document = manifest({"aiRiskTier": "Low"})
                document["components"][2]["fields"] = {name: value}
                with self.assertRaises(ArchitectureManifestError) as caught:
                    parse_manifest_document(document)
                self.assertIn(name, str(caught.exception))
                self.assertIn("aiGovernance", str(caught.exception))
        # A declaration that does not set the key does not back the field either.
        with self.assertRaises(ArchitectureManifestError):
            parse_manifest_document(
                manifest({"aiRiskTier": "Low"}, fields={"ai_approval_status": "APPROVED"})
            )
        # The model family is the declaring element's to describe.
        parse_manifest_document(manifest({"aiRiskTier": "Low"}, fields={"ai_model_family": "A"}))

    def test_the_hosting_type_is_derived_never_declared(self) -> None:
        with self.assertRaises(ArchitectureManifestError) as caught:
            parse_manifest_document(
                manifest({"aiRiskTier": "Low"}, fields={"ai_hosting_type": "SELF_HOSTED"})
            )
        self.assertIn("ai_hosting_type", str(caught.exception))
        parsed = parse_manifest_document(manifest({"aiRiskTier": "Low"}, external=True))
        self.assertEqual(
            declared_fields({}, parsed.ai_governance["agent"], external=True),
            {"ai_risk_tier": "LOW", "ai_hosting_type": "EXTERNAL"},
        )
        self.assertNotIn("ai_hosting_type", declared_fields({}, parsed.ai_governance["agent"]))
        self.assertNotIn("ai_hosting_type", declared_fields({}, None, external=True))

    def test_an_external_ai_element_s_node_is_externally_hosted(self) -> None:
        path = self.write("manifest.json", manifest(FULL, external=True))
        connector = ArchitectureAsCodeConnector(
            path, "ws", enforce_risk_policy=False, settings=EngineSettings()
        )
        tree = {n.id: n for n in connector.fetch_resource_tree()}
        self.assertEqual(
            tree[component_node_id("agent")].extra_fields["ai_hosting_type"], "EXTERNAL"
        )
        self.assertNotIn("ai_hosting_type", tree[component_node_id("corpus")].extra_fields)

    def test_schema_version_1_refuses_the_key(self) -> None:
        document = manifest({"aiRiskTier": "High"})
        document["schemaVersion"] = 1
        with self.assertRaises(ArchitectureManifestError) as caught:
            parse_manifest_document(document)
        self.assertIn("schemaVersion: 2", str(caught.exception))


class DecoratorTest(CalmCase):
    def governed(self, *decorators: Dict[str, Any]) -> None:
        self.bundle(architecture(nodes=nodes(), relationships=[]), *decorators)

    def test_the_decorator_becomes_the_component_key(self) -> None:
        self.governed(decorator("ai-agent", "ai-governance", ["agent"], FULL))
        parsed = self.parse()
        self.assertEqual(self.record(parsed, "agent")["aiGovernance"], FULL)
        self.assertEqual(parsed.ai_governance["agent"].to_dict(), FULL)
        self.assertNotIn("aiGovernance", self.record(parsed, "corpus"))
        self.assertEqual(
            canonical_bindings(parsed)[component_node_id("agent")][ai.GROUNDED_ON_KEY],
            [component_node_id("corpus")],
        )

    def test_one_decorator_governs_several_nodes(self) -> None:
        self.governed(
            decorator("ai-all", "ai-governance", ["agent", "tools"], {"aiRiskTier": "Medium"})
        )
        parsed = self.parse()
        self.assertEqual(sorted(parsed.ai_governance), ["agent", "tools"])

    def test_two_decorators_may_set_different_keys_never_the_same(self) -> None:
        self.governed(
            decorator("ai-a", "ai-governance", ["agent"], {"aiRiskTier": "High"}),
            decorator("ai-b", "ai-governance", ["agent"], {"approvalStatus": "Pending"}),
        )
        self.assertEqual(
            self.parse().ai_governance["agent"].to_dict(),
            {"aiRiskTier": "High", "approvalStatus": "Pending"},
        )
        self.governed(
            decorator("ai-a", "ai-governance", ["agent"], {"aiRiskTier": "High"}),
            decorator("ai-c", "ai-governance", ["agent"], {"aiRiskTier": "Low"}),
        )
        with self.assertRaises(C4Error) as caught:
            self.load()
        message = str(caught.exception)
        self.assertIn("'ai-a'", message)
        self.assertIn("'ai-c'", message)
        self.assertIn("aiGovernance.aiRiskTier", message)

    def test_an_unknown_key_fails_naming_the_decorator(self) -> None:
        self.governed(
            decorator("ai-agent", "ai-governance", ["agent"], {"aiRiskTier": "High", "tier": 1})
        )
        with self.assertRaises(C4Error) as caught:
            self.load()
        self.assertIn("'ai-agent'", str(caught.exception))
        self.assertIn("tier", str(caught.exception))

    def test_a_value_the_validator_refuses_fails_the_source(self) -> None:
        for data in (
            {"aiRiskTier": "Severe"},
            {"groundingDatasets": ["absent"]},
            {"mcpServers": [{"name": "s", "authentication": "OAuth2", "elementId": "absent"}]},
        ):
            with self.subTest(data=data):
                self.governed(decorator("ai-agent", "ai-governance", ["agent"], data))
                with self.assertRaises(Exception) as caught:
                    self.parse()
                self.assertIn("aiGovernance", str(caught.exception))

    def test_it_applies_to_nodes_only_and_to_declared_ones(self) -> None:
        self.governed(decorator("ai-agent", "ai-governance", ["absent"], {"aiRiskTier": "High"}))
        with self.assertRaises(C4Error):
            self.load()

    def test_the_decorator_names_its_own_schema(self) -> None:
        wrong = decorator("ai-agent", "ai-governance", ["agent"], {"aiRiskTier": "High"})
        wrong["$schema"] = "https://ardoq-sync.internal/calm/decorator/v1/governance.json"
        self.governed(wrong)
        with self.assertRaises(C4Error):
            self.load()
