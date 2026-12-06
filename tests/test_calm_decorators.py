"""CALM decorators: the four ardoq-sync types, their closed data, the CALM 1.3 keys,
foreign types skipped unread, the budgets and the refusals (ADR 0029)."""

from typing import Any, Dict, List, Tuple
from unittest.mock import patch

from _calm_support import (
    CALM_1_2,
    MAIN,
    CalmCase,
    Json,
    architecture,
    decorator,
    node,
    shop_nodes,
)

from ardoq_sync.architecture import calm_decorators
from ardoq_sync.architecture.c4 import C4Error
from ardoq_sync.connectors.architecture_as_code import ArchitectureManifestError

ARM_ID = (
    "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/"
    "Microsoft.Network/virtualNetworks/shop-vnet"
)


class DecoratorTypesTest(CalmCase):
    def test_governance_sets_fields_and_component_keys(self) -> None:
        governance = decorator(
            "shop-governance",
            "governance",
            ["api", "db"],
            {
                "dogTag": "APM00042",
                "owner": "team@example.com",
                "criticality": "High",
                "sensitivity": "Confidential",
                "exposure": "public",
                "repositories": ["example-org/shop"],
                "nfr": {"tier": 2},
                "fields": {"cost_center": "CC-1"},
            },
        )
        self.bundle(None, governance)
        parsed = self.parse()
        api = self.record(parsed, "api")
        self.assertEqual(api["fields"]["cost_center"], "CC-1")
        self.assertEqual(api["fields"]["dog_tag"], "APM00042")
        self.assertEqual(api["exposure"], "public")
        self.assertEqual(parsed.exposures["db"], "public")
        self.assertEqual(parsed.repositories["api"], ("example-org/shop",))
        self.assertEqual(parsed.nfr["db"]["tier"], 2)

    def test_governance_on_a_relationship_sets_its_reference_type(self) -> None:
        governance = decorator(
            "edge-governance", "governance", ["api-to-db"], {"referenceType": "Integrates With"}
        )
        self.bundle(None, governance)
        self.assertEqual(
            self.record(self.parse(), "api")["relationships"],
            [{"target": "db", "typeId": "Integrates With"}],
        )

    def test_runtime_binds_one_node_to_its_resource(self) -> None:
        runtime = decorator(
            "vnet-runtime",
            "runtime",
            ["vnet"],
            {
                "provider": "azure",
                "resourceId": ARM_ID,
                "resourceType": "microsoft.network/virtualnetworks",
            },
        )
        self.bundle(architecture(nodes=[*shop_nodes(), node("vnet", "network")]), runtime)
        binding = self.parse().runtime["vnet"]
        self.assertEqual((binding.provider, binding.resource_id), ("azure", ARM_ID))

    def test_security_sets_technologies_risks_exceptions_and_interfaces(self) -> None:
        nodes = shop_nodes()
        nodes[2]["interfaces"] = [{"unique-id": "api-http", "port": 8080, "protocol": "HTTP"}]
        security = decorator(
            "api-security",
            "security",
            ["api"],
            {
                "technologies": [{"name": "FastAPI", "version": "0.115"}],
                "risks": [
                    {
                        "id": "RISK-0001",
                        "category": "data-protection",
                        "statement": "Card data could reach the logs.",
                        "likelihood": "low",
                        "impact": "low",
                        "riskOwner": "team",
                        "reviewCadence": "quarterly",
                    }
                ],
                "policyExceptions": [
                    {
                        "rule": "naming-standards",
                        "reason": "Legacy name kept for the cut-over.",
                        "expires": "2099-01-01",
                        "approvedBy": "architecture-board",
                    }
                ],
                "interfaces": {"api-http": {"authentication": "OAuth2", "tlp": "GREEN"}},
            },
        )
        self.bundle(architecture(nodes=nodes), security)
        parsed = self.parse()
        self.assertEqual([t.name for t in parsed.technologies["api"]], ["FastAPI"])
        self.assertEqual(parsed.risks[0].component_ids, ("api",))
        self.assertEqual(parsed.policy_exceptions[0].element_id, "api")
        declared = parsed.interfaces["api"][0]
        self.assertEqual((declared["authentication"], declared["tlp"]), ("OAuth2", "GREEN"))

    def test_a_pattern_binding_binds_one_solution(self) -> None:
        binding = decorator(
            "shop-pattern",
            "pattern-binding",
            ["shop"],
            {"id": "three-tier-web", "roleBindings": {"api": "application", "db": "database"}},
        )
        self.bundle(None, binding)
        self.assertEqual(self.parse().pattern_bindings["shop"].pattern_id, "three-tier-web")

    def test_a_calm_1_2_target_takes_a_decorator_without_the_1_3_keys(self) -> None:
        governance = decorator(
            "g", "governance", ["api"], {"owner": "team@example.com"}, pinned=False
        )
        self.bundle(architecture(schema=CALM_1_2), governance)
        calm = self.parse().calm
        self.assertEqual(calm.version if calm is not None else None, "1.2")

    def test_a_foreign_type_is_skipped_logged_once_and_not_read(self) -> None:
        foreign: Json = {
            "unique-id": "observability",
            "type": "observability",
            "target": [MAIN],
            "applies-to": ["api"],
            "data": {"dashboard": "shop"},
        }
        # Another tool's decorator need not follow this platform's rules: it may target
        # what the bundle does not hold, name unknown IDs and carry keys of its own.
        second = {
            "unique-id": "observability-2",
            "type": "observability",
            "$schema": "https://calm.finos.org/release/1.3/meta/calm.json",
            "target": ["https://tools.example.com/other.json"],
            "applies-to": ["ghost"],
            "data": [],
            "x-vendor": {"anything": True},
        }
        self.bundle(None, foreign, second)
        with self.assertLogs("ardoq_sync.architecture.calm_decorators", "INFO") as logs:
            source = self.load()
        self.assertEqual(sum("observability are skipped" in line for line in logs.output), 1)
        self.assertNotIn("dashboard", str(source.manifest))
        self.assertNotIn("anything", str(source.manifest))

    def test_a_foreign_decorator_still_has_an_identity_and_a_pinned_schema(self) -> None:
        base: Json = {"unique-id": "obs", "type": "observability"}
        cases: List[Tuple[str, Json]] = [
            ("Duplicate unique-id 'api'", {**base, "unique-id": "api"}),
            ("unique-id <list> is not valid", {**base, "unique-id": ["x" * 5000]}),
            ("type must be a non-empty string", {**base, "type": ""}),
            (
                "is not pinned; a decorator of another type",
                {**base, "$schema": "https://tools.example.com/schema.json"},
            ),
            ("'x' is not pinned", {**base, "$schema": "x"}),
            ("<dict> is not pinned", {**base, "$schema": {"nested": "x" * 5000}}),
        ]
        for fragment, item in cases:
            with self.subTest(fragment=fragment):
                self.write("decorators/foreign.json", item)
                self.bundle(None)
                with self.assertRaisesRegex(C4Error, fragment) as refused:
                    self.load()
                self.assertLess(len(str(refused.exception)), 800)


class DecoratorRefusalsTest(CalmCase):
    def refused(self, fragment: str, *decorators: Json, document: Any = None) -> None:
        self.bundle(document, *decorators)
        with self.assertRaisesRegex(C4Error, fragment):
            self.load()

    def test_every_malformed_decorator_fails(self) -> None:
        owner = {"owner": "team@example.com"}
        cases: List[Tuple[str, Json]] = [
            (
                "mixes nodes and relationships",
                decorator("d", "governance", ["api", "api-to-db"], owner),
            ),
            ("do not declare", decorator("d", "governance", ["ghost"], owner)),
            (
                "names no architecture document",
                decorator("d", "governance", ["api"], owner, "notes/other.json"),
            ),
            (
                "is not pinned",
                decorator("d", "governance", ["api"], owner, "https://example.com/a.json"),
            ),
            ("must be one of", decorator("d", "audit", ["api"], owner)),
            ("unsupported keys", decorator("d", "governance", ["api"], {"colour": "red"})),
            (
                "calm_unique_id",
                decorator("d", "governance", ["api"], {"fields": {"calm_unique_id": "x"}}),
            ),
            (
                "use the decorator's own keys",
                decorator("d", "governance", ["api"], {"fields": {"dog_tag": "x"}}),
            ),
            ("non-empty string", decorator("d", "governance", ["api"], {"owner": " "})),
            ("exactly one node", decorator("d", "runtime", ["api", "db"], {"provider": "azure"})),
            ("exactly one node", decorator("d", "pattern-binding", ["api", "db"], {"id": "p"})),
            ("applies to nodes", decorator("d", "runtime", ["api-to-db"], {"provider": "azure"})),
            (
                "Ardoq reference type",
                decorator("d", "governance", ["api-to-db"], {"referenceType": ""}),
            ),
            (
                "not an interface of a node",
                decorator("d", "security", ["api"], {"interfaces": {"x": {}}}),
            ),
            ("must be a list", decorator("d", "security", ["api"], {"risks": {}})),
            (
                "must name a node",
                decorator("d", "security", ["api"], {"policyExceptions": [{"elementId": "db"}]}),
            ),
            ("at least one key", decorator("d", "governance", ["api"], {})),
            ("names a unique-id twice", decorator("d", "governance", ["api", "api"], owner)),
            (
                "data.c4Level must be a non-empty string",
                decorator("d", "governance", ["api"], {"c4Level": ["Container"]}),
            ),
            (
                "data.componentType must be a non-empty string",
                decorator("d", "governance", ["api"], {"componentType": 3}),
            ),
            (
                "data.nfr must be an object of at most 100 keys",
                decorator("d", "governance", ["api"], {"nfr": [1]}),
            ),
            (
                "data.fields must be an object of at most 100 keys",
                decorator("d", "governance", ["api"], {"fields": {f"k{n}": n for n in range(101)}}),
            ),
            (
                "a reference type applies only to connects and interacts",
                decorator("d", "governance", ["shop-parts"], {"referenceType": "Uses"}),
            ),
            (
                "elementId must be a string",
                decorator("d", "security", ["api"], {"policyExceptions": [{"elementId": ["api"]}]}),
            ),
        ]
        self.write("notes/other.json", {})
        for fragment, item in cases:
            # Every case's decorator is "d", so each one replaces the last.
            with self.subTest(fragment=fragment):
                self.refused(fragment, item)
        # A unique-id that is not text is shown by its type, never repeated.
        self.write(
            "decorators/d.json",
            {**decorator("d", "governance", ["api"], owner), "unique-id": {"a": "b" * 5000}},
        )
        with self.assertRaisesRegex(C4Error, r"decorator <dict>\.unique-id <dict> is not valid"):
            self.load()

    def test_a_unique_id_of_an_architecture_it_does_not_target_fails(self) -> None:
        other = "architectures/other.calm.json"
        self.write(other, architecture(nodes=[node("ledger")], relationships=[]))
        owner = {"owner": "team@example.com"}
        self.refused("do not declare", decorator("d", "governance", ["ledger"], owner))
        self.bundle(None, decorator("d", "governance", ["ledger"], owner, other))
        ledger = self.record(self.parse(), "ledger")
        self.assertIn("team@example.com", ledger["fields"].values())

    def test_the_1_3_keys_need_calm_1_3_targets_and_the_pinned_schema(self) -> None:
        owner = {"owner": "team@example.com"}
        self.refused(
            "only on decorators whose targets are all CALM 1.3",
            decorator("d", "governance", ["api"], owner),
            document=architecture(schema=CALM_1_2),
        )
        wrong = {
            **decorator("d", "governance", ["api"], owner),
            "$schema": "https://x.example/d.json",
        }
        self.refused(
            "must be 'https://ardoq-sync.internal/calm/decorator/v1/governance.json'", wrong
        )
        foreign = {**decorator("d", "governance", ["api"], owner), "type": "audit-tool"}
        self.refused("may name only a schema under", foreign)
        target_type = {**decorator("d", "governance", ["api"], owner), "target-type": ["pattern"]}
        self.refused("target-type", target_type)

    def test_the_keys_the_decorators_of_a_source_set_are_budgeted(self) -> None:
        fields = {"fields": {"team": "a", "tier": "b", "cost-centre": "c"}}
        self.bundle(None, decorator("d", "governance", ["api", "db"], fields))
        with patch.object(calm_decorators, "MAX_CLAIMS", 6):
            self.load()
        with (
            patch.object(calm_decorators, "MAX_CLAIMS", 5),
            self.assertRaisesRegex(C4Error, "set more than 5 element keys"),
        ):
            self.load()

    def test_two_decorators_setting_one_key_fail_naming_both(self) -> None:
        first = decorator("first", "governance", ["api"], {"owner": "a@example.com"})
        second = decorator("second", "governance", ["api", "db"], {"owner": "b@example.com"})
        self.refused("Decorators 'first' and 'second' both set fields.owner_email", first, second)

    def test_a_decorator_and_a_node_cannot_share_a_unique_id(self) -> None:
        self.refused(
            "Duplicate unique-id 'api'",
            decorator("api", "governance", ["db"], {"owner": "a@example.com"}),
        )

    def test_a_decorator_is_validated_with_the_manifest(self) -> None:
        governance = decorator("g", "governance", ["api"], {"c4Level": "Component"})
        self.bundle(None, governance)
        with self.assertRaises(ArchitectureManifestError):
            self.parse()

    def test_a_policy_exception_without_an_element_covers_each_node(self) -> None:
        exception: Dict[str, Any] = {
            "rule": "naming-standards",
            "reason": "Legacy names kept for the cut-over.",
            "expires": "2099-01-01",
            "approvedBy": "architecture-board",
        }
        security = decorator("s", "security", ["api", "db"], {"policyExceptions": [exception]})
        self.bundle(None, security)
        self.assertEqual(
            sorted(str(e.element_id) for e in self.parse().policy_exceptions), ["api", "db"]
        )

    def test_the_copies_of_an_exception_without_an_element_are_bounded(self) -> None:
        exception: Dict[str, Any] = {
            "rule": "naming-standards",
            "reason": "Legacy names kept for the cut-over.",
            "expires": "2099-01-01",
            "approvedBy": "architecture-board",
        }
        security = decorator(
            "s", "security", ["customer", "api", "db"], {"policyExceptions": [exception]}
        )
        self.bundle(None, security)
        with patch.object(calm_decorators, "MAX_DECLARATIONS", 3):
            self.assertEqual(len(self.parse().policy_exceptions), 3)
        with (
            patch.object(calm_decorators, "MAX_DECLARATIONS", 2),
            self.assertRaisesRegex(C4Error, "more than 2 exceptions"),
        ):
            self.load()
