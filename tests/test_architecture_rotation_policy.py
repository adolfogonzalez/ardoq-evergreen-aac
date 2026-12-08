"""The ``rotation`` block of an element, the CALM governance decorator that declares
it, and the ``workload-rotation`` policy rule (ADR 0033): one closed key list, one
validator, the same refusals in the published schema, and no network."""

import dataclasses
import json
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest.mock import patch

from _calm_support import CalmCase, architecture, decorator, node
from _testsupport import FakeFlags
from jsonschema import Draft202012Validator
from test_policy_engine import PolicyTestCase, element, policy, system

from ardoq_sync.architecture import drift, resiliency_evidence
from ardoq_sync.architecture import rotation_policy as rotation
from ardoq_sync.architecture.manifest_parser import (
    ArchitectureManifestError,
    component_node_id,
    declared_fields,
    parse_manifest_document,
)
from ardoq_sync.architecture.patterns import load_pattern_library
from ardoq_sync.architecture.policy_config import (
    RULE_KINDS,
    RULE_RESILIENCY,
    RULE_ROTATION,
    SEVERITY_ERROR,
    PolicyConfigError,
    PolicyReport,
    resolve_rules,
)
from ardoq_sync.architecture.policy_engine import evaluate
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.feature_flags import FF_FEATURE_SITE_ROTATION_ATTESTATION

ROOT = Path(__file__).resolve().parents[1]
SCHEMA: Dict[str, Any] = json.loads(
    (ROOT / "examples/architecture-repository/.schema/architecture-v2.schema.json").read_text()
)
FULL: Dict[str, Any] = {
    "rotationGranularity": "region",
    "maxRotationIntervalDays": 180,
    "minSoakHours": 8,
    "rotationTargets": ["dn-east", "dn-west"],
}
MINIMAL: Dict[str, Any] = {"rotationGranularity": "host", "maxRotationIntervalDays": 30}


def manifest(block: Any, version: int = 2, **service: Any) -> Dict[str, Any]:
    v2 = version == 2
    targets: List[Dict[str, Any]] = [
        {"id": "dn-east", "name": "East", "type": "Region"},
        {"id": "dn-west", "name": "West", "type": "Region"},
        {"id": "queue", "name": "Queue", "type": "Service"},
    ]
    if v2:
        targets[0]["c4Level"] = "DeploymentNode"
        targets[1]["c4Level"] = "InfrastructureNode"
        targets[2]["c4Level"] = "Container"
    return {
        "schemaVersion": version,
        "components": [
            {"id": "pay", "name": "Pay", "type": "Service", "rotation": block, **service},
            *targets,
        ],
    }


def definition_errors(name: str, document: Any) -> List[str]:
    """What the published schema's definition ``name`` reports for ``document``."""
    # Typed loosely: jsonschema's stubs leave the validator's instance type open.
    validator: Any = Draft202012Validator({"$ref": f"#/$defs/{name}", "$defs": SCHEMA["$defs"]})
    return [str(error.message) for error in validator.iter_errors(document)]


# Each refused block, by a word of the loader's message. The last column says
# whether the schema alone can refuse it: a target's level needs the model.
REFUSED: Tuple[Tuple[str, Any, bool], ...] = (
    ("must be an object", "region", True),
    ("unsupported keys", dict(MINIMAL, cadence="weekly"), True),
    ("rotationGranularity is required", {"maxRotationIntervalDays": 30}, True),
    ("maxRotationIntervalDays is required", {"rotationGranularity": "site"}, True),
    ("rotationGranularity must be one of", dict(MINIMAL, rotationGranularity="zone"), True),
    ("rotationGranularity must be one of", dict(MINIMAL, rotationGranularity="Region"), True),
    ("rotationGranularity must be one of", dict(MINIMAL, rotationGranularity=["region"]), True),
    ("maxRotationIntervalDays must be a whole", dict(MINIMAL, maxRotationIntervalDays=0), True),
    ("maxRotationIntervalDays must be a whole", dict(MINIMAL, maxRotationIntervalDays=3651), True),
    ("maxRotationIntervalDays must be a whole", dict(MINIMAL, maxRotationIntervalDays="30"), True),
    ("maxRotationIntervalDays must be a whole", dict(MINIMAL, maxRotationIntervalDays=1.5), True),
    ("maxRotationIntervalDays must be a whole", dict(MINIMAL, maxRotationIntervalDays=True), True),
    ("minSoakHours must be a whole", dict(MINIMAL, minSoakHours=-1), True),
    ("minSoakHours must be a whole", dict(MINIMAL, minSoakHours=8761), True),
    ("rotationTargets must be a list", dict(MINIMAL, rotationTargets="dn-east"), True),
    ("rotationTargets must be a list", dict(MINIMAL, rotationTargets=[]), True),
    (
        "rotationTargets must be a list",
        dict(MINIMAL, rotationTargets=[f"dn-{n}" for n in range(21)]),
        True,
    ),
    ("rotationTargets[0] must be an element ID", dict(MINIMAL, rotationTargets=[7]), True),
    ("more than once", dict(MINIMAL, rotationTargets=["dn-east", "dn-east"]), True),
    ("not a DeploymentNode", dict(MINIMAL, rotationTargets=["queue"]), False),
    ("not a DeploymentNode", dict(MINIMAL, rotationTargets=["absent"]), False),
)


class RotationBlockTest(CalmCase):
    def test_every_key_is_read_and_gives_the_four_fields(self) -> None:
        parsed = parse_manifest_document(manifest(FULL))
        declared = parsed.rotation["pay"]
        self.assertEqual(
            declared,
            rotation.Rotation("region", 180, 8, ("dn-east", "dn-west")),
        )
        self.assertEqual(
            declared.fields(),
            {
                "rotation_granularity": "region",
                "rotation_max_interval_days": 180,
                "rotation_min_soak_hours": 8,
                "rotation_targets": "dn-east,dn-west",
            },
        )
        self.assertEqual(tuple(declared.fields()), rotation.ROTATION_FIELDS)
        self.assertNotIn("dn-east", parsed.rotation)

    def test_the_two_required_keys_are_enough(self) -> None:
        declared = parse_manifest_document(manifest(MINIMAL)).rotation["pay"]
        self.assertEqual(
            declared.fields(), {"rotation_granularity": "host", "rotation_max_interval_days": 30}
        )
        self.assertEqual(
            declared_fields({"owner": "a@example.com"}, rotation=declared),
            {
                "owner": "a@example.com",
                "rotation_granularity": "host",
                "rotation_max_interval_days": 30,
            },
        )

    def test_the_bounds_are_accepted(self) -> None:
        for block in (
            dict(MINIMAL, maxRotationIntervalDays=1, minSoakHours=0),
            dict(MINIMAL, maxRotationIntervalDays=3650, minSoakHours=8760),
            dict(MINIMAL, rotationGranularity="site", rotationTargets=["dn-west"]),
        ):
            with self.subTest(block=block):
                parse_manifest_document(manifest(block))
                self.assertEqual(definition_errors("rotation", block), [])

    def test_every_refusal_names_the_element_and_its_key(self) -> None:
        for message, block, _ in REFUSED:
            with self.subTest(message=message, block=block):
                with self.assertRaises(ArchitectureManifestError) as raised:
                    parse_manifest_document(manifest(block))
                self.assertIn("Component 'pay'.rotation", str(raised.exception))
                self.assertIn(message, str(raised.exception))

    def test_the_published_schema_refuses_the_same_blocks(self) -> None:
        self.assertEqual(definition_errors("rotation", FULL), [])
        self.assertEqual(definition_errors("rotation", MINIMAL), [])
        for message, block, by_schema in REFUSED:
            with self.subTest(message=message, block=block):
                self.assertEqual(bool(definition_errors("rotation", block)), by_schema)
        definition = SCHEMA["$defs"]["rotation"]
        self.assertEqual(set(definition["properties"]), set(rotation.ROTATION_KEYS))
        self.assertEqual(tuple(definition["required"]), rotation.REQUIRED_KEYS)
        self.assertEqual(
            definition["properties"]["rotationGranularity"]["enum"], list(rotation.GRANULARITIES)
        )
        self.assertEqual(
            SCHEMA["$defs"]["element"]["properties"]["rotation"], {"$ref": "#/$defs/rotation"}
        )

    def test_a_schema_version_1_element_may_not_declare_it(self) -> None:
        with self.assertRaises(ArchitectureManifestError) as raised:
            parse_manifest_document(manifest(MINIMAL, version=1))
        self.assertIn("rotation", str(raised.exception))
        self.assertIn("schemaVersion: 2", str(raised.exception))

    def test_free_form_fields_may_not_set_what_the_block_sets(self) -> None:
        for name in rotation.ROTATION_FIELDS:
            with self.subTest(field=name):
                with self.assertRaises(ArchitectureManifestError) as raised:
                    parse_manifest_document(manifest(MINIMAL, fields={name: 1}))
                self.assertIn(name, str(raised.exception))
                self.assertIn("Component 'pay'", str(raised.exception))

    def tree(self, on: bool) -> Dict[str, ResourceNode]:
        path = self.write("manifest.json", manifest(FULL))
        connector = ArchitectureAsCodeConnector(
            path,
            "ws",
            flags=FakeFlags(**{FF_FEATURE_SITE_ROTATION_ATTESTATION: on}),
            enforce_risk_policy=False,
            settings=EngineSettings(),
        )
        return {n.id: n for n in connector.fetch_resource_tree()}

    def test_with_the_feature_off_no_field_reaches_a_node(self) -> None:
        for built in self.tree(False).values():
            self.assertFalse(set(rotation.ROTATION_FIELDS) & set(built.extra_fields))

    def test_the_fields_reach_the_element_s_node(self) -> None:
        tree = self.tree(True)
        fields = tree[component_node_id("pay")].extra_fields
        self.assertEqual(fields["rotation_granularity"], "region")
        self.assertEqual(fields["rotation_max_interval_days"], 180)
        self.assertEqual(fields["rotation_min_soak_hours"], 8)
        self.assertEqual(fields["rotation_targets"], "dn-east,dn-west")
        self.assertNotIn("rotation_granularity", tree[component_node_id("queue")].extra_fields)


class GovernanceDecoratorTest(CalmCase):
    def nodes(self) -> List[Dict[str, Any]]:
        return [node("pay"), node("dn-east", "network"), node("dn-west", "network")]

    def levels(self) -> Dict[str, Any]:
        return decorator(
            "levels", "governance", ["dn-east", "dn-west"], {"c4Level": "DeploymentNode"}
        )

    def test_a_governance_decorator_declares_the_same_block(self) -> None:
        self.bundle(
            architecture(self.nodes(), []),
            self.levels(),
            decorator("rotation", "governance", ["pay"], {"rotation": FULL}),
        )
        parsed = self.parse()
        self.assertEqual(
            parsed.rotation["pay"], rotation.Rotation("region", 180, 8, ("dn-east", "dn-west"))
        )
        self.assertEqual(self.record(parsed, "pay")["rotation"], FULL)

    def test_the_decorator_s_block_meets_the_same_checks(self) -> None:
        for message, block, _ in REFUSED:
            if "DeploymentNode" in message and block["rotationTargets"] == ["queue"]:
                continue
            with self.subTest(message=message):
                self.bundle(
                    architecture(self.nodes(), []),
                    self.levels(),
                    decorator("rotation", "governance", ["pay"], {"rotation": block}),
                )
                with self.assertRaises(ArchitectureManifestError) as raised:
                    self.parse()
                self.assertIn(message, str(raised.exception))

    def test_the_calm_document_itself_holds_no_rotation(self) -> None:
        document = architecture(self.nodes(), [])
        self.bundle(document, decorator("rotation", "governance", ["pay"], {"rotation": MINIMAL}))
        self.assertNotIn("rotation", json.dumps(document))
        for path in (ROOT / "examples" / "calm-architecture" / "architectures").glob("*.json"):
            self.assertNotIn('"rotation"', path.read_text(), path.name)


def tiered(tier: int, block: Any = None, level: str = "Container") -> Dict[str, Any]:
    """The shop with its API of ``tier``, declaring ``block``, and two regions."""
    document = system(
        element("dn-east", "DeploymentNode"),
        element("dn-west", "DeploymentNode"),
    )
    target = document["components"][0 if level == "Context" else 1]
    target["nfr"] = {"tier": tier}
    if block is not None:
        target["rotation"] = block
    return document


class WorkloadRotationRuleTest(PolicyTestCase):
    def found(self, report: PolicyReport) -> List[Any]:
        return [v for v in report.violations if v.rule == RULE_ROTATION]

    def outcome(self, report: PolicyReport) -> Any:
        return next(o for o in report.outcomes if o.rule == RULE_ROTATION)

    def checked(self, document: Dict[str, Any], **rule: Any) -> List[Any]:
        policies = [policy("rotate", kind=RULE_ROTATION, **{"tiers": [1, 2, 3], **rule})]
        return self.found(self.report(document, policies=policies))

    def test_the_rule_is_one_of_the_engine_s_with_its_defaults(self) -> None:
        self.assertIn(RULE_ROTATION, RULE_KINDS)
        self.assertEqual(RULE_ROTATION, "workload-rotation")
        config = resolve_rules([])[RULE_ROTATION]
        self.assertEqual(config.severity, SEVERITY_ERROR)
        self.assertEqual(
            config.params,
            {
                "tiers": (),
                "maxRotationIntervalDaysByTier": {"tier1": 180, "tier2": 365, "tier3": 365},
                "allowedGranularities": ("region", "site", "host"),
                "tier1Granularities": ("region", "site"),
                "minSoakHours": 0,
                "requireAlternateTarget": False,
            },
        )

    def test_until_a_policy_names_a_tier_nothing_is_checked(self) -> None:
        report = self.report(tiered(1))
        self.assertEqual(self.found(report), [])
        self.assertEqual(self.outcome(report).note, "no policy names the tiers it applies to")
        self.assertTrue(self.outcome(report).evaluated)

    def test_a_declaration_the_policy_accepts_passes(self) -> None:
        self.assertEqual(self.checked(tiered(1, FULL), requireAlternateTarget=True), [])
        self.assertEqual(self.checked(tiered(1, FULL, "Context"), minSoakHours=8), [])

    def test_each_violation_names_its_element(self) -> None:
        host = dict(FULL, rotationGranularity="host")
        cases: Tuple[Tuple[str, Dict[str, Any], Dict[str, Any]], ...] = (
            ("declares no rotation", tiered(1), {}),
            ("the policy allows ['region']", tiered(2, host), {"allowedGranularities": ["region"]}),
            ("a tier 1 workload rotates by one of ['region', 'site']", tiered(1, host), {}),
            ("tier 1 allows at most 180", tiered(1, dict(FULL, maxRotationIntervalDays=181)), {}),
            ("requires at least 24", tiered(1, FULL), {"minSoakHours": 24}),
            (
                "requires at least 1",
                tiered(1, MINIMAL | {"rotationGranularity": "site"}),
                {"minSoakHours": 1},
            ),
            (
                "names 1 rotation targets",
                tiered(1, dict(FULL, rotationTargets=["dn-east"])),
                {"requireAlternateTarget": True},
            ),
            (
                "names 0 rotation targets",
                tiered(3, MINIMAL),
                {"requireAlternateTarget": True},
            ),
        )
        for message, document, rule in cases:
            with self.subTest(message=message):
                found = self.checked(document, **rule)
                self.assertEqual(len(found), 1, [v.message for v in found])
                self.assertIn(message, found[0].message)
                self.assertTrue(found[0].message.startswith("[rotation] 'shop-api'"))
                self.assertEqual(found[0].element_id, "shop-api")
                self.assertEqual(found[0].severity, SEVERITY_ERROR)

    def test_a_tier_keeps_its_own_interval_and_host_rotation_below_tier_1(self) -> None:
        host_yearly = dict(MINIMAL, maxRotationIntervalDays=365)
        self.assertEqual(self.checked(tiered(2, host_yearly)), [])
        self.assertEqual(self.checked(tiered(3, host_yearly)), [])
        self.assertEqual(len(self.checked(tiered(1, host_yearly))), 2)
        shorter = {"maxRotationIntervalDaysByTier": {"tier2": 90}}
        self.assertEqual(len(self.checked(tiered(2, host_yearly), **shorter)), 1)
        # The tiers a policy leaves out keep their default.
        self.assertEqual(self.checked(tiered(3, host_yearly), **shorter), [])

    def test_only_systems_and_containers_of_a_named_tier_are_checked(self) -> None:
        self.assertEqual(len(self.checked(tiered(1, None, "Context"))), 1)
        self.assertEqual(self.checked(tiered(2), tiers=[1]), [])
        document = tiered(1, FULL)
        document["components"][2]["nfr"] = {"tier": 1}  # A component: not a workload.
        document["components"][3]["nfr"] = {"tier": 1}  # A deployment node: nor is it.
        self.assertEqual(self.checked(document), [])
        untiered = system()
        self.assertEqual(self.checked(untiered), [])

    def test_a_time_boxed_exception_waives_it_until_its_date(self) -> None:
        def waived(expires: str) -> PolicyReport:
            document = tiered(1)
            document["policyExceptions"] = [
                {
                    "rule": RULE_ROTATION,
                    "elementId": "shop-api",
                    "reason": "Second region opens next quarter.",
                    "approvedBy": "architecture-board",
                    "expires": expires,
                }
            ]
            policies = [policy("rotate", kind=RULE_ROTATION, tiers=[1])]
            return self.report(document, policies=policies)

        live = waived("2026-11-20")
        self.assertEqual(self.found(live), [])
        self.assertEqual([v.rule for v, _ in live.waived], [RULE_ROTATION])
        lapsed = waived("2026-10-01")
        self.assertEqual(len(self.found(lapsed)), 1)

    def test_a_policy_file_with_a_bad_parameter_fails_to_load(self) -> None:
        bad: Tuple[Tuple[str, Dict[str, Any]], ...] = (
            ("unsupported keys", {"cadence": "weekly"}),
            ("tiers", {"tiers": [4]}),
            ("tiers", {"tiers": []}),
            ("tiers", {"tiers": ["tier1"]}),
            ("as text", {"maxRotationIntervalDaysByTier": {1: 180}}),
            ("as text", {"maxRotationIntervalDaysByTier": {"tier4": 180}}),
            ("as text", {"maxRotationIntervalDaysByTier": {"Tier1": 180}}),
            ("non-empty map", {"maxRotationIntervalDaysByTier": {}}),
            ("non-empty map", {"maxRotationIntervalDaysByTier": [180]}),
            ("tier1 must be an integer", {"maxRotationIntervalDaysByTier": {"tier1": 0}}),
            ("tier1 must be an integer", {"maxRotationIntervalDaysByTier": {"tier1": 3651}}),
            ("tier1 must be an integer", {"maxRotationIntervalDaysByTier": {"tier1": "180"}}),
            ("tier1 must be an integer", {"maxRotationIntervalDaysByTier": {"tier1": True}}),
            ("allowedGranularities", {"allowedGranularities": ["zone"]}),
            ("tier1Granularities", {"tier1Granularities": []}),
            ("minSoakHours", {"minSoakHours": 8761}),
            ("minSoakHours", {"minSoakHours": -1}),
            ("requireAlternateTarget", {"requireAlternateTarget": "yes"}),
        )
        for message, rule in bad:
            with self.subTest(rule=rule):
                with self.assertRaises(PolicyConfigError) as raised:
                    resolve_rules([policy("rotate", kind=RULE_ROTATION, **rule)])
                self.assertIn(message, str(raised.exception))
                self.assertIn("'rotate'", str(raised.exception))

    def test_the_published_schema_takes_the_same_parameters(self) -> None:
        good: Dict[str, Any] = {
            "id": "rotate",
            "description": "Tier 1 and 2 workloads rotate.",
            "kind": RULE_ROTATION,
            "tiers": [1, 2],
            "maxRotationIntervalDaysByTier": {"tier1": 180, "tier2": 365},
            "allowedGranularities": ["region", "site", "host"],
            "tier1Granularities": ["region", "site"],
            "minSoakHours": 4,
            "requireAlternateTarget": True,
        }
        self.assertEqual(definition_errors("policy", good), [])
        changes: Tuple[Dict[str, Any], ...] = (
            {"cadence": "weekly"},
            {"tiers": [4]},
            {"tiers": []},
            {"maxRotationIntervalDaysByTier": {"tier4": 1}},
            {"maxRotationIntervalDaysByTier": {"tier1": 0}},
            {"maxRotationIntervalDaysByTier": {}},
            {"allowedGranularities": ["zone"]},
            {"minSoakHours": 8761},
            {"requireAlternateTarget": "yes"},
        )
        for change in changes:
            with self.subTest(change=change):
                self.assertTrue(definition_errors("policy", {**good, **change}))

    def test_the_example_repositories_pass_with_the_rule_and_without_it(self) -> None:
        for name in ("architecture-repository", "calm-architecture"):
            connector = ArchitectureAsCodeConnector(
                str(ROOT / "examples" / name), "ws", today=date(2026, 11, 1)
            )
            parsed = connector.load_manifest()
            patterns = load_pattern_library(ROOT / "examples" / "reference-architectures")
            with self.subTest(repository=name):
                report = evaluate(parsed, date(2026, 11, 1), patterns=patterns)
                self.assertTrue(report.passed, [v.message for v in report.errors])
                self.assertEqual(self.found(report), [])
                rules = dict(resolve_rules(parsed.repository.policies if parsed.repository else []))
                rules[RULE_ROTATION] = dataclasses.replace(rules[RULE_ROTATION], enabled=False)
                disabled = evaluate(parsed, date(2026, 11, 1), rules=rules, patterns=patterns)
                self.assertTrue(disabled.passed)
                self.assertEqual(self.outcome(disabled).note, "disabled")

    def test_one_example_declares_a_rotation_the_rule_accepts(self) -> None:
        connector = ArchitectureAsCodeConnector(
            str(ROOT / "examples" / "architecture-repository"), "ws", today=date(2026, 11, 1)
        )
        parsed = connector.load_manifest()
        self.assertEqual(
            parsed.rotation,
            {"customer-api": rotation.Rotation("site", 180, 4, ("prod-eu-west",))},
        )
        assert parsed.repository is not None
        rules = dict(resolve_rules(parsed.repository.policies))
        rules[RULE_ROTATION] = resolve_rules(
            [policy("rotate", kind=RULE_ROTATION, tiers=[1], minSoakHours=4)]
        )[RULE_ROTATION]
        patterns = load_pattern_library(ROOT / "examples" / "reference-architectures")
        found = self.found(evaluate(parsed, date(2026, 11, 1), rules=rules, patterns=patterns))
        self.assertNotIn("customer-api", [v.element_id for v in found])
        self.assertTrue(found)
        self.assertTrue(all("declares no rotation" in v.message for v in found))

    def test_the_rule_opens_no_file_and_no_connection(self) -> None:
        parsed = self.parse(tiered(1), policies=[policy("r", kind=RULE_ROTATION, tiers=[1])])
        with (
            patch("builtins.open", side_effect=AssertionError("opened a file")),
            patch("socket.socket", side_effect=AssertionError("opened a socket")),
        ):
            report = evaluate(parsed, date(2026, 11, 1), patterns={})
        self.assertEqual(len(self.found(report)), 1)

    def test_resiliency_and_drift_know_nothing_of_rotation(self) -> None:
        for module in (drift, resiliency_evidence):
            source = Path(str(module.__file__)).read_text()
            self.assertNotIn("rotation", source.lower(), module.__name__)
        before = resolve_rules([])[RULE_RESILIENCY]
        after = resolve_rules([policy("rotate", kind=RULE_ROTATION, tiers=[1])])[RULE_RESILIENCY]
        self.assertEqual(before, after)
        # A tier 1 element without a rotation is no resiliency finding, and one
        # that declares it is judged for resiliency exactly as before.
        with_block = self.messages(self.report(tiered(1, FULL)), RULE_RESILIENCY)
        without = self.messages(self.report(tiered(1)), RULE_RESILIENCY)
        self.assertEqual(with_block, without)
