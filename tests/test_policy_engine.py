import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest.mock import patch

from _testsupport import ConfigSandbox

from ardoq_sync.architecture.c4 import (
    ArchitectureDocument,
    ArchitectureRepository,
    CatalogEntry,
    PolicyDefinition,
)
from ardoq_sync.architecture.policy_config import (
    RULE_ADR,
    RULE_C4_STRUCTURE,
    RULE_EXCEPTIONS,
    RULE_INTERFACES,
    RULE_NAMING,
    RULE_RESILIENCY,
    RULE_TECHNOLOGY,
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    PolicyConfigError,
    PolicyReport,
    resolve_rules,
)
from ardoq_sync.architecture.policy_engine import evaluate, main
from ardoq_sync.config import Config
from ardoq_sync.connectors.architecture_as_code import (
    ArchitectureAsCodeConnector,
    ArchitectureManifestError,
)

TODAY = date(2026, 11, 1)
EXAMPLE_REPOSITORY = Path(__file__).resolve().parents[1] / "examples" / "architecture-repository"
EXAMPLE_PATTERNS = Path(__file__).resolve().parents[1] / "examples" / "reference-architectures"


def element(
    element_id: str, level: str, parent: Optional[str] = None, **extra: Any
) -> Dict[str, Any]:
    record = {"id": element_id, "name": element_id.title(), "type": "T", "c4Level": level}
    if parent:
        record["parentId"] = parent
    record.update(extra)
    return record


def system(*extra_elements: Any, **manifest_keys: Any) -> Dict[str, Any]:
    """A context, a container and a component, plus whatever the test adds."""
    return {
        "schemaVersion": 2,
        "components": [
            element("shop", "Context"),
            element("shop-api", "Container", "shop"),
            element("orders", "Component", "shop-api"),
            *extra_elements,
        ],
        **manifest_keys,
    }


def runtime_layer(**node_nfr: int):
    """A production environment with one cluster carrying ``node_nfr``."""
    return [
        element("prod", "DeploymentNode"),
        element("cluster", "DeploymentNode", "prod", nfr=node_nfr),
    ]


FULL_RESILIENCE = {
    "multiZone": True,
    "encryptionAtRest": True,
    "encryptionInTransit": True,
    "monitored": True,
    "backupRetentionDays": 30,
    "rtoMinutes": 30,
    "rpoMinutes": 5,
}


def policy(policy_id: str, **rule: Any):
    return PolicyDefinition(policy_id, "A policy.", "policies/p.json", rule)


class PolicyTestCase(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.connector = ArchitectureAsCodeConnector("unused.json", "ws", today=TODAY)

    def parse(
        self,
        manifest: Dict[str, Any],
        catalog: Sequence[CatalogEntry] = (),
        decisions: Sequence[ArchitectureDocument] = (),
        policies: Sequence[PolicyDefinition] = (),
    ):
        parsed = self.connector.parse_manifest(manifest)
        if catalog or decisions or policies:
            parsed.repository = ArchitectureRepository(
                root="repo",
                manifest=manifest,
                technology_catalog=list(catalog),
                decisions=list(decisions),
                policies=list(policies),
            )
        return parsed

    def report(self, manifest: Dict[str, Any], **repository: Any):
        return evaluate(self.parse(manifest, **repository), TODAY)

    def messages(self, report: PolicyReport, rule: str):
        return [v.message for v in report.violations if v.rule == rule]


class TestRuleConfiguration(unittest.TestCase):
    def test_defaults_cover_every_rule(self):
        rules = resolve_rules([])
        self.assertEqual(rules[RULE_RESILIENCY].params["tiers"], (1,))
        self.assertEqual(rules[RULE_NAMING].severity, SEVERITY_WARNING)
        self.assertEqual(rules[RULE_TECHNOLOGY].severity, SEVERITY_ERROR)

    def test_a_policy_overrides_parameters_and_severity(self):
        rules = resolve_rules(
            [
                policy(
                    "p1",
                    kind=RULE_RESILIENCY,
                    tiers=[1, 2],
                    severity="warning",
                    minBackupRetentionDays=14,
                )
            ]
        )
        config = rules[RULE_RESILIENCY]
        self.assertEqual(
            (config.params["tiers"], config.severity, config.policy_id), ((1, 2), "warning", "p1")
        )
        self.assertEqual(config.params["minBackupRetentionDays"], 14)

    def test_invalid_policies_are_rejected(self) -> None:
        cases: List[Tuple[Dict[str, Any], str]] = [
            ({"kind": "no-such-rule"}, "kind must be one of"),
            ({"kind": RULE_RESILIENCY, "tiers": [4]}, "tiers must be"),
            ({"kind": RULE_RESILIENCY, "tiers": [True]}, "tiers must be"),
            ({"kind": RULE_RESILIENCY, "tiers": []}, "tiers must be"),
            ({"kind": RULE_RESILIENCY, "minBackupRetentionDays": 0}, "minBackupRetentionDays"),
            ({"kind": RULE_TECHNOLOGY, "pattern": ".*"}, "unsupported keys"),
            ({"kind": RULE_TECHNOLOGY, "severity": "fatal"}, "severity must be"),
            ({"kind": RULE_TECHNOLOGY, "enabled": "no"}, "enabled must be"),
        ]
        for rule, message in cases:
            with self.subTest(rule=rule), self.assertRaisesRegex(PolicyConfigError, message):
                resolve_rules([policy("p1", **rule)])

    def test_one_policy_per_rule_kind(self):
        with self.assertRaisesRegex(PolicyConfigError, "already configured"):
            resolve_rules([policy("a", kind=RULE_NAMING), policy("b", kind=RULE_NAMING)])


class TestC4Structure(PolicyTestCase):
    def test_container_without_context_parent_fails(self):
        report = self.report({"schemaVersion": 2, "components": [element("api", "Container")]})
        self.assertIn("has no Context", self.messages(report, RULE_C4_STRUCTURE)[0])

    def test_the_container_rule_can_be_turned_off(self):
        manifest = {"schemaVersion": 2, "components": [element("api", "Container")]}
        report = evaluate(
            self.parse(
                manifest,
                policies=[
                    policy("p", kind=RULE_C4_STRUCTURE, requireContainerContext=False),
                ],
            ),
            TODAY,
        )
        self.assertEqual(self.messages(report, RULE_C4_STRUCTURE), [])

    def test_nothing_may_be_modelled_inside_an_external_system(self):
        report = self.report(
            {
                "schemaVersion": 2,
                "components": [
                    element("vendor", "Context", external=True),
                    element("vendor-db", "Container", "vendor"),
                ],
            }
        )
        self.assertIn("external system 'vendor'", self.messages(report, RULE_C4_STRUCTURE)[0])

    def test_models_without_c4_levels_are_not_evaluated(self):
        report = self.report(
            {
                "schemaVersion": 2,
                "components": [
                    {"id": "a", "name": "A", "type": "Application"},
                ],
            }
        )
        outcome = next(o for o in report.outcomes if o.rule == RULE_C4_STRUCTURE)
        self.assertEqual(outcome.note, "no element declares a c4Level")
        self.assertTrue(report.passed)


class TestNaming(PolicyTestCase):
    def test_non_kebab_ids_and_duplicate_sibling_names_warn(self):
        report = self.report(
            system(
                element("Payments_API", "Container", "shop"),
                {**element("shop-web", "Container", "shop"), "name": "Shop-Api"},
            )
        )
        messages = self.messages(report, RULE_NAMING)
        self.assertTrue(any("kebab-case" in m for m in messages))
        self.assertTrue(any("same name as sibling" in m for m in messages))
        self.assertTrue(report.passed, "naming is a warning by default")


class TestApprovedTechnology(PolicyTestCase):
    CATALOG = [
        CatalogEntry(
            "PostgreSQL",
            "approved",
            "10-standards/c.md",
            cpe="cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*",
        ),
        CatalogEntry("Apache Struts", "prohibited", "10-standards/c.md", replacement="Spring Boot"),
        CatalogEntry("AngularJS", "deprecated", "10-standards/c.md"),
    ]

    def with_technologies(self, *technologies: Dict[str, str]):
        manifest = system()
        manifest["components"][1]["technologies"] = list(technologies)
        return self.report(manifest, catalog=self.CATALOG)

    def test_cpe_match_wins_over_a_different_name(self):
        report = self.with_technologies(
            {
                "name": "Postgres",
                "cpe": "cpe:2.3:a:postgresql:postgresql:16.4:*:*:*:*:*:*:*",
            }
        )
        self.assertEqual(self.messages(report, RULE_TECHNOLOGY), [])

    def test_prohibited_deprecated_and_unknown_technologies_fail(self):
        report = self.with_technologies(
            {"name": "apache struts"},
            {"name": "AngularJS"},
            {"name": "Elm"},
        )
        messages = self.messages(report, RULE_TECHNOLOGY)
        self.assertEqual(len(messages), 3)
        self.assertTrue(any("prohibited; use 'Spring Boot'" in m for m in messages))
        self.assertTrue(any("deprecated" in m for m in messages))
        self.assertTrue(any("not in the approved technology catalogue" in m for m in messages))

    def test_without_a_catalogue_the_rule_is_not_evaluated(self):
        manifest = system()
        manifest["components"][1]["technologies"] = [{"name": "Elm"}]
        report = self.report(manifest)
        outcome = next(o for o in report.outcomes if o.rule == RULE_TECHNOLOGY)
        self.assertIn("no technology catalogue", outcome.note or "")


class TestInterfaceSecurity(PolicyTestCase):
    def interface(self, **overrides: Any) -> Dict[str, Any]:
        return {
            "id": "shop-rest",
            "elementId": "shop-api",
            "kind": "api",
            "exposure": "public",
            "protocol": "HTTPS",
            "authentication": "OAuth2",
            "specPath": "api.yaml",
            **overrides,
        }

    def report_for(self, interfaces: List[Any], exposure: str = "public"):
        manifest = system(interfaces=interfaces)
        manifest["components"][1]["exposure"] = exposure
        with patch("ardoq_sync.architecture.manifest_parser._verify_spec_paths"):
            return self.report(manifest)

    def test_a_documented_authenticated_interface_passes(self):
        self.assertEqual(self.messages(self.report_for([self.interface()]), RULE_INTERFACES), [])

    def test_public_element_without_interfaces_fails(self):
        messages = self.messages(self.report_for([]), RULE_INTERFACES)
        self.assertIn("is public but documents no interfaces", messages[0])

    def test_missing_authentication_or_spec_fails(self):
        unspecified = self.interface(authentication="none")
        del unspecified["specPath"]
        report = self.report_for([unspecified])
        messages = self.messages(report, RULE_INTERFACES)
        self.assertTrue(any("names no authentication" in m for m in messages))
        self.assertTrue(any("without an OpenAPI or AsyncAPI specPath" in m for m in messages))

    def test_internal_interfaces_are_out_of_scope(self):
        report = self.report_for(
            [self.interface(exposure="internal", authentication="none")], exposure="internal"
        )
        self.assertEqual(self.messages(report, RULE_INTERFACES), [])

    def test_external_systems_must_document_interfaces(self):
        report = self.report(system(element("vendor", "Context", external=True)))
        self.assertIn("'vendor' is external", self.messages(report, RULE_INTERFACES)[0])

    def test_findings_and_the_report_name_the_ccc_controls_they_evidence(self):
        # No interface was compared, so no control has evidence either way.
        payload = self.report_for([]).to_dict()
        (violation,) = [v for v in payload["violations"] if v["rule"] == RULE_INTERFACES]
        self.assertEqual(violation["cccControlIds"], [])
        self.assertEqual(payload["cccControlIds"], [])
        self.assertEqual(payload["declaredCccControlIds"], [])
        unspecified = self.interface(authentication="none")
        del unspecified["specPath"]
        payload = self.report_for([unspecified]).to_dict()
        controls = {
            "authentication" in v["message"]: v["cccControlIds"]
            for v in payload["violations"]
            if v["rule"] == RULE_INTERFACES
        }
        # A missing specification is no CCC control's evidence; missing authentication is CN05's.
        self.assertEqual(controls, {True: ["CCC.Core.CN05"], False: []})
        self.assertEqual(payload["cccControlIds"], ["CCC.Core.CN05"])
        # Authentication compared and present still counts as evidence for CN05.
        passing = self.report_for([self.interface()]).to_dict()
        self.assertEqual(passing["cccControlIds"], ["CCC.Core.CN05"])


class TestResiliency(PolicyTestCase):
    def manifest(
        self,
        node_nfr: Dict[str, Any],
        element_nfr: Optional[Dict[str, Any]] = None,
        deployments: bool = True,
        **keys: Any,
    ) -> Dict[str, Any]:
        manifest = system(*runtime_layer(**node_nfr), **keys)
        manifest["components"][1]["nfr"] = element_nfr or {
            "tier": 1,
            "rtoMinutes": 60,
            "rpoMinutes": 15,
        }
        if deployments:
            manifest["deployments"] = [{"elementId": "shop-api", "nodeId": "cluster"}]
        return manifest

    def test_a_fully_resilient_deployment_passes(self):
        report = self.report(self.manifest(FULL_RESILIENCE))
        self.assertEqual(self.messages(report, RULE_RESILIENCY), [])

    def test_missing_capabilities_are_listed(self):
        nfr = dict(FULL_RESILIENCE, multiZone=False)
        del nfr["backupRetentionDays"]
        report = self.report(self.manifest(nfr))
        message = self.messages(report, RULE_RESILIENCY)[0]
        self.assertIn("does not provide ['multiZone', 'backup']", message)
        (violation,) = [v for v in report.violations if v.rule == RULE_RESILIENCY]
        self.assertEqual(violation.ccc_control_ids, ("CCC.Core.CN08", "CCC.Core.CN14"))

    def test_the_report_names_every_control_whose_capability_was_compared(self):
        report = self.report(self.manifest(FULL_RESILIENCE))
        self.assertEqual(self.messages(report, RULE_RESILIENCY), [])
        self.assertEqual(
            report.ccc_control_ids,
            ("CCC.Core.CN01", "CCC.Core.CN02", "CCC.Core.CN04", "CCC.Core.CN08", "CCC.Core.CN14"),
        )

    def test_a_recovery_objective_miss_names_no_ccc_control(self):
        report = self.report(self.manifest(dict(FULL_RESILIENCE, rtoMinutes=120)))
        (violation,) = [v for v in report.violations if v.rule == RULE_RESILIENCY]
        self.assertIn("requires rtoMinutes 60", violation.message)
        self.assertEqual(violation.ccc_control_ids, ())

    def test_a_skipped_check_gives_no_evidence(self):
        report = self.report(self.manifest(FULL_RESILIENCE, element_nfr={"tier": 3}))
        outcome = next(o for o in report.outcomes if o.rule == RULE_RESILIENCY)
        self.assertEqual(outcome.note, "no element is critical under this policy")
        self.assertEqual(report.ccc_control_ids, ())
        report = self.report(system())
        outcome = next(o for o in report.outcomes if o.rule == RULE_RESILIENCY)
        self.assertEqual(outcome.note, "the model declares no deployment or infrastructure nodes")
        self.assertEqual(report.ccc_control_ids, ())

    def test_capabilities_are_inherited_from_parent_nodes(self):
        manifest = self.manifest({"rtoMinutes": 30, "rpoMinutes": 5})
        manifest["components"][3]["nfr"] = {
            k: v for k, v in FULL_RESILIENCE.items() if k not in ("rtoMinutes", "rpoMinutes")
        }
        self.assertEqual(self.messages(self.report(manifest), RULE_RESILIENCY), [])

    def test_recovery_objectives_must_be_met_and_stated(self):
        slow = dict(FULL_RESILIENCE, rtoMinutes=120)
        del slow["rpoMinutes"]
        messages = self.messages(self.report(self.manifest(slow)), RULE_RESILIENCY)
        self.assertTrue(
            any("requires rtoMinutes 60 but 'cluster' provides 120" in m for m in messages)
        )
        self.assertTrue(
            any("requires rpoMinutes 15 but 'cluster' states none" in m for m in messages)
        )

    def test_critical_element_must_be_deployed(self):
        report = self.report(self.manifest(FULL_RESILIENCE, deployments=False))
        self.assertIn(
            "neither it nor its containers are mapped to infrastructure",
            self.messages(report, RULE_RESILIENCY)[0],
        )

    def test_a_critical_system_runs_where_its_containers_do(self):
        # A system can never be mapped in 04-deployment/, so a
        # tier 1 system always failed the rule.
        manifest = self.manifest(FULL_RESILIENCE, element_nfr={"tier": 3})
        manifest["components"][0]["nfr"] = {"tier": 1}
        self.assertEqual(self.messages(self.report(manifest), RULE_RESILIENCY), [])
        weak = self.manifest(dict(FULL_RESILIENCE, multiZone=False), element_nfr={"tier": 3})
        weak["components"][0]["nfr"] = {"tier": 1}
        messages = self.messages(self.report(weak), RULE_RESILIENCY)
        self.assertTrue(messages)
        self.assertTrue(all("'shop' is critical" in m for m in messages))

    def test_a_critical_component_runs_where_its_container_does(self):
        manifest = self.manifest(FULL_RESILIENCE, element_nfr={"tier": 3})
        manifest["components"][2]["nfr"] = {"tier": 1}
        self.assertEqual(self.messages(self.report(manifest), RULE_RESILIENCY), [])

    def test_critical_risk_impact_makes_an_element_critical(self):
        risk = {
            "id": "RISK-0001",
            "category": "c",
            "statement": "s",
            "likelihood": "low",
            "impact": "critical",
            "riskOwner": "o",
            "reviewCadence": "annual",
            "componentIds": ["orders"],
            "controlRefs": ["ctl"],
        }
        nfr = dict(FULL_RESILIENCE, multiZone=False)
        report = self.report(self.manifest(nfr, risks=[risk]))
        messages = self.messages(report, RULE_RESILIENCY)
        self.assertIn("'orders' is critical (RISK-0001 has critical impact)", messages[0])

    def test_models_without_a_deployment_layer_are_not_evaluated(self):
        manifest = system()
        manifest["components"][1]["nfr"] = {"tier": 1}
        report = self.report(manifest)
        outcome = next(o for o in report.outcomes if o.rule == RULE_RESILIENCY)
        self.assertIn("no deployment or infrastructure nodes", outcome.note or "")


class TestAdrCompleteness(PolicyTestCase):
    def decision(self, status: str, elements: Tuple[Any, ...] = ()):
        return ArchitectureDocument(
            "decision", "09-decisions/0001-x.md", "0001", "X", status, tuple(elements)
        )

    def test_unknown_status_warns(self):
        report = self.report(system(), decisions=[self.decision("maybe")])
        self.assertIn("has status 'maybe'", self.messages(report, RULE_ADR)[0])

    def test_superseded_status_with_a_pointer_is_accepted(self):
        report = self.report(system(), decisions=[self.decision("superseded by 0002")])
        self.assertEqual(self.messages(report, RULE_ADR), [])

    def test_accepted_decisions_can_be_required_to_name_elements(self):
        report = self.report(
            system(),
            decisions=[self.decision("accepted")],
            policies=[
                policy("p", kind=RULE_ADR, requireElements=True),
            ],
        )
        self.assertIn("names no elements", self.messages(report, RULE_ADR)[0])


class TestPolicyExceptions(PolicyTestCase):
    def waiver(self, **overrides: Any):
        return {
            "rule": RULE_C4_STRUCTURE,
            "elementId": "api",
            "reason": "Migrating.",
            "expires": "2026-12-31",
            "approvedBy": "arb",
            **overrides,
        }

    def manifest(self, *waivers: Dict[str, str]) -> Dict[str, Any]:
        return {
            "schemaVersion": 2,
            "components": [element("api", "Container")],
            "policyExceptions": list(waivers),
        }

    def test_an_unexpired_waiver_moves_the_violation_to_waived(self):
        report = self.report(self.manifest(self.waiver()))
        self.assertTrue(report.passed)
        self.assertEqual(report.waived[0][0].rule, RULE_C4_STRUCTURE)

    def test_an_expired_waiver_fails_and_waives_nothing(self):
        report = self.report(self.manifest(self.waiver(expires="2026-10-01")))
        self.assertFalse(report.passed)
        self.assertIn("expired on 2026-10-01", self.messages(report, RULE_EXCEPTIONS)[0])
        self.assertTrue(self.messages(report, RULE_C4_STRUCTURE))

    def test_a_waiver_for_another_element_does_not_apply(self):
        manifest = self.manifest(self.waiver(elementId="other"))
        manifest["components"].append(element("other", "Context"))
        self.assertFalse(self.report(manifest).passed)

    def test_a_waiver_naming_an_unknown_rule_fails(self):
        report = self.report(self.manifest(self.waiver(rule="no-such-rule")))
        self.assertIn("unknown rule", self.messages(report, RULE_EXCEPTIONS)[0])

    def test_malformed_waivers_are_rejected_at_load(self):
        for waiver, message in (
            (self.waiver(expires="soon"), "YYYY-MM-DD"),
            (self.waiver(elementId="ghost"), "declared element"),
            (self.waiver(reason=""), "reason must be"),
            (dict(self.waiver(), scope="all"), "unsupported keys"),
        ):
            with (
                self.subTest(waiver=waiver),
                self.assertRaisesRegex(ArchitectureManifestError, message),
            ):
                self.parse(self.manifest(waiver))


class TestSchemaAdditions(PolicyTestCase):
    def test_external_exposure_and_runtime_are_parsed(self):
        parsed = self.parse(
            system(
                element("vendor", "Context", external=True),
                element(
                    "node",
                    "InfrastructureNode",
                    runtime={
                        "provider": "azure",
                        "resourceId": "/subscriptions/x/rg/y",
                        "resourceType": "microsoft.sql/servers",
                        "properties": {"Tier": "GP"},
                    },
                ),
            )
        )
        self.assertEqual(parsed.external, {"vendor"})
        self.assertEqual(parsed.runtime["node"].properties, (("Tier", "GP"),))

    def test_invalid_values_are_rejected(self):
        cases = [
            (element("a", "Context", external="yes"), "external must be true or false"),
            (element("a", "Context", exposure="world"), "exposure must be one of"),
            (
                element("a", "Context", runtime={"provider": "aws", "resourceId": "i-1"}),
                "only allowed on DeploymentNode",
            ),
            (
                element("a", "DeploymentNode", runtime={"provider": "ibm", "resourceId": "x"}),
                "provider must be one of",
            ),
            (
                element("a", "DeploymentNode", runtime={"provider": "aws", "resourceId": "a\nb"}),
                "printable characters",
            ),
            (
                element(
                    "a",
                    "DeploymentNode",
                    runtime={
                        "provider": "aws",
                        "resourceId": "x",
                        "properties": {"k": {"nested": 1}},
                    },
                ),
                "must be a string",
            ),
        ]
        for record, message in cases:
            with (
                self.subTest(record=record),
                self.assertRaisesRegex(ArchitectureManifestError, message),
            ):
                self.parse({"schemaVersion": 2, "components": [record]})

    def test_two_nodes_cannot_bind_the_same_resource(self):
        binding = {"provider": "azure", "resourceId": "/SUBSCRIPTIONS/X"}
        with self.assertRaisesRegex(ArchitectureManifestError, "binds the same resource"):
            self.parse(
                {
                    "schemaVersion": 2,
                    "components": [
                        element("a", "DeploymentNode", runtime=binding),
                        element(
                            "b",
                            "DeploymentNode",
                            runtime=dict(binding, resourceId="/subscriptions/x"),
                        ),
                    ],
                }
            )

    def test_v1_manifests_cannot_use_the_additions(self):
        for extra in ({"external": True}, {"exposure": "public"}):
            with (
                self.subTest(extra=extra),
                self.assertRaisesRegex(ArchitectureManifestError, "schemaVersion: 2"),
            ):
                self.parse(
                    {
                        "schemaVersion": 1,
                        "components": [
                            {"id": "a", "name": "A", "type": "T", **extra},
                        ],
                    }
                )


class TestExampleAndCli(unittest.TestCase):
    def test_the_example_repository_passes_every_gate(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(
                main([str(EXAMPLE_REPOSITORY), "--json", "--patterns", str(EXAMPLE_PATTERNS)]), 0
            )
        report = json.loads(out.getvalue())[str(EXAMPLE_REPOSITORY)]
        self.assertTrue(report["passed"])
        applied = [r["rule"] for r in report["rules"] if r["evaluated"] and not r["note"]]
        self.assertEqual(len(applied), 7)
        self.assertEqual(
            [(o["solutionId"], o["status"]) for o in report["patternConformance"]],
            [("customer-api", "Compliant"), ("customer-platform", "Compliant")],
        )

    def test_failures_exit_non_zero_with_annotations(self):
        temp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, temp, ignore_errors=True)
        root = os.path.join(temp, "repo")
        shutil.copytree(EXAMPLE_REPOSITORY, root)
        path = os.path.join(root, "05-infrastructure", "azure.json")
        manifest = json.loads(Path(path).read_text(encoding="utf-8"))
        manifest["elements"][0]["nfr"]["multiZone"] = False
        Path(path).write_text(json.dumps(manifest), encoding="utf-8")

        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main([root, "--github", "--patterns", str(EXAMPLE_PATTERNS)]), 1)
        self.assertIn(
            "::error file=02-containers/customer-platform.json,title=nfr-resiliency::",
            out.getvalue(),
        )

    def test_an_uncontrolled_elevated_risk_fails_the_cli(self):
        temp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, temp, ignore_errors=True)
        root = os.path.join(temp, "repo")
        shutil.copytree(EXAMPLE_REPOSITORY, root)
        path = os.path.join(root, "06-security", "risks.json")
        document = json.loads(Path(path).read_text(encoding="utf-8"))
        document["risks"][0].pop("controlRefs")
        Path(path).write_text(json.dumps(document), encoding="utf-8")
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main([root, "--patterns", str(EXAMPLE_PATTERNS)]), 1)
        self.assertIn("FAILED TO LOAD", out.getvalue())
        self.assertIn("cites no controlRefs", out.getvalue())


if __name__ == "__main__":
    unittest.main()
