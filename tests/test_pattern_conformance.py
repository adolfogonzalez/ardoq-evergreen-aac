"""The pattern-conformance rule and the nfr-resiliency guard for pattern-bound elements."""

import io
import json
import os
import shutil
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from unittest.mock import patch

from _testsupport import (
    ConfigSandbox,
    parse_reference_pattern,
    repository_with_library,
    set_patterns_dir,
)

from ardoq_sync.architecture.c4 import PolicyDefinition
from ardoq_sync.architecture.patterns import ReferencePattern
from ardoq_sync.architecture.policy_config import (
    RULE_PATTERN,
    RULE_RESILIENCY,
    PolicyConfigError,
    PolicyReport,
    resolve_rules,
)
from ardoq_sync.architecture.policy_engine import evaluate, load_patterns
from ardoq_sync.architecture.pr_policy import main as gate_main
from ardoq_sync.config import Config
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector

TODAY = date(2026, 11, 7)
# Stands for "the test's default library", so None can mean "no library supplied".
DEFAULT = object()
EXAMPLES = Path(__file__).resolve().parents[1] / "examples"

FULL = {
    "tier": 1,
    "multiZone": True,
    "encryptionAtRest": True,
    "encryptionInTransit": True,
    "monitored": True,
    "backupRetentionDays": 35,
    "rtoMinutes": 30,
    "rpoMinutes": 5,
}


def profile(**overrides: Any) -> Dict[str, Any]:
    value = {
        "tier": 1,
        "multiZone": True,
        "encryptionAtRest": True,
        "encryptionInTransit": True,
        "monitored": True,
        "minBackupRetentionDays": 14,
        "maxRtoMinutes": 60,
        "maxRpoMinutes": 15,
    }
    value.update(overrides)
    return value


def web_pattern(**overrides: Any) -> Dict[str, ReferencePattern]:
    raw = {
        "id": "three-tier-web",
        "name": "Three-tier web",
        "version": "1.0.0",
        "category": "Web",
        "buildingBlocks": [
            {"role": "gateway", "allowedC4Levels": ["Container"], "cardinality": "1"},
            {
                "role": "app",
                "allowedC4Levels": ["Container"],
                "allowedTechnologies": ["Python"],
                "cardinality": "1..*",
            },
            {"role": "cache", "allowedC4Levels": ["Container"], "cardinality": "0..1"},
            {
                "role": "db",
                "allowedC4Levels": ["Container"],
                "cardinality": "1",
                "resiliencyProfile": profile(maxRpoMinutes=5, minBackupRetentionDays=35),
            },
        ],
        "relationships": [
            {"sourceRole": "gateway", "targetRole": "app", "relationshipType": "Uses"},
            {"sourceRole": "app", "targetRole": "db", "relationshipType": "Uses"},
            {"sourceRole": "app", "targetRole": "cache", "relationshipType": "Uses"},
            {
                "sourceRole": "gateway",
                "targetRole": "db",
                "relationshipType": "Uses",
                "required": False,
            },
        ],
        "minimumResiliency": profile(),
    }
    raw.update(overrides)
    return {"three-tier-web": parse_reference_pattern(raw, "three-tier-web.json")}


def node(element_id: str, level: str, parent: Optional[str] = None, **extra: Any) -> Dict[str, Any]:
    record = {"id": element_id, "name": element_id.title(), "type": "T", "c4Level": level}
    if parent:
        record["parentId"] = parent
    record.update(extra)
    return record


def uses(target: str) -> Dict[str, str]:
    return {"target": target, "typeId": "Uses"}


BINDINGS = {"shop-gateway": "gateway", "shop-api": "app", "shop-db": "db"}


def solution(
    bindings: Optional[Dict[str, str]] = None,
    node_nfr: Optional[Dict[str, Any]] = None,
    gateway: Optional[Dict[str, Any]] = None,
    api: Optional[Dict[str, Any]] = None,
    db: Optional[Dict[str, Any]] = None,
    extra: Sequence[Dict[str, Any]] = (),
    deployments: Optional[List[Any]] = None,
    **manifest_keys: Any,
) -> Dict[str, Any]:
    """A conforming three-tier solution on one cluster; arguments override parts of it."""
    components = [
        node(
            "shop",
            "Context",
            implementsPattern={
                "id": "three-tier-web",
                "roleBindings": BINDINGS if bindings is None else bindings,
            },
        ),
        node(
            "shop-gateway",
            "Container",
            "shop",
            **{"relationships": [uses("shop-api")], **(gateway or {})},
        ),
        node(
            "shop-api",
            "Container",
            "shop",
            **{"technologies": [{"name": "Python"}], "nfr": {"tier": 2}, **(api or {})},
        ),
        node("orders", "Component", "shop-api", relationships=[uses("shop-db")]),
        node("shop-db", "Container", "shop", **(db or {})),
        node("prod", "DeploymentNode"),
        node("cluster", "DeploymentNode", "prod", nfr=dict(FULL, **(node_nfr or {}))),
        *extra,
    ]
    return {
        "schemaVersion": 2,
        "components": components,
        "deployments": deployments
        if deployments is not None
        else [
            {"elementId": element_id, "nodeId": "cluster"}
            for element_id in ("shop-gateway", "shop-api", "shop-db")
        ],
        **manifest_keys,
    }


class ConformanceTestCase(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.connector = ArchitectureAsCodeConnector("unused.json", "ws", today=TODAY)

    def report(
        self,
        manifest: Dict[str, Any],
        patterns: Any = DEFAULT,
        policies: Sequence[PolicyDefinition] = (),
    ):
        parsed = self.connector.parse_manifest(manifest)
        rules = resolve_rules(list(policies)) if policies else None
        return evaluate(
            parsed, TODAY, rules=rules, patterns=web_pattern() if patterns is DEFAULT else patterns
        )

    def messages(self, report: PolicyReport, rule: str = RULE_PATTERN):
        return [v.message for v in report.violations if v.rule == rule]

    def status(self, report: PolicyReport):
        return [(o["solutionId"], o["status"]) for o in report.pattern_conformance]


class TestPatternConformance(ConformanceTestCase):
    def test_a_conforming_solution_passes(self):
        report = self.report(solution())
        self.assertEqual(self.messages(report), [])
        self.assertTrue(report.passed)
        self.assertEqual(self.status(report), [("shop", "Compliant")])
        self.assertEqual(report.to_dict()["patternConformance"][0]["violations"], [])

    def test_no_binding_means_the_rule_is_not_evaluated(self):
        manifest = solution()
        del manifest["components"][0]["implementsPattern"]
        report = self.report(manifest)
        outcome = next(o for o in report.outcomes if o.rule == RULE_PATTERN)
        self.assertEqual(outcome.note, "no element declares implementsPattern")
        self.assertEqual(report.pattern_conformance, [])

    def test_missing_library_or_pattern_fails(self):
        manifest = solution()
        parsed = self.connector.parse_manifest(manifest)
        report = evaluate(parsed, TODAY)
        self.assertIn("no reference pattern library was supplied", self.messages(report)[0])
        report = self.report(manifest, patterns={})
        self.assertIn("not in the reference pattern library", self.messages(report)[0])
        self.assertEqual(self.status(report), [("shop", "Non-Compliant")])

    def test_mandatory_roles_must_be_bound_to_an_allowed_level(self):
        report = self.report(solution(bindings={"shop-gateway": "gateway", "shop-api": "app"}))
        self.assertEqual(len(self.messages(report)), 1)
        self.assertIn("role 'db'", self.messages(report)[0])
        # An element at a level the role does not allow does not count.
        report = self.report(solution(bindings=dict(BINDINGS, orders="db", **{"shop-db": "cache"})))
        found = self.messages(report)
        self.assertTrue(any("[c4Level] 'orders' fills role 'db'" in m for m in found), found)
        self.assertTrue(any("binds no Container element to role 'db'" in m for m in found))

    def test_optional_roles_may_be_unbound_and_single_roles_bound_once(self):
        self.assertEqual(self.messages(self.report(solution())), [])
        extra = (node("shop-db2", "Container", "shop"),)
        report = self.report(
            solution(bindings=dict(BINDINGS, **{"shop-db2": "db"}), extra=extra, deployments=[])
        )
        self.assertTrue(any("binds 2 elements to role 'db'" in m for m in self.messages(report)))

    def test_unknown_roles_are_reported_on_the_element(self):
        report = self.report(solution(bindings=dict(BINDINGS, orders="queue")))
        violation = next(v for v in report.violations if "[role]" in v.message)
        self.assertEqual(violation.element_id, "orders")

    def test_required_relationships_must_exist(self):
        report = self.report(solution(gateway={"relationships": []}))
        self.assertEqual(len(self.messages(report)), 1)
        self.assertIn("from role 'gateway'", self.messages(report)[0])
        violation = next(v for v in report.violations if v.rule == RULE_PATTERN)
        self.assertEqual(violation.element_id, "shop")

    def test_relationships_roll_up_and_need_the_declared_type(self):
        # shop-api -> shop-db is declared only by its component, orders: accepted.
        self.assertEqual(self.messages(self.report(solution())), [])
        manifest = solution()
        manifest["components"][3]["relationships"] = [{"target": "shop-db", "typeId": "Reads"}]
        found = self.messages(self.report(manifest))
        self.assertTrue(any("'Uses' relationship from role 'app'" in m for m in found), found)

    def test_unrequired_relationships_and_unbound_targets_are_not_reported(self):
        # gateway -> db is required: false; app -> cache has no cache bound.
        self.assertEqual(self.messages(self.report(solution())), [])

    def test_technologies_must_be_allowed_by_the_role(self):
        found = self.messages(self.report(solution(api={"technologies": [{"name": "Ruby"}]})))
        self.assertEqual(len(found), 1)
        self.assertIn("'shop-api' uses 'Ruby'", found[0])
        api = {"technologies": [{"name": "python"}]}
        self.assertEqual(self.messages(self.report(solution(api=api))), [])

    def test_infrastructure_must_meet_the_role_profile(self):
        report = self.report(solution(node_nfr={"multiZone": False}))
        found = self.messages(report)
        self.assertEqual(len(found), 3, found)
        self.assertTrue(all("multiZone is not true" in m for m in found))
        found = self.messages(self.report(solution(node_nfr={"rpoMinutes": 10})))
        self.assertEqual(len(found), 1)
        self.assertIn("'shop-db'", found[0])
        self.assertIn("rpoMinutes 10 exceeds 5", found[0])

    def test_unstated_objectives_and_short_retention_fail(self):
        nfr = dict(FULL, backupRetentionDays=20)
        del nfr["rtoMinutes"]
        manifest = solution()
        manifest["components"][6]["nfr"] = nfr
        found = self.messages(self.report(manifest))
        db = next(m for m in found if "'shop-db'" in m)
        self.assertIn("backupRetentionDays 20 is below 35", db)
        self.assertIn("rtoMinutes is not stated", db)

    def test_bound_elements_must_be_deployed(self):
        report = self.report(
            solution(
                deployments=[
                    {"elementId": "shop-gateway", "nodeId": "cluster"},
                    {"elementId": "shop-api", "nodeId": "cluster"},
                ]
            )
        )
        self.assertTrue(
            any(
                "'shop-db' fills role 'db'" in m and "not mapped" in m
                for m in self.messages(report)
            )
        )

    def test_resiliency_is_not_evaluated_without_a_deployment_layer(self):
        manifest = solution(deployments=[])
        manifest["components"] = manifest["components"][:5]
        self.assertEqual(self.messages(self.report(manifest)), [])

    def test_violations_carry_the_element_file_location(self):
        parsed = self.connector.parse_manifest(solution(api={"technologies": [{"name": "Go"}]}))
        parsed.repository = None
        report = evaluate(parsed, TODAY, patterns=web_pattern())
        violation = next(v for v in report.violations if v.rule == RULE_PATTERN)
        self.assertEqual((violation.element_id, violation.severity), ("shop-api", "error"))

    def test_policy_can_downgrade_to_warning(self):
        policies = [
            PolicyDefinition(
                "p", "Advisory.", "policies/p.json", {"kind": RULE_PATTERN, "severity": "warning"}
            )
        ]
        report = self.report(solution(gateway={"relationships": []}), policies=policies)
        self.assertTrue(report.passed)
        self.assertEqual(len(report.warnings), 1)

    def test_an_exception_exempts_and_an_expired_one_fails(self):
        waiver = {
            "rule": RULE_PATTERN,
            "elementId": "shop",
            "reason": "Gateway due in Q1.",
            "expires": "2027-03-31",
            "approvedBy": "architecture-review-board",
        }
        report = self.report(solution(gateway={"relationships": []}, policyExceptions=[waiver]))
        self.assertTrue(report.passed)
        self.assertEqual(self.status(report), [("shop", "Exempt")])
        expired = dict(waiver, expires="2026-11-06")
        report = self.report(solution(gateway={"relationships": []}, policyExceptions=[expired]))
        self.assertFalse(report.passed)
        self.assertEqual(self.status(report), [("shop", "Non-Compliant")])
        self.assertTrue(any("expired on 2026-11-06" in v.message for v in report.violations))

    def test_each_evaluation_is_audited(self):
        with self.assertLogs("ardoq_sync.audit", level="INFO") as audit:
            self.report(solution(gateway={"relationships": []}))
        events = [json.loads(r.getMessage()) for r in audit.records]
        event = next(e for e in events if e["event"] == "policy.pattern_conformance.evaluated")
        self.assertEqual(
            (
                event["source"],
                event["solution"],
                event["pattern"],
                event["status"],
                event["violations"],
                event["waived"],
            ),
            ("PolicyEngine", "shop", "three-tier-web", "Non-Compliant", "1", "0"),
        )

    def test_evaluation_scales_linearly_without_graph_search(self):
        # The most bindings one solution may declare (MAX_ROLE_BINDINGS), all in one role.
        count = 997
        apps = [
            node(
                f"app-{i}",
                "Container",
                "shop",
                technologies=[{"name": "Python"}],
                relationships=[uses("shop-db")],
            )
            for i in range(count)
        ]
        bindings = dict(BINDINGS, **{f"app-{i}": "app" for i in range(count)})
        manifest = solution(bindings=bindings, extra=apps)
        manifest["deployments"] += [
            {"elementId": f"app-{i}", "nodeId": "cluster"} for i in range(count)
        ]
        started = time.perf_counter()
        report = self.report(manifest)
        self.assertEqual(self.messages(report), [])
        self.assertLess(time.perf_counter() - started, 10)


class TestResiliencyGuard(ConformanceTestCase):
    """nfr-resiliency for tier 1 and critical-impact elements bound to a pattern."""

    def critical_solution(self, **kwargs: Any):
        return solution(api={"nfr": {"tier": 1}, "technologies": [{"name": "Python"}]}, **kwargs)

    def guard_violations(self, report: PolicyReport):
        return [v for v in report.violations if v.rule == RULE_RESILIENCY and v.element_waiver_only]

    def test_multi_zone_and_encryption_are_enforced_whatever_the_policy_says(self):
        loosened: List[Dict[str, Any]] = [
            {
                "kind": RULE_RESILIENCY,
                "tiers": [3],
                "riskImpacts": ["high"],
                "requires": ["monitored"],
                "severity": "warning",
            },
            {"kind": RULE_RESILIENCY, "enabled": False},
        ]
        for rule in loosened:
            with self.subTest(rule=rule):
                policies = [PolicyDefinition("p", "Loose.", "policies/p.json", rule)]
                report = self.report(
                    self.critical_solution(node_nfr={"encryptionAtRest": False}),
                    patterns=web_pattern(),
                    policies=policies,
                )
                guard = self.guard_violations(report)
                self.assertEqual([v.element_id for v in guard], ["shop-api"])
                self.assertEqual(guard[0].severity, "error")
                self.assertIn("['encryptionAtRest']", guard[0].message)
                self.assertEqual(guard[0].ccc_control_ids, ("CCC.Core.CN02",))
                self.assertFalse(report.passed)

    def test_disabled_rule_notes_the_guard(self):
        policies = [
            PolicyDefinition(
                "p", "Off.", "policies/p.json", {"kind": RULE_RESILIENCY, "enabled": False}
            )
        ]
        report = self.report(self.critical_solution(), policies=policies)
        outcome = next(o for o in report.outcomes if o.rule == RULE_RESILIENCY)
        self.assertEqual(outcome.note, "disabled; pattern-bound critical elements still checked")

    def test_a_disabled_rule_still_gives_the_guards_evidence(self):
        # Only the guard compares anything here: the evidence is its three capabilities.
        policies = [
            PolicyDefinition(
                "p", "Off.", "policies/p.json", {"kind": RULE_RESILIENCY, "enabled": False}
            ),
            PolicyDefinition(
                "q", "Off.", "policies/q.json", {"kind": RULE_PATTERN, "enabled": False}
            ),
        ]
        report = self.report(
            self.critical_solution(node_nfr={"encryptionAtRest": False}), policies=policies
        )
        self.assertEqual(
            report.ccc_control_ids, ("CCC.Core.CN01", "CCC.Core.CN02", "CCC.Core.CN08")
        )
        (guard,) = self.guard_violations(report)
        self.assertEqual(guard.ccc_control_ids, ("CCC.Core.CN02",))

    def test_a_model_wide_exception_cannot_waive_the_guard(self):
        waiver = {
            "rule": RULE_RESILIENCY,
            "reason": "Migration.",
            "expires": "2027-01-31",
            "approvedBy": "architecture-review-board",
        }
        report = self.report(
            self.critical_solution(node_nfr={"multiZone": False}, policyExceptions=[waiver])
        )
        self.assertEqual(len(self.guard_violations(report)), 1)
        self.assertFalse(report.passed)

    def test_an_exception_naming_the_element_waives_it_until_it_expires(self):
        waiver = {
            "rule": RULE_RESILIENCY,
            "elementId": "shop-api",
            "reason": "Zone move.",
            "expires": "2027-01-31",
            "approvedBy": "architecture-review-board",
        }
        manifest = self.critical_solution(node_nfr={"multiZone": False}, policyExceptions=[waiver])
        report = self.report(manifest, patterns={})
        self.assertEqual(self.guard_violations(report), [])
        self.assertEqual(
            [v.element_id for v, _ in report.waived if v.element_waiver_only], ["shop-api"]
        )
        expired = dict(waiver, expires="2026-11-01")
        report = self.report(
            self.critical_solution(node_nfr={"multiZone": False}, policyExceptions=[expired])
        )
        self.assertEqual(len(self.guard_violations(report)), 1)
        self.assertTrue(any("expired on 2026-11-01" in v.message for v in report.errors))

    def test_critical_impact_risks_are_guarded_too(self):
        risk = {
            "id": "RISK-0001",
            "category": "availability",
            "statement": "Zone loss.",
            "likelihood": "low",
            "impact": "critical",
            "riskOwner": "sre",
            "reviewCadence": "quarterly",
            "componentIds": ["shop-db"],
            "controlRefs": ["CTRL-1"],
        }
        report = self.report(
            solution(node_nfr={"encryptionInTransit": False}, risks=[risk]), patterns={}
        )
        self.assertEqual([v.element_id for v in self.guard_violations(report)], ["shop-db"])

    def test_unbound_elements_keep_the_configurable_behaviour(self):
        waiver = {
            "rule": RULE_RESILIENCY,
            "reason": "Migration.",
            "expires": "2027-01-31",
            "approvedBy": "architecture-review-board",
        }
        manifest = self.critical_solution(node_nfr={"multiZone": False}, policyExceptions=[waiver])
        del manifest["components"][0]["implementsPattern"]
        report = self.report(manifest)
        self.assertEqual([v for v in report.violations if v.rule == RULE_RESILIENCY], [])
        self.assertEqual(len(report.waived), 1)


class TestPolicyParameters(ConformanceTestCase):
    def policy(self, **rule: Any):
        return PolicyDefinition(
            "pattern-compliance",
            "Critical solutions conform.",
            "policies/p.json",
            {"kind": RULE_PATTERN, **rule},
        )

    def test_patterns_dir_must_be_a_plain_relative_path(self):
        for value in ("/etc", "../outside", "a/../../b", "~/patterns", "pat*", "", 3, "./x"):
            with (
                self.subTest(value=value),
                self.assertRaisesRegex(PolicyConfigError, "patternsDir"),
            ):
                resolve_rules([self.policy(patternsDir=value)])
        rules = resolve_rules([self.policy(patternsDir="examples/reference-architectures/")])
        self.assertEqual(
            rules[RULE_PATTERN].params["patternsDir"], "examples/reference-architectures"
        )

    def repository_report(self, root: Path):
        return evaluate(ArchitectureAsCodeConnector(str(root), "ws").load_manifest(), TODAY)

    def test_patterns_dir_names_a_library_inside_the_repository(self):
        root = repository_with_library(self)
        elsewhere = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, elsewhere, ignore_errors=True)
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        for directory in (root.parent, elsewhere, "/"):
            with self.subTest(working_directory=str(directory)):
                os.chdir(directory)
                self.assertEqual(
                    self.status(self.repository_report(root)),
                    [
                        ("customer-api", "Compliant"),
                        ("customer-platform", "Compliant"),
                    ],
                )

    def test_patterns_dir_ignores_the_working_directory(self):
        # It used to resolve against the working directory, so a library there,
        # or anything at all when the engine ran from "/", was loaded instead.
        root = repository_with_library(self)
        set_patterns_dir(root, "lib")
        shutil.copytree(EXAMPLES / "reference-architectures", root.parent / "lib")
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(root.parent)
        with self.assertRaisesRegex(PolicyConfigError, "Reference pattern library"):
            self.repository_report(root)

    def test_patterns_dir_needs_a_repository_to_be_relative_to(self):
        policies = [self.policy(patternsDir="examples/reference-architectures")]
        with self.assertRaisesRegex(PolicyConfigError, "relative to an architecture repository"):
            self.report(solution(), patterns=None, policies=policies)

    def test_patterns_dir_may_not_pass_through_a_symlink(self):
        # A link to a directory inside the repository used to load: resolving it
        # first hid it from the loader's symlink check.
        root = repository_with_library(self)
        os.symlink(root / "patterns", root / "linked")
        (root / "nested").mkdir()
        os.symlink(root / "patterns", root / "nested" / "library")
        os.symlink(root, root / "alias")
        for value in ("linked", "nested/library", "alias/patterns"):
            with self.subTest(patternsDir=value):
                set_patterns_dir(root, value)
                with self.assertRaisesRegex(PolicyConfigError, "passes through a symlink"):
                    self.repository_report(root)

    def test_patterns_dir_may_not_leave_the_repository_through_a_link_it_cannot_see(self):
        root = repository_with_library(self)
        os.symlink(EXAMPLES / "reference-architectures", root / "outside")
        set_patterns_dir(root, "outside")
        with (
            patch.object(Path, "is_symlink", return_value=False),
            self.assertRaisesRegex(PolicyConfigError, "resolves outside the repository"),
        ):
            self.repository_report(root)

    def test_an_explicit_library_wins_over_patterns_dir(self):
        policies = [self.policy(patternsDir="does/not/exist")]
        report = self.report(solution(), policies=policies)
        self.assertEqual(self.status(report), [("shop", "Compliant")])

    def test_a_disabled_rule_ignores_patterns_dir(self):
        policies = [self.policy(patternsDir="does/not/exist", enabled=False)]
        report = self.report(solution(), patterns=None, policies=policies)
        self.assertEqual(self.messages(report), [])

    def test_enforced_tiers_require_systems_to_declare_a_pattern(self):
        manifest = solution(api={"nfr": {"tier": 1}, "technologies": [{"name": "Python"}]})
        del manifest["components"][0]["implementsPattern"]
        manifest["components"].append(node("partner", "Context", external=True, nfr={"tier": 1}))
        policies = [self.policy(enforceOnTiers=[1])]
        report = self.report(manifest, policies=policies)
        violations = [v for v in report.violations if v.rule == RULE_PATTERN]
        self.assertEqual([v.element_id for v in violations], ["shop"])
        self.assertIn("tier 1 system but implements no reference pattern", violations[0].message)
        self.assertEqual(
            self.messages(self.report(manifest, policies=[self.policy(enforceOnTiers=[2])])), []
        )
        self.assertEqual(self.messages(self.report(manifest)), [])

    def test_block_statuses_decide_which_lifecycle_states_fail(self):
        deprecated = web_pattern(status="deprecated")
        report = self.report(solution(), patterns=deprecated)
        self.assertTrue(report.passed)
        self.assertEqual(
            [v.severity for v in report.violations if v.rule == RULE_PATTERN], ["warning"]
        )
        self.assertEqual(self.status(report), [("shop", "Compliant")])
        report = self.report(
            solution(),
            patterns=deprecated,
            policies=[self.policy(blockStatuses=["deprecated", "retired"])],
        )
        self.assertFalse(report.passed)
        self.assertEqual(self.status(report), [("shop", "Non-Compliant")])
        self.assertFalse(self.report(solution(), patterns=web_pattern(status="retired")).passed)
        with self.assertRaisesRegex(PolicyConfigError, "blockStatuses"):
            resolve_rules([self.policy(blockStatuses=["approved"])])

    def test_results_carry_the_score_and_effective_rto(self):
        outcome = self.report(solution()).pattern_conformance[0]
        self.assertEqual((outcome["resiliencyScore"], outcome["effectiveRtoMinutes"]), (100, 30))

    def test_enforced_tiers_accept_only_tiers_one_to_three(self):
        with self.assertRaisesRegex(PolicyConfigError, "enforceOnTiers"):
            resolve_rules([self.policy(enforceOnTiers=[0])])


class TestLibraryLoading(ConfigSandbox):
    def setUp(self):
        super().setUp()
        self.temp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.temp, ignore_errors=True)

    def test_load_patterns(self):
        self.assertIsNone(load_patterns(None))
        self.assertEqual(
            sorted(load_patterns(str(EXAMPLES / "reference-architectures")) or {}),
            ["governed-rag-agent", "regulated-web", "resilient-web-api", "three-tier-web"],
        )
        with self.assertRaisesRegex(PolicyConfigError, "Reference pattern library"):
            load_patterns(os.path.join(self.temp, "missing"))

    def test_sync_reads_the_configured_library(self):
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        Config.REFERENCE_PATTERNS_PATH = str(EXAMPLES / "reference-architectures")
        connector = ArchitectureAsCodeConnector(
            str(EXAMPLES / "architecture-repository"), "ws", today=TODAY
        )
        connector.fetch_resource_tree()
        report = connector.last_policy_report
        assert report is not None
        self.assertEqual(report.pattern_conformance[0]["status"], "Compliant")

    def test_sync_audits_an_invalid_library_without_failing(self):
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        Config.REFERENCE_PATTERNS_PATH = os.path.join(self.temp, "missing")
        connector = ArchitectureAsCodeConnector(
            str(EXAMPLES / "architecture-repository"), "ws", today=TODAY
        )
        with self.assertLogs("ardoq_sync.audit", level="INFO") as audit:
            nodes = connector.fetch_resource_tree()
        self.assertIsNone(connector.last_policy_report)
        self.assertTrue(nodes)
        events = [json.loads(r.getMessage()) for r in audit.records]
        self.assertIn(
            ("policy.violation", "policy-config"), [(e["event"], e.get("policy")) for e in events]
        )


class TestGateWithLibrary(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.temp, ignore_errors=True)
        shutil.copytree(EXAMPLES / "architecture-repository", os.path.join(self.temp, "arch"))
        shutil.copytree(EXAMPLES / "reference-architectures", os.path.join(self.temp, "patterns"))

    def run_gate(self, changed: str, body: str = "Covers RISK-0101.", patterns: str = "patterns"):
        out = io.StringIO()
        cwd = os.getcwd()
        os.chdir(self.temp)
        try:
            with (
                patch.dict(os.environ, {"PR_BODY": body}),
                patch("sys.stdin", io.StringIO(changed + "\n")),
                redirect_stdout(out),
            ):
                code = gate_main(
                    ["--body-env", "PR_BODY", "--repository", "arch", "--patterns", patterns]
                )
        finally:
            os.chdir(cwd)
        return code, out.getvalue()

    def tighten(self, relative: str, rto: int):
        path = os.path.join(self.temp, "patterns", relative)
        document = json.loads(Path(path).read_text(encoding="utf-8"))
        document["pattern"]["minimumResiliency"]["maxRtoMinutes"] = rto
        Path(path).write_text(json.dumps(document), encoding="utf-8")

    def test_a_pattern_change_rechecks_every_source(self):
        self.tighten("resilient-web-api/pattern.json", 10)
        code, out = self.run_gate("patterns/resilient-web-api/pattern.json")
        self.assertEqual(code, 1, out)
        self.assertIn("title=pattern-conformance", out)
        self.assertIn("rtoMinutes 30 exceeds 10", out)

    def test_tightening_a_parent_past_its_children_fails_the_library(self):
        # regulated-web extends three-tier-web with a 30-minute RTO.
        self.tighten("three-tier-web.json", 10)
        code, out = self.run_gate("patterns/three-tier-web.json")
        self.assertEqual(code, 1, out)
        self.assertIn("title=Reference patterns", out)
        self.assertIn("maxRtoMinutes 30 is looser than 10", out)

    def test_an_invalid_library_fails_the_gate(self):
        code, out = self.run_gate("arch/02-containers/customer-platform.json", patterns="missing")
        self.assertEqual(code, 1)
        self.assertIn("title=Reference patterns", out)


if __name__ == "__main__":
    unittest.main()
