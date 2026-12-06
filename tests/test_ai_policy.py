"""The ``ai-governance`` policy rule: each check, the mitigations it reports, and
that it reads nothing but the parsed model (ADR 0030)."""

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch

from test_policy_engine import PolicyTestCase, element, policy, runtime_layer, system

from ardoq_sync.architecture import ai_policy
from ardoq_sync.architecture.aigf_controls import AIGF_MITIGATIONS
from ardoq_sync.architecture.conformance import hosting_nodes
from ardoq_sync.architecture.patterns import STATUS_APPROVED, load_pattern_library
from ardoq_sync.architecture.policy_config import (
    RULE_AI_GOVERNANCE,
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    PolicyConfigError,
    PolicyReport,
    resolve_rules,
)

SAFE: Dict[str, Any] = {
    "aiRiskTier": "High",
    "approvalStatus": "Approved",
    "guardrailsRequired": True,
    "humanInTheLoop": True,
}
PROTECTED = {"encryptionAtRest": True, "monitored": True}


def governed(
    governance: Dict[str, Any],
    node_nfr: Optional[Dict[str, Any]] = None,
    dataset_fields: Optional[Dict[str, Any]] = None,
    **agent: Any,
) -> Dict[str, Any]:
    manifest = system(
        element("corpus", "Container", "shop", fields=dataset_fields or {}),
        *(runtime_layer(**node_nfr) if node_nfr is not None else ()),
    )
    manifest["components"][1].update({"aiGovernance": governance, **agent})
    if node_nfr is not None:
        manifest["deployments"] = [
            {"elementId": "shop-api", "nodeId": "cluster"},
            {"elementId": "corpus", "nodeId": "cluster"},
        ]
    return manifest


class AiGovernanceRuleTest(PolicyTestCase):
    def found(self, report: PolicyReport) -> List[Any]:
        return [v for v in report.violations if v.rule == RULE_AI_GOVERNANCE]

    def outcome(self, report: PolicyReport) -> Any:
        return next(o for o in report.outcomes if o.rule == RULE_AI_GOVERNANCE)

    def test_a_model_with_no_declaration_is_not_evaluated_against_it(self) -> None:
        report = self.report(system())
        self.assertEqual(self.found(report), [])
        self.assertEqual(self.outcome(report).note, "no element declares aiGovernance")
        self.assertEqual(report.aigf_control_ids, ())
        self.assertEqual(report.to_dict()["aigfControlIds"], [])
        self.assertEqual(report.to_dict()["declaredAigfControlIds"], [])

    def test_a_safe_declaration_passes_and_reports_what_was_evaluated(self) -> None:
        report = self.report(governed(SAFE, PROTECTED))
        self.assertEqual(self.found(report), [])
        self.assertIsNone(self.outcome(report).note)
        self.assertEqual(report.aigf_control_ids, ("MI-03", "MI-04", "MI-14", "MI-17", "MI-24"))
        self.assertTrue(set(report.aigf_control_ids) <= set(AIGF_MITIGATIONS))

    def test_guardrails_are_required_by_tier(self) -> None:
        for tier, expected in (("Unacceptable", 1), ("High", 1), ("Medium", 0), ("Low", 0)):
            with self.subTest(tier=tier):
                declared = dict(SAFE, aiRiskTier=tier, guardrailsRequired=False)
                declared["approvalStatus"] = "Pending"
                found = [
                    v for v in self.found(self.report(governed(declared))) if "guard" in v.message
                ]
                self.assertEqual(len(found), expected)
                for violation in found:
                    self.assertEqual(violation.aigf_control_ids, ("MI-03", "MI-17"))
                    self.assertEqual(violation.to_dict()["aigfControlIds"], ["MI-03", "MI-17"])
                    self.assertEqual(violation.severity, SEVERITY_ERROR)
                    self.assertEqual(violation.element_id, "shop-api")

    def test_guardrails_are_required_by_exposure_whatever_the_tier(self) -> None:
        low = {"aiRiskTier": "Low"}
        extras: Tuple[Dict[str, Any], ...] = (
            {"exposure": "public"},
            {"exposure": "partner"},
            {"external": True},
        )
        for extra in extras:
            with self.subTest(extra=extra):
                found = self.found(self.report(governed(low, **extra)))
                self.assertEqual([v.aigf_control_ids for v in found], [("MI-03", "MI-17")])
        self.assertEqual(self.found(self.report(governed(low, exposure="internal"))), [])
        unset = {"aiSystemId": "AIS-1"}
        self.assertEqual(len(self.found(self.report(governed(unset, exposure="public")))), 1)

    def test_a_human_in_the_loop_is_required_by_tier(self) -> None:
        declared = dict(SAFE)
        del declared["humanInTheLoop"]
        found = self.found(self.report(governed(declared)))
        self.assertEqual([v.aigf_control_ids for v in found], [("MI-24",)])
        self.assertIn("human", found[0].message)
        self.assertEqual(self.found(self.report(governed(dict(declared, aiRiskTier="Medium")))), [])

    def test_the_tiers_are_configurable(self) -> None:
        declared = dict(SAFE, aiRiskTier="Medium", guardrailsRequired=False, humanInTheLoop=False)
        rule = policy(
            "ai", kind=RULE_AI_GOVERNANCE, guardrailTiers=["Medium"], humanInTheLoopTiers=["Medium"]
        )
        report = self.report(governed(declared), policies=[rule])
        self.assertEqual(
            sorted(v.aigf_control_ids for v in self.found(report)), [("MI-03", "MI-17"), ("MI-24",)]
        )
        warned = policy("ai", kind=RULE_AI_GOVERNANCE, severity=SEVERITY_WARNING)
        report = self.report(governed(dict(SAFE, humanInTheLoop=False)), policies=[warned])
        self.assertTrue(report.passed)
        self.assertEqual([v.severity for v in self.found(report)], [SEVERITY_WARNING])

    def test_configuration_is_closed(self) -> None:
        defaults = resolve_rules([])[RULE_AI_GOVERNANCE]
        self.assertEqual(defaults.severity, SEVERITY_ERROR)
        self.assertEqual(defaults.params["guardrailTiers"], ("High", "Unacceptable"))
        self.assertEqual(defaults.params["humanInTheLoopTiers"], ("High", "Unacceptable"))
        for rule in (
            {"guardrailTiers": ["Severe"]},
            {"humanInTheLoopTiers": "High"},
            {"tiers": ["High"]},
        ):
            with self.subTest(rule=rule), self.assertRaises(PolicyConfigError):
                resolve_rules([policy("ai", kind=RULE_AI_GOVERNANCE, **rule)])

    def test_disabled_the_rule_reports_nothing(self) -> None:
        off = policy("ai", kind=RULE_AI_GOVERNANCE, enabled=False)
        report = self.report(governed(dict(SAFE, humanInTheLoop=False)), policies=[off])
        self.assertEqual(self.found(report), [])
        self.assertEqual(self.outcome(report).note, "disabled")
        self.assertEqual(report.aigf_control_ids, ())

    def test_an_unacceptable_tier_may_not_be_approved(self) -> None:
        found = self.found(self.report(governed(dict(SAFE, aiRiskTier="Unacceptable"))))
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].aigf_control_ids, ())
        self.assertIn("Unacceptable", found[0].message)
        pending = dict(SAFE, aiRiskTier="Unacceptable", approvalStatus="Pending")
        self.assertEqual(self.found(self.report(governed(pending))), [])

    def test_an_mcp_server_must_authenticate(self) -> None:
        servers = [
            {"name": "open", "authentication": "None"},
            {"name": "closed", "authentication": "OAuth2"},
        ]
        report = self.report(governed(dict(SAFE, mcpServers=servers)))
        found = self.found(report)
        self.assertEqual([v.aigf_control_ids for v in found], [("MI-20",)])
        self.assertIn("'open'", found[0].message)
        self.assertNotIn("'closed'", found[0].message)
        self.assertIn("MI-20", report.aigf_control_ids)
        ok = self.report(governed(dict(SAFE, mcpServers=servers[1:])))
        self.assertEqual(self.found(ok), [])
        self.assertIn("MI-20", ok.aigf_control_ids)

    def test_a_hosting_node_must_encrypt_at_rest_and_be_monitored(self) -> None:
        report = self.report(governed(dict(SAFE, groundingDatasets=["corpus"]), {}))
        found = self.found(report)
        self.assertEqual(
            sorted(v.aigf_control_ids for v in found),
            [("MI-04",), ("MI-04",), ("MI-14",), ("MI-14",)],
        )
        self.assertEqual({v.element_id for v in found}, {"shop-api"})
        self.assertTrue(all("'cluster'" in v.message for v in found))
        self.assertTrue(any("'corpus'" in v.message for v in found))
        at_rest = next(v for v in found if v.aigf_control_ids == ("MI-14",))
        self.assertTrue(at_rest.ccc_control_ids)
        one = self.found(self.report(governed(SAFE, {"encryptionAtRest": True})))
        self.assertEqual([v.aigf_control_ids for v in one], [("MI-04",)])

    def test_a_model_with_no_runtime_layer_has_no_hosting_to_check(self) -> None:
        report = self.report(governed(dict(SAFE, groundingDatasets=["corpus"])))
        self.assertEqual(self.found(report), [])
        self.assertNotIn("MI-14", report.aigf_control_ids)

    def test_an_element_mapped_to_no_node_of_the_runtime_layer_fails(self) -> None:
        # The layer exists, so "nothing to check" would pass an unencrypted, unwatched
        # host by leaving it out of the deployments.
        manifest = governed(dict(SAFE, groundingDatasets=["corpus"]), {})
        manifest["deployments"] = [{"elementId": "corpus", "nodeId": "cluster"}]
        found = [v for v in self.found(self.report(manifest)) if "not mapped" in v.message]
        self.assertEqual([v.aigf_control_ids for v in found], [("MI-04", "MI-14")])
        self.assertIn("'shop-api'", found[0].message)
        del manifest["deployments"]
        report = self.report(manifest)
        found = [v for v in self.found(report) if "not mapped" in v.message]
        self.assertEqual(len(found), 2)
        self.assertTrue(any("'corpus'" in v.message for v in found))
        self.assertEqual({v.element_id for v in found}, {"shop-api"})
        self.assertIn("MI-14", report.aigf_control_ids)

    def test_a_dataset_many_elements_share_is_resolved_once(self) -> None:
        manifest = governed(dict(SAFE, groundingDatasets=["corpus"]), PROTECTED)
        manifest["components"].append(
            dict(
                element("second", "Container", "shop"),
                aiGovernance=dict(SAFE, groundingDatasets=["corpus"]),
            )
        )
        manifest["deployments"].append({"elementId": "second", "nodeId": "cluster"})
        with patch(f"{ai_policy.__name__}.hosting_nodes", wraps=hosting_nodes) as hosts:
            self.assertEqual(self.found(self.report(manifest)), [])
        self.assertEqual(
            sorted(call.args[0] for call in hosts.call_args_list), ["corpus", "second", "shop-api"]
        )

    def test_an_external_element_may_not_be_grounded_on_restricted_data(self) -> None:
        declared = dict(SAFE, groundingDatasets=["corpus"])
        for label, fails in (
            ("Restricted", True),
            ("TOP SECRET", True),
            ("TOP_SECRET", True),
            ("top-secret", True),
            ("RESTRICTED_PII", True),
            ("not restricted", False),
            ("non_restricted", False),
            ("un-restricted", False),
            ("Unrestricted", False),
            ("non-secret", False),
            ("Confidential", False),
            ("", False),
        ):
            with self.subTest(label=label):
                fields = {"data_sensitivity": label} if label else {}
                report = self.report(governed(declared, None, fields, external=True))
                found = [v for v in self.found(report) if "grounded" in v.message]
                self.assertEqual(len(found), 1 if fails else 0)
                self.assertIn("MI-01", report.aigf_control_ids)
                self.assertIn("MI-06", report.aigf_control_ids)
                for violation in found:
                    self.assertEqual(violation.aigf_control_ids, ("MI-01", "MI-06"))
                    self.assertIn("'corpus'", violation.message)
        internal = self.report(governed(declared, None, {"data_sensitivity": "Restricted"}))
        self.assertEqual(self.found(internal), [])
        self.assertNotIn("MI-01", internal.aigf_control_ids)

    def test_every_sensitivity_key_is_read(self) -> None:
        declared = dict(SAFE, groundingDatasets=["corpus"])
        for key in (
            "data_sensitivity",
            "dataSensitivity",
            "Data_Sensitivity",
            "data_classification",
        ):
            with self.subTest(key=key):
                report = self.report(governed(declared, None, {key: "secret"}, external=True))
                self.assertEqual(
                    [v.aigf_control_ids for v in self.found(report)], [("MI-01", "MI-06")]
                )

    def test_an_exception_waives_a_finding_and_keeps_its_mitigations(self) -> None:
        manifest = governed(dict(SAFE, humanInTheLoop=False))
        manifest["policyExceptions"] = [
            {
                "rule": RULE_AI_GOVERNANCE,
                "elementId": "shop-api",
                "reason": "Reviewed by the board.",
                "expires": "2027-01-01",
                "approvedBy": "arb@example.com",
            }
        ]
        report = self.report(manifest)
        self.assertEqual(self.found(report), [])
        self.assertEqual(report.to_dict()["waived"][0]["aigfControlIds"], ["MI-24"])
        self.assertIn("MI-24", report.aigf_control_ids)


class TestGovernedRagAgentPattern(PolicyTestCase):
    def test_the_library_loads_it_as_approved_with_its_five_roles(self) -> None:
        library = load_pattern_library(
            Path(__file__).resolve().parent.parent / "examples" / "reference-architectures"
        )
        pattern = library["governed-rag-agent"]
        self.assertEqual(pattern.status, STATUS_APPROVED)
        self.assertEqual(
            sorted(pattern.building_blocks),
            ["agent", "guardrail", "knowledge_base", "model_endpoint", "vector_store"],
        )
        self.assertEqual(
            {(r.source_role, r.target_role) for r in pattern.relationships},
            {
                ("agent", "guardrail"),
                ("agent", "model_endpoint"),
                ("agent", "knowledge_base"),
                ("knowledge_base", "vector_store"),
            },
        )
        for role, block in pattern.building_blocks.items():
            with self.subTest(role=role):
                self.assertIsNotNone(block.resiliency_profile)
