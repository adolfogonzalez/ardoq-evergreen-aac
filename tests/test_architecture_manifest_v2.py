import json
import os
import tempfile
from datetime import date
from typing import Any, Dict, List, Optional

from _testsupport import ConfigSandbox

from ardoq_sync.architecture.risk import Risk, RiskException, policy_violation
from ardoq_sync.architecture.technology import (
    Technology,
    cpe_product_key,
    cpe_strings,
    matches_cpe,
)
from ardoq_sync.config import Config
from ardoq_sync.connectors.architecture_as_code import (
    RISK_REGISTER_NODE_ID,
    ArchitectureAsCodeConnector,
    ArchitectureManifestError,
)
from ardoq_sync.sync.mapper import ArdoqModelMapper

TODAY = date(2026, 10, 5)
LOG4J_CPE = "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"


def _risk(**overrides: Any):
    risk = {
        "id": "RISK-0047",
        "category": "platform-resilience",
        "statement": "Loss of the regional database disrupts checkout.",
        "likelihood": "medium",
        "impact": "medium",
        "riskOwner": "payments-sre",
        "reviewCadence": "quarterly",
        "componentIds": ["orders"],
    }
    risk.update(overrides)
    return risk


class ManifestV2TestCase(ConfigSandbox):
    def setUp(self):
        super().setUp()
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.path = os.path.join(temp_dir.name, "manifest.json")
        Config.TYPE_REGISTRY = {}
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-fallback"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"

    def load(self, manifest: Dict[str, Any]):
        with open(self.path, "w", encoding="utf-8") as handle:
            json.dump(manifest, handle)
        return ArchitectureAsCodeConnector(self.path, "ws", today=TODAY).fetch_resource_tree()

    @staticmethod
    def manifest(
        components: Optional[List[Dict[str, Any]]] = None,
        risks: Optional[List[Dict[str, Any]]] = None,
    ):
        manifest = {
            "schemaVersion": 2,
            "components": components or [{"id": "orders", "name": "Orders", "type": "Application"}],
        }
        if risks is not None:
            manifest["risks"] = risks
        return manifest


class TestTechnologiesAndVulnerabilities(ManifestV2TestCase):
    def test_carries_technologies_and_cves_on_the_node(self):
        nodes = self.load(
            self.manifest(
                components=[
                    {
                        "id": "orders",
                        "name": "Orders",
                        "type": "Application",
                        "technologies": [
                            {"name": "Apache Log4j", "cpe": LOG4J_CPE, "version": "2.14.1"}
                        ],
                        "knownVulnerabilities": ["CVE-2021-44228"],
                    }
                ]
            )
        )
        self.assertEqual(
            nodes[0].technologies,
            [{"name": "Apache Log4j", "cpe": LOG4J_CPE, "version": "2.14.1"}],
        )
        self.assertEqual(nodes[0].known_vulnerabilities, ["CVE-2021-44228"])

    def test_technologies_are_not_published_as_ardoq_fields(self):
        nodes = self.load(
            self.manifest(
                components=[
                    {
                        "id": "orders",
                        "name": "Orders",
                        "type": "Application",
                        "technologies": [{"name": "nginx"}],
                    }
                ]
            )
        )
        component_op = ArdoqModelMapper().build_ops(nodes, "ws")[0]
        self.assertNotIn("technologies", json.dumps(component_op).lower())

    def test_rejects_technology_names_that_could_alter_a_search_filter(self):
        for bad_name in ('nginx" OR 1', "a:b", "(x)", ""):
            with self.subTest(bad_name=bad_name):
                with self.assertRaisesRegex(ArchitectureManifestError, "name must be"):
                    self.load(
                        self.manifest(
                            components=[
                                {
                                    "id": "orders",
                                    "name": "Orders",
                                    "type": "Application",
                                    "technologies": [{"name": bad_name}],
                                }
                            ]
                        )
                    )

    def test_rejects_malformed_cpe_and_cve(self):
        with self.assertRaisesRegex(ArchitectureManifestError, "CPE 2.3"):
            self.load(
                self.manifest(
                    components=[
                        {
                            "id": "orders",
                            "name": "Orders",
                            "type": "Application",
                            "technologies": [{"name": "nginx", "cpe": "cpe:/a:nginx:nginx"}],
                        }
                    ]
                )
            )
        with self.assertRaisesRegex(ArchitectureManifestError, "CVE ID"):
            self.load(
                self.manifest(
                    components=[
                        {
                            "id": "orders",
                            "name": "Orders",
                            "type": "Application",
                            "knownVulnerabilities": ["log4shell"],
                        }
                    ]
                )
            )

    def test_rejects_unknown_technology_keys(self):
        with self.assertRaisesRegex(ArchitectureManifestError, "unsupported keys"):
            self.load(
                self.manifest(
                    components=[
                        {
                            "id": "orders",
                            "name": "Orders",
                            "type": "Application",
                            "technologies": [{"name": "nginx", "vendor": "f5"}],
                        }
                    ]
                )
            )

    def test_version_1_rejects_version_2_keys(self):
        manifest = self.manifest(
            components=[
                {
                    "id": "orders",
                    "name": "Orders",
                    "type": "Application",
                    "technologies": [{"name": "nginx"}],
                }
            ]
        )
        manifest["schemaVersion"] = 1
        with self.assertRaisesRegex(ArchitectureManifestError, "require schemaVersion: 2"):
            self.load(manifest)

        manifest = self.manifest(risks=[_risk()])
        manifest["schemaVersion"] = 1
        with self.assertRaisesRegex(ArchitectureManifestError, "require schemaVersion: 2"):
            self.load(manifest)


class TestRiskRegister(ManifestV2TestCase):
    def test_builds_register_and_links_risk_to_components(self):
        nodes = self.load(self.manifest(risks=[_risk()]))
        by_id = {node.id: node for node in nodes}

        risk_node = by_id["architecture-as-code-risk-RISK-0047"]
        self.assertEqual(risk_node.name, "RISK-0047")
        self.assertEqual(risk_node.parent_id, RISK_REGISTER_NODE_ID)
        self.assertEqual(risk_node.resource_type, "Risk")
        self.assertEqual(risk_node.relationships, [("architecture-as-code-orders", "Connects")])
        self.assertEqual(risk_node.extra_fields["Likelihood"], "medium")
        self.assertIn(RISK_REGISTER_NODE_ID, by_id)

    def test_no_register_without_risks(self):
        nodes = self.load(self.manifest())
        self.assertNotIn(RISK_REGISTER_NODE_ID, {node.id for node in nodes})

    def test_elevated_risk_without_controls_or_exception_fails(self):
        with self.assertRaisesRegex(ArchitectureManifestError, "cites no controlRefs"):
            self.load(self.manifest(risks=[_risk(impact="critical")]))

    def test_mitigation_policy_failures_are_audited(self):
        with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            with self.assertRaises(ArchitectureManifestError):
                self.load(self.manifest(risks=[_risk(impact="critical")]))
        event = json.loads(audit.records[-1].getMessage())
        self.assertEqual(event["event"], "policy.violation")
        self.assertEqual(event["policy"], "risk-mitigation")
        self.assertEqual(event["risk_id"], "RISK-0047")

    def test_the_sync_records_a_breach_and_still_publishes_the_model(self):
        with open(self.path, "w", encoding="utf-8") as handle:
            json.dump(self.manifest(risks=[_risk(impact="critical")]), handle)
        connector = ArchitectureAsCodeConnector(
            self.path, "ws", today=TODAY, enforce_risk_policy=False
        )
        with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            nodes = connector.fetch_resource_tree()
        self.assertIn("architecture-as-code-risk-RISK-0047", {node.id for node in nodes})
        self.assertEqual(len(connector.last_risk_violations), 1)
        self.assertEqual(connector.last_risk_violations[0]["riskId"], "RISK-0047")
        self.assertIn("cites no controlRefs", connector.last_risk_violations[0]["message"])
        events = [json.loads(r.getMessage()) for r in audit.records]
        self.assertIn(
            ("policy.violation", "risk-mitigation", "RISK-0047"),
            {(e["event"], e.get("policy"), e.get("risk_id")) for e in events},
        )
        # A later clean parse clears the recorded breaches.
        connector.parse_manifest(self.manifest(risks=[_risk()]))
        self.assertEqual(connector.last_risk_violations, [])

    def test_the_sync_factory_does_not_enforce_the_risk_rule(self):
        from _testsupport import FakeFlags

        Config.ARCHITECTURE_AS_CODE_MANIFEST_PATH = self.path
        Config.ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID = "ws"
        connector = ArchitectureAsCodeConnector.create(
            FakeFlags(**{"connector.architecture_as_code.enabled": True})
        )
        assert connector is not None
        self.assertFalse(connector.enforce_risk_policy)
        self.assertTrue(ArchitectureAsCodeConnector(self.path, "ws").enforce_risk_policy)

    def test_schema_errors_are_not_audited_as_policy_violations(self):
        with self.assertNoLogs("ardoq_sync.audit", "INFO"):
            with self.assertRaises(ArchitectureManifestError):
                self.load(self.manifest(risks=[_risk(likelihood="extreme")]))

    def test_elevated_risk_with_controls_passes(self):
        nodes = self.load(
            self.manifest(
                risks=[_risk(impact="critical", controlRefs=["terraform/modules/db-replica"])]
            )
        )
        risk = next(node for node in nodes if node.resource_type == "Risk")
        self.assertEqual(risk.extra_fields["Control References"], "terraform/modules/db-replica")

    def test_unexpired_exception_passes_and_expired_exception_fails(self):
        exception = {"reason": "Migration in flight", "approvedBy": "arb", "expires": "2026-12-31"}
        self.load(self.manifest(risks=[_risk(likelihood="high", exception=exception)]))

        expired = dict(exception, expires="2026-10-04")
        with self.assertRaisesRegex(ArchitectureManifestError, "expired on 2026-10-04"):
            self.load(self.manifest(risks=[_risk(likelihood="high", exception=expired)]))

    def test_rejects_unknown_components_duplicates_and_bad_values(self):
        cases = [
            ([_risk(componentIds=["missing"])], "unknown component ids"),
            ([_risk(), _risk()], "Duplicate risk id"),
            ([_risk(id="risk-1")], "must look like RISK-0047"),
            ([_risk(likelihood="extreme")], "likelihood must be one of"),
            ([_risk(reviewCadence="weekly")], "reviewCadence must be one of"),
            ([_risk(owner="x")], "unsupported keys"),
            (
                [_risk(exception={"reason": "r", "expires": "2026-13-01", "approvedBy": "a"})],
                "not a valid date",
            ),
            ([_risk(exception={"reason": "r", "expires": "2026-12-01"})], "exactly reason"),
        ]
        for risks, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ArchitectureManifestError, message):
                    self.load(self.manifest(risks=risks))


class TestRiskPolicy(ManifestV2TestCase):
    def _risk(self, **kwargs: Any) -> Risk:
        defaults: Dict[str, Any] = dict(
            id="RISK-1",
            category="c",
            statement="s",
            likelihood="low",
            impact="low",
            risk_owner="o",
            review_cadence="annual",
            component_ids=("a",),
        )
        defaults.update(kwargs)
        return Risk(**defaults)

    def test_low_risks_need_nothing(self):
        self.assertIsNone(policy_violation(self._risk(), TODAY))

    def test_exception_expiring_today_is_still_valid(self):
        exception = RiskException(reason="r", expires=TODAY, approved_by="a")
        self.assertIsNone(policy_violation(self._risk(impact="high", exception=exception), TODAY))


class TestCpeMatching(ManifestV2TestCase):
    def test_matches_on_part_vendor_and_product_ignoring_version(self):
        technology = Technology(name="Log4j", cpe=LOG4J_CPE)
        self.assertTrue(matches_cpe(technology, ["cpe:2.3:a:apache:log4j:2.0:*:*:*:*:*:*:*"]))
        self.assertFalse(matches_cpe(technology, ["cpe:2.3:a:apache:struts:2.0:*:*:*:*:*:*:*"]))
        self.assertFalse(matches_cpe(Technology(name="Log4j"), [LOG4J_CPE]))

    def test_extracts_cpes_from_strings_and_objects_and_skips_junk(self):
        found = cpe_strings([LOG4J_CPE, {"uri": LOG4J_CPE, "note": "x"}, 7, "cpe:bad"])
        self.assertEqual(found, [LOG4J_CPE, LOG4J_CPE])
        self.assertEqual(cpe_product_key(LOG4J_CPE), ("a", "apache", "log4j"))
        self.assertIsNone(cpe_product_key("not-a-cpe"))


class TestRiskPolicySummary(ConfigSandbox):
    def test_counts_elevated_risks_and_exceptions_expiring_within_30_days(self):
        from ardoq_sync.architecture.c4 import PolicyException
        from ardoq_sync.connectors.architecture_as_code import ParsedManifest, risk_policy_summary

        today = date(2026, 11, 2)

        def risk(risk_id: str, likelihood: str, impact: str, expires: Optional[date] = None):
            exception = RiskException("accepted", expires, "ciso") if expires else None
            return Risk(
                risk_id,
                "security",
                "s",
                likelihood,
                impact,
                "owner",
                "quarterly",
                ("c1",),
                exception=exception,
            )

        parsed = ParsedManifest(
            schema_version=2,
            records=[],
            risks=[
                risk("RISK-0001", "high", "low", date(2026, 11, 20)),
                risk("RISK-0002", "low", "critical", date(2027, 1, 1)),
                risk("RISK-0003", "low", "low"),
            ],
            policy_exceptions=[
                PolicyException("nfr-resiliency", "planned", date(2026, 12, 2), "ea"),
                PolicyException("nfr-resiliency", "expired", date(2026, 11, 1), "ea"),
            ],
        )
        self.assertEqual(
            risk_policy_summary(parsed, today), {"elevated": 2, "exceptionsExpiring30d": 2}
        )
