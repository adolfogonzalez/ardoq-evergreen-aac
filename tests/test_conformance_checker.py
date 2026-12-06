"""The pattern conformance checker on its own: each defect yields one specific
violation, and scope, status, the technology catalogue and the score are applied."""

import unittest
from typing import Any, Dict, Optional, Tuple

from _testsupport import ConfigSandbox, parse_reference_pattern
from test_patterns import pattern

from ardoq_sync.architecture.conformance import PatternConformanceChecker, runtime_capabilities
from ardoq_sync.architecture.patterns import SEVERITY_ERROR, ConformanceResult, ReferencePattern


def _element(element_id: str, level: str, parent: Optional[str] = None, **extra: Any):
    record = {"id": element_id, "name": element_id, "type": "T", "c4Level": level, **extra}
    if parent:
        record["parentId"] = parent
    return record


class TestPatternConformanceChecker(ConfigSandbox):
    """The checker on its own: each defect yields one specific ConformanceViolation."""

    NODE = {
        "tier": 1,
        "multiZone": True,
        "encryptionAtRest": True,
        "encryptionInTransit": True,
        "monitored": True,
        "backupRetentionDays": 30,
        "rtoMinutes": 30,
        "rpoMinutes": 5,
    }

    def setUp(self):
        super().setUp()
        from ardoq_sync.config import Config
        from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector

        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.connector = ArchitectureAsCodeConnector("unused.json", "ws")
        self.pattern = parse_reference_pattern(
            pattern(
                relationships=[
                    {
                        "sourceRole": "api_gateway",
                        "targetRole": "application",
                        "relationshipType": "Uses",
                    },
                    {
                        "sourceRole": "application",
                        "targetRole": "database",
                        "relationshipType": "Uses",
                    },
                ]
            ),
            "web.json",
        )

    def evaluate(
        self,
        gateway: Optional[Dict[str, Any]] = None,
        api: Optional[Dict[str, Any]] = None,
        db: Optional[Dict[str, Any]] = None,
        node: Optional[Dict[str, Any]] = None,
        bindings: Optional[Dict[str, str]] = None,
    ):
        manifest = {
            "schemaVersion": 2,
            "components": [
                _element(
                    "shop",
                    "Context",
                    implementsPattern={
                        "id": "three-tier-web",
                        "roleBindings": bindings
                        or {"gw": "api_gateway", "api": "application", "db": "database"},
                    },
                ),
                _element(
                    "gw",
                    "Container",
                    "shop",
                    **{"relationships": [{"target": "api", "typeId": "Uses"}], **(gateway or {})},
                ),
                _element(
                    "api",
                    "Container",
                    "shop",
                    **{"relationships": [{"target": "db", "typeId": "Uses"}], **(api or {})},
                ),
                _element(
                    "db",
                    "Container",
                    "shop",
                    **{"technologies": [{"name": "PostgreSQL"}], **(db or {})},
                ),
                _element("cluster", "DeploymentNode", nfr={**self.NODE, **(node or {})}),
            ],
            "deployments": [{"elementId": e, "nodeId": "cluster"} for e in ("gw", "api", "db")],
        }
        parsed = self.connector.parse_manifest(manifest)
        parents = {r["id"]: r.get("parentId") for r in parsed.records}
        checker = PatternConformanceChecker(
            records=parsed.records,
            c4_levels=parsed.c4_levels,
            technologies=parsed.technologies,
            deployments=parsed.deployments,
            patterns={self.pattern.id: self.pattern},
            capabilities=lambda n: runtime_capabilities(n, parents, parsed.c4_levels, parsed.nfr),
        )
        return checker.evaluate("shop", parsed.pattern_bindings["shop"])

    def only(self, result: ConformanceResult):
        self.assertFalse(result.is_conformant)
        self.assertEqual(len(result.violations), 1, result.violations)
        violation = result.violations[0]
        self.assertEqual(
            (violation.pattern_id, violation.severity), ("three-tier-web", SEVERITY_ERROR)
        )
        return violation

    def test_a_valid_solution_passes_every_check(self):
        result = self.evaluate()
        self.assertEqual(
            result,
            ConformanceResult(
                "three-tier-web",
                "shop",
                True,
                [],
                resiliency_score=100,
                effective_rto_minutes=30,
            ),
        )

    def test_the_capabilities_compared_are_recorded_beside_the_result(self):
        result = self.evaluate()
        self.assertEqual(
            result.checked_capabilities,
            (
                "backupRetentionDays",
                "encryptionAtRest",
                "encryptionInTransit",
                "monitored",
                "multiZone",
            ),
        )

    def test_a_missing_mandatory_building_block(self):
        violation = self.only(
            self.evaluate(
                bindings={"api": "application", "db": "database"},
                api={"relationships": [{"target": "db", "typeId": "Uses"}]},
            )
        )
        self.assertEqual((violation.rule, violation.element_id), ("cardinality", "shop"))
        self.assertIn("role 'api_gateway'", violation.message)

    def test_a_missing_required_relationship(self):
        violation = self.only(self.evaluate(gateway={"relationships": []}))
        self.assertEqual((violation.rule, violation.element_id), ("relationship", "shop"))
        self.assertIn(
            "from role 'api_gateway' ['gw'] to role 'application' ['api']", violation.message
        )

    def test_an_unapproved_technology_in_a_role(self):
        violation = self.only(self.evaluate(db={"technologies": [{"name": "MySQL"}]}))
        self.assertEqual((violation.rule, violation.element_id), ("technology", "db"))
        self.assertIn("'db' uses 'MySQL'", violation.message)
        self.assertIn("['PostgreSQL']", violation.message)

    def test_rto_beyond_the_pattern_threshold(self):
        # The pattern minimum allows 60 minutes; the database role tightens it to 30.
        result = self.evaluate(node={"rtoMinutes": 45})
        violation = self.only(result)
        self.assertEqual((violation.rule, violation.element_id), ("resiliency", "db"))
        self.assertIn("rtoMinutes 45 exceeds 30", violation.message)
        result = self.evaluate(node={"rtoMinutes": 90})
        self.assertEqual(sorted(str(v.element_id) for v in result.violations), ["api", "db", "gw"])
        self.assertTrue(all("rtoMinutes 90 exceeds" in v.message for v in result.violations))


class TestCheckerScopeStatusCatalogueAndScore(TestPatternConformanceChecker):
    def checker(
        self,
        manifest: Dict[str, Any],
        pattern_obj: Optional[ReferencePattern] = None,
        **options: Any,
    ):
        parsed = self.connector.parse_manifest(manifest)
        parents = {r["id"]: r.get("parentId") for r in parsed.records}
        target = pattern_obj or self.pattern
        return parsed, PatternConformanceChecker(
            records=parsed.records,
            c4_levels=parsed.c4_levels,
            technologies=parsed.technologies,
            deployments=parsed.deployments,
            patterns={target.id: target},
            capabilities=lambda n: runtime_capabilities(n, parents, parsed.c4_levels, parsed.nfr),
            **options,
        )

    def manifest(
        self, bindings: Optional[Dict[str, str]] = None, extra: Tuple[Any, ...] = ()
    ) -> Dict[str, Any]:
        return {
            "schemaVersion": 2,
            "components": [
                _element(
                    "shop",
                    "Context",
                    implementsPattern={
                        "id": "three-tier-web",
                        "roleBindings": bindings
                        or {"gw": "api_gateway", "api": "application", "db": "database"},
                    },
                ),
                _element(
                    "gw", "Container", "shop", relationships=[{"target": "api", "typeId": "Uses"}]
                ),
                _element(
                    "api", "Container", "shop", relationships=[{"target": "db", "typeId": "Uses"}]
                ),
                _element("db", "Container", "shop", technologies=[{"name": "PostgreSQL"}]),
                _element("cluster", "DeploymentNode", nfr=dict(self.NODE)),
                *extra,
            ],
            "deployments": [{"elementId": e, "nodeId": "cluster"} for e in ("gw", "api", "db")],
        }

    def test_elements_outside_the_system_are_out_of_scope(self):
        extra = (
            _element("other", "Context"),
            _element("other-db", "Container", "other", technologies=[{"name": "PostgreSQL"}]),
        )
        parsed, checker = self.checker(
            self.manifest(
                bindings={"gw": "api_gateway", "api": "application", "other-db": "database"},
                extra=extra,
            )
        )
        result = checker.evaluate("shop", parsed.pattern_bindings["shop"])
        scope = [v for v in result.violations if v.rule == "scope"]
        self.assertEqual([v.element_id for v in scope], ["other-db"])

    def test_runtime_nodes_the_system_runs_on_are_in_scope(self):
        parsed, checker = self.checker(self.manifest())
        result = checker.evaluate("shop", parsed.pattern_bindings["shop"])
        self.assertEqual([v for v in result.violations if v.rule == "scope"], [])

    def test_a_container_solution_may_bind_a_sibling_in_its_system(self):
        manifest = self.manifest()
        manifest["components"][0].pop("implementsPattern")
        manifest["components"][2]["implementsPattern"] = {
            "id": "three-tier-web",
            "roleBindings": {"api": "application", "db": "database"},
        }
        parsed, checker = self.checker(manifest)
        result = checker.evaluate("api", parsed.pattern_bindings["api"])
        self.assertEqual([v for v in result.violations if v.rule == "scope"], [])

    def test_retired_patterns_fail_and_other_statuses_warn(self):
        for status, severity, conformant in (
            ("retired", "error", False),
            ("deprecated", "warning", True),
            ("draft", "warning", True),
        ):
            with self.subTest(status=status):
                retired = parse_reference_pattern(
                    pattern(status=status, relationships=[]), "web.json"
                )
                parsed, checker = self.checker(self.manifest(), retired)
                result = checker.evaluate("shop", parsed.pattern_bindings["shop"])
                found = [v for v in result.violations if v.rule == "status"]
                self.assertEqual([v.severity for v in found], [severity])
                self.assertEqual(result.is_conformant, conformant)
        draft = parse_reference_pattern(pattern(status="draft", relationships=[]), "web.json")
        parsed, checker = self.checker(self.manifest(), draft, blocked_statuses=("draft",))
        self.assertFalse(checker.evaluate("shop", parsed.pattern_bindings["shop"]).is_conformant)

    def test_allowed_technologies_must_be_approved_in_the_catalogue(self):
        parsed, checker = self.checker(self.manifest(), catalogue={"postgresql": "deprecated"})
        result = checker.evaluate("shop", parsed.pattern_bindings["shop"])
        found = [v for v in result.violations if "technology catalogue" in v.message]
        self.assertEqual([v.element_id for v in found], ["shop"])
        self.assertIn("marks it deprecated", found[0].message)
        parsed, checker = self.checker(self.manifest(), catalogue={"python": "approved"})
        result = checker.evaluate("shop", parsed.pattern_bindings["shop"])
        self.assertIn(
            "does not list it", next(v.message for v in result.violations if v.rule == "technology")
        )

    def test_the_score_is_the_share_of_resiliency_checks_passed(self):
        # Three elements on one node: 8 checks each (tier, 4 capabilities, retention,
        # RTO, RPO).
        result = self.evaluate(node={"multiZone": False})
        self.assertEqual(result.resiliency_score, (100 * 21) // 24)
        self.assertEqual(result.effective_rto_minutes, 30)
        result = self.evaluate(node={"rtoMinutes": 45})
        self.assertEqual(result.resiliency_score, (100 * 23) // 24)
        self.assertEqual(result.effective_rto_minutes, 45)

    def test_a_node_must_meet_the_tier_its_role_requires(self):
        result = self.evaluate(node={"tier": 2})
        self.assertEqual(result.resiliency_score, (100 * 21) // 24)
        messages = [v.message for v in result.violations if v.rule == "resiliency"]
        self.assertTrue(messages)
        self.assertTrue(all("tier 2 is less strict than 1" in m for m in messages))
        self.NODE = {k: v for k, v in type(self).NODE.items() if k != "tier"}
        result = self.evaluate()
        self.assertTrue(
            any(
                "tier is not stated (tier 1 or stricter required)" in v.message
                for v in result.violations
            )
        )

    def test_no_deployment_layer_means_no_score(self):
        manifest = self.manifest()
        manifest["components"] = manifest["components"][:4]
        manifest["deployments"] = []
        parsed, checker = self.checker(manifest)
        result = checker.evaluate("shop", parsed.pattern_bindings["shop"])
        self.assertEqual((result.resiliency_score, result.effective_rto_minutes), (None, None))


if __name__ == "__main__":
    unittest.main()
