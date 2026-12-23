"""The read-only MCP surface of AI governance (ADR 0030): the entity filters, the
FINOS AIGF mitigation filter of the findings tools, and what the local model
inspection shows of a declaration. Nothing here writes or starts anything."""

import json
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple, get_args

from _calm_support import CalmCase, architecture, control, decorator, node, requirement
from test_mcp_server import (
    DRIFT_CONTENT,
    READER,
    McpCase,
    RecordingWarehouse,
    as_object,
    request,
    seeded_data,
)

from ardoq_sync.api.service.data import ServiceData
from ardoq_sync.api.service.evidence_summary import ARCHITECTURE_POLICY_CATEGORY
from ardoq_sync.architecture.aigf_controls import AIGF_MITIGATIONS
from ardoq_sync.canonical.ai_governance import AI_RISK_TIERS
from ardoq_sync.canonical.gold_reconciliation import VIEW_COLUMNS, VIEW_ENTITY_CURRENT
from ardoq_sync.connectors.servicenow_ai import approval_status
from ardoq_sync.mcp import findings, server
from ardoq_sync.mcp.gold_queries import ENTITY_COLUMNS, ENTITY_SUMMARY_COLUMNS, GoldViews
from ardoq_sync.mcp.tools import AiRiskTier, EntitySearch, PolicySearch
from ardoq_sync.read_surface import DRIFT_CATEGORY
from ardoq_sync.store.evidence import build_envelope
from ardoq_sync.store.evidence_views import DRIFT_FINDINGS_VIEW, POLICY_VIOLATIONS_VIEW

AI_DRIFT: Dict[str, Any] = {
    **DRIFT_CONTENT,
    "resiliencyDrift": [
        *DRIFT_CONTENT["resiliencyDrift"],
        {
            "elementId": "corpus-store",
            "provider": "aws",
            "resourceId": "arn:3",
            "property": "encryptionAtRest",
            "expected": "true",
            "actual": "false",
            "severity": "medium",
            "cccControlIds": ["CCC.Core.CN02"],
            "aigfControlIds": ["MI-14"],
        },
    ],
}
AI_POLICY: Dict[str, Any] = {
    "violations": [
        {
            "rule": "ai-governance",
            "severity": "error",
            "message": "'agent' does not require guardrails although its risk tier is High.",
            "elementId": "agent",
            "cccControlIds": [],
            "aigfControlIds": ["MI-03", "MI-17"],
        },
        {
            "rule": "ai-governance",
            "severity": "error",
            "message": "'agent' has no human in the loop although its risk tier is High.",
            "elementId": "agent",
            "cccControlIds": [],
            "aigfControlIds": ["MI-24"],
        },
        {"rule": "naming-standards", "severity": "warning", "message": "m", "elementId": "x"},
    ]
}


def ai_data() -> ServiceData:
    """Seeded data whose newest drift and policy envelopes cite AIGF mitigations."""
    data = seeded_data()
    created = datetime.now(timezone.utc) + timedelta(days=2)
    added: List[Tuple[Dict[str, Any], str]] = []
    for record_id, category, content in (
        ("drift-ai", DRIFT_CATEGORY, AI_DRIFT),
        ("policy-ai", ARCHITECTURE_POLICY_CATEGORY, AI_POLICY),
    ):
        envelope = build_envelope(category, "ArchitectureAsCode", content, created)
        record = {"id": record_id, "category": category, "created_at": created}
        added.append((record, json.dumps(envelope)))
    return replace(data, evidence_records=[*data.evidence_records, *added])


class EntityFiltersTest(McpCase):
    async def test_the_tier_and_status_filter_and_are_returned(self) -> None:
        found, failed = await self.call("search_canonical_entities", {"ai_risk_tier": "HIGH"})
        self.assertFalse(failed)
        (entity,) = found["items"]
        self.assertEqual(
            (entity["id"], entity["ai_risk_tier"], entity["ai_approval_status"]),
            ("ENT-claims-assistant", "HIGH", "APPROVED"),
        )
        both, _ = await self.call(
            "search_canonical_entities",
            {"ai_risk_tier": "HIGH", "ai_approval_status": "REJECTED"},
        )
        self.assertEqual(both["items"], [])
        detail, _ = await self.call("get_canonical_entity", {"entity_id": "ENT-claims-assistant"})
        self.assertEqual(detail["entity"]["ai_model_family"], "Aurora")
        self.assertEqual(detail["entity"]["ai_hosting_type"], "SELF_HOSTED")
        self.assertEqual(detail["entity"]["attr_provenance"]["ai_risk_tier"], "ServiceNow")

    async def test_a_tier_or_status_outside_the_vocabulary_is_refused(self) -> None:
        for arguments in (
            {"ai_risk_tier": "SEVERE"},
            {"ai_risk_tier": "high"},
            {"ai_risk_tier": "HIGH' OR 1=1 --"},
            {"ai_approval_status": "approved"},
            {"ai_approval_status": "APPROVED; DROP"},
            {"ai_approval_status": ""},
            {"ai_approval_status": "A" * 41},
        ):
            with self.subTest(arguments=arguments):
                refused = await self.error(
                    "tools/call", {"name": "search_canonical_entities", "arguments": arguments}
                )
                self.assertEqual(refused["code"], -32602)

    def test_the_columns_read_are_columns_of_the_gold_view(self) -> None:
        view = set(VIEW_COLUMNS[VIEW_ENTITY_CURRENT])
        for name in ("ai_risk_tier", "ai_approval_status", "ai_model_family", "ai_hosting_type"):
            with self.subTest(column=name):
                self.assertEqual(ENTITY_COLUMNS[name][0], name)
                self.assertIn(name, view)
        self.assertIn("ai_risk_tier", ENTITY_SUMMARY_COLUMNS)
        self.assertIn("ai_approval_status", ENTITY_SUMMARY_COLUMNS)
        self.assertNotIn("ai_model_family", ENTITY_SUMMARY_COLUMNS)


class EntityStatementsTest(unittest.IsolatedAsyncioTestCase):
    async def test_the_filters_are_bound_parameters_over_the_view(self) -> None:
        warehouse = RecordingWarehouse()
        gold = GoldViews.over_warehouse(warehouse.execute, "arch.90_gold")
        built = server.build_server(seeded_data(), gold, gold_schema="arch.90_gold")
        await built.handle(
            request(
                "tools/call",
                {
                    "name": "search_canonical_entities",
                    "arguments": {"ai_risk_tier": "UNACCEPTABLE", "ai_approval_status": "PENDING"},
                },
            ),
            READER,
        )
        statement, parameters = warehouse.statements[-1]
        self.assertTrue(statement.lstrip().upper().startswith("SELECT"))
        self.assertIn(" ai_risk_tier = :", statement)
        self.assertIn(" ai_approval_status = :", statement)
        self.assertNotIn("UNACCEPTABLE", statement)
        self.assertNotIn("PENDING", statement)
        self.assertIn("UNACCEPTABLE", parameters.values())
        self.assertIn("PENDING", parameters.values())
        self.assertIn("`arch`.`90_gold`.`vw_canonical_entity_current`", parameters.values())


class FindingFiltersTest(McpCase):
    def setUp(self) -> None:
        self.server = server.build_server(ai_data(), GoldViews.seeded())

    async def test_drift_findings_are_filtered_by_mitigation(self) -> None:
        everything, _ = await self.call("list_drift_findings")
        self.assertEqual(everything["matched"], 6)
        found, failed = await self.call("list_drift_findings", {"aigf_control_id": "MI-14"})
        self.assertFalse(failed)
        (row,) = found["items"]
        self.assertEqual(
            (row["element_id"], row["capability"]), ("corpus-store", "encryptionAtRest")
        )
        self.assertEqual(row["aigf_control_ids"], ["MI-14"])
        self.assertEqual(row["ccc_control_ids"], ["CCC.Core.CN02"])
        self.assertTrue(found["evidence"]["signed"] in (True, False))
        none, _ = await self.call("list_drift_findings", {"aigf_control_id": "MI-04"})
        self.assertEqual((none["items"], none["matched"]), ([], 0))
        narrowed, _ = await self.call(
            "list_drift_findings", {"aigf_control_id": "MI-14", "severity": "high"}
        )
        self.assertEqual(narrowed["matched"], 0)

    async def test_policy_violations_are_filtered_by_mitigation(self) -> None:
        everything, _ = await self.call("list_policy_violations")
        self.assertEqual(everything["matched"], 3)
        for mitigation, expected in (("MI-03", 1), ("MI-17", 1), ("MI-24", 1), ("MI-20", 0)):
            with self.subTest(mitigation=mitigation):
                found, _ = await self.call(
                    "list_policy_violations", {"aigf_control_id": mitigation}
                )
                self.assertEqual(found["matched"], expected)
                for row in found["items"]:
                    self.assertIn(mitigation, row["aigf_control_ids"])
                    self.assertEqual(row["rule"], "ai-governance")
        plain = next(r for r in everything["items"] if r["rule"] == "naming-standards")
        self.assertIsNone(plain["aigf_control_ids"])

    async def test_an_identifier_outside_the_release_is_refused(self) -> None:
        for tool in ("list_drift_findings", "list_policy_violations"):
            for identifier in ("MI-00", "MI-26", "MI-1", "mi-14", "AIGF.MI-14", "MI-14 ", ""):
                with self.subTest(tool=tool, identifier=identifier):
                    refused = await self.error(
                        "tools/call",
                        {"name": tool, "arguments": {"aigf_control_id": identifier}},
                    )
                    self.assertEqual(refused["code"], -32602)


class FindingRowsTest(unittest.TestCase):
    def test_rows_hold_the_view_s_columns(self) -> None:
        drift = findings.drift_findings({"content": AI_DRIFT})
        self.assertIn("aigf_control_ids", dict(DRIFT_FINDINGS_VIEW.columns))
        self.assertLessEqual(set(drift[0]), {name for name, _ in DRIFT_FINDINGS_VIEW.columns})
        policy = findings.policy_violations({"content": AI_POLICY})
        self.assertEqual(dict(POLICY_VIOLATIONS_VIEW.columns)["aigf_control_ids"], "ARRAY<STRING>")
        self.assertEqual(policy[0]["aigf_control_ids"], ["MI-03", "MI-17"])

    def test_a_cell_that_is_no_list_holds_nothing(self) -> None:
        rows: List[Dict[str, Any]] = [
            {"aigf_control_ids": "MI-14"},
            {"aigf_control_ids": None},
            {},
        ]
        found = findings.matching(rows, {}, 10, {"aigf_control_ids": "MI-14"})
        self.assertEqual(found["matched"], 0)
        self.assertEqual(findings.matching(rows, {}, 10, {"aigf_control_ids": None})["matched"], 3)


class ModelInspectionTest(CalmCase, unittest.IsolatedAsyncioTestCase):
    GOVERNANCE: Dict[str, Any] = {
        "aiSystemId": "AIS-0042",
        "aiRiskTier": "High",
        "approvalStatus": "Approved",
        "guardrailsRequired": True,
        "humanInTheLoop": False,
        "groundingDatasets": ["corpus"],
        "mcpServers": [{"name": "tools", "authentication": "none"}],
    }

    async def inspect(self, path: str, **arguments: Any) -> Tuple[Any, bool]:
        built = server.build_server(None, None, path)
        answer = as_object(
            await built.handle(
                request(
                    "tools/call", {"name": "inspect_architecture_model", "arguments": arguments}
                ),
                READER,
            )
        )
        result = answer["result"]
        return json.loads(result["content"][0]["text"]), result["isError"]

    def model(self, governance: Optional[Dict[str, Any]] = None) -> str:
        decorators = (
            [decorator("ai-agent", "ai-governance", ["agent"], governance)] if governance else []
        )
        self.bundle(
            architecture(nodes=[node("agent"), node("corpus", "database")], relationships=[]),
            *decorators,
        )
        return str(self.root)

    async def test_the_mitigations_the_model_s_controls_cite_are_summarised(self) -> None:
        page = AIGF_MITIGATIONS["MI-20"].url
        agent = node("agent", controls={"ai": control(requirement(page))})
        self.bundle(architecture(nodes=[agent], relationships=[]))
        summary, failed = await self.inspect(str(self.root))
        self.assertFalse(failed)
        self.assertEqual(summary["declaredAigfControlIds"], ["MI-20"])

    async def test_every_catalogued_mitigation_is_a_filter_value(self) -> None:
        for identifier in AIGF_MITIGATIONS:
            self.assertEqual(PolicySearch(aigf_control_id=identifier).aigf_control_id, identifier)
        self.assertEqual(set(get_args(AiRiskTier)), set(AI_RISK_TIERS))
        # A status the ServiceNow connector can write is one a caller can filter by.
        status = approval_status("Phase 2 review")
        self.assertEqual(EntitySearch(ai_approval_status=status).ai_approval_status, status)

    async def test_a_declaration_is_shown_with_its_element_and_its_findings(self) -> None:
        path = self.model(self.GOVERNANCE)
        summary, failed = await self.inspect(path)
        self.assertFalse(failed)
        self.assertEqual(summary["ai_governed_elements"], 1)
        self.assertEqual(summary["declaredAigfControlIds"], [])
        elements: List[Dict[str, Any]] = []
        for section in ("systems", "containers", "components"):
            found, _ = await self.inspect(path, section=section, limit=200)
            elements.extend(found["items"])
        by_id = {element["id"]: element for element in elements}
        self.assertEqual(by_id["agent"]["aiGovernance"], self.GOVERNANCE)
        self.assertNotIn("aiGovernance", by_id["corpus"])
        patterns, failed = await self.inspect(path, section="patterns")
        self.assertFalse(failed)
        cited = {
            mitigation
            for violation in patterns["violations"]
            for mitigation in violation["aigfControlIds"]
        }
        self.assertEqual(cited, {"MI-20", "MI-24"})
        self.assertEqual(patterns["aigfControlIds"], ["MI-03", "MI-17", "MI-20", "MI-24"])

    async def test_a_model_with_no_declaration_shows_none(self) -> None:
        summary, _ = await self.inspect(self.model())
        self.assertEqual(summary["ai_governed_elements"], 0)
        patterns, _ = await self.inspect(self.model(), section="patterns")
        self.assertEqual(patterns["aigfControlIds"], [])
