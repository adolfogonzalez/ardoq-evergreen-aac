"""The read-only MCP server (ADR 0028): the protocol and its framing, every tool,
resource and prompt over seeded data, the warehouse statements the Gold reads
send, redaction, and what the package may import."""

import ast
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from dataclasses import replace
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, cast
from unittest.mock import patch

from ardoq_sync import mcp as mcp_package
from ardoq_sync.api.core.querying import SortKey
from ardoq_sync.api.service.data import ServiceData
from ardoq_sync.api.service.unity_catalog_data import UnityCatalogRepository
from ardoq_sync.canonical.dq_exceptions import ANOMALY_CODES
from ardoq_sync.canonical.exposure_and_assets import (
    EXPOSURE_AND_ASSET_ATTRIBUTES,
    VR_ANOMALY_CODES,
    VR_ATTRIBUTES,
)
from ardoq_sync.canonical.gold_reconciliation import VIEW_COLUMNS, VIEW_ENTITY_CURRENT
from ardoq_sync.mcp import architecture_model, findings, server
from ardoq_sync.mcp.gold_queries import (
    ENTITY_COLUMNS,
    ENTITY_SUMMARY_COLUMNS,
    GoldViews,
    page,
)
from ardoq_sync.mcp.protocol import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    MAX_BATCH_MESSAGES,
    MAX_MESSAGE_BYTES,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    READ_ONLY_ANNOTATIONS,
    RESOURCE_NOT_FOUND,
    SUPPORTED_PROTOCOL_VERSIONS,
    Caller,
    ToolError,
)
from ardoq_sync.mcp.resources import (
    ANOMALIES_URI,
    ONTOLOGY_URI,
    SURVIVORSHIP_URI,
    anomaly_catalogue,
)
from ardoq_sync.mcp.tools import IDENTITY_REVIEW_CODES, MAX_REVIEW_ROWS, MAX_ROWS
from ardoq_sync.store.evidence import build_envelope
from ardoq_sync.sync.evidence_views import (
    DRIFT_CATEGORY,
    DRIFT_FINDINGS_VIEW,
    POLICY_VIOLATIONS_VIEW,
)
from ardoq_sync.utils.databricks_auth import DatabricksOAuthCredential
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import REDACTED

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKAGE = REPO_ROOT / "src" / "ardoq_sync" / "mcp"
EXAMPLE_REPOSITORY = str(REPO_ROOT / "examples" / "architecture-repository")
READER = Caller("reader", frozenset({"sync.read"}))
ANALYST = Caller("analyst", frozenset({"sync.read", "intel.read"}))
DATA_TOOLS = {
    "list_sources",
    "search_catalog_items",
    "search_canonical_entities",
    "get_canonical_entity",
    "get_finops_allocation",
    "get_sync_health",
    "list_drift_findings",
    "list_policy_violations",
    "list_threat_exposures",
    "get_data_quality_summary",
    "list_data_quality_exceptions",
    "list_identity_review_queue",
    "get_ardoq_use_case_readiness",
    "list_app_site_rotations",
    "get_app_site_rotation_compliance",
}
DRIFT_CONTENT: Dict[str, Any] = {
    "phantom": [{"elementId": "billing", "provider": "aws", "resourceId": "arn:1"}],
    "shadow": [
        {"provider": "azure", "resourceId": "/s/1", "name": "legacy", "resourceType": "site"}
    ],
    "configuration": [
        {"elementId": "api", "attribute": "tier", "declared": "P1", "actual": "B1", "note": "n"}
    ],
    "resiliencyDrift": [
        {
            "elementId": "db",
            "provider": "aws",
            "resourceId": "arn:2",
            "property": "multiZone",
            "expected": "true",
            "actual": "false",
            "severity": "high",
            "cccControlIds": ["CCC.Core.CN08"],
        }
    ],
    "resiliencyNotObservable": [
        {
            "elementId": "cache",
            "provider": "gcp",
            "resourceId": "r3",
            "property": "replicas",
            "expected": "2",
            "reason": "not reported",
        }
    ],
    "riskPolicyViolations": [{"riskId": "R-1", "message": "no control"}],
}


def as_object(value: object) -> Dict[str, Any]:
    """``value`` as the JSON object a test expects it to be."""
    if not is_json_object(value):
        raise AssertionError(f"not an object: {value!r}")
    return value


def as_objects(value: object) -> List[Dict[str, Any]]:
    if not is_json_array(value):
        raise AssertionError(f"not an array: {value!r}")
    return [as_object(item) for item in value]


def request(
    method: str, params: Optional[Dict[str, Any]] = None, request_id: Any = 1
) -> Dict[str, Any]:
    message: Dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        message["params"] = params
    return message


def seeded_data(now: Optional[datetime] = None) -> ServiceData:
    """Seeded data with one drift envelope added; the seed holds none."""
    data = ServiceData.seeded(catalog_items_per_source=30)
    # Newer than the seed's own drift envelope, which holds only a summary.
    created = now or datetime.now(timezone.utc) + timedelta(days=1)
    envelope = build_envelope(DRIFT_CATEGORY, "ArchitectureAsCode", DRIFT_CONTENT, created)
    record = {"id": "drift-1", "category": DRIFT_CATEGORY, "created_at": created}
    return replace(data, evidence_records=[*data.evidence_records, (record, json.dumps(envelope))])


class McpCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.server = server.build_server(seeded_data(), GoldViews.seeded())

    async def result(
        self, method: str, params: Optional[Dict[str, Any]] = None, caller: Caller = READER
    ) -> Any:
        answer = await self.server.handle(request(method, params), caller)
        answer = as_object(answer)
        self.assertNotIn("error", answer, answer)
        return answer["result"]

    async def error(
        self, method: str, params: Optional[Dict[str, Any]] = None, caller: Caller = READER
    ) -> Dict[str, Any]:
        answer = await self.server.handle(request(method, params), caller)
        answer = as_object(answer)
        found: Dict[str, Any] = answer["error"]
        return found

    async def call(
        self, name: str, arguments: Optional[Dict[str, Any]] = None, caller: Caller = READER
    ) -> Tuple[Any, bool]:
        """A tool's decoded result, and whether it reported an error."""
        result = await self.result(
            "tools/call", {"name": name, "arguments": arguments or {}}, caller
        )
        (content,) = result["content"]
        self.assertEqual(content["type"], "text")
        return json.loads(content["text"]), result["isError"]


class TestLifecycle(McpCase):
    async def test_a_supported_version_is_answered_with_itself(self) -> None:
        for version in SUPPORTED_PROTOCOL_VERSIONS:
            with self.subTest(version=version):
                result = await self.result("initialize", {"protocolVersion": version})
                self.assertEqual(result["protocolVersion"], version)
                self.assertEqual(result["serverInfo"]["name"], "ardoq-sync")
                self.assertEqual(set(result["capabilities"]), {"tools", "resources", "prompts"})
                self.assertIn("Read-only", result["instructions"])

    async def test_another_version_is_answered_with_the_newest_supported(self) -> None:
        self.assertEqual(SUPPORTED_PROTOCOL_VERSIONS, ("2025-03-26", "2024-11-05"))
        result = await self.result("initialize", {"protocolVersion": "1999-01-01"})
        self.assertEqual(result["protocolVersion"], "2025-03-26")

    async def test_initialize_without_a_version_is_refused(self) -> None:
        self.assertEqual((await self.error("initialize", {}))["code"], INVALID_PARAMS)

    async def test_ping_answers_an_empty_result(self) -> None:
        self.assertEqual(await self.result("ping"), {})

    async def test_a_notification_or_a_client_s_response_is_not_answered(self) -> None:
        messages: Tuple[Dict[str, Any], ...] = (
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}},
            {"jsonrpc": "2.0", "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 9, "result": {}},
            {"jsonrpc": "2.0", "id": 9, "error": {"code": 1, "message": "m"}},
        )
        for message in messages:
            with self.subTest(message=message):
                self.assertIsNone(await self.server.handle(message, READER))


class TestFraming(McpCase):
    async def test_what_is_not_a_request_is_an_invalid_request(self) -> None:
        for message in (
            "text",
            7,
            None,
            {},
            {"jsonrpc": "1.0", "id": 1, "method": "ping"},
            {"jsonrpc": "2.0", "id": 1},
            {"jsonrpc": "2.0", "id": 1, "method": 5},
            {"jsonrpc": "2.0", "id": True, "method": "ping"},
            # False is an int to Python too, and passed a check that named only True.
            {"jsonrpc": "2.0", "id": False, "method": "ping"},
            {"jsonrpc": "2.0", "id": 1.5, "method": "ping"},
            {"jsonrpc": "2.0", "id": {"a": 1}, "method": "ping"},
            {"jsonrpc": "2.0", "id": None, "method": "ping"},
        ):
            with self.subTest(message=message):
                answer = await self.server.handle(message, READER)
                answer = as_object(answer)
                self.assertEqual(answer["error"]["code"], INVALID_REQUEST)
                self.assertIsNone(answer["id"])

    async def test_zero_and_the_empty_string_are_ids(self) -> None:
        for request_id in (0, "", -1, "0"):
            with self.subTest(id=request_id):
                answer = await self.server.handle(request("ping", request_id=request_id), READER)
                answer = as_object(answer)
                self.assertEqual((answer["id"], answer["result"]), (request_id, {}))

    async def test_an_unknown_method_and_bad_params_keep_the_request_s_id(self) -> None:
        unknown = await self.server.handle(request("tools/delete", request_id="a-1"), READER)
        unknown = as_object(unknown)
        self.assertEqual((unknown["id"], unknown["error"]["code"]), ("a-1", METHOD_NOT_FOUND))
        bad = await self.server.handle(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": [1]}, READER
        )
        bad = as_object(bad)
        self.assertEqual((bad["id"], bad["error"]["code"]), (4, INVALID_PARAMS))

    async def test_a_batch_answers_its_requests_and_only_them(self) -> None:
        answers = await self.server.handle(
            [
                request("ping", request_id=1),
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                request("nothing/here", request_id=2),
                request("initialize", {"protocolVersion": "2025-03-26"}, request_id=3),
            ],
            READER,
        )
        answers = as_objects(answers)
        self.assertEqual([a["id"] for a in answers], [1, 2, 3])
        self.assertEqual(answers[0]["result"], {})
        self.assertEqual(answers[1]["error"]["code"], METHOD_NOT_FOUND)
        # The handshake is never part of a batch.
        self.assertEqual(answers[2]["error"]["code"], INVALID_REQUEST)

    async def test_an_empty_or_oversized_batch_is_refused_and_notifications_owe_nothing(
        self,
    ) -> None:
        for batch in ([], [request("ping")] * (MAX_BATCH_MESSAGES + 1)):
            answer = await self.server.handle(batch, READER)
            answer = as_object(answer)
            self.assertEqual(answer["error"]["code"], INVALID_REQUEST)
        only_notifications = [{"jsonrpc": "2.0", "method": "notifications/initialized"}]
        self.assertIsNone(await self.server.handle(only_notifications, READER))

    async def test_a_batch_runs_its_items_concurrently(self) -> None:
        import asyncio

        entered = 0
        both_in_flight = asyncio.Event()

        async def slow_sources() -> List[Dict[str, Any]]:
            nonlocal entered
            entered += 1
            if entered >= 2:
                both_in_flight.set()
            await asyncio.wait_for(both_in_flight.wait(), 1.0)
            return []

        data = seeded_data()
        with patch.object(ServiceData, "source_records", side_effect=slow_sources):
            concurrent_server = server.build_server(data, GoldViews.seeded())
            answers = await concurrent_server.handle(
                [
                    request("tools/call", {"name": "list_sources"}, request_id=1),
                    request("tools/call", {"name": "list_sources"}, request_id=2),
                ],
                READER,
            )
        answers = as_objects(answers)
        self.assertEqual([a["id"] for a in answers], [1, 2])
        self.assertTrue(all(not a["result"]["isError"] for a in answers))

    async def test_a_method_that_raises_is_an_internal_error_without_its_text(self) -> None:
        with (
            patch.object(self.server, "_tools", new_callable=lambda: BrokenMapping()),
            self.assertLogs("ardoq_sync.mcp.protocol.McpServer", "ERROR"),
        ):
            error = await self.error("tools/list")
        self.assertEqual(error, {"code": INTERNAL_ERROR, "message": "Internal error."})


class BrokenMapping(Dict[str, Any]):
    def values(self) -> Any:
        raise RuntimeError("secret detail")


class TestStdio(McpCase):
    async def test_text_that_is_not_json_is_a_parse_error(self) -> None:
        for line in (b"{not json", b"\xff\xfe", b"[" * 50_000):
            with self.subTest(line=line[:10]):
                answer = await server.answer_line(self.server, line, READER)
                assert answer is not None
                self.assertEqual(json.loads(answer)["error"]["code"], PARSE_ERROR)

    async def test_a_line_past_the_bound_is_refused_and_the_next_is_answered(self) -> None:
        huge = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"p":"' + b"x" * (
            2 * MAX_MESSAGE_BYTES
        )
        source = io.BytesIO(huge + b'"}}\n\n' + json.dumps(request("ping", request_id=2)).encode())
        sink = io.StringIO()
        await server.serve(self.server, READER, source, sink)
        first, second = (json.loads(line) for line in sink.getvalue().splitlines())
        self.assertEqual(first["error"]["code"], INVALID_REQUEST)
        self.assertIn(str(MAX_MESSAGE_BYTES), first["error"]["message"])
        self.assertEqual(second, {"jsonrpc": "2.0", "id": 2, "result": {}})

    async def test_each_answer_is_one_ascii_line_and_notifications_write_nothing(self) -> None:
        lines = [
            json.dumps(request("initialize", {"protocolVersion": "2025-03-26"})),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            "",
            json.dumps(request("resources/read", {"uri": ONTOLOGY_URI}, request_id=2)),
        ]
        sink = io.StringIO()
        source = io.BytesIO("\r\n".join(lines).encode("utf-8"))
        await server.serve(self.server, READER, source, sink)
        written = sink.getvalue()
        self.assertTrue(written.isascii())
        answers = [json.loads(line) for line in written.splitlines()]
        self.assertEqual([a["id"] for a in answers], [1, 2])

    def test_a_line_is_read_whole_or_cut_at_the_bound(self) -> None:
        stream = io.BytesIO(b"a\r\n" + b"b" * (MAX_MESSAGE_BYTES + 10) + b"\nc")
        self.assertEqual(server.read_message(stream), b"a")
        too_long = server.read_message(stream)
        assert too_long is not None
        self.assertEqual(len(too_long), MAX_MESSAGE_BYTES + 1)
        self.assertEqual(server.read_message(stream), b"c")
        self.assertIsNone(server.read_message(stream))


class TestToolListing(McpCase):
    async def test_every_tool_is_marked_read_only_with_a_closed_schema(self) -> None:
        tools = (await self.result("tools/list"))["tools"]
        self.assertEqual({tool["name"] for tool in tools}, DATA_TOOLS)
        for tool in tools:
            with self.subTest(tool=tool["name"]):
                annotations = tool["annotations"]
                self.assertEqual(
                    {key: annotations[key] for key in READ_ONLY_ANNOTATIONS},
                    {
                        "readOnlyHint": True,
                        "destructiveHint": False,
                        "idempotentHint": True,
                        "openWorldHint": False,
                    },
                )
                self.assertTrue(annotations["title"])
                self.assertEqual(tool["inputSchema"]["type"], "object")
                self.assertIs(tool["inputSchema"]["additionalProperties"], False)
                self.assertGreater(len(tool["description"]), 40)

    async def test_no_tool_is_named_for_a_change(self) -> None:
        verbs = ("sync", "purge", "delete", "restore", "backup", "create", "update", "run_")
        for name in self.server.tool_names:
            with self.subTest(tool=name):
                self.assertTrue(name.startswith(("list_", "search_", "get_", "inspect_")))
                self.assertFalse(any(name.startswith(verb) for verb in verbs))

    async def test_the_architecture_tool_is_offered_only_with_a_path(self) -> None:
        with_model = server.build_server(seeded_data(), GoldViews.seeded(), EXAMPLE_REPOSITORY)
        self.assertEqual(set(with_model.tool_names), DATA_TOOLS | {"inspect_architecture_model"})
        only_model = server.build_server(None, None, EXAMPLE_REPOSITORY)
        self.assertEqual(only_model.tool_names, ["inspect_architecture_model"])

    async def test_an_unknown_tool_or_invalid_arguments_are_invalid_params(self) -> None:
        cases: List[Dict[str, Any]] = [
            {"name": "start_sync", "arguments": {}},
            {"name": 7},
            {"name": "list_sources", "arguments": {"extra": 1}},
            {"name": "list_sources", "arguments": []},
            {"name": "search_catalog_items", "arguments": {}},
            {"name": "search_catalog_items", "arguments": {"source_id": "aws", "limit": 201}},
            {"name": "search_catalog_items", "arguments": {"source_id": "aws", "limit": 0}},
            {"name": "search_catalog_items", "arguments": {"source_id": "AWS; DROP"}},
            {"name": "list_identity_review_queue", "arguments": {"limit": MAX_REVIEW_ROWS + 1}},
            {"name": "list_drift_findings", "arguments": {"drift_kind": "missing"}},
            {"name": "get_sync_health", "arguments": {"run_limit": 21}},
            {"name": "search_canonical_entities", "arguments": {"name": "x" * 201}},
            # Not text to a store: refused as the caller's mistake, never sent.
            {"name": "search_canonical_entities", "arguments": {"name": "a\x00b"}},
            {"name": "search_canonical_entities", "arguments": {"name": "a\ud800"}},
            {"name": "search_catalog_items", "arguments": {"source_id": "aws", "type": "\x00"}},
            {"name": "list_app_site_rotations", "arguments": {"rotation_type": "REGION_SWITCH"}},
            {"name": "list_app_site_rotations", "arguments": {"dog_tag_apm": "APM1' OR 1=1"}},
            {"name": "list_app_site_rotations", "arguments": {"limit": MAX_ROWS + 1}},
            {"name": "list_app_site_rotations", "arguments": {"from_site": "eu-west-1"}},
            {
                "name": "get_app_site_rotation_compliance",
                "arguments": {"rotation_compliance_status": "overdue"},
            },
            {"name": "get_app_site_rotation_compliance", "arguments": {"limit": 0}},
        ]
        for params in cases:
            with self.subTest(params=params):
                self.assertEqual((await self.error("tools/call", params))["code"], INVALID_PARAMS)
        self.assertEqual((MAX_ROWS, MAX_REVIEW_ROWS), (200, 100))


class TestTools(McpCase):
    async def test_sources_and_their_catalogues(self) -> None:
        listed, failed = await self.call("list_sources")
        self.assertFalse(failed)
        aws = next(s for s in listed["sources"] if s["id"] == "aws")
        self.assertEqual((aws["enabled"], aws["catalog_item_count"]), (True, 30))
        self.assertIn("stale_item_count", aws)

        found, _ = await self.call("search_catalog_items", {"source_id": "aws", "limit": 5})
        self.assertEqual((len(found["items"]), found["has_more"]), (5, True))
        self.assertEqual(
            sorted(found["items"][0]),
            ["content_hash", "id", "last_seen_at", "name", "region", "source_id", "stale", "type"],
        )
        stale, _ = await self.call("search_catalog_items", {"source_id": "aws", "stale": True})
        self.assertTrue(stale["items"])
        self.assertTrue(all(item["stale"] for item in stale["items"]))
        first = found["items"][0]
        narrowed, _ = await self.call(
            "search_catalog_items",
            {
                "source_id": "aws",
                "type": first["type"],
                "region": first["region"],
                "name_prefix": first["name"][:3],
                "limit": 200,
            },
        )
        self.assertIn(first["id"], {item["id"] for item in narrowed["items"]})
        self.assertFalse(narrowed["has_more"])

        unknown, failed = await self.call("search_catalog_items", {"source_id": "nowhere"})
        self.assertTrue(failed)
        self.assertIn("list_sources", unknown["error"])

    async def test_canonical_entities_are_found_by_each_filter(self) -> None:
        everything, _ = await self.call("search_canonical_entities")
        self.assertEqual(
            [e["canonical_name"] for e in everything["items"]],
            ["Claims Assistant", "Customer API", "Customer Platform"],
        )
        # A search returns the summary: provenance is read one entity at a time.
        self.assertNotIn("attr_provenance", everything["items"][0])
        self.assertNotIn("inherent_risk_score", everything["items"][0])
        self.assertEqual(
            everything["items"][1]["contributing_sources"], ["ArchitectureAsCode", "AWS"]
        )
        self.assertEqual(everything["items"][0]["ai_risk_tier"], "HIGH")
        self.assertEqual(everything["items"][0]["ai_approval_status"], "APPROVED")
        self.assertIsNone(everything["items"][1]["ai_risk_tier"])
        for arguments, expected in (
            ({"ai_risk_tier": "HIGH"}, ["ENT-claims-assistant"]),
            ({"ai_risk_tier": "LOW"}, []),
            ({"ai_approval_status": "APPROVED"}, ["ENT-claims-assistant"]),
            ({"ai_approval_status": "REJECTED"}, []),
            ({"csdm_class": "AI Application", "ai_risk_tier": "HIGH"}, ["ENT-claims-assistant"]),
            ({"name": "PLATFORM"}, ["ENT-customer-platform"]),
            ({"csdm_class": "Application Service"}, ["ENT-customer-api"]),
            ({"c4_level": "Context"}, ["ENT-customer-platform"]),
            ({"dog_tag_trmp": "TRMP00007"}, ["ENT-customer-api"]),
            ({"dog_tag_apm": "APM00042", "limit": 1}, ["ENT-customer-api"]),
            ({"owner_email": "orders@example.com"}, ["ENT-customer-api"]),
            ({"application_criticality": "LOW"}, []),
        ):
            with self.subTest(arguments=arguments):
                found, _ = await self.call("search_canonical_entities", arguments)
                self.assertEqual([e["id"] for e in found["items"]], expected)

    async def test_one_entity_carries_provenance_relationships_and_cost(self) -> None:
        api, failed = await self.call("get_canonical_entity", {"entity_id": "ENT-customer-api"})
        self.assertFalse(failed)
        self.assertEqual(api["entity"]["attr_provenance"]["region"], "AWS")
        self.assertEqual(api["entity"]["contributing_sources"], ["ArchitectureAsCode", "AWS"])
        self.assertEqual(
            [r["source_enterprise_entity_id"] for r in api["upstream"]["items"]],
            ["ENT-customer-platform"],
        )
        self.assertEqual(api["downstream"]["items"], [])
        (cost,) = api["allocated_costs"]["items"]
        self.assertEqual((cost["actual_cost"], cost["currency_code"]), ("1250.50", "USD"))
        # Exposures name vulnerabilities: withheld without the intelligence scope.
        self.assertEqual(api["exposures"], {"withheld": "Requires scope: intel.read."})
        # So is the entity's own exploitation state, and the record that a source
        # supplied one: the attribute said what the withheld rows say.
        self.assertNotIn("exploitation_state", api["entity"])
        self.assertNotIn("exploitation_state", api["entity"]["attr_provenance"])
        self.assertNotIn("Wide", json.dumps(api))
        # The risk score is the criticality, the sensitivity and that state added
        # up, and the first two are returned, so it is withheld with the state.
        self.assertNotIn("inherent_risk_score", api["entity"])
        self.assertNotIn("inherent_risk_score", api["entity"]["attr_provenance"])
        self.assertIn("application_criticality", api["entity"])
        seen, _ = await self.call(
            "get_canonical_entity", {"entity_id": "ENT-customer-api"}, ANALYST
        )
        self.assertEqual([e["cve_id"] for e in seen["exposures"]["items"]], ["CVE-2026-0001"])
        self.assertEqual(seen["entity"]["exploitation_state"], "Wide")
        self.assertIn("inherent_risk_score", seen["entity"])
        self.assertEqual(seen["entity"]["attr_provenance"]["exploitation_state"], "GTI")
        self.assertEqual(seen["entity"]["surviving_enterprise_id"], "ENT-customer-api")
        self.assertEqual(seen["upstream"]["items"][0]["record_status"], "ACTIVE")
        self.assertNotIn("first_seen_at", seen["entity"])

        missing, failed = await self.call("get_canonical_entity", {"entity_id": "ent-none"})
        self.assertTrue(failed)
        self.assertIn("ent-none", missing["error"])

    async def test_vulnerability_response_is_read_only_with_intel_read(self) -> None:
        """Negative test (c): a caller without intel.read learns nothing of an
        entity's vulnerable items, as it learns nothing of its exploitation state."""
        api, failed = await self.call("get_canonical_entity", {"entity_id": "ENT-customer-api"})
        self.assertFalse(failed)
        for name in VR_ATTRIBUTES:
            with self.subTest(attribute=name):
                self.assertNotIn(name, api["entity"])
                self.assertNotIn(name, api["entity"]["attr_provenance"])
        self.assertNotIn("PAST_DUE_TTR", json.dumps(api))
        # What Hardware and Software Asset Management say is read under sync.read.
        self.assertEqual(api["entity"]["asset_lifecycle_state"], "IN_USE")
        self.assertEqual(api["entity"]["attr_provenance"]["serial_number"], "ServiceNow")
        # No summary holds one, whatever the caller's scopes.
        for caller in (READER, ANALYST):
            found, _ = await self.call("search_canonical_entities", {}, caller)
            for item in found["items"]:
                with self.subTest(caller=caller.subject, entity=item["id"]):
                    self.assertFalse(set(item) & set(VR_ATTRIBUTES))
        refused, failed = await self.call(
            "search_canonical_entities", {"vr_remediation_status": "PAST_DUE_TTR"}
        )
        self.assertTrue(failed)
        self.assertIn("intel.read", refused["error"])
        listed, _ = await self.call("list_data_quality_exceptions", {"limit": 200})
        codes = {item["anomaly_code"] for item in listed["items"]}
        self.assertFalse(codes & set(VR_ANOMALY_CODES))
        self.assertIn("UNLICENSED_SOFTWARE_EXPOSURE", codes)
        for code in VR_ANOMALY_CODES:
            with self.subTest(code=code):
                named, failed = await self.call(
                    "list_data_quality_exceptions", {"anomaly_code": code}
                )
                self.assertTrue(failed)
                self.assertIn("intel.read", named["error"])
        # With the scope, each is returned.
        seen, _ = await self.call(
            "get_canonical_entity", {"entity_id": "ENT-customer-api"}, ANALYST
        )
        self.assertEqual(seen["entity"]["vr_remediation_status"], "PAST_DUE_TTR")
        self.assertEqual(seen["entity"]["vr_max_risk_score"], 87)
        self.assertEqual(seen["entity"]["attr_provenance"]["vr_max_risk_score"], "ServiceNow")
        filtered, failed = await self.call(
            "search_canonical_entities", {"vr_remediation_status": "PAST_DUE_TTR"}, ANALYST
        )
        self.assertFalse(failed)
        self.assertEqual([item["id"] for item in filtered["items"]], ["ENT-customer-api"])
        allowed, _ = await self.call("list_data_quality_exceptions", {"limit": 200}, ANALYST)
        self.assertIn(
            "OVERDUE_CRITICAL_VULNERABILITY", {item["anomaly_code"] for item in allowed["items"]}
        )
        named, failed = await self.call(
            "list_data_quality_exceptions",
            {"anomaly_code": "OVERDUE_CRITICAL_VULNERABILITY"},
            ANALYST,
        )
        self.assertFalse(failed)
        self.assertEqual(len(named["items"]), 1)
        for typed in ("overdue_critical_vulnerability", "Expired_Vulnerability_Deferral"):
            with self.subTest(typed=typed):
                refused, failed = await self.call(
                    "list_data_quality_exceptions", {"anomaly_code": typed}, READER
                )
                self.assertTrue(failed)
                self.assertIn("intel.read", str(refused))

    async def test_the_asset_filters_run_under_sync_read_and_refuse_an_unknown_value(
        self,
    ) -> None:
        for arguments, expected in (
            ({"license_compliance_status": "NON_COMPLIANT"}, ["ENT-customer-platform"]),
            ({"license_compliance_status": "COMPLIANT"}, []),
            ({"asset_lifecycle_state": "IN_USE"}, ["ENT-customer-api"]),
            ({"asset_lifecycle_state": "DISPOSED"}, []),
        ):
            with self.subTest(arguments=arguments):
                found, failed = await self.call("search_canonical_entities", arguments)
                self.assertFalse(failed)
                self.assertEqual([item["id"] for item in found["items"]], expected)
        for arguments in (
            {"license_compliance_status": "non_compliant"},
            {"license_compliance_status": "UNKNOWN"},
            {"license_compliance_status": "COMPLIANT' OR 1=1 --"},
            {"asset_lifecycle_state": "in use"},
            {"asset_lifecycle_state": "IN_USE; DROP"},
            {"asset_lifecycle_state": ""},
            {"vr_remediation_status": "LATE"},
            {"vr_remediation_status": "past_due_ttr"},
        ):
            for caller in (READER, ANALYST):
                with self.subTest(arguments=arguments, caller=caller.subject):
                    refused = await self.error(
                        "tools/call",
                        {"name": "search_canonical_entities", "arguments": arguments},
                        caller,
                    )
                    self.assertEqual(refused["code"], -32602)

    def test_the_exposure_and_asset_columns_read_are_columns_of_the_gold_view(self) -> None:
        view = set(VIEW_COLUMNS[VIEW_ENTITY_CURRENT])
        for name in EXPOSURE_AND_ASSET_ATTRIBUTES:
            with self.subTest(column=name):
                self.assertEqual(ENTITY_COLUMNS[name][0], name)
                self.assertIn(name, view)
        self.assertEqual(
            {name for name in EXPOSURE_AND_ASSET_ATTRIBUTES if name in ENTITY_SUMMARY_COLUMNS},
            {"license_compliance_status", "asset_lifecycle_state", "vr_remediation_status"},
        )

    async def test_seeded_canonical_and_exception_fixtures_match_governed_rules(self) -> None:
        from ardoq_sync.canonical.layout import CANONICAL_ATTRIBUTES

        entities, _ = await self.call("search_canonical_entities")
        self.assertTrue(entities["items"])
        for summary in entities["items"]:
            self.assertTrue(summary["id"].startswith("ENT-"))
            detail, failed = await self.call(
                "get_canonical_entity", {"entity_id": summary["id"]}, ANALYST
            )
            self.assertFalse(failed)
            entity = detail["entity"]
            self.assertEqual(
                set(entity["attr_provenance"]),
                {*CANONICAL_ATTRIBUTES, "csdm_domain", "inherent_risk_score"},
            )
            self.assertEqual(
                entity["application_criticality"], entity["application_criticality"].upper()
            )
            self.assertEqual(entity["data_sensitivity"], entity["data_sensitivity"].upper())
            self.assertIn(entity["inherent_risk_score"], {50, 80})

        exceptions, _ = await self.call("list_data_quality_exceptions", {"limit": 200})
        with_entities = [e for e in exceptions["items"] if "enterprise_entity_id" in e]
        self.assertTrue(with_entities)
        for item in with_entities:
            self.assertTrue(item["enterprise_entity_id"].startswith("ENT-"))
            self.assertTrue(item.get("canonical_name"))

    async def test_cost_is_split_into_allocated_and_unallocated(self) -> None:
        split, _ = await self.call("get_finops_allocation")
        self.assertEqual(split["fiscal_period"], "all")
        self.assertEqual(
            split["by_currency"],
            [
                {
                    "allocated": True,
                    "currency_code": "USD",
                    "actual_cost": "1250.50",
                    "cost_records": 1,
                },
                {
                    "allocated": False,
                    "currency_code": "USD",
                    "actual_cost": "310.25",
                    "cost_records": 1,
                },
            ],
        )
        other, _ = await self.call("get_finops_allocation", {"fiscal_period": "1999-01"})
        self.assertEqual(other, {"fiscal_period": "1999-01", "by_currency": []})

    async def test_sync_health_holds_environments_and_recent_runs(self) -> None:
        health, _ = await self.call("get_sync_health", {"run_limit": 3})
        self.assertEqual(
            [(e["label"], e["drift_status"]) for e in health["environments"]],
            [("PROD", "in_sync"), ("UAT", "drifted")],
        )
        self.assertIsInstance(health["recent_run_results"], list)

    async def test_drift_findings_come_from_the_newest_envelope(self) -> None:
        drift, failed = await self.call("list_drift_findings")
        self.assertFalse(failed)
        self.assertEqual(drift["evidence"]["category"], DRIFT_CATEGORY)
        self.assertFalse(drift["evidence"]["signed"])
        self.assertEqual(
            [f["drift_kind"] for f in drift["items"]],
            ["phantom", "shadow", "configuration", "resiliency", "not_observable"],
        )
        for arguments, kinds in (
            ({"drift_kind": "resiliency"}, ["resiliency"]),
            ({"severity": "HIGH"}, ["resiliency"]),
            ({"provider": "AWS"}, ["phantom", "resiliency"]),
            ({"provider": "aws", "drift_kind": "shadow"}, []),
        ):
            with self.subTest(arguments=arguments):
                found, _ = await self.call("list_drift_findings", arguments)
                self.assertEqual([f["drift_kind"] for f in found["items"]], kinds)
        cut, _ = await self.call("list_drift_findings", {"limit": 2})
        self.assertEqual((len(cut["items"]), cut["matched"], cut["truncated"]), (2, 5, True))

    async def test_repeated_calls_build_an_envelope_s_rows_once(self) -> None:
        with patch.object(findings, "drift_findings", wraps=findings.drift_findings) as built:
            self.server = server.build_server(seeded_data(), GoldViews.seeded())
            first, _ = await self.call("list_drift_findings")
            second, _ = await self.call("list_drift_findings", {"provider": "AWS"})
        self.assertEqual(first["matched"], 5)
        self.assertEqual(second["matched"], 2)
        self.assertEqual(built.call_count, 1)

    async def test_policy_violations_and_exposures(self) -> None:
        policy, failed = await self.call("list_policy_violations")
        self.assertFalse(failed)
        self.assertEqual(policy["evidence"]["category"], "architecture_policy")
        self.assertEqual(policy["matched"], len(policy["items"]))

        refused, failed = await self.call("list_threat_exposures")
        self.assertTrue(failed)
        self.assertEqual(
            refused, {"error": "insufficient-scope", "detail": "Requires scope: intel.read."}
        )
        exposures, failed = await self.call("list_threat_exposures", caller=ANALYST)
        self.assertFalse(failed)
        self.assertEqual(
            sorted(e["component_id"] for e in exposures["items"]),
            ["billing", "ledger", "portal", "search"],
        )
        wide, _ = await self.call("list_threat_exposures", {"exploitation_state": "wide"}, ANALYST)
        self.assertEqual(
            [(e["component_id"], e["cve_id"]) for e in wide["items"]], [("portal", "CVE-2026-0001")]
        )
        by_cve, _ = await self.call("list_threat_exposures", {"cve_id": "CVE-2026-0002"}, ANALYST)
        self.assertEqual([e["component_id"] for e in by_cve["items"]], ["billing"])

    async def test_data_quality_scores_exceptions_and_the_steward_s_queue(self) -> None:
        summary, _ = await self.call("get_data_quality_summary")
        (scores,) = summary["dimension_scores_by_source"]["items"]
        for dimension in (
            "completeness",
            "validity",
            "consistency",
            "timeliness",
            "uniqueness",
            "accuracy",
        ):
            self.assertIn(f"{dimension}_pct", scores)
        self.assertEqual(summary["quarantine"]["items"][0]["quarantined_record_count"], 3)

        exceptions, _ = await self.call("list_data_quality_exceptions", {"limit": 200})
        self.assertTrue(exceptions["items"])
        for finding in exceptions["items"]:
            self.assertIn(finding["anomaly_code"], ANOMALY_CODES)
            self.assertTrue(finding["remediation_action"])
        first = exceptions["items"][0]
        narrowed, _ = await self.call(
            "list_data_quality_exceptions",
            {
                "anomaly_code": first["anomaly_code"],
                "severity": first["severity"],
                "source_system": first["source_system"],
                "dama_dimension": first["dama_dimension"],
            },
        )
        self.assertIn(first["id"], {f["id"] for f in narrowed["items"]})
        queue, _ = await self.call("list_identity_review_queue", {"limit": 100})
        self.assertTrue(all(f["anomaly_code"] in IDENTITY_REVIEW_CODES for f in queue["items"]))
        self.assertEqual(
            len(queue["items"]),
            sum(1 for f in exceptions["items"] if f["anomaly_code"] in IDENTITY_REVIEW_CODES),
        )

    async def test_without_a_gold_schema_the_gold_tools_say_so(self) -> None:
        self.server = server.build_server(seeded_data(), None)
        for name, arguments in (
            ("search_canonical_entities", {}),
            ("get_canonical_entity", {"entity_id": "e"}),
            ("get_finops_allocation", {}),
            ("get_data_quality_summary", {}),
        ):
            with self.subTest(tool=name):
                answer, failed = await self.call(name, arguments)
                self.assertTrue(failed)
                self.assertIn("Gold schema is not configured", answer["error"])
        # What does not need Gold still answers.
        _, failed = await self.call("list_sources")
        self.assertFalse(failed)

    async def test_a_tool_that_cannot_read_reports_it_without_the_cause(self) -> None:
        data = seeded_data()

        async def unavailable() -> List[Dict[str, Any]]:
            raise RuntimeError("warehouse token abc123 expired")

        with patch.object(ServiceData, "source_records", side_effect=unavailable):
            self.server = server.build_server(data, GoldViews.seeded())
            with self.assertLogs("ardoq_sync.mcp.protocol.McpServer", "ERROR"):
                answer, failed = await self.call("list_sources")
        self.assertTrue(failed)
        self.assertEqual(answer, {"error": "The tool could not read its data."})

    async def test_credential_named_fields_are_redacted_in_every_result(self) -> None:
        data = seeded_data()
        leaky = [{"id": "aws", "api_token": "tok-123", "nested": {"password": "p", "name": "n"}}]

        async def records() -> List[Dict[str, Any]]:
            return leaky

        with patch.object(ServiceData, "source_records", side_effect=records):
            self.server = server.build_server(data, None)
            result = await self.result("tools/call", {"name": "list_sources"})
        text = result["content"][0]["text"]
        self.assertNotIn("tok-123", text)
        (source,) = json.loads(text)["sources"]
        self.assertEqual((source["api_token"], source["nested"]["password"]), (REDACTED, REDACTED))
        self.assertEqual(source["nested"]["name"], "n")


class RecordingWarehouse:
    """Answers every statement with ``rows`` and keeps what it was sent."""

    def __init__(self, rows: Optional[List[List[Any]]] = None) -> None:
        self.rows = rows or []
        self.statements: List[Tuple[str, Dict[str, str]]] = []

    def execute(self, statement: str, parameters: Dict[str, str]) -> List[List[Any]]:
        self.statements.append((statement, dict(parameters)))
        return self.rows


class TestWarehouseStatements(unittest.IsolatedAsyncioTestCase):
    HOSTILE = "x' OR 1=1; DROP TABLE dim_entity --"

    def setUp(self) -> None:
        self.warehouse = RecordingWarehouse()
        gold = GoldViews.over_warehouse(self.warehouse.execute, "arch.90_gold")
        self.server = server.build_server(seeded_data(), gold, gold_schema="arch.90_gold")

    async def call(self, name: str, arguments: Dict[str, Any]) -> Any:
        answer = await self.server.handle(
            request("tools/call", {"name": name, "arguments": arguments}), ANALYST
        )
        answer = as_object(answer)
        return json.loads(answer["result"]["content"][0]["text"])

    async def test_nothing_a_caller_sends_is_part_of_a_statement(self) -> None:
        await self.call(
            "search_canonical_entities",
            {"name": self.HOSTILE, "csdm_class": self.HOSTILE, "owner_email": self.HOSTILE},
        )
        await self.call("get_canonical_entity", {"entity_id": self.HOSTILE})
        await self.call("get_finops_allocation", {"fiscal_period": self.HOSTILE})
        await self.call("get_data_quality_summary", {})
        self.assertGreaterEqual(len(self.warehouse.statements), 4)
        for statement, parameters in self.warehouse.statements:
            with self.subTest(statement=statement[:60]):
                self.assertNotIn("DROP", statement)
                self.assertNotIn(self.HOSTILE, statement)
                self.assertRegex(statement, r"FROM IDENTIFIER\(:\w+\)")
                self.assertTrue(statement.lstrip().upper().startswith("SELECT"))
                # The view is a bound name inside the configured Gold schema.
                views = [v for v in parameters.values() if v.startswith("`arch`.`90_gold`.`vw_")]
                self.assertEqual(len(views), 1)
        sent = [
            value for _, parameters in self.warehouse.statements for value in parameters.values()
        ]
        self.assertIn(self.HOSTILE, sent)

    async def test_the_asset_and_exposure_filters_are_bound_parameters(self) -> None:
        await self.call(
            "search_canonical_entities",
            {
                "license_compliance_status": "OVER_LICENSED",
                "asset_lifecycle_state": "IN_STOCK",
                "vr_remediation_status": "EXPIRED_DEFERRAL",
            },
        )
        statement, parameters = self.warehouse.statements[-1]
        for column, value in (
            ("license_compliance_status", "OVER_LICENSED"),
            ("asset_lifecycle_state", "IN_STOCK"),
            ("vr_remediation_status", "EXPIRED_DEFERRAL"),
        ):
            with self.subTest(column=column):
                self.assertIn(f" {column} = :", statement)
                self.assertNotIn(value, statement)
                self.assertIn(value, parameters.values())

    async def test_a_search_reads_only_active_entities_and_one_row_past_the_limit(self) -> None:
        await self.call("search_canonical_entities", {"limit": 7})
        statement, parameters = self.warehouse.statements[-1]
        # The view's own names: it has no record_status column, and holds a row
        # for every retired ID beside the entity's own.
        self.assertIn(" current_record_status = ", statement)
        self.assertIn(" enterprise_entity_id = current_enterprise_entity_id ", statement)
        self.assertNotIn("first_seen_at", statement)
        self.assertIn("ACTIVE", parameters.values())
        self.assertTrue(statement.rstrip().endswith("LIMIT 8"))
        self.assertIn("to_json(contributing_sources)", statement)
        self.assertNotIn("_attr_provenance", statement)

    def test_a_lookup_reads_any_id_and_no_status_of_a_relationship(self) -> None:
        gold = GoldViews.over_warehouse(self.warehouse.execute, "arch.90_gold")
        lookup = page((), 1, (SortKey("id"),))
        entity, _ = cast(UnityCatalogRepository, gold.entities).build(lookup)
        # A retired ID resolves to the entity it is now, so no own-row condition.
        self.assertNotIn("enterprise_entity_id = current_enterprise_entity_id", entity)
        self.assertIn("current_enterprise_entity_id AS surviving_enterprise_id", entity)
        self.assertIn("current_record_status AS record_status", entity)
        self.assertIn("pattern_role AS pattern_role", entity)
        self.assertIn("tbm_sub_tower AS tbm_sub_tower", entity)
        self.assertNotIn("first_seen_at", entity)
        relationships, _ = cast(UnityCatalogRepository, gold.relationships).build(lookup)
        # The current view has no status column; each of its rows is active.
        self.assertNotIn("record_status", relationships)

    async def test_rows_of_the_warehouse_are_decoded(self) -> None:
        self.warehouse.rows = [["false", "USD", "10.50", "2"], ["true", "USD", "1.00", "1"]]
        split = await self.call("get_finops_allocation", {})
        self.assertEqual(
            [
                (row["allocated"], row["actual_cost"], row["cost_records"])
                for row in split["by_currency"]
            ],
            [(True, "10.50", 2), (False, "1.00", 1)],
        )
        statement, parameters = self.warehouse.statements[-1]
        self.assertIn("GROUP BY is_unallocated, currency_code", statement)
        self.assertEqual(parameters["fiscal_period"], "")

    def test_a_gold_schema_that_is_not_a_schema_name_is_refused(self) -> None:
        for name in ("arch", "arch.gold; DROP", "Arch.Gold", "a.b.c"):
            with self.subTest(name=name), self.assertRaises(ConfigurationError):
                GoldViews.over_warehouse(self.warehouse.execute, name)


class TestResourcesAndPrompts(McpCase):
    async def test_the_three_resources_are_listed_and_read_as_json(self) -> None:
        listed = (await self.result("resources/list"))["resources"]
        self.assertEqual(
            [r["uri"] for r in listed], [ONTOLOGY_URI, ANOMALIES_URI, SURVIVORSHIP_URI]
        )
        self.assertEqual((await self.result("resources/templates/list"))["resourceTemplates"], [])
        documents: Dict[str, Any] = {}
        for resource in listed:
            (content,) = (await self.result("resources/read", {"uri": resource["uri"]}))["contents"]
            self.assertEqual(
                (content["uri"], content["mimeType"]), (resource["uri"], "application/json")
            )
            documents[resource["uri"]] = json.loads(content["text"])
        ontology = documents[ONTOLOGY_URI]
        self.assertFalse(ontology["identifiers_are_configured"])
        self.assertLessEqual(
            {"certifiedObjects", "vocabulary", "guardrails", "spaces"}, set(ontology)
        )
        anomalies = documents[ANOMALIES_URI]["anomalies"]
        self.assertEqual([a["anomaly_code"] for a in anomalies], list(ANOMALY_CODES))
        self.assertEqual(len(anomalies), 31)
        for anomaly in anomalies:
            self.assertTrue(anomaly["dama_dimensions"] and anomaly["severities"])
            self.assertTrue(anomaly["remediation_action"].endswith("."))
        governance = documents[SURVIVORSHIP_URI]
        self.assertIn("canonical_name", governance["survivorship"]["attribute_sources"])
        self.assertEqual(
            governance["csdm"]["class_domains"]["Business Application"], "Design and Planning"
        )

    async def test_the_ontology_names_the_configured_schemas(self) -> None:
        configured = server.build_server(
            seeded_data(), None, gold_schema="arch.90_gold", read_schema="arch.inventory"
        )
        answer = await configured.handle(request("resources/read", {"uri": ONTOLOGY_URI}), READER)
        answer = as_object(answer)
        text = answer["result"]["contents"][0]["text"]
        self.assertTrue(json.loads(text)["identifiers_are_configured"])
        self.assertIn("arch.90_gold.vw_canonical_entity_current", text)
        self.assertNotIn("example_catalog", text)

    async def test_an_unknown_resource_is_not_found(self) -> None:
        for params in ({"uri": "ardoq-sync://nothing"}, {"uri": 5}, {}):
            with self.subTest(params=params):
                self.assertEqual(
                    (await self.error("resources/read", params))["code"], RESOURCE_NOT_FOUND
                )

    def test_the_anomaly_catalogue_is_read_from_the_view_s_own_statement(self) -> None:
        catalogue = {a["anomaly_code"]: a for a in anomaly_catalogue()}
        self.assertEqual(set(catalogue), set(ANOMALY_CODES))
        self.assertEqual(catalogue["STALE_DISCOVERY_CI"]["dama_dimensions"], ["timeliness"])
        self.assertEqual(catalogue["CRITICAL_COMPLETENESS_GAP"]["severities"], ["HIGH"])

    async def test_the_three_prompts_are_listed_and_rendered(self) -> None:
        listed = (await self.result("prompts/list"))["prompts"]
        self.assertEqual(
            [p["name"] for p in listed],
            ["architecture_qa", "triage_drift_and_resiliency", "steward_dq_review"],
        )
        tools = set(self.server.tool_names)
        for prompt, arguments in (
            ("architecture_qa", {"question": "Which services run {on} AWS?"}),
            ("triage_drift_and_resiliency", {}),
            ("triage_drift_and_resiliency", {"scope": "aws"}),
            ("steward_dq_review", {"scope": "ServiceNow"}),
        ):
            with self.subTest(prompt=prompt):
                result = await self.result("prompts/get", {"name": prompt, "arguments": arguments})
                (message,) = result["messages"]
                self.assertEqual((message["role"], message["content"]["type"]), ("user", "text"))
                text = message["content"]["text"]
                self.assertIn("returned nothing", text)
                self.assertIn("attr_provenance", text)
                for value in arguments.values():
                    self.assertIn(value, text)
                # Every tool a prompt names is one the server offers.
                named = {word.strip(".,;:()") for word in text.split()} & (tools | {"start_sync"})
                self.assertTrue(named and named <= tools, named)
        steward = await self.result("prompts/get", {"name": "steward_dq_review"})
        text = steward["messages"][0]["content"]["text"]
        for code in ("CRITICAL_COMPLETENESS_GAP", "UNALLOCATED_FINOPS_COST", "ORPHAN_APM_DOG_TAG"):
            self.assertIn(code, text)
        self.assertIn(ANOMALIES_URI, text)

    async def test_prompt_arguments_are_checked(self) -> None:
        for params in (
            {"name": "nothing"},
            {"name": "architecture_qa"},
            {"name": "architecture_qa", "arguments": {"question": "q", "extra": "x"}},
            {"name": "architecture_qa", "arguments": {"question": 5}},
            {"name": "architecture_qa", "arguments": ["q"]},
        ):
            with self.subTest(params=params):
                self.assertEqual((await self.error("prompts/get", params))["code"], INVALID_PARAMS)


class TestFindingRowsAreBuiltOnce(unittest.TestCase):
    """An envelope of a hundred thousand findings is turned into rows once, not on
    every call, and a search copies only the rows it returns."""

    def setUp(self) -> None:
        self.built: List[Optional[str]] = []

    def build(self, envelope: Optional[Any]) -> List[Dict[str, Any]]:
        self.built.append(envelope.get("sha256") if envelope else None)
        return [{"kind": "drift", "n": n} for n in range(3)]

    def test_the_same_envelope_is_built_once(self) -> None:
        kept = findings.EnvelopeRows()
        first = kept.rows("drift", {"sha256": "a" * 64}, self.build)
        second = kept.rows("drift", {"sha256": "a" * 64}, self.build)
        self.assertIs(first, second)
        self.assertEqual(self.built, ["a" * 64])

    def test_a_newer_envelope_is_built_again(self) -> None:
        kept = findings.EnvelopeRows()
        kept.rows("drift", {"sha256": "a" * 64}, self.build)
        kept.rows("drift", {"sha256": "b" * 64}, self.build)
        self.assertEqual(self.built, ["a" * 64, "b" * 64])

    def test_categories_do_not_share_rows(self) -> None:
        kept = findings.EnvelopeRows()
        kept.rows("drift", {"sha256": "a" * 64}, self.build)
        kept.rows("policy", {"sha256": "a" * 64}, self.build)
        self.assertEqual(len(self.built), 2)

    def test_an_envelope_without_a_digest_is_never_kept(self) -> None:
        kept = findings.EnvelopeRows()
        for envelope in (None, {}, {"sha256": ""}, {"sha256": 7}):
            kept.rows("drift", envelope, self.build)
            kept.rows("drift", envelope, self.build)
        self.assertEqual(len(self.built), 8)

    def test_a_search_counts_every_match_and_copies_only_what_it_returns(self) -> None:
        rows = [{"kind": "Drift", "n": n} for n in range(50)]
        found = findings.matching(iter(rows), {"kind": "drift", "n": None}, 2)
        self.assertEqual(found["matched"], 50)
        self.assertTrue(found["truncated"])
        self.assertEqual(found["items"], rows[:2])
        found["items"][0]["n"] = "changed"
        self.assertEqual(rows[0]["n"], 0)


class TestFindings(unittest.TestCase):
    def test_drift_rows_have_the_columns_of_the_governed_view(self) -> None:
        view_columns = {name for name, _ in DRIFT_FINDINGS_VIEW.columns}
        rows = findings.drift_findings({"content": DRIFT_CONTENT})
        self.assertEqual(len(rows), 5)
        for row in rows:
            self.assertLessEqual(set(row), view_columns)
        self.assertEqual(
            {row["drift_kind"] for row in rows},
            {array.select["drift_kind"].strip("'") for array in DRIFT_FINDINGS_VIEW.arrays},
        )
        resiliency = next(r for r in rows if r["drift_kind"] == "resiliency")
        self.assertEqual(
            (resiliency["capability"], resiliency["declared_value"], resiliency["observed_value"]),
            ("multiZone", "true", "false"),
        )
        self.assertEqual(resiliency["ccc_control_ids"], ["CCC.Core.CN08"])
        # A finding written before CCC evidence existed reads as having none.
        unobservable = next(r for r in rows if r["drift_kind"] == "not_observable")
        self.assertIsNone(unobservable["ccc_control_ids"])

    def test_policy_rows_join_rule_violations_and_risk_breaches(self) -> None:
        rows = findings.policy_violations(
            {
                "content": {
                    "violations": [
                        {
                            "rule": "resiliency",
                            "severity": "error",
                            "message": "m",
                            "elementId": "db",
                            "cccControlIds": ["CCC.Core.CN08"],
                        }
                    ],
                    "riskPolicyViolations": [{"riskId": "R-1", "message": "no control"}, "junk"],
                }
            }
        )
        self.assertEqual(
            [(r["rule"], r["element_id"], r["risk_id"], r["ccc_control_ids"]) for r in rows],
            [
                ("resiliency", "db", None, ["CCC.Core.CN08"]),
                ("risk-mitigation", None, "R-1", None),
            ],
        )
        view_columns = {name for name, _ in POLICY_VIOLATIONS_VIEW.columns}
        for row in rows:
            self.assertLessEqual(set(row), view_columns)

    def test_an_envelope_is_signed_when_it_holds_a_signature(self) -> None:
        created = datetime(2026, 12, 1, tzinfo=timezone.utc)
        signed = build_envelope(DRIFT_CATEGORY, "x", {}, created, signing_key="k" * 32)
        unsigned = build_envelope(DRIFT_CATEGORY, "x", {}, created)
        self.assertTrue(as_object(findings.evidence_reference(signed))["signed"])
        self.assertFalse(as_object(findings.evidence_reference(unsigned))["signed"])
        # The key the store writes; "signature" is not one of an envelope's.
        self.assertNotIn("signature", signed)
        self.assertIsNone(findings.evidence_reference(None))

    def test_an_absent_or_malformed_envelope_yields_no_rows(self) -> None:
        for envelope in (None, {}, {"content": "text"}, {"content": {"exposures": "x"}}):
            with self.subTest(envelope=envelope):
                self.assertEqual(findings.drift_findings(envelope), [])
                self.assertEqual(findings.policy_violations(envelope), [])
                self.assertEqual(findings.threat_exposures(envelope), [])
        self.assertIsNone(findings.evidence_reference(None))
        exposure = findings.threat_exposures(
            {"content": {"exposures": [{"component": "c", "intel": "unknown"}], "objects": []}}
        )
        self.assertEqual((exposure[0]["component_id"], exposure[0]["cve_id"]), ("c", None))


class TestArchitectureModel(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.server = server.build_server(None, None, EXAMPLE_REPOSITORY)

    async def inspect(self, **arguments: Any) -> Tuple[Any, bool]:
        answer = await self.server.handle(
            request("tools/call", {"name": "inspect_architecture_model", "arguments": arguments}),
            READER,
        )
        answer = as_object(answer)
        result = answer["result"]
        return json.loads(result["content"][0]["text"]), result["isError"]

    async def test_every_section_of_the_example_repository_is_read(self) -> None:
        summary, failed = await self.inspect()
        self.assertFalse(failed)
        self.assertTrue(summary["valid"])
        self.assertGreater(summary["elements"], 5)
        self.assertGreater(summary["by_c4_level"]["Container"], 0)
        for section in ("systems", "containers", "components", "deployments", "risks"):
            with self.subTest(section=section):
                found, failed = await self.inspect(section=section, limit=200)
                self.assertFalse(failed)
                self.assertTrue(found["items"])
                self.assertEqual(found["matched"], len(found["items"]))
        cut, _ = await self.inspect(section="containers", limit=1)
        self.assertEqual((len(cut["items"]), cut["truncated"]), (1, True))
        patterns, failed = await self.inspect(section="patterns")
        self.assertFalse(failed)
        self.assertIn("pattern_conformance", patterns)
        self.assertIsInstance(patterns["passed"], bool)

    async def test_a_model_that_is_not_valid_is_reported_by_the_tool(self) -> None:
        broken = server.build_server(None, None, str(REPO_ROOT / "pyproject.toml"))
        answer = await broken.handle(
            request("tools/call", {"name": "inspect_architecture_model"}), READER
        )
        answer = as_object(answer)
        self.assertTrue(answer["result"]["isError"])
        self.assertIn("not valid", answer["result"]["content"][0]["text"])

    def test_the_model_is_parsed_once_until_one_of_its_files_changes(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            model = shutil.copytree(EXAMPLE_REPOSITORY, Path(folder) / "model")
            reads: List[str] = []
            read = architecture_model._read

            def counted(path: str) -> Any:
                reads.append(path)
                return read(path)

            with patch.object(architecture_model, "_read", counted):
                for section in ("summary", "systems", "risks", "patterns", "patterns"):
                    architecture_model.inspect(str(model), section, 50, date(2026, 12, 1))
                self.assertEqual(len(reads), 1)
                # A file added, one removed and one saved again each change the model.
                added = model / "09-decisions" / "extra.txt"
                added.write_text("x", encoding="utf-8")
                architecture_model.inspect(str(model), "summary", 50, date(2026, 12, 1))
                self.assertEqual(len(reads), 2)
                added.unlink()
                architecture_model.inspect(str(model), "summary", 50, date(2026, 12, 1))
                self.assertEqual(len(reads), 3)
                saved = next(p for p in sorted(model.rglob("*.yaml")))
                os.utime(saved, ns=(1, saved.stat().st_mtime_ns + 1_000_000_000))
                architecture_model.inspect(str(model), "summary", 50, date(2026, 12, 1))
                self.assertEqual(len(reads), 4)

    def test_what_the_loader_never_reads_does_not_change_the_model(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            model = shutil.copytree(EXAMPLE_REPOSITORY, Path(folder) / "model")
            before = architecture_model.fingerprint(str(model))
            (model / ".git").mkdir()
            (model / ".git" / "index").write_text("x", encoding="utf-8")
            (model / ".editor.swp").write_text("x", encoding="utf-8")
            self.assertEqual(architecture_model.fingerprint(str(model)), before)
            # A symlink is one the loader refuses, so it must be seen: by itself, and
            # a dangling one is no reason for the model not to be read.
            os.symlink(model / "missing.yaml", model / "07-interfaces" / "linked.yaml")
            self.assertNotEqual(architecture_model.fingerprint(str(model)), before)
            with self.assertRaises(ToolError) as refused:
                architecture_model.inspect(str(model), "summary", 50, date(2026, 12, 1))
            self.assertIn("not valid", str(refused.exception))

    def test_a_specification_beside_a_manifest_file_is_part_of_the_model(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            spec = Path(folder) / "specs" / "api.yaml"
            spec.parent.mkdir()
            spec.write_text("openapi: 3.1.0", encoding="utf-8")
            manifest = Path(folder) / "architecture.json"
            manifest.write_text(
                json.dumps(
                    {
                        "schemaVersion": 2,
                        "components": [
                            {
                                "id": "api",
                                "name": "Api",
                                "type": "Application",
                                "c4Level": "Container",
                            }
                        ],
                        "interfaces": [
                            {
                                "id": "api-rest",
                                "elementId": "api",
                                "kind": "api",
                                "exposure": "internal",
                                "protocol": "HTTPS",
                                "specPath": "specs/api.yaml",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            day = date(2026, 12, 1)
            self.assertTrue(architecture_model.inspect(str(manifest), "summary", 50, day)["valid"])
            # The manifest itself is as it was; the loader would now refuse it.
            spec.unlink()
            with self.assertRaises(ToolError) as refused:
                architecture_model.inspect(str(manifest), "summary", 50, day)
            self.assertIn("specPath", str(refused.exception))
            spec.write_text("openapi: 3.1.0", encoding="utf-8")
            self.assertTrue(architecture_model.inspect(str(manifest), "summary", 50, day)["valid"])

    def test_a_model_that_is_not_valid_is_read_again_once_it_is_corrected(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            manifest = Path(folder) / "model.json"
            manifest.write_text("{", encoding="utf-8")
            with self.assertRaises(ToolError):
                architecture_model.inspect(str(manifest), "summary", 50, date(2026, 12, 1))
            with self.assertRaises(ToolError):
                architecture_model.inspect(str(manifest), "summary", 50, date(2026, 12, 1))
        with self.assertRaises(ToolError) as gone:
            architecture_model.inspect(str(manifest), "summary", 50, date(2026, 12, 1))
        self.assertIn("cannot be read", str(gone.exception))

    async def test_the_calm_sections_of_a_source_without_calm_are_empty(self) -> None:
        summary, _ = await self.inspect()
        self.assertIsNone(summary["calm_version"])
        for section in ("flows", "controls"):
            with self.subTest(section=section):
                found, failed = await self.inspect(section=section)
                self.assertFalse(failed)
                self.assertEqual((found["items"], found["matched"]), ([], 0))

    def test_a_file_a_calm_document_names_is_part_of_the_model(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            spec = Path(folder) / "specs" / "api.yaml"
            spec.parent.mkdir()
            spec.write_text("openapi: 3.1.0", encoding="utf-8")
            document = Path(folder) / "shop.calm.json"
            document.write_text(
                json.dumps(
                    {
                        "$schema": "https://calm.finos.org/release/1.3/meta/calm.json",
                        "nodes": [
                            {
                                "unique-id": "api",
                                "node-type": "service",
                                "name": "Api",
                                "description": "",
                                "interfaces": [
                                    {
                                        "unique-id": "api-spec",
                                        "definition-url": "specs/api.yaml",
                                        "config": {},
                                    }
                                ],
                            }
                        ],
                        "relationships": [],
                        "flows": [],
                    }
                ),
                encoding="utf-8",
            )
            # The interface has no protocol unless a connection gives it one.
            day = date(2026, 12, 3)
            with self.assertRaises(ToolError):
                architecture_model.inspect(str(document), "summary", 50, day)
            raw = json.loads(document.read_text(encoding="utf-8"))
            raw["nodes"].append(
                {"unique-id": "web", "node-type": "webclient", "name": "Web", "description": ""}
            )
            raw["relationships"].append(
                {
                    "unique-id": "web-to-api",
                    "protocol": "HTTPS",
                    "relationship-type": {
                        "connects": {
                            "source": {"node": "web"},
                            "destination": {"node": "api", "interfaces": ["api-spec"]},
                        }
                    },
                }
            )
            document.write_text(json.dumps(raw), encoding="utf-8")
            reads: List[str] = []
            read = architecture_model._read

            def counted(path: str) -> Any:
                reads.append(path)
                return read(path)

            with patch.object(architecture_model, "_read", counted):
                summary = architecture_model.inspect(str(document), "summary", 50, day)
                self.assertEqual(summary["calm_version"], "1.3")
                architecture_model.inspect(str(document), "summary", 50, day)
                self.assertEqual(len(reads), 1)
                # The specification lies outside the fingerprint's walk of one file.
                os.utime(spec, ns=(1, spec.stat().st_mtime_ns + 1_000_000_000))
                architecture_model.inspect(str(document), "summary", 50, day)
                self.assertEqual(len(reads), 2)
                spec.unlink()
                with self.assertRaises(ToolError):
                    architecture_model.inspect(str(document), "summary", 50, day)

    def test_the_watched_file_status_sees_a_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            present = Path(folder) / "a.txt"
            present.write_text("x", encoding="utf-8")
            names = (str(present), str(Path(folder) / "missing.txt"))
            before = architecture_model.file_status(names)
            present.unlink()
            self.assertNotEqual(architecture_model.file_status(names), before)

    @staticmethod
    def calm_document(folder: str, flows: int = 0) -> Path:
        """A CALM document whose database control takes its configuration from a file."""
        config = Path(folder) / "backup.json"
        config.write_text(json.dumps({"backupRetentionDays": 35}), encoding="utf-8")
        cn14 = "https://ccc.finos.org/catalogs/core/core/controls/v2025.10/CCC.Core.CN14"
        document = Path(folder) / "shop.calm.json"
        document.write_text(
            json.dumps(
                {
                    "$schema": "https://calm.finos.org/release/1.3/meta/calm.json",
                    "nodes": [
                        {
                            "unique-id": "api",
                            "node-type": "service",
                            "name": "Api",
                            "description": "",
                        },
                        {
                            "unique-id": "db",
                            "node-type": "database",
                            "name": "Db",
                            "description": "",
                            "controls": {
                                "backups": {
                                    "description": "Back up.",
                                    "requirements": [
                                        {"requirement-url": cn14, "config-url": "backup.json"}
                                    ],
                                }
                            },
                        },
                    ],
                    "relationships": [
                        {
                            "unique-id": "api-to-db",
                            "protocol": "JDBC",
                            "relationship-type": {
                                "connects": {
                                    "source": {"node": "api"},
                                    "destination": {"node": "db"},
                                }
                            },
                        }
                    ],
                    "flows": [
                        {
                            "unique-id": f"flow-{index}",
                            "name": f"Flow {index}",
                            "description": f"What flow {index} does.",
                            "transitions": [
                                {
                                    "relationship-unique-id": "api-to-db",
                                    "sequence-number": sequence,
                                    "description": f"Step {sequence}",
                                }
                                for sequence in (1, 2, 3)
                            ],
                        }
                        for index in range(flows)
                    ],
                }
            ),
            encoding="utf-8",
        )
        return document

    def test_a_configuration_file_a_calm_control_names_is_part_of_the_model(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            document = self.calm_document(folder)
            config = Path(folder) / "backup.json"
            day = date(2026, 12, 3)
            reads: List[str] = []
            read = architecture_model._read

            def counted(path: str) -> Any:
                reads.append(path)
                return read(path)

            with patch.object(architecture_model, "_read", counted):
                architecture_model.inspect(str(document), "summary", 50, day)
                architecture_model.inspect(str(document), "summary", 50, day)
                self.assertEqual(len(reads), 1)
                config.write_text(json.dumps({"backupRetentionDays": 7}), encoding="utf-8")
                os.utime(config, ns=(1, config.stat().st_mtime_ns + 1_000_000_000))
                architecture_model.inspect(str(document), "summary", 50, day)
                self.assertEqual(len(reads), 2)

    def test_a_calm_file_changed_while_the_model_is_read_is_read_again(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            document = self.calm_document(folder)
            config = Path(folder) / "backup.json"
            day = date(2026, 12, 3)
            reads: List[str] = []
            read = architecture_model._read

            def changed_after_reading(path: str) -> Any:
                reads.append(path)
                parsed = read(path)
                if len(reads) == 1:
                    # Saved after the loader read it, before its status is taken.
                    os.utime(config, ns=(1, config.stat().st_mtime_ns + 1_000_000_000))
                return parsed

            with patch.object(architecture_model, "_read", changed_after_reading):
                architecture_model.inspect(str(document), "summary", 50, day)
                architecture_model.inspect(str(document), "summary", 50, day)
                self.assertEqual(len(reads), 2)
                architecture_model.inspect(str(document), "summary", 50, day)
                self.assertEqual(len(reads), 2)

    def test_flows_and_their_messages_are_cut_to_the_limit(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            document = self.calm_document(folder, flows=3)
            found = architecture_model.inspect(str(document), "flows", 2, date(2026, 12, 3))
        self.assertEqual((found["matched"], found["truncated"]), (3, True))
        self.assertEqual([flow["id"] for flow in found["items"]], ["flow-0", "flow-1"])
        # The limit bounds the messages of the whole answer, not each flow's.
        self.assertEqual(
            [[m["sequence"] for m in flow["messages"]] for flow in found["items"]], [[1, 2], []]
        )
        for flow in found["items"]:
            self.assertEqual((flow["message_count"], flow["messages_truncated"]), (3, True))

    def test_the_messages_of_all_flows_shown_never_pass_the_limit(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            document = self.calm_document(folder, flows=3)
            found = architecture_model.inspect(str(document), "flows", 200, date(2026, 12, 3))
            capped = architecture_model.inspect(str(document), "flows", 7, date(2026, 12, 3))
        self.assertEqual(sum(len(flow["messages"]) for flow in found["items"]), 9)
        self.assertFalse(any(flow["messages_truncated"] for flow in found["items"]))
        self.assertEqual([len(flow["messages"]) for flow in capped["items"]], [3, 3, 1])
        self.assertEqual(
            [flow["messages_truncated"] for flow in capped["items"]], [False, False, True]
        )

    def test_the_inspection_takes_the_day_it_is_given(self) -> None:

        early = architecture_model.inspect(EXAMPLE_REPOSITORY, "patterns", 50, date(2026, 1, 1))
        self.assertIn("violations", early)


class TestConfiguration(unittest.TestCase):
    def test_nothing_to_serve_is_refused(self) -> None:
        with self.assertRaises(ConfigurationError):
            server.configured_server({}, dev_seeded=False, architecture_path=None)
        with self.assertRaises(ConfigurationError):
            server.configured_server(
                {"ARDOQ_API_DATABRICKS_HOST": "https://adb-1.2.azuredatabricks.net"},
                dev_seeded=True,
                architecture_path=None,
            )
        with self.assertRaises(ConfigurationError):
            server.configured_server({}, dev_seeded=False, architecture_path="/no/such/path")

    def test_seeded_and_model_only_servers_are_built(self) -> None:
        seeded, closers = server.configured_server({}, True, None)
        self.assertEqual((set(seeded.tool_names), tuple(closers)), (DATA_TOOLS, ()))
        from_env, _ = server.configured_server(
            {"ARDOQ_MCP_ARCHITECTURE_PATH": EXAMPLE_REPOSITORY}, False, None
        )
        self.assertEqual(from_env.tool_names, ["inspect_architecture_model"])

    def test_the_databricks_settings_build_a_warehouse_reader(self) -> None:
        env = {
            "ARDOQ_API_DATABRICKS_HOST": "https://adb-1234567890123456.7.azuredatabricks.net",
            "ARDOQ_API_SQL_WAREHOUSE_ID": "abcdef0123456789",
            "ARDOQ_API_UNITY_CATALOG_SCHEMA": "arch.inventory",
            "ARDOQ_API_CANONICAL_GOLD_SCHEMA": "arch.90_gold",
        }
        with (
            patch("azure.identity.DefaultAzureCredential"),
            patch.object(server, "SqlWarehouseClient") as warehouse,
        ):
            built, closers = server.configured_server(env, False, None)
            self.assertEqual(set(built.tool_names), DATA_TOOLS)
            self.assertEqual(list(closers), [warehouse.return_value.close])
            self.assertEqual(
                warehouse.call_args.args[:2], (env["ARDOQ_API_DATABRICKS_HOST"], "abcdef0123456789")
            )
            for key, bad in (
                ("ARDOQ_API_UNITY_CATALOG_SCHEMA", "inventory"),
                ("ARDOQ_API_CANONICAL_GOLD_SCHEMA", "gold"),
                ("ARDOQ_API_SQL_WAREHOUSE_ID", "../x"),
                ("ARDOQ_API_DATABRICKS_HOST", "http://adb.example.com"),
            ):
                with self.subTest(key=key), self.assertRaises(ConfigurationError):
                    server.configured_server({**env, key: bad}, False, None)

    def test_a_workspace_outside_azure_is_read_as_its_service_principal(self) -> None:
        env = {
            "ARDOQ_API_DATABRICKS_HOST": "https://dbc-1a2b3c4d-5e6f.cloud.databricks.com",
            "ARDOQ_API_SQL_WAREHOUSE_ID": "abcdef0123456789",
            "ARDOQ_API_UNITY_CATALOG_SCHEMA": "arch.inventory",
        }
        client = {
            "ARDOQ_API_DATABRICKS_CLIENT_ID": "client",
            "ARDOQ_API_DATABRICKS_CLIENT_SECRET": "s" * 8,
        }
        with patch.object(server, "SqlWarehouseClient") as warehouse:
            server.configured_server({**env, **client}, False, None)
            credential = warehouse.call_args.args[2]
            self.assertIsInstance(credential, DatabricksOAuthCredential)
            credential.close()
            with self.assertRaises(ConfigurationError):
                server.configured_server(env, False, None)

    def test_the_local_caller_reads_exposures_only_when_allowed(self) -> None:
        self.assertEqual(server.local_caller({}).scopes, {"sync.read"})
        for value in ("false", "yes", "1", ""):
            self.assertNotIn(
                "intel.read", server.local_caller({"ARDOQ_MCP_ALLOW_EXPOSURES": value}).scopes
            )
        allowed = server.local_caller({"ARDOQ_MCP_ALLOW_EXPOSURES": " TRUE "})
        self.assertEqual(allowed.scopes, {"sync.read", "intel.read"})

    def test_a_local_model_is_served_without_the_web_framework(self) -> None:
        # In a process of its own: this one has already imported the framework.
        script = (
            "import asyncio, json, sys\n"
            "for name in ('fastapi', 'starlette', 'uvicorn', 'anyio'):\n"
            "    sys.modules[name] = None\n"
            "from ardoq_sync.mcp import server\n"
            "from ardoq_sync.mcp.protocol import Caller\n"
            "built, _ = server.configured_server({}, False, sys.argv[1])\n"
            "call = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',\n"
            "        'params': {'name': 'inspect_architecture_model', 'arguments': {}}}\n"
            "answer = asyncio.run(built.handle(call, Caller('local', frozenset({'sync.read'}))))\n"
            "print(json.dumps(answer['result']['isError']))\n"
            "try:\n"
            "    server.configured_server({}, True, None)\n"
            "except Exception as e:\n"
            "    print(type(e).__name__, e)\n"
            "loaded = [m for m in sys.modules if m.split('.')[0] in ('fastapi', 'starlette')\n"
            "          and sys.modules[m] is not None]\n"
            "print(json.dumps(loaded))\n"
            "engine = ('ardoq_sync.sync.calm_identity', 'ardoq_sync.sync.aligner',\n"
            "          'ardoq_sync.sync.client', 'ardoq_sync.sync.multi_client',\n"
            "          'ardoq_sync.sync.manager', 'ardoq_sync.sync.backup',\n"
            "          'ardoq_sync.connectors.architecture_as_code',\n"
            "          'ardoq_sync.config', 'ardoq_sync.settings_sources')\n"
            "# Any connector module but the package and two vocabularies that hold no\n"
            "# client: servicenow_records, which the canonical model has always read,\n"
            "# and active_placement, whose state words servicenow_records reads.\n"
            "vocabulary = ('ardoq_sync.connectors', 'ardoq_sync.connectors.servicenow_records',\n"
            "              'ardoq_sync.connectors.active_placement')\n"
            "readers = [m for m in sys.modules\n"
            "           if m.startswith('ardoq_sync.connectors')\n"
            "           and m not in vocabulary and sys.modules[m] is not None]\n"
            "print(json.dumps(sorted([m for m in sys.modules if m in engine] + readers)))\n"
        )
        done = subprocess.run(  # noqa: S603
            [sys.executable, "-c", script, EXAMPLE_REPOSITORY],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        served, refused, loaded, engine = done.stdout.strip().splitlines()
        self.assertEqual(served, "false")
        # Not even indirectly: nothing that writes to Ardoq is loaded by serving a model.
        self.assertEqual(engine, "[]")
        # Seeded data is read through the API's query layer, which needs the extra.
        self.assertTrue(refused.startswith("ConfigurationError "), refused)
        self.assertIn("pip install 'ardoq-sync[api]'", refused)
        self.assertEqual(loaded, "[]")

    def test_seeded_data_is_served_without_the_engine(self) -> None:
        # In a process of its own, so what the data tools load is all that is loaded.
        script = (
            "import asyncio, json, sys\n"
            "from ardoq_sync.mcp import server\n"
            "from ardoq_sync.mcp.protocol import Caller\n"
            "built, _ = server.configured_server({}, True, None)\n"
            "caller = Caller('local', frozenset({'sync.read'}))\n"
            "failed = []\n"
            "for name in ('list_app_site_rotations', 'get_app_site_rotation_compliance'):\n"
            "    call = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',\n"
            "            'params': {'name': name, 'arguments': {}}}\n"
            "    failed.append(asyncio.run(built.handle(call, caller))['result']['isError'])\n"
            "print(json.dumps(failed))\n"
            "engine = ('ardoq_sync.main', 'ardoq_sync.config', 'ardoq_sync.settings_sources',\n"
            "          'ardoq_sync.engine_settings', 'ardoq_sync.utils.secrets',\n"
            "          'ardoq_sync.canonical.settings', 'ardoq_sync.canonical.orchestrator',\n"
            "          'ardoq_sync.sync.manager', 'ardoq_sync.sync.client',\n"
            "          'ardoq_sync.sync.multi_client', 'ardoq_sync.sync.backup',\n"
            "          'ardoq_sync.sync.aligner', 'ardoq_sync.sync.calm_identity',\n"
            "          'ardoq_sync.sync.rotation_posture')\n"
            "vocabulary = ('ardoq_sync.connectors', 'ardoq_sync.connectors.servicenow_records',\n"
            "              'ardoq_sync.connectors.active_placement')\n"
            "loaded = [m for m in sys.modules if sys.modules[m] is not None and (\n"
            "    m in engine\n"
            "    or (m.startswith('ardoq_sync.connectors') and m not in vocabulary))]\n"
            "print(json.dumps(sorted(loaded)))\n"
        )
        done = subprocess.run(  # noqa: S603
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        failed, loaded = done.stdout.strip().splitlines()
        self.assertEqual(failed, "[false, false]")
        # Not even indirectly: the data tools load no engine setting, secret or Ardoq client.
        self.assertEqual(loaded, "[]")

    def test_the_command_names_the_extra_when_pydantic_is_missing(self) -> None:
        with self.assertRaises(ConfigurationError) as refused:
            mcp_package.require_api_extra(("pydantic", "no_such_module_of_the_api_extra"))
        self.assertIn("no_such_module_of_the_api_extra", str(refused.exception))
        self.assertIn("pip install 'ardoq-sync[api]'", str(refused.exception))
        self.assertNotIn("pydantic,", str(refused.exception))
        stderr = io.StringIO()
        with (
            patch.object(mcp_package, "REQUIRED_MODULES", ("no_such_module_of_the_api_extra",)),
            patch.object(mcp_package.require_api_extra, "__defaults__", (("no_such_module",),)),
            patch("sys.stderr", stderr),
        ):
            self.assertEqual(mcp_package.main([]), 1)
        self.assertIn("Cannot start the MCP server", stderr.getvalue())
        self.assertIn("pip install 'ardoq-sync[api]'", stderr.getvalue())

    def test_the_command_runs_the_server_when_the_extra_is_installed(self) -> None:
        with patch.object(server, "main", return_value=7) as serve:
            self.assertEqual(mcp_package.main(["--dev-seeded"]), 7)
        serve.assert_called_once_with(["--dev-seeded"])

    def test_the_package_s_command_is_the_one_installed(self) -> None:
        project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(project["project"]["scripts"]["ardoq-sync-mcp"], "ardoq_sync.mcp:main")

    def test_main_refuses_to_start_with_nothing_to_serve(self) -> None:
        with (
            patch.dict("os.environ", {}, clear=True),
            self.assertLogs("ardoq_sync.mcp.server", "ERROR"),
        ):
            self.assertEqual(server.main([]), 1)


class TestWhatThePackageMayImport(unittest.TestCase):
    FORBIDDEN_MODULES = (
        "ardoq_sync.sync.manager",
        "ardoq_sync.sync.client",
        "ardoq_sync.sync.multi_client",
        "ardoq_sync.sync.backup",
        "ardoq_sync.settings_sources",
        "ardoq_sync.config",
        "ardoq_sync.main",
        "ardoq_sync.migration",
        "ardoq_sync.store.databricks_jobs",
        "ardoq_sync.store.databricks",
        # Renames components in Ardoq by their _id.
        "ardoq_sync.sync.calm_identity",
        "ardoq_sync.sync.aligner",
        # Read Ardoq for the readiness evidence; the tool reads only what they wrote.
        "ardoq_sync.sync.ardoq_readiness",
        "ardoq_sync.sync.ardoq_reports",
    )
    FORBIDDEN_NAMES = {
        "SyncManager",
        "ArdoqClient",
        "ArdoqMultiClient",
        "SecretsManager",
        "DatabricksJobsClient",
        "BackupManager",
        "MigrationManager",
    }

    def test_no_module_imports_the_engine_its_secrets_or_a_job_trigger(self) -> None:
        modules = sorted(PACKAGE.glob("*.py"))
        self.assertEqual(
            [m.name for m in modules],
            [
                "__init__.py",
                "architecture_model.py",
                "ardoq_readiness.py",
                "findings.py",
                "gold_queries.py",
                "http_transport.py",
                "prompts.py",
                "protocol.py",
                "resources.py",
                "server.py",
                "tools.py",
            ],
        )
        for module in modules:
            tree = ast.parse(module.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                imported: List[str] = []
                if isinstance(node, ast.ImportFrom) and node.module:
                    imported = [node.module] + [f"{node.module}.{a.name}" for a in node.names]
                    names = {alias.name for alias in node.names}
                elif isinstance(node, ast.Import):
                    imported = [alias.name for alias in node.names]
                    names = set[str]()
                else:
                    continue
                with self.subTest(module=module.name, line=node.lineno):
                    self.assertFalse(
                        [m for m in imported if m.startswith(self.FORBIDDEN_MODULES)], imported
                    )
                    self.assertFalse(names & self.FORBIDDEN_NAMES)
                    # No connector at all: the offline architecture model is read
                    # through ardoq_sync.architecture, which holds no client.
                    self.assertFalse(
                        [m for m in imported if m.startswith("ardoq_sync.connectors")], imported
                    )

    def test_no_statement_writes(self) -> None:
        writes = ("INSERT ", "UPDATE ", "DELETE ", "MERGE ", "CREATE ", "DROP ", "ALTER ", "GRANT ")
        for module in sorted(PACKAGE.glob("*.py")):
            for node in ast.walk(ast.parse(module.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    with self.subTest(module=module.name, line=node.lineno):
                        self.assertFalse(node.value.lstrip().upper().startswith(writes))


if __name__ == "__main__":
    unittest.main()


class TestSiteRotationTools(McpCase):
    """The two rotation tools (ADR 0033): read with sync.read, bounded, read-only."""

    async def test_rotations_are_listed_newest_first_and_filtered(self) -> None:
        listed, failed = await self.call("list_app_site_rotations")
        self.assertFalse(failed)
        self.assertEqual(
            [item["rotation_type"] for item in listed["items"]],
            ["ESXI_HOST_ROTATION", "REGION_FAILOVER"],
        )
        self.assertFalse(listed["has_more"])
        for arguments, expected in (
            ({"dog_tag_apm": "APM00001"}, ["REGION_FAILOVER"]),
            ({"rotation_type": "ESXI_HOST_ROTATION"}, ["ESXI_HOST_ROTATION"]),
            ({"to_site": "eu-central-1"}, ["REGION_FAILOVER"]),
            ({"rotation_type": "ZONE_ROTATION"}, []),
        ):
            with self.subTest(arguments=arguments):
                found, _ = await self.call("list_app_site_rotations", arguments)
                self.assertEqual([item["rotation_type"] for item in found["items"]], expected)

    async def test_the_row_limit_holds_and_says_when_more_match(self) -> None:
        one, _ = await self.call("list_app_site_rotations", {"limit": 1})
        self.assertEqual(len(one["items"]), 1)
        self.assertTrue(one["has_more"])

    async def test_compliance_is_read_by_application_and_by_status(self) -> None:
        everyone, failed = await self.call("get_app_site_rotation_compliance")
        self.assertFalse(failed)
        self.assertEqual(
            [
                (item["dog_tag_apm"], item["rotation_compliance_status"])
                for item in everyone["items"]
            ],
            [("APM00001", "COMPLIANT"), ("APM00002", "OVERDUE")],
        )
        for arguments, expected in (
            ({"dog_tag_apm": "APM00002"}, ["APM00002"]),
            ({"rotation_compliance_status": "OVERDUE"}, ["APM00002"]),
            ({"application_criticality": "TIER_1"}, ["APM00001"]),
            ({"rotation_compliance_status": "DUE_SOON"}, []),
        ):
            with self.subTest(arguments=arguments):
                found, _ = await self.call("get_app_site_rotation_compliance", arguments)
                self.assertEqual([item["dog_tag_apm"] for item in found["items"]], expected)

    async def test_sync_read_is_enough_and_intel_read_shows_nothing_more(self) -> None:
        for name in ("list_app_site_rotations", "get_app_site_rotation_compliance"):
            reader, failed = await self.call(name, None, READER)
            self.assertFalse(failed)
            analyst, _ = await self.call(name, None, ANALYST)
            self.assertEqual(reader, analyst)
            self.assertNotIn("withheld", json.dumps(reader))

    async def test_without_a_gold_schema_the_tools_say_so(self) -> None:
        self.server = server.build_server(seeded_data(), None)
        for name in ("list_app_site_rotations", "get_app_site_rotation_compliance"):
            answer, failed = await self.call(name)
            self.assertTrue(failed)
            self.assertIn("Gold schema is not configured", json.dumps(answer))
