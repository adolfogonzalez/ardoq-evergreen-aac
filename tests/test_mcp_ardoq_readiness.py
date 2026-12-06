"""The MCP tool get_ardoq_use_case_readiness (ADR 0031): the catalogue's use cases
with what the newest readiness result found, over seeded data and over
``v_evidence_ardoq_readiness`` run on DuckDB."""

import json
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from test_api_ardoq_readiness import DuckDbWarehouse

from ardoq_sync.api.service.data import (
    READINESS_CATEGORY,
    DataSource,
    ServiceData,
    readiness_check_id,
)
from ardoq_sync.api.service.unity_catalog_data import UnityCatalogData
from ardoq_sync.architecture.ardoq_blueprint import requirement_for
from ardoq_sync.architecture.ardoq_judgement import (
    STATUS_PRESENT,
    STATUSES,
    judge_reports,
    unconfigured_workspace,
    unreachable_workspace,
)
from ardoq_sync.architecture.ardoq_use_cases import (
    EXPECTED_REPORT_NAMES,
    USE_CASE_IDS,
    USE_CASES,
)
from ardoq_sync.mcp import server
from ardoq_sync.mcp.ardoq_readiness import NOT_PRESENT
from ardoq_sync.mcp.protocol import INVALID_PARAMS, Caller
from ardoq_sync.utils.json_types import is_json_object

TOOL = "get_ardoq_use_case_readiness"
READER = Caller("reader", frozenset({"sync.read"}))
HOSTILE = "uat' OR 1=1 --"


def as_object(value: object) -> Dict[str, Any]:
    if not is_json_object(value):
        raise AssertionError(f"not an object: {value!r}")
    return value


def expected(
    checks: Sequence[Dict[str, Any]], use_case: Optional[str], environment: Optional[str]
) -> Tuple[Dict[str, Dict[str, int]], List[str]]:
    """The counts by environment and the IDs of the checks not present, in the
    tool's order, worked out from the checks themselves."""
    chosen = [
        check
        for check in checks
        if (use_case is None or use_case in check["use_cases"])
        and (environment is None or check["environment"] == environment)
    ]
    counts: Dict[str, Dict[str, int]] = {}
    for check in chosen:
        counts.setdefault(check["environment"], dict.fromkeys(STATUSES, 0))[check["status"]] += 1
    gaps = sorted(
        (check for check in chosen if check["status"] != STATUS_PRESENT),
        key=lambda check: (
            check["environment"],
            check["workspace_role"],
            check["kind"],
            check["name"],
            readiness_check_id(check),
        ),
    )
    return dict(sorted(counts.items())), [readiness_check_id(check) for check in gaps]


class ToolCase(unittest.IsolatedAsyncioTestCase):
    def serve(self, data: DataSource) -> None:
        self.server = server.build_server(data, None)

    async def reply(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        message = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": TOOL, "arguments": arguments},
        }
        return as_object(await self.server.handle(message, READER))

    async def call(self, **arguments: Any) -> Tuple[Dict[str, Any], bool]:
        reply = await self.reply(arguments)
        self.assertNotIn("error", reply, reply)
        (content,) = reply["result"]["content"]
        return as_object(json.loads(content["text"])), bool(reply["result"]["isError"])

    async def assert_matches(
        self, checks: Sequence[Dict[str, Any]], use_case: Optional[str], environment: Optional[str]
    ) -> None:
        arguments: Dict[str, Any] = {"limit": 200}
        if use_case:
            arguments["use_case"] = use_case
        if environment:
            arguments["environment"] = environment
        answer, failed = await self.call(**arguments)
        self.assertFalse(failed, answer)
        counts, gaps = expected(checks, use_case, environment)
        self.assertEqual(answer["environments"], counts)
        self.assertEqual([item["id"] for item in answer["not_present"]["items"]], gaps)
        self.assertFalse(answer["not_present"]["has_more"])


class TestSeeded(ToolCase):
    def setUp(self) -> None:
        self.data = ServiceData.seeded(catalog_items_per_source=5)
        self.serve(self.data)
        latest = self.data._latest_readiness()
        assert latest is not None
        self.checks = latest[1]

    async def test_every_use_case_is_listed_with_the_newest_result(self) -> None:
        answer, failed = await self.call()
        self.assertFalse(failed)
        self.assertEqual([entry["id"] for entry in answer["use_cases"]], list(USE_CASE_IDS))
        first = answer["use_cases"][0]
        self.assertEqual(
            set(first), {"id", "name", "solution", "audiences", "workspaces", "fields", "reports"}
        )
        self.assertEqual(first["fields"], list(USE_CASES[0].fields))
        self.assertEqual(
            answer["result"]["summary"],
            {"present": 13, "missing": 1, "ambiguous": 0, "unreachable": 0, "not_configured": 1},
        )
        self.assertEqual(set(answer["environments"]), {"production", "uat"})
        items = answer["not_present"]["items"]
        self.assertEqual(
            [(item["environment"], item["status"]) for item in items],
            [("production", "missing"), ("uat", "not_configured")],
        )
        self.assertEqual(items[0]["name"], EXPECTED_REPORT_NAMES[-1])
        self.assertTrue(all(item["status"] in NOT_PRESENT for item in items))

    async def test_each_use_case_and_environment_counts_only_what_it_needs(self) -> None:
        for use_case in (None, *USE_CASE_IDS):
            for environment in (None, "production", "uat", "qa"):
                with self.subTest(use_case=use_case, environment=environment):
                    await self.assert_matches(self.checks, use_case, environment)

    async def test_an_environment_label_of_the_api_names_the_same_checks(self) -> None:
        by_name, _ = await self.call(environment="uat", limit=200)
        by_label, failed = await self.call(environment="UAT", limit=200)
        self.assertFalse(failed)
        self.assertEqual(by_label["environments"], by_name["environments"])
        self.assertEqual(by_label["not_present"], by_name["not_present"])
        self.assertEqual(set(by_label["environments"]), {"uat"})

    async def test_the_limit_bounds_the_checks_returned(self) -> None:
        answer, _ = await self.call(limit=1)
        self.assertEqual(len(answer["not_present"]["items"]), 1)
        self.assertTrue(answer["not_present"]["has_more"])
        self.assertEqual(answer["environments"]["uat"]["not_configured"], 1)

    async def test_an_unknown_use_case_is_refused(self) -> None:
        answer, failed = await self.call(use_case="UC-99")
        self.assertTrue(failed)
        self.assertIn("Unknown use case: UC-99", json.dumps(answer))
        for arguments in (
            {"use_case": "uc-01"},
            {"use_case": "UC-1"},
            {"use_case": "UC-001"},
            {"use_case": 1},
            {"useCase": "UC-01"},
            {"environment": ""},
            {"limit": 0},
            {"limit": 201},
        ):
            with self.subTest(arguments=arguments):
                reply = await self.reply(arguments)
                self.assertEqual(reply["error"]["code"], INVALID_PARAMS)

    async def test_before_any_result_the_catalogue_is_still_answered(self) -> None:
        records = [
            item for item in self.data.evidence_records if item[0]["category"] != READINESS_CATEGORY
        ]
        self.serve(replace(self.data, evidence_records=records))
        answer, failed = await self.call(use_case="UC-03")
        self.assertFalse(failed)
        self.assertEqual([entry["id"] for entry in answer["use_cases"]], ["UC-03"])
        self.assertEqual(
            (answer["result"], answer["environments"], answer["not_present"]),
            (None, {}, {"items": [], "has_more": False}),
        )


class TestOverTheWarehouse(ToolCase):
    def setUp(self) -> None:
        self.warehouse = DuckDbWarehouse()
        self.addCleanup(self.warehouse.connection.close)
        at = datetime(2026, 12, 1, tzinfo=timezone.utc)
        newer = [
            *judge_reports("production", EXPECTED_REPORT_NAMES[2:]),
            unreachable_workspace("uat", requirement_for("servicenow"), "HTTP 404"),
            unconfigured_workspace("uat", requirement_for("oci")),
            unconfigured_workspace("qa", requirement_for("github")),
        ]
        self.checks = [check.as_dict() for check in newer]
        older = [unconfigured_workspace("development", requirement_for("gcp")).as_dict()]
        self.warehouse.add("old", READINESS_CATEGORY, at, older)
        self.warehouse.add("new", READINESS_CATEGORY, at + timedelta(hours=1), self.checks)
        self.serve(UnityCatalogData(self.warehouse, "main.ardoq"))

    async def test_the_view_s_rows_give_the_answer_the_checks_give(self) -> None:
        for use_case in (None, *USE_CASE_IDS):
            for environment in (None, "production", "uat", "development"):
                with self.subTest(use_case=use_case, environment=environment):
                    await self.assert_matches(self.checks, use_case, environment)
        answer, _ = await self.call()
        self.assertEqual(answer["result"]["evidence_id"], "new")
        self.assertEqual(answer["result"]["summary"]["missing"], 2)

    async def test_what_a_caller_sends_reaches_the_warehouse_only_as_a_value(self) -> None:
        answer, failed = await self.call(use_case="UC-01", environment=HOSTILE)
        self.assertFalse(failed)
        self.assertEqual((answer["environments"], answer["not_present"]["items"]), ({}, []))
        sent = [
            value for _, parameters in self.warehouse.statements for value in parameters.values()
        ]
        self.assertIn(HOSTILE, sent)
        self.assertIn("UC-01", sent)
        for statement, _ in self.warehouse.statements:
            with self.subTest(statement=statement[:60]):
                self.assertTrue(statement.lstrip().upper().startswith("SELECT"))
                self.assertNotIn(HOSTILE, statement)
                self.assertNotIn("UC-01", statement)


if __name__ == "__main__":
    unittest.main()
