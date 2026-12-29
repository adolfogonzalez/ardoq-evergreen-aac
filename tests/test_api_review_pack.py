"""``GET /api/v1/applications/{application_key}/review-pack`` (ADR 0078): who
may read it, what the contract says of its answer, the key and the limit held
at the boundary, what a caller without ``intel.read`` is told, and the store
its views are read from."""

import asyncio
import re
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List, Set
from unittest.mock import Mock

import yaml
from _api_support import ADMIN, INTEL, OPERATE, READ, ApiTestCase, auth
from jsonschema import Draft202012Validator

from ardoq_sync.api.core.querying import InMemoryRepository, Query, SortKey
from ardoq_sync.api.service.review_pack import (
    IDS_WITHHELD,
    INTEL_ATTRIBUTES,
    build_pack,
    provenance_without_intel,
)
from ardoq_sync.api.service.review_pack_seed import SEEDED_APPLICATION, SEEDED_KEY
from ardoq_sync.api.service.serving_store import SwitchedData
from ardoq_sync.api.service.unity_catalog_data import UnityCatalogData
from ardoq_sync.review_pack.rules import load_rules

SPEC_PATH = Path(__file__).resolve().parent.parent / "docs" / "api" / "openapi.yaml"
SPEC: Dict[str, Any] = yaml.safe_load(SPEC_PATH.read_text(encoding="utf-8"))
PATH = "/api/v1/applications/{application_key}/review-pack"
RULES = load_rules()
RESTRICTED = sorted(section.section for section in RULES.sections if section.restricted)
PROBLEM_JSON = "application/problem+json"


def path_of(key: str) -> str:
    return PATH.replace("{application_key}", key)


def contract_errors(document: Any, schema: str) -> List[str]:
    """What the contract's ``schema`` reports of ``document``; empty when it holds."""
    # Typed loosely: jsonschema's stubs leave the validator's instance type open.
    validator: Any = Draft202012Validator(
        {"$ref": f"#/components/schemas/{schema}", "components": SPEC["components"]}
    )
    return sorted(
        f"{'/'.join(str(part) for part in error.absolute_path)}: {error.message}"
        for error in validator.iter_errors(document)
    )


def sections_of(pack: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {section["section"]: section for part in pack["parts"] for section in part["sections"]}


class PackApiCase(ApiTestCase):
    async def get(self, key: str = SEEDED_KEY, *scopes: str, **params: str) -> Any:
        return await self.client.get(
            path_of(key), headers=auth(*(scopes or (READ,))), params=params
        )

    async def pack(self, *scopes: str, **params: str) -> Dict[str, Any]:
        answer = await self.get(SEEDED_KEY, *scopes, **params)
        self.assertEqual(answer.status_code, 200, answer.text)
        found: Dict[str, Any] = answer.json()["data"]
        return found


class TestScopes(PackApiCase):
    async def test_the_pack_needs_sync_read(self) -> None:
        self.assertEqual((await self.get(SEEDED_KEY, READ)).status_code, 200)
        for scopes in ((INTEL,), (OPERATE,), (ADMIN,)):
            with self.subTest(scopes=scopes):
                refused = await self.get(SEEDED_KEY, *scopes)
                self.assertEqual(refused.status_code, 403)
                self.assertNotIn(SEEDED_APPLICATION, refused.text)
        bare = await self.client.get(path_of(SEEDED_KEY))
        self.assertEqual(bare.status_code, 401)
        self.assertNotIn(SEEDED_APPLICATION, bare.text)

    async def test_without_intel_read_the_caller_learns_that_and_not_what(self) -> None:
        pack = await self.pack(READ)
        self.assertEqual(sorted(entry["section"] for entry in pack["withheld"]), RESTRICTED)
        sections = sections_of(pack)
        for name in RESTRICTED:
            with self.subTest(section=name):
                self.assertEqual(
                    sections[name],
                    {
                        "section": name,
                        "view": RULES.section(name).view,
                        "state": "withheld",
                        "requires": INTEL,
                    },
                )
        # What only the withheld rows hold is nowhere in the answer.
        seen = sections_of(await self.pack(READ, INTEL))["hosting"]["rows"]
        self.assertEqual([row["resource_type"] for row in seen], ["aws-ecs-service"])
        self.assertNotIn("aws-ecs-service", str(pack))
        self.assertNotIn("SUPPORTED_BY", str(pack))

    async def test_with_intel_read_nothing_is_withheld(self) -> None:
        pack = await self.pack(READ, INTEL)
        self.assertEqual(pack["withheld"], [])
        self.assertEqual({section["state"] for section in sections_of(pack).values()}, {"read"})

    async def test_the_two_callers_are_served_the_same_shared_sections(self) -> None:
        reader, analyst = (
            sections_of(await self.pack(READ)),
            sections_of(await self.pack(READ, INTEL)),
        )
        differing: List[str] = []
        for name, section in reader.items():
            if name in RESTRICTED:
                continue
            held = RULES.section(name)
            expected = dict(analyst[name])
            # The record of sources leaves out what only the scope reads.
            expected["rows"] = [
                {
                    column: provenance_without_intel(value) if column in held.maps else value
                    for column, value in row.items()
                }
                for row in expected["rows"]
            ]
            if any(entry["state"] == IDS_WITHHELD for entry in section["searched_by"]):
                differing.append(name)
                continue
            with self.subTest(section=name):
                self.assertEqual(section, expected)
        # The one shared section that differs is the one also searched by the
        # resources, which only the scope reads.
        self.assertEqual(differing, ["entity_findings"])
        self.assertLessEqual(
            {row["exception_id"] for row in reader["entity_findings"]["rows"]},
            {row["exception_id"] for row in analyst["entity_findings"]["rows"]},
        )

    async def test_a_shared_section_holds_the_same_counts_with_the_scope_and_without(
        self,
    ) -> None:
        # The summary of hosting and exposure is a view every reader of the
        # curated data is granted (ADR 0076): its counts are not withheld.
        reader, analyst = (
            sections_of(await self.pack(READ))["hosting_and_exposure"],
            sections_of(await self.pack(READ, INTEL))["hosting_and_exposure"],
        )
        self.assertEqual(reader, analyst)
        (row,) = reader["rows"]
        self.assertIn("exposed_resources", row)
        self.assertFalse(RULES.section("hosting_and_exposure").restricted)

    async def test_without_the_scope_no_entry_says_an_intelligence_attribute_was_set(
        self,
    ) -> None:
        seeded = self.container.data.review_rows  # type: ignore[attr-defined]
        provenance = seeded["declared_risks"][0]["_attr_provenance"]
        self.assertIn("inherent_risk_score", provenance)
        reader = sections_of(await self.pack(READ))
        analyst = sections_of(await self.pack(READ, INTEL))
        self.assertEqual(analyst["declared_risks"]["rows"][0]["_attr_provenance"], provenance)
        served = reader["declared_risks"]["rows"][0]["_attr_provenance"]
        self.assertEqual(served, {"canonical_name": "ArchitectureAsCode"})
        for name in INTEL_ATTRIBUTES:
            self.assertNotIn(name, str(await self.pack(READ)))


class TestTheAnswer(PackApiCase):
    async def test_the_answer_is_what_the_builder_builds(self) -> None:
        data = self.container.data
        for scopes, restricted in (((READ,), False), ((READ, INTEL), True)):
            with self.subTest(scopes=scopes):
                served = await self.pack(*scopes)
                built = await build_pack(data.review_section, SEEDED_KEY, restricted)
                self.assertEqual(served, built)

    async def test_the_answer_holds_to_the_contract(self) -> None:
        for scopes in ((READ,), (READ, INTEL)):
            with self.subTest(scopes=scopes):
                answer = await self.get(SEEDED_KEY, *scopes)
                self.assertEqual(contract_errors(answer.json(), "ReviewPackEnvelope"), [])

    async def test_the_contract_names_the_parts_and_the_bounds_of_the_rules(self) -> None:
        schemas = SPEC["components"]["schemas"]
        self.assertEqual(
            schemas["ReviewPackPart"]["properties"]["part"]["enum"],
            [part.part for part in RULES.parts],
        )
        self.assertEqual(
            schemas["ReviewPack"]["properties"]["section_limit"]["maximum"], RULES.max_rows
        )
        limit = SPEC["components"]["parameters"]["SectionLimit"]["schema"]
        self.assertEqual(
            (limit["minimum"], limit["maximum"], limit["default"]),
            (1, RULES.max_rows, RULES.default_rows),
        )
        pack = await self.pack(READ, INTEL)
        self.assertEqual(sorted(pack), sorted(schemas["ReviewPack"]["required"]))
        section = sections_of(pack)["review_coverage"]
        self.assertLessEqual(set(section), set(schemas["ReviewPackSection"]["properties"]))
        self.assertEqual(
            sorted(pack["questions"][0]), sorted(schemas["ReviewPackQuestion"]["required"])
        )

    async def test_a_status_and_a_null_are_served_as_the_view_gave_them(self) -> None:
        rows = sections_of(await self.pack())["review_coverage"]["rows"]
        statuses = {row["review_area"]: row["coverage_status"] for row in rows}
        self.assertEqual(
            (statuses["exposure"], statuses["data flows"], statuses["cost"]),
            ("None found", "Not reported", "Not read"),
        )
        unread = next(row for row in rows if row["coverage_status"] == "Not read")
        self.assertIn("oldest_read_at", unread)
        self.assertIsNone(unread["oldest_read_at"])
        read = next(row for row in rows if row["coverage_status"] == "Answered")
        self.assertEqual(read["oldest_read_at"], "2026-12-01T00:00:00+00:00")

    async def test_the_limit_bounds_each_section_and_the_pack_says_what_was_cut(self) -> None:
        pack = await self.pack(section_limit="2")
        self.assertEqual(pack["section_limit"], 2)
        coverage = sections_of(pack)["review_coverage"]
        self.assertEqual((coverage["returned"], coverage["has_more"]), (2, True))
        self.assertIn("review_coverage", [entry["section"] for entry in pack["cut"]])
        for entry in pack["cut"]:
            self.assertIn("limit of up to 200 rows", entry["rest"])
        for section in sections_of(pack).values():
            self.assertLessEqual(len(section.get("rows", [])), 2)


class TestRefusals(PackApiCase):
    async def problem(self, answer: Any, status: int, code: str) -> Dict[str, Any]:
        self.assertEqual(answer.status_code, status, answer.text)
        self.assertTrue(answer.headers["content-type"].startswith(PROBLEM_JSON))
        body: Dict[str, Any] = answer.json()
        self.assertEqual(body["code"], code)
        self.assertEqual(contract_errors(body, "Problem"), [])
        return body

    async def test_a_key_no_application_carries_is_not_found(self) -> None:
        for scopes in ((READ,), (READ, INTEL)):
            answer = await self.get("APM99999", *scopes)
            body = await self.problem(answer, 404, "application-not-found")
            self.assertIn("APM99999", body["detail"])
            self.assertNotIn("parts", body)

    async def test_an_application_whose_review_is_not_written_yet_is_not_unknown(self) -> None:
        known = {
            "enterprise_entity_id": "ENT-new",
            "dog_tag_apm": "APM99999",
            "csdm_class": "Business Application",
            "current_record_status": "ACTIVE",
        }
        self.container.data = Mock()

        def section(name: str) -> InMemoryRepository:
            return InMemoryRepository([known] if name == "application" else [])

        self.container.data.review_section = section
        body = await self.problem(await self.get("APM99999"), 404, "review-not-written")
        self.assertIn("Task 5 of the canonical job", body["detail"])
        self.assertIn("APM99999", body["detail"])
        described = SPEC["components"]["responses"]["ReviewPackNotFound"]["description"]
        for code in ("application-not-found", "review-not-written", "review-pack-not-configured"):
            self.assertIn(f"`{code}`", described)

    async def test_a_key_of_another_form_is_refused_before_anything_is_read(self) -> None:
        self.container.data = Mock(side_effect=AssertionError("read"))
        for key in (
            "apm00042",
            "APM0004",
            "APM00042x",
            "ENT-customer-platform",
            "APM00042' OR '1'='1",
            "APM123456789012345678901",
            "APM\u0661\u0662\u0663\u0664\u0665",
        ):
            with self.subTest(key=key):
                answer = await self.get(key)
                await self.problem(answer, 422, "validation-failed")
                self.container.data.review_section.assert_not_called()

    async def test_a_limit_outside_the_bound_is_refused(self) -> None:
        for limit in ("0", "201", "-1", "many", "1.5"):
            with self.subTest(limit=limit):
                answer = await self.get(SEEDED_KEY, READ, section_limit=limit)
                await self.problem(answer, 422, "validation-failed")
        self.assertEqual((await self.get(SEEDED_KEY, READ, section_limit="200")).status_code, 200)

    async def test_a_deployment_without_the_views_says_so(self) -> None:
        self.container.data = Mock()
        self.container.data.review_section = Mock(return_value=None)
        answer = await self.get(SEEDED_KEY)
        body = await self.problem(answer, 404, "review-pack-not-configured")
        self.assertIn("Gold schema is not configured", body["detail"])

    async def test_views_that_do_not_answer_in_time_are_a_gateway_timeout(self) -> None:
        stopped: List[str] = []

        class Slow:
            def __init__(self, section: str) -> None:
                self.section = section

            async def fetch(self, query: Query) -> List[Dict[str, Any]]:
                if self.section == "review_coverage":
                    return [
                        {
                            "application_enterprise_entity_id": SEEDED_APPLICATION,
                            "application_key": SEEDED_KEY,
                        }
                    ]
                try:
                    await asyncio.sleep(5)
                except asyncio.CancelledError:
                    stopped.append(self.section)
                    raise
                return []

        self.assertEqual(self.container.settings.review_pack_seconds, 60)
        self.container.settings = replace(self.container.settings, review_pack_seconds=1)
        self.container.data = Mock()
        self.container.data.review_section = Slow
        answer = await self.get(SEEDED_KEY, READ, INTEL)
        body = await self.problem(answer, 504, "review-pack-timed-out")
        self.assertIn("did not answer the review pack within 1 seconds", body["detail"])
        self.assertNotIn("parts", body)
        self.assertNotIn(SEEDED_APPLICATION, answer.text)

    async def test_the_contract_declares_every_answer(self) -> None:
        operation = SPEC["paths"][PATH]["get"]
        self.assertEqual(
            sorted(operation["responses"]),
            ["200", "401", "403", "404", "422", "429", "500", "504"],
        )
        self.assertIn("review-pack-timed-out", operation["description"])
        timed_out = SPEC["components"]["responses"]["ReviewPackTimedOut"]
        self.assertIn("review-pack-timed-out", timed_out["description"])
        self.assertIn(PROBLEM_JSON, timed_out["content"])
        self.assertEqual(operation["security"], [{"entraId": [READ]}])
        key = SPEC["components"]["parameters"]["ApplicationKey"]
        self.assertEqual(key["schema"]["pattern"], "^APM[0-9]{5,20}$")
        self.assertIn(INTEL, operation["description"])


class TestTheStore(unittest.TestCase):
    """The pack's views are read from the SQL warehouse alone (ADR 0078)."""

    QUERY = Query(filters=(), sort=(SortKey("source_system"),), limit=5)

    def test_the_copy_is_never_asked_for_a_section(self) -> None:
        lakebase, warehouse = Mock(), Mock()
        switched = SwitchedData(Mock(), lakebase, warehouse)
        found = switched.review_section("sources")
        self.assertIs(found, warehouse.review_section.return_value)
        warehouse.review_section.assert_called_once_with("sources")
        lakebase.review_section.assert_not_called()

    def test_without_a_gold_schema_there_is_no_section(self) -> None:
        client: Any = Mock()
        data = UnityCatalogData(client, "main.ardoq")
        for section in RULES.sections:
            self.assertIsNone(data.review_section(section.section))
        client.execute.assert_not_called()

    def test_each_section_reads_its_view_of_the_gold_schema_by_a_bound_name(self) -> None:
        calls: List[Any] = []

        def execute(sql: str, parameters: Dict[str, str]) -> List[List[Any]]:
            calls.append((sql, dict(parameters)))
            return []

        client: Any = type("Client", (), {"execute": staticmethod(execute)})()
        data = UnityCatalogData(client, "main.ardoq", "arch.04_gold_architecture")
        for section in RULES.sections:
            repository = data.review_section(section.section)
            assert repository is not None
            query = Query(filters=(), sort=(SortKey(section.sort[0]),), limit=5)
            asyncio.run(repository.fetch(query))
        self.assertEqual(
            [parameters["p0"] for _, parameters in calls],
            [f"`arch`.`04_gold_architecture`.`{section.view}`" for section in RULES.sections],
        )
        for sql, _ in calls:
            self.assertIn("FROM IDENTIFIER(:p0)", sql)
            self.assertNotIn("vw_", sql)
            self.assertIn("LIMIT 6", sql)

    def test_a_section_the_rules_do_not_name_is_refused(self) -> None:
        data = UnityCatalogData(Mock(), "main.ardoq", "arch.04_gold_architecture")
        with self.assertRaises(KeyError):
            data.review_section("vw_canonical_entity_current; DROP TABLE x")


class TestTheGrants(unittest.TestCase):
    """What Terraform grants the API's identity is what a pack reads, and a
    section is restricted exactly where people need the exposure grant."""

    TERRAFORM = (SPEC_PATH.parents[2] / "infra" / "terraform" / "databricks.tf").read_text(
        encoding="utf-8"
    )
    # Granted the same identity by another resource while the MCP endpoint is on.
    WITH_MCP = (
        "vw_canonical_entity_current",
        "vw_fact_entity_relationships_current",
        "vw_fact_entity_exposures_current",
    )
    ELSEWHERE = {"vw_data_quality_exceptions"}

    def resource(self, name: str) -> str:
        found = re.search(
            rf'^resource "databricks_grant" "{name}" \{{\n(.*?)^\}}\n',
            self.TERRAFORM,
            re.MULTILINE | re.DOTALL,
        )
        assert found is not None, name
        return found.group(1)

    def listed(self, pattern: str) -> Set[str]:
        found = re.search(pattern, self.TERRAFORM)
        assert found is not None, pattern
        return set(re.findall(r'"(vw_\w+)"', found.group(1)))

    def test_the_api_identity_is_granted_every_view_of_a_pack_once(self) -> None:
        grant = self.resource("api_review_pack_views")
        self.assertIn("local.canonical_enabled ? toset(concat([", grant)
        without_mcp = re.search(r"var\.api_expose_mcp \? \[\] : \[([^\]]*)\]", grant)
        assert without_mcp is not None
        self.assertEqual(tuple(re.findall(r'"(vw_\w+)"', without_mcp.group(1))), self.WITH_MCP)
        self.assertIn(": toset([])", grant)
        self.assertIn('privileges = ["SELECT"]', grant)
        self.assertIn("principal  = databricks_service_principal.api.application_id", grant)
        self.assertIn("depends_on = [databricks_grant.api_gold_schema]", grant)
        named = re.findall(r'"(vw_\w+)"', grant)
        self.assertEqual(len(named), len(set(named)))
        self.assertEqual(set(named) | self.ELSEWHERE, set(RULES.views()))
        # The view another resource always grants the same identity is named
        # in no list of this one, and the three the MCP grant holds are named
        # here only for a deployment without the endpoint.
        always = grant[: without_mcp.start()]
        self.assertEqual(
            set(re.findall(r'"(vw_\w+)"', always)) & (self.ELSEWHERE | set(self.WITH_MCP)), set()
        )
        self.assertIn(".vw_data_quality_exceptions", self.resource("api_data_quality_exceptions"))
        with_mcp = self.resource("api_mcp_gold_views")
        self.assertIn("var.api_expose_mcp && local.canonical_enabled ? toset([", with_mcp)
        for view in self.WITH_MCP:
            self.assertIn(f'"{view}"', with_mcp)
        self.assertEqual(len(RULES.views()), 32)

    def test_a_section_is_restricted_where_people_need_the_exposure_grant(self) -> None:
        shared = self.listed(r"canonical_shared_views = concat\(\[([^\]]*)\]")
        exposure = self.listed(r"canonical_exposure_views\s+= \[([^\]]*)\]")
        for section in RULES.sections:
            with self.subTest(section=section.section):
                if section.view in exposure:
                    self.assertTrue(section.restricted)
                    self.assertNotIn(section.view, shared)
                else:
                    self.assertIn(section.view, shared)
                    # The vulnerability codes of the shared findings view and
                    # the scores of the shared entity view are the restricted
                    # reads of a shared view.
                    self.assertEqual(
                        section.restricted,
                        section.section in ("vulnerability_findings", "risk_scores"),
                    )


if __name__ == "__main__":
    unittest.main()
