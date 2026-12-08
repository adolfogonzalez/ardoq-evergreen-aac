"""The two rotation collections of the API (ADR 0033): what they need, how they
page and filter, what they refuse and what a record never holds."""

import asyncio
import json
import re
import unittest
from typing import Any, Dict, List
from unittest.mock import patch

from _api_support import INTEL, OPERATE, READ, ApiTestCase, auth

from ardoq_sync.api.core.querying import FieldType, InMemoryRepository, Query, SortKey
from ardoq_sync.api.service import site_rotations
from ardoq_sync.api.service.unity_catalog_data import UnityCatalogData
from ardoq_sync.canonical import site_rotation_views as views
from ardoq_sync.canonical.site_rotation import VIEW_COLUMNS
from ardoq_sync.store.evidence import verify_envelope

ROTATIONS = "/api/v1/site-rotations"
COMPLIANCE = "/api/v1/site-rotation-compliance"
ADDRESS = re.compile(r"\b[0-9]{1,3}(\.[0-9]{1,3}){3}\b")


class RotationApiCase(ApiTestCase):
    async def page(self, path: str, *scopes: str, **params: str) -> Any:
        return await self.client.get(path, headers=auth(*(scopes or (READ,))), params=params)

    async def rows(self, path: str, **params: str) -> List[Dict[str, Any]]:
        answer = await self.page(path, **params)
        self.assertEqual(answer.status_code, 200, answer.text)
        found: List[Dict[str, Any]] = answer.json()["data"]
        return found


class TestScopes(RotationApiCase):
    async def test_both_collections_need_sync_read_and_no_more(self) -> None:
        for path in (ROTATIONS, COMPLIANCE):
            with self.subTest(path=path):
                self.assertEqual((await self.page(path, READ)).status_code, 200)
                self.assertEqual((await self.page(path, INTEL)).status_code, 403)
                self.assertEqual((await self.page(path, OPERATE)).status_code, 403)
                bare = await self.client.get(path)
                self.assertEqual(bare.status_code, 401)

    async def test_intel_read_shows_nothing_more(self) -> None:
        for path in (ROTATIONS, COMPLIANCE):
            reader = (await self.page(path, READ)).json()["data"]
            analyst = (await self.page(path, READ, INTEL)).json()["data"]
            self.assertEqual(reader, analyst)


class TestRotations(RotationApiCase):
    async def test_the_newest_move_comes_first(self) -> None:
        rows = await self.rows(ROTATIONS)
        self.assertEqual(
            [row["rotation_type"] for row in rows], ["ESXI_HOST_ROTATION", "REGION_FAILOVER"]
        )
        newest, oldest = rows
        self.assertTrue(newest["soak_open"])
        self.assertFalse(newest["soak_met"])
        self.assertNotIn("soak_frozen_at", newest)
        self.assertEqual(oldest["soak_duration_hours"], 30.0)
        self.assertTrue(oldest["soak_met"])
        self.assertRegex(oldest["id"], r"^[0-9a-f]{64}$")
        self.assertRegex(oldest["evidence_sha256"], r"^[0-9a-f]{64}$")

    async def test_it_pages_by_cursor(self) -> None:
        first = (await self.page(ROTATIONS, limit="1")).json()
        self.assertEqual(len(first["data"]), 1)
        cursor = first["pagination"]["next_cursor"]
        self.assertTrue(cursor)
        second = (await self.page(ROTATIONS, limit="1", cursor=cursor)).json()
        self.assertEqual(len(second["data"]), 1)
        self.assertNotEqual(first["data"][0]["id"], second["data"][0]["id"])
        self.assertFalse(second["pagination"].get("next_cursor"))

    async def test_it_filters_by_each_documented_field(self) -> None:
        cases = {
            "dog_tag_apm[eq]": ("APM00001", ["REGION_FAILOVER"]),
            "rotation_type[eq]": ("ESXI_HOST_ROTATION", ["ESXI_HOST_ROTATION"]),
            "rotation_type[in]": ("ZONE_ROTATION,REGION_FAILOVER", ["REGION_FAILOVER"]),
            "to_site[eq]": ("eu-central-1", ["REGION_FAILOVER"]),
            "enterprise_entity_id[eq]": ("ee-app-ledger", ["ESXI_HOST_ROTATION"]),
            "to_site[ne]": ("dc-north", ["REGION_FAILOVER"]),
        }
        for name, (value, expected) in cases.items():
            with self.subTest(filter=name):
                rows = await self.rows(ROTATIONS, **{name: value})
                self.assertEqual([row["rotation_type"] for row in rows], expected)

    async def test_an_unknown_filter_or_value_is_refused(self) -> None:
        for params in (
            {"rotation_type[eq]": "REGION_SWITCH"},
            {"rotation_type[in]": "REGION_FAILOVER,region_failover"},
            {"from_site[eq]": "eu-west-1"},
            {"soak_duration_hours[gte]": "4"},
            {"observed_at[gte]": "2026-01-01T00:00:00Z"},
            {"address[eq]": "10.0.0.1"},
            {"sort": "soak_duration_hours"},
            {"limit": "0"},
        ):
            with self.subTest(params=params):
                answer = await self.page(ROTATIONS, **params)
                self.assertEqual(answer.status_code, 400, answer.text)
                self.assertEqual(
                    answer.headers["content-type"].split(";")[0], "application/problem+json"
                )

    async def test_a_refused_value_names_the_types_and_not_what_was_sent(self) -> None:
        answer = await self.page(ROTATIONS, **{"rotation_type[eq]": "x'; DROP TABLE t --"})
        self.assertEqual(answer.status_code, 400)
        detail = answer.json()["detail"]
        for known in site_rotations.ROTATION_TYPES:
            self.assertIn(known, detail)
        self.assertNotIn("DROP", answer.text)


class TestCompliance(RotationApiCase):
    async def test_each_application_has_one_record_named_by_its_dog_tag(self) -> None:
        rows = await self.rows(COMPLIANCE)
        self.assertEqual([row["id"] for row in rows], ["APM00001", "APM00002"])
        self.assertEqual(
            [row["rotation_compliance_status"] for row in rows], ["COMPLIANT", "OVERDUE"]
        )
        self.assertNotIn("last_rotation_at", rows[1])
        self.assertEqual(rows[0]["last_rotation_soak_hours"], 30.0)

    async def test_it_filters_sorts_and_selects_fields(self) -> None:
        overdue = await self.rows(COMPLIANCE, **{"rotation_compliance_status[eq]": "OVERDUE"})
        self.assertEqual([row["dog_tag_apm"] for row in overdue], ["APM00002"])
        tier_one = await self.rows(COMPLIANCE, **{"application_criticality[eq]": "TIER_1"})
        self.assertEqual([row["dog_tag_apm"] for row in tier_one], ["APM00001"])
        one = await self.rows(COMPLIANCE, **{"enterprise_entity_id[eq]": "ee-app-ledger"})
        self.assertEqual([row["dog_tag_apm"] for row in one], ["APM00002"])
        longest = await self.rows(COMPLIANCE, sort="-days_since_last_rotation")
        self.assertEqual([row["dog_tag_apm"] for row in longest], ["APM00002", "APM00001"])
        narrow = await self.rows(COMPLIANCE, fields="dog_tag_apm,rotation_compliance_status")
        self.assertEqual(
            {name for row in narrow for name in row} - {"id"},
            {"dog_tag_apm", "rotation_compliance_status"},
        )

    async def test_an_unknown_status_is_refused(self) -> None:
        for params in (
            {"rotation_compliance_status[eq]": "LATE"},
            {"rotation_compliance_status[in]": "OVERDUE,overdue"},
            {"owner_email[eq]": "x@example.com"},
        ):
            with self.subTest(params=params):
                self.assertEqual((await self.page(COMPLIANCE, **params)).status_code, 400)
        # A status that is none of them cannot be excluded by mistake.
        kept = await self.rows(COMPLIANCE, **{"rotation_compliance_status[ne]": "LATE"})
        self.assertEqual(len(kept), 2)


class TestTheProofOfARotation(RotationApiCase):
    """A rotation names its envelope, and sync.read reads that envelope and no other."""

    async def proof(self) -> Dict[str, Any]:
        (row,) = await self.rows(ROTATIONS, **{"rotation_type[eq]": "REGION_FAILOVER"})
        return row

    async def test_the_envelope_a_rotation_names_is_read_with_sync_read(self) -> None:
        row = await self.proof()
        base = f"/api/v1/evidence/{row['evidence_id']}"
        described = await self.page(base, READ)
        self.assertEqual(described.status_code, 200, described.text)
        self.assertEqual(described.json()["data"]["category"], "site_rotation")
        self.assertEqual(described.json()["data"]["sha256"], row["evidence_sha256"])
        content = await self.page(f"{base}/content", READ)
        self.assertEqual(content.status_code, 200)
        envelope = content.json()
        self.assertEqual(envelope["sha256"], row["evidence_sha256"])
        self.assertEqual(
            verify_envelope(envelope, expected_category="site_rotation"), envelope["content"]
        )
        (move,) = envelope["content"]["rotations"]
        self.assertEqual(move["rotation_id"], row["id"])
        self.assertEqual((move["from_site"], move["to_site"]), ("eu-west-1", "eu-central-1"))
        self.assertIsNone(ADDRESS.search(content.text))
        checked = await self.client.post(
            f"{base}/verifications", headers=auth(READ, key="proof-1"), json=None
        )
        self.assertEqual(checked.status_code, 200, checked.text)
        self.assertTrue(checked.json()["data"]["digest_valid"])
        self.assertIsNone(checked.json()["data"]["signature_valid"])

    async def test_sync_read_reads_no_other_envelope_and_learns_no_id(self) -> None:
        others = [
            record["id"]
            for record, _ in self.container.data.evidence_records
            if record["category"] != "site_rotation"
        ]
        self.assertTrue(others)
        unknown = "20260101T000000000000Z_000000000000"
        for evidence_id in (*others, unknown):
            for suffix in ("", "/content"):
                with self.subTest(evidence=evidence_id, suffix=suffix):
                    refused = await self.page(f"/api/v1/evidence/{evidence_id}{suffix}", READ)
                    self.assertEqual(refused.status_code, 403)
                    self.assertEqual(refused.json()["code"], "insufficient-scope")
            refused = await self.client.post(
                f"/api/v1/evidence/{evidence_id}/verifications",
                headers=auth(READ, key=f"k-{evidence_id}"),
                json=None,
            )
            self.assertEqual(refused.status_code, 403)
        # With intel.read an unknown ID is still said to be unknown.
        missing = await self.page(f"/api/v1/evidence/{unknown}", INTEL)
        self.assertEqual(missing.status_code, 404)

    async def test_sync_read_never_reads_another_envelope(self) -> None:
        # The read keeps to the rotation category, so no other envelope's text is
        # fetched for a caller who may not see it.
        other = next(
            record["id"]
            for record, _ in self.container.data.evidence_records
            if record["category"] != "site_rotation"
        )
        asked: List[Any] = []
        held = self.container.data.evidence_record

        async def spy(evidence_id: str, categories: Any = None) -> Any:
            asked.append(categories)
            return await held(evidence_id, categories)

        with patch.object(self.container.data, "evidence_record", spy):
            refused = await self.page(f"/api/v1/evidence/{other}", READ)
            allowed = await self.page(f"/api/v1/evidence/{other}", INTEL)
        self.assertEqual((refused.status_code, allowed.status_code), (403, 200))
        self.assertEqual(asked, [frozenset({"site_rotation"}), None])

    async def test_the_list_of_evidence_still_needs_intel_read(self) -> None:
        self.assertEqual((await self.page("/api/v1/evidence", READ)).status_code, 403)
        listed = (await self.page("/api/v1/evidence", INTEL)).json()["data"]
        self.assertEqual(sum(1 for record in listed if record["category"] == "site_rotation"), 2)

    async def test_a_caller_with_neither_scope_is_refused(self) -> None:
        row = await self.proof()
        base = f"/api/v1/evidence/{row['evidence_id']}"
        self.assertEqual((await self.page(base, OPERATE)).status_code, 403)
        self.assertEqual((await self.client.get(base)).status_code, 401)


class TestWhatARecordNeverHolds(RotationApiCase):
    async def test_no_record_holds_an_address_a_credential_or_a_payload(self) -> None:
        for path, spec in (
            (ROTATIONS, site_rotations.ROTATION_SPEC),
            (COMPLIANCE, site_rotations.COMPLIANCE_SPEC),
        ):
            with self.subTest(path=path):
                rows = await self.rows(path)
                self.assertTrue(rows)
                for row in rows:
                    self.assertLessEqual(set(row), set(spec.fields))
                    self.assertIsNone(ADDRESS.search(json.dumps(row)))
                for name in spec.fields:
                    for word in ("ip", "address", "payload", "secret", "token", "password"):
                        self.assertNotIn(word, name.split("_"))


class TestTheApiReadsTheViewsAsTheModelDefinesThem(unittest.TestCase):
    """The API may not import the canonical package, so it keeps its own copy of
    the names it reads; these hold the copies to the originals."""

    def test_the_view_names_and_vocabularies_are_the_models(self) -> None:
        self.assertEqual(site_rotations.VIEW_ROTATIONS, views.VIEW_ROTATIONS_CURRENT)
        self.assertEqual(site_rotations.VIEW_COMPLIANCE, views.VIEW_COMPLIANCE)
        self.assertEqual(site_rotations.COMPLIANCE_STATUSES, views.COMPLIANCE_STATUSES)
        self.assertEqual(
            set(site_rotations.ROTATION_TYPES),
            {
                views.REGION_FAILOVER,
                views.DATACENTER_SWITCHOVER,
                views.ZONE_ROTATION,
                views.ESXI_HOST_ROTATION,
            },
        )

    def test_every_column_read_is_a_column_of_its_view(self) -> None:
        read = {expression for expression, _ in site_rotations.COMPLIANCE_COLUMNS.values()}
        self.assertEqual(read, set(views.COMPLIANCE_COLUMNS))
        rotations = {expression for expression, _ in site_rotations.ROTATION_COLUMNS.values()}
        self.assertEqual(rotations, set(VIEW_COLUMNS[views.VIEW_ROTATIONS_CURRENT]))
        self.assertEqual(set(views.COMPLIANCE_COLUMNS), set(VIEW_COLUMNS[views.VIEW_COMPLIANCE]))

    def test_hours_are_read_as_text_and_served_as_numbers(self) -> None:
        for columns in (site_rotations.ROTATION_COLUMNS, site_rotations.COMPLIANCE_COLUMNS):
            for name in set(site_rotations.HOURS_FIELDS) & set(columns):
                self.assertIs(columns[name][1], FieldType.STRING)
        rows = InMemoryRepository(
            [
                {"id": "a", "soak_duration_hours": "4.5", "last_rotation_soak_hours": "0"},
                {"id": "b", "soak_duration_hours": "n/a"},
                {"id": "c"},
            ]
        )
        query = Query(filters=(), sort=(SortKey("id"),), limit=10)
        found = asyncio.run(site_rotations.WithHours(rows).fetch(query))
        self.assertEqual(
            found,
            [
                {"id": "a", "soak_duration_hours": 4.5, "last_rotation_soak_hours": 0.0},
                {"id": "b"},
                {"id": "c"},
            ],
        )


class TestTheWarehouseSource(unittest.TestCase):
    QUERY = Query(filters=(), sort=(SortKey("id"),), limit=5)

    def test_without_a_gold_schema_both_collections_are_empty(self) -> None:
        def execute(sql: str, parameters: Dict[str, str]) -> List[List[Any]]:
            raise AssertionError(sql)

        client: Any = type("Client", (), {"execute": staticmethod(execute)})()
        data = UnityCatalogData(client, "main.ardoq")
        for repository in (data.site_rotations(), data.site_rotation_compliance()):
            self.assertEqual(asyncio.run(repository.fetch(self.QUERY)), [])

    def test_the_view_is_bound_and_its_name_is_never_statement_text(self) -> None:
        calls: List[Any] = []

        def execute(sql: str, parameters: Dict[str, str]) -> List[List[Any]]:
            calls.append((sql, dict(parameters)))
            return []

        client: Any = type("Client", (), {"execute": staticmethod(execute)})()
        data = UnityCatalogData(client, "main.ardoq", "arch.04_gold_architecture")
        asyncio.run(data.site_rotations().fetch(self.QUERY))
        asyncio.run(data.site_rotation_compliance().fetch(self.QUERY))
        named = [parameters["p0"] for _, parameters in calls]
        self.assertEqual(
            named,
            [
                "`arch`.`04_gold_architecture`.`vw_fact_app_site_rotations_current`",
                "`arch`.`04_gold_architecture`.`vw_app_site_rotation_compliance`",
            ],
        )
        for sql, _ in calls:
            self.assertIn("FROM IDENTIFIER(:p0)", sql)
            self.assertNotIn("vw_", sql)
            self.assertIn("LIMIT 6", sql)
