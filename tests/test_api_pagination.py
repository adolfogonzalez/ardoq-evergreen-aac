import unittest
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set

from _api_support import READ, ApiTestCase, auth
from starlette.datastructures import QueryParams

from ardoq_sync.api.core.querying import (
    CursorCodec,
    FieldSpec,
    FieldType,
    InMemoryRepository,
    Op,
    ResourceQuerySpec,
    SortKey,
    is_storable_text,
    paginate,
    parse_query,
)
from ardoq_sync.api.problems import ApiProblem

SPEC = ResourceQuerySpec(
    fields={
        "id": FieldSpec(FieldType.STRING, sortable=True),
        "name": FieldSpec(FieldType.STRING, sortable=True),
        "size": FieldSpec(FieldType.INTEGER, sortable=True),
        "created_at": FieldSpec(FieldType.DATETIME, sortable=True),
        "active": FieldSpec(FieldType.BOOLEAN),
        "secret": FieldSpec(FieldType.STRING, filterable=False),
    },
    default_sort=(SortKey("name"),),
    max_limit=100,
)
CODEC = CursorCodec(b"k" * 32)


def parse(query: str, scope: str = "/api/v1/things"):
    return parse_query(QueryParams(query), SPEC, CODEC, scope)


class TestParsing(unittest.TestCase):
    def test_filters_are_typed(self):
        q = parse("size[gte]=10&name[in]=a,b&created_at[lt]=2026-10-01T00:00:00Z&active[eq]=true")
        by_field = {f.field: f for f in q.filters}
        self.assertEqual(by_field["size"].op, Op.GTE)
        self.assertEqual(by_field["size"].value, 10)
        self.assertEqual(by_field["name"].value, ("a", "b"))
        self.assertEqual(by_field["created_at"].value, datetime(2026, 10, 1, tzinfo=timezone.utc))
        self.assertIs(by_field["active"].value, True)

    def test_sort_is_multi_field_with_an_id_tiebreaker(self):
        q = parse("sort=-size,name")
        self.assertEqual(q.sort, (SortKey("size", True), SortKey("name"), SortKey("id")))

    def test_fields_always_include_id(self):
        self.assertEqual(parse("fields=name").fields, frozenset({"id", "name"}))

    def test_invalid_queries_are_400(self):
        cases = [
            "unknown=1",
            "size[eq]=ten",
            "name[gt]=a",
            "secret[eq]=x",
            "name[like]=a",
            "limit=0",
            "limit=101",
            "limit=abc",
            "sort=secret",
            "sort=name,name",
            "fields=nope",
            "created_at[gt]=2026-10-01",
            "size[eq]=1&size[eq]=2",
            "name[in]=" + ",".join(str(i) for i in range(101)),
            # Digits to str.isdigit() that int() cannot read; they used to raise.
            "limit=\u00b2",
            "limit=\u0663",
            "limit=1\u00b2",
            # More digits than a number is read from, and more than int() reads.
            "limit=" + "0" * 19 + "5",
            "limit=" + "9" * 19,
            "limit=" + "9" * 5_000,
            # Not text to a store: a NUL, which Postgres cannot hold, and half of
            # a surrogate pair, which cannot be sent to one.
            "name[eq]=a%00b",
            "name[in]=a,b%00",
            "size[eq]=1%00",
        ]
        for query in cases:
            with self.subTest(query=query[:40]):
                with self.assertRaises(ApiProblem) as raised:
                    parse(query)
                self.assertEqual(raised.exception.status, 400)


class TestStorableText(unittest.TestCase):
    def test_a_nul_and_half_a_surrogate_pair_are_not_text_to_a_store(self):
        for value in ("", "caf\u00e9", "\U0001f600", "a\tb\nc", "\uffff"):
            self.assertTrue(is_storable_text(value), ascii(value))
        for value in ("\x00", "a\x00b", "\ud800", "x\udfff", "\udc00y"):
            self.assertFalse(is_storable_text(value), ascii(value))

    def test_a_lone_surrogate_in_a_filter_is_400(self):
        with self.assertRaises(ApiProblem) as raised:
            parse_query(QueryParams([("name[eq]", "a\ud800")]), SPEC, CODEC, "/api/v1/things")
        self.assertEqual(raised.exception.status, 400)


class TestCursors(unittest.TestCase):
    def test_round_trip_preserves_datetimes(self):
        when = datetime(2026, 10, 5, 12, tzinfo=timezone.utc)
        token = CODEC.encode([when, "x"], "fp")
        self.assertEqual(CODEC.decode(token, "fp"), [when, "x"])

    def test_tampering_and_foreign_keys_are_rejected(self):
        token = CODEC.encode(["a"], "fp")
        payload, signature = token.split(".")
        forged = payload[:-2] + ("AA" if payload[-2:] != "AA" else "BB") + "." + signature
        for bad in (forged, CursorCodec(b"z" * 32).encode(["a"], "fp"), "garbage", "a.b.c"):
            with self.subTest(bad=bad[:20]):
                with self.assertRaises(ApiProblem) as raised:
                    CODEC.decode(bad, "fp")
                self.assertEqual(raised.exception.code, "invalid-cursor")

    def test_cursor_is_bound_to_its_query(self):
        token = CODEC.encode(["a", "1"], parse("size[gt]=1").fingerprint)
        with self.assertRaises(ApiProblem) as raised:
            parse(f"size[gt]=2&cursor={token}")
        self.assertEqual(raised.exception.code, "cursor-mismatch")

    def test_cursor_is_bound_to_its_collection(self):
        # The same filters and sort on another collection used to accept the cursor.
        token = CODEC.encode(["a", "1"], parse("", "/api/v1/evidence").fingerprint)
        self.assertEqual(parse(f"cursor={token}", "/api/v1/evidence").after, ("a", "1"))
        for other in ("/api/v1/jobs", "/api/v1/workspaces/ws-1/backups"):
            with self.subTest(collection=other), self.assertRaises(ApiProblem) as raised:
                parse(f"cursor={token}", other)
            self.assertEqual(raised.exception.code, "cursor-mismatch")


class TestKeysetPagination(unittest.IsolatedAsyncioTestCase):
    async def test_walk_is_complete_and_stable_under_concurrent_inserts(self) -> None:
        rows = [{"id": f"{i:03d}", "name": f"n{i % 7}", "size": i % 5} for i in range(60)]
        repo = InMemoryRepository(rows)
        seen: List[str] = []
        query = parse("sort=-size,name&limit=7")
        while True:
            items, page = await paginate(repo, query, CODEC)
            seen.extend(item["id"] for item in items)
            if len(seen) == 14:
                # A write lands mid-walk, sorting before the cursor position.
                repo.add({"id": "new", "name": "a", "size": 9})
            if not page.has_more:
                break
            query = parse(f"sort=-size,name&limit=7&cursor={page.next_cursor}")
        self.assertEqual(len(seen), len(set(seen)))
        self.assertEqual(set(seen) - {"new"}, {r["id"] for r in rows})


class TestCatalogEndpoint(ApiTestCase):
    URL = "/api/v1/sources/azure/catalog-items"

    async def test_pages_through_every_item_once(self) -> None:
        ids: List[str] = []
        cursor: Optional[str] = None
        while True:
            params = {"limit": "40", "sort": "-last_seen_at,name"}
            if cursor:
                params["cursor"] = cursor
            response = await self.client.get(self.URL, params=params, headers=auth(READ))
            self.assertEqual(response.status_code, 200)
            body = response.json()
            ids.extend(item["id"] for item in body["data"])
            cursor = body["pagination"]["next_cursor"]
            if not body["pagination"]["has_more"]:
                break
        self.assertEqual(len(ids), 250)
        self.assertEqual(len(set(ids)), 250)

    async def test_filters_and_sparse_fields(self):
        response = await self.client.get(
            self.URL,
            params={"stale[eq]": "true", "region[eq]": "eastus", "fields": "name,region"},
            headers=auth(READ),
        )
        data = response.json()["data"]
        self.assertTrue(data)
        self.assertTrue(all(set(item) == {"id", "name", "region"} for item in data))
        self.assertTrue(all(item["region"] == "eastus" for item in data))

    async def test_invalid_query_is_a_problem(self):
        response = await self.client.get(self.URL, params={"colour[eq]": "red"}, headers=auth(READ))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.headers["content-type"], "application/problem+json")

    async def test_a_cursor_from_one_source_is_refused_on_another(self):
        first = await self.client.get(
            "/api/v1/sources/azure/catalog-items?limit=5", headers=auth(READ)
        )
        cursor = first.json()["pagination"]["next_cursor"]
        self.assertTrue(cursor)
        replayed = await self.client.get(
            f"/api/v1/sources/aws/catalog-items?limit=5&cursor={cursor}", headers=auth(READ)
        )
        self.assertEqual((replayed.status_code, replayed.json()["code"]), (400, "cursor-mismatch"))

    async def test_a_limit_int_cannot_read_is_400_not_500(self):
        response = await self.client.get("/api/v1/jobs?limit=%C2%B2", headers=auth(READ))
        self.assertEqual((response.status_code, response.json()["code"]), (400, "invalid-query"))

    async def test_a_limit_or_offset_too_long_to_be_a_number_is_400_as_one_that_is_none(self):
        # int() raises on more than 4,300 digits: these two answered 500.
        answers: Dict[str, Set[str]] = {}
        for name in ("limit", "offset"):
            for value in ("abc", "9" * 19, "9" * 5_000):
                with self.subTest(name=name, digits=len(value)):
                    response = await self.client.get(
                        "/api/v1/sources", params={name: value}, headers=auth(READ)
                    )
                    body = response.json()
                    self.assertEqual((response.status_code, body["code"]), (400, "invalid-query"))
                    answers.setdefault(name, set()).add(body["detail"])
        self.assertEqual(
            {name: len(details) for name, details in answers.items()}, {"limit": 1, "offset": 1}
        )

    async def test_a_value_that_is_not_text_is_the_callers_mistake(self):
        response = await self.client.get(f"{self.URL}?name[eq]=vm%00", headers=auth(READ))
        self.assertEqual((response.status_code, response.json()["code"]), (400, "invalid-query"))
        self.assertEqual(response.json()["detail"], "'name' holds a character that is not text.")

    async def test_unknown_source_is_404(self):
        response = await self.client.get("/api/v1/sources/nope/catalog-items", headers=auth(READ))
        self.assertEqual(response.status_code, 404)

    async def test_sources_use_offset_pagination(self):
        response = await self.client.get(
            "/api/v1/sources", params={"offset": "2", "limit": "2"}, headers=auth(READ)
        )
        body = response.json()
        self.assertEqual(body["pagination"], {"limit": 2, "offset": 2, "total": 6})
        self.assertEqual(len(body["data"]), 2)

    async def test_sources_support_filtering_sorting_and_fields(self):
        response = await self.client.get(
            "/api/v1/sources",
            headers=auth(READ),
            params={
                "kind[eq]": "cloud",
                "sort": "-display_name",
                "fields": "display_name",
            },
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        names = [s["display_name"] for s in body["data"]]
        self.assertEqual(names, sorted(names, reverse=True))
        self.assertEqual(body["pagination"]["total"], len(names))
        self.assertTrue(all(set(s) == {"id", "display_name"} for s in body["data"]))

    async def test_pagination_parameters_match_the_collection_mode(self):
        cases = [
            ("/api/v1/sources", {"cursor": "abc"}),
            ("/api/v1/sources/azure/catalog-items", {"offset": "10"}),
            ("/api/v1/sources", {"offset": "10001"}),
        ]
        for url, params in cases:
            with self.subTest(url=url, params=params):
                response = await self.client.get(url, params=params, headers=auth(READ))
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.json()["code"], "invalid-query")
