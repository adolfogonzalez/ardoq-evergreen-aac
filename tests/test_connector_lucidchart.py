"""The Lucidchart connector: the API key and headers, whole-or-fail search and
contents reads, the vanished-document skip, bounded concurrency, and the document,
page, group and shape tree with its connections, dog-tags and attributes (ADR 0026)."""

import errno
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest.mock import MagicMock, patch

import requests
from _testsupport import ConfigSandbox, FakeFlags, FakeResponse
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from ardoq_sync.config import Config
from ardoq_sync.connectors import lucidchart
from ardoq_sync.connectors.lucidchart import (
    DOCUMENT_TYPE,
    GROUP_TYPE,
    PAGE_TYPE,
    SHAPE_TYPE,
    LucidchartConnector,
    attribute_fields,
    custom_data,
    node_id,
    plain_text,
)
from ardoq_sync.models import ResourceNode, qualify_duplicate_names
from ardoq_sync.utils import security
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_LUCIDCHART
from ardoq_sync.utils.security import REDACTED, PerThreadSession, PostRetry

BASE = "https://api.lucid.co"
SEARCH = f"{BASE}/documents/search"
DOC_A = "11111111-1111-1111-1111-111111111111"
DOC_B = "22222222-2222-2222-2222-222222222222"

Handler = Callable[[str], FakeResponse]


def document(document_id: str, title: str = "Doc", **extra: Any) -> Dict[str, Any]:
    return {
        "documentId": document_id,
        "title": title,
        "product": "lucidchart",
        "trashed": None,
        "viewUrl": f"https://lucid.app/lucidchart/{document_id}/view",
        "editUrl": f"https://lucid.app/lucidchart/{document_id}/edit",
        "version": 7,
        "lastModified": "2026-11-30T10:00:00Z",
        "pageCount": 1,
        "customTags": ["architecture"],
        "customAttributes": [],
        **extra,
    }


def shape(
    shape_id: str,
    text: str = "",
    shape_class: str = "ProcessBlock",
    data: Optional[Dict[str, str]] = None,
    contains: Optional[Dict[str, List[str]]] = None,
) -> Dict[str, Any]:
    item: Dict[str, Any] = {
        "id": shape_id,
        "class": shape_class,
        "textAreas": [{"label": "Text", "text": text}] if text else [],
        "customData": [{"key": k, "value": v} for k, v in (data or {}).items()],
        "linkedData": [],
    }
    if contains is not None:
        item["contains"] = {"shapes": [], "lines": [], "groups": [], **contains}
    return item


def line(line_id: str, start: Optional[str], end: Optional[str]) -> Dict[str, Any]:
    return {
        "id": line_id,
        "endpoint1": {"style": "None", "connectedTo": start},
        "endpoint2": {"style": "Arrow", "connectedTo": end},
        "textAreas": [],
        "customData": [],
        "linkedData": [],
    }


def page(
    page_id: str,
    title: str = "Page 1",
    index: int = 0,
    shapes: Optional[List[Dict[str, Any]]] = None,
    groups: Optional[List[Dict[str, Any]]] = None,
    lines: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    return {
        "id": page_id,
        "title": title,
        "index": index,
        "items": {
            "shapes": shapes or [],
            "lines": lines or [],
            "groups": groups or [],
            "layers": [],
        },
        "customData": [],
        "linkedData": [],
    }


def contents(document_id: str, *pages: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": document_id,
        "title": "Doc",
        "product": "lucidchart",
        "accountId": 1,
        "pages": list(pages),
        "data": {"collections": []},
    }


class FakeLucid:
    """A session that answers by URL, records every call and counts calls in flight."""

    def __init__(self) -> None:
        self.search_pages: List[FakeResponse] = []
        self.contents: Dict[str, Handler] = {}
        self.calls: List[Tuple[str, str, Dict[str, Any]]] = []
        self.delay = 0.0
        self.in_flight = 0
        self.max_in_flight = 0
        self._lock = threading.Lock()
        self.session = MagicMock(spec=requests.Session)
        self.session.post.side_effect = self._post
        self.session.get.side_effect = self._get

    def _enter(self, method: str, url: str, kwargs: Dict[str, Any]) -> None:
        with self._lock:
            self.calls.append((method, url, kwargs))
            self.in_flight += 1
            self.max_in_flight = max(self.max_in_flight, self.in_flight)

    def _leave(self) -> None:
        with self._lock:
            self.in_flight -= 1

    def _post(self, url: str, **kwargs: Any) -> FakeResponse:
        self._enter("POST", url, kwargs)
        try:
            return self.search_pages.pop(0)
        finally:
            self._leave()

    def _get(self, url: str, **kwargs: Any) -> FakeResponse:
        self._enter("GET", url, kwargs)
        try:
            if self.delay:
                time.sleep(self.delay)
            for document_id, handler in self.contents.items():
                if f"/documents/{document_id}/contents" in url:
                    return handler(url)
            return FakeResponse(404, {"code": "notFound"})
        finally:
            self._leave()

    def documents(self, *documents: Dict[str, Any]) -> None:
        self.search_pages = [FakeResponse(200, list(documents))]

    def serve(self, document_id: str, payload: Dict[str, Any], status: int = 200) -> None:
        self.contents[document_id] = respond(FakeResponse(status, payload))


def respond(response: FakeResponse) -> Handler:
    """A contents handler that answers ``response`` whatever the URL."""

    def handler(url: str) -> FakeResponse:
        return response

    return handler


def unpaced(reader: LucidchartConnector) -> LucidchartConnector:
    """``reader`` without the wait between requests, which only slows a test."""
    reader._pacer = lucidchart._Pacer(1_000_000)
    return reader


def connector(fake: FakeLucid) -> LucidchartConnector:
    return unpaced(LucidchartConnector("secret-key", BASE, session=fake.session))


def by_id(nodes: List[ResourceNode]) -> Dict[str, ResourceNode]:
    return {node.id: node for node in nodes}


class TestCreate(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.LUCIDCHART_API_KEY = "secret-key"
        Config.LUCIDCHART_BASE_URL = BASE
        Config.LUCIDCHART_ARDOQ_WORKSPACE_ID = "ws-lucid"
        Config.ARDOQ_WORKSPACE_ID = "ws-default"
        self.enabled = FakeFlags(**{FF_CONNECTOR_LUCIDCHART: True})

    def test_off_unless_the_flag_is_on(self) -> None:
        self.assertIsNone(LucidchartConnector.create(FakeFlags(), session=MagicMock()))

    def test_off_without_a_key(self) -> None:
        Config.LUCIDCHART_API_KEY = None
        with self.assertLogs("ardoq_sync.connectors.lucidchart.LucidchartConnector", "WARNING"):
            self.assertIsNone(LucidchartConnector.create(self.enabled, session=MagicMock()))

    def test_off_without_any_workspace(self) -> None:
        Config.LUCIDCHART_ARDOQ_WORKSPACE_ID = None
        Config.ARDOQ_WORKSPACE_ID = ""
        self.assertIsNone(LucidchartConnector.create(self.enabled, session=MagicMock()))

    def test_created_with_its_workspace_or_the_default(self) -> None:
        created = LucidchartConnector.create(self.enabled, session=MagicMock())
        assert isinstance(created, LucidchartConnector)
        self.assertEqual(created.source_name, "Lucidchart")
        self.assertEqual(created.get_ardoq_workspace_id(), "ws-lucid")
        Config.LUCIDCHART_ARDOQ_WORKSPACE_ID = None
        self.assertEqual(created.get_ardoq_workspace_id(), "ws-default")

    def test_an_unset_base_url_falls_back_to_lucid(self) -> None:
        Config.LUCIDCHART_BASE_URL = None  # type: ignore[assignment]
        created = LucidchartConnector.create(self.enabled, session=MagicMock())
        assert isinstance(created, LucidchartConnector)
        self.assertEqual(created.base_url, BASE)

    def test_an_unsafe_base_url_stops_the_run(self) -> None:
        for url in ("http://api.lucid.co", "https://10.0.0.1", "https://api.lucid.co/?a=1"):
            Config.LUCIDCHART_BASE_URL = url
            with self.subTest(url=url), self.assertRaises(ConfigurationError):
                LucidchartConnector.create(self.enabled, session=MagicMock())


class TestRequests(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = FakeLucid()

    def test_every_request_carries_the_key_version_and_accept_headers(self) -> None:
        self.fake.documents(document(DOC_A))
        self.fake.serve(DOC_A, contents(DOC_A, page("p1")))
        connector(self.fake).fetch_data()
        self.assertEqual([c[0] for c in self.fake.calls], ["POST", "GET"])
        for _, _, kwargs in self.fake.calls:
            self.assertEqual(
                kwargs["headers"],
                {
                    "Authorization": "Bearer secret-key",
                    "Lucid-Api-Version": "1",
                    "Accept": "application/json",
                },
            )
            self.assertFalse(kwargs["allow_redirects"])
            self.assertEqual(kwargs["timeout"], lucidchart.HTTP_TIMEOUT)

    def test_the_search_asks_for_lucidchart_documents(self) -> None:
        self.fake.documents()
        connector(self.fake).fetch_data()
        method, url, kwargs = self.fake.calls[0]
        self.assertEqual((method, url), ("POST", SEARCH))
        self.assertEqual(kwargs["json"], {"product": ["lucidchart"]})

    def test_document_ids_are_quoted_into_the_contents_path(self) -> None:
        odd = "a/b c"
        self.fake.documents(document(odd))
        connector(self.fake).fetch_data()
        self.assertEqual(self.fake.calls[1][1], f"{BASE}/documents/a%2Fb%20c/contents")

    def test_a_document_id_that_would_climb_the_path_is_refused(self) -> None:
        self.fake.documents(document(".."))
        with self.assertRaises(APIError):
            connector(self.fake).fetch_data()

    def test_the_session_is_the_retrying_idempotent_kind(self) -> None:
        reader = LucidchartConnector("k", BASE)
        self.addCleanup(reader.close)
        with patch.object(PerThreadSession, "get") as get:
            get.return_value = self.fake.session
            self.fake.documents()
            reader.fetch_data()
        sessions = reader._sessions
        self.assertEqual(sessions._post_retry, PostRetry.IDEMPOTENT)


class TestSearch(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = FakeLucid()

    def test_pages_are_followed_through_the_link_header(self) -> None:
        next_url = f"{BASE}/documents/search?pageSize=200&pageToken=abc"
        self.fake.search_pages = [
            FakeResponse(200, [document(DOC_B)], links={"next": {"url": next_url}}),
            FakeResponse(200, [document(DOC_A)]),
        ]
        found = connector(self.fake).search_documents()
        self.assertEqual([d["documentId"] for d in found], [DOC_A, DOC_B])
        self.assertEqual(self.fake.calls[1][1], next_url)
        self.assertEqual(self.fake.calls[1][2]["json"], {"product": ["lucidchart"]})

    def test_trashed_and_other_products_are_skipped(self) -> None:
        self.fake.documents(
            document(DOC_A),
            document(DOC_B, trashed="2026-11-01T00:00:00Z"),
            document("33333333-3333-3333-3333-333333333333", product="lucidspark"),
        )
        found = connector(self.fake).search_documents()
        self.assertEqual([d["documentId"] for d in found], [DOC_A])

    def test_a_document_listed_twice_is_read_once(self) -> None:
        next_url = f"{SEARCH}?pageToken=x"
        self.fake.search_pages = [
            FakeResponse(200, [document(DOC_A)], links={"next": {"url": next_url}}),
            FakeResponse(200, [document(DOC_A)]),
        ]
        self.assertEqual(len(connector(self.fake).search_documents()), 1)

    def test_a_next_link_to_another_host_fails_the_source(self) -> None:
        for link in ("https://evil.example.com/documents/search", "http://api.lucid.co/x"):
            fake = FakeLucid()
            fake.search_pages = [FakeResponse(200, [], links={"next": {"url": link}})]
            with self.subTest(link=link), self.assertRaises(APIError):
                connector(fake).search_documents()
            self.assertEqual(len(fake.calls), 1)

    def test_a_next_link_outside_the_search_fails_the_source(self) -> None:
        # The key and the search body are POSTed to the link, so it is the search
        # path on the configured host or nothing.
        for link in (
            f"{BASE}/documents",
            f"{BASE}/documents/search/../../users",
            f"{BASE}/users/me/profile?pageToken=x",
            "https://user@api.lucid.co/documents/search?pageToken=x",
            f"{SEARCH}?pageToken=" + "x" * 2100,
        ):
            fake = FakeLucid()
            fake.search_pages = [FakeResponse(200, [], links={"next": {"url": link}})]
            with self.subTest(link=link[:60]), self.assertLogs(level="ERROR"):
                with self.assertRaises(APIError):
                    connector(fake).search_documents()
            self.assertEqual(len(fake.calls), 1)

    def test_a_base_url_with_a_path_keeps_its_search_path(self) -> None:
        fake = FakeLucid()
        base = "https://gateway.example.com/lucid"
        fake.search_pages = [
            FakeResponse(200, [], links={"next": {"url": f"{base}/documents/search?pageToken=1"}}),
            FakeResponse(200, []),
        ]
        reader = unpaced(LucidchartConnector("k", base, session=fake.session))
        self.assertEqual(reader.search_documents(), [])
        self.assertEqual(len(fake.calls), 2)

    def test_more_than_max_pages_fails_the_source(self) -> None:
        self.fake.search_pages = [
            FakeResponse(200, [], links={"next": {"url": f"{SEARCH}?pageToken={n}"}})
            for n in range(3)
        ]
        reader = connector(self.fake)
        with patch.object(LucidchartConnector, "MAX_PAGES", 2), self.assertRaises(APIError):
            reader.search_documents()

    def test_the_last_allowed_page_without_a_link_is_enough(self) -> None:
        self.fake.search_pages = [
            FakeResponse(200, [], links={"next": {"url": f"{SEARCH}?pageToken=1"}}),
            FakeResponse(200, [document(DOC_A)]),
        ]
        with patch.object(LucidchartConnector, "MAX_PAGES", 2):
            self.assertEqual(len(connector(self.fake).search_documents()), 1)

    def test_every_failed_or_malformed_search_page_fails_the_source(self) -> None:
        cases: Dict[str, FakeResponse] = {
            "401": FakeResponse(401, {"code": "unauthorized"}),
            "403": FakeResponse(403, {"code": "accessForbidden"}),
            "429": FakeResponse(429, {"code": "tooManyRequests"}),
            "500": FakeResponse(500, {}),
            "302": FakeResponse(302, None),
            "not json": FakeResponse(200, ValueError("bad json")),
            "not a list": FakeResponse(200, {"documents": []}),
            "not objects": FakeResponse(200, ["x"]),
            "no id": FakeResponse(200, [{"title": "t"}]),
        }
        for name, response in cases.items():
            fake = FakeLucid()
            fake.search_pages = [response]
            with self.subTest(case=name), self.assertRaises(APIError):
                connector(fake).fetch_data()

    def test_a_network_error_fails_the_source(self) -> None:
        self.fake.session.post.side_effect = requests.ConnectionError("reset")
        with self.assertRaises(APIError):
            connector(self.fake).fetch_data()

    def test_an_empty_search_reads_nothing_and_builds_nothing(self) -> None:
        self.fake.documents()
        reader = connector(self.fake)
        self.assertEqual(reader.fetch_data(), [])
        self.assertEqual(reader.resource_tree_from([]), [])


class TestContents(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = FakeLucid()

    def test_a_vanished_document_is_skipped_with_a_warning(self) -> None:
        self.fake.documents(document(DOC_A), document(DOC_B))
        self.fake.serve(DOC_A, {"code": "notFound"}, status=404)
        self.fake.serve(DOC_B, contents(DOC_B, page("p1")))
        reader = connector(self.fake)
        with self.assertLogs(
            "ardoq_sync.connectors.lucidchart.LucidchartConnector", "WARNING"
        ) as logs:
            records = reader.fetch_data()
        self.assertEqual([r["id"] for r in records], [DOC_B])
        self.assertIn("vanished", logs.output[0])

    def test_every_other_failure_fails_the_source(self) -> None:
        cases: Dict[str, FakeResponse] = {
            "401": FakeResponse(401, {}),
            "403": FakeResponse(403, {}),
            "429": FakeResponse(429, {}),
            "503": FakeResponse(503, {}),
            "301": FakeResponse(301, None),
            "not json": FakeResponse(200, ValueError("bad")),
            "not an object": FakeResponse(200, [1]),
            "pages not a list": FakeResponse(200, {"pages": {}}),
            "page without id": FakeResponse(200, {"pages": [{"title": "x"}]}),
            "items not an object": FakeResponse(200, {"pages": [{"id": "p", "items": []}]}),
            "shape without id": FakeResponse(
                200, {"pages": [{"id": "p", "items": {"shapes": [{"class": "x"}]}}]}
            ),
            "lines not objects": FakeResponse(
                200, {"pages": [{"id": "p", "items": {"lines": ["l1"]}}]}
            ),
        }
        for name, response in cases.items():
            fake = FakeLucid()
            fake.documents(document(DOC_A))
            fake.contents[DOC_A] = respond(response)
            with self.subTest(case=name), self.assertRaises(APIError):
                connector(fake).fetch_data()

    def test_a_network_error_on_contents_fails_the_source(self) -> None:
        self.fake.documents(document(DOC_A))

        def broken(url: str) -> FakeResponse:
            raise requests.Timeout("slow")

        self.fake.contents[DOC_A] = broken
        with self.assertRaises(APIError):
            connector(self.fake).fetch_data()

    def test_an_oversized_body_fails_the_source(self) -> None:
        self.fake.documents(document(DOC_A))
        self.fake.serve(DOC_A, contents(DOC_A, page("p1", title="x" * 64)))
        with patch.object(lucidchart, "MAX_RESPONSE_BYTES", 32), self.assertRaises(APIError):
            connector(self.fake).fetch_data()

    def test_at_most_four_reads_are_in_flight_and_results_keep_id_order(self) -> None:
        ids = [f"{n:08d}-0000-0000-0000-000000000000" for n in range(12)]
        self.fake.documents(*(document(i, title=f"T{i[:2]}") for i in reversed(ids)))
        for i in ids:
            self.fake.serve(i, contents(i, page("p1")))
        self.fake.delay = 0.02
        records = connector(self.fake).fetch_data()
        self.assertLessEqual(self.fake.max_in_flight, lucidchart.MAX_WORKERS)
        self.assertEqual([r["id"] for r in records], ids)

    def test_worker_sessions_are_closed_after_the_read(self) -> None:
        self.fake.documents(document(DOC_A))
        self.fake.serve(DOC_A, contents(DOC_A))
        reader = connector(self.fake)
        with patch.object(PerThreadSession, "close") as close:
            reader.fetch_data()
        close.assert_called_once_with()

    def test_documents_and_pages_without_items_read_cleanly(self) -> None:
        self.fake.documents(document(DOC_A), document(DOC_B))
        self.fake.serve(DOC_A, contents(DOC_A))
        self.fake.serve(DOC_B, {"id": DOC_B, "pages": [{"id": "p1", "title": "Empty"}]})
        reader = connector(self.fake)
        nodes = reader.resource_tree_from(reader.fetch_data())
        self.assertEqual(
            sorted((n.resource_type, n.depth) for n in nodes),
            [(DOCUMENT_TYPE, 0), (DOCUMENT_TYPE, 0), (PAGE_TYPE, 1)],
        )


class TestTree(unittest.TestCase):
    def build(self, *pages: Dict[str, Any], **doc: Any) -> Dict[str, ResourceNode]:
        fake = FakeLucid()
        fake.documents(document(DOC_A, **doc))
        fake.serve(DOC_A, contents(DOC_A, *pages))
        reader = connector(fake)
        return by_id(reader.fetch_resource_tree())

    def test_document_page_group_and_shape_nodes(self) -> None:
        nodes = self.build(
            page(
                "p1",
                title="Context",
                shapes=[
                    shape("c1", "Platform", contains={"shapes": ["s1", "s2"], "groups": ["g1"]}),
                    shape("s1", "API"),
                    shape("s2", "Database"),
                    shape("s3", "Outside"),
                ],
                groups=[{"id": "g1", "members": ["s2"]}],
            ),
            title="Customer Platform",
        )
        doc = nodes[f"lucidchart-doc-{DOC_A}"]
        self.assertEqual(
            (doc.name, doc.depth, doc.resource_type), ("Customer Platform", 0, DOCUMENT_TYPE)
        )
        self.assertEqual(doc.extra_fields["view_url"], f"https://lucid.app/lucidchart/{DOC_A}/view")
        self.assertEqual(doc.extra_fields["custom_tags"], ["architecture"])
        page_node = nodes[f"lucidchart-page-{DOC_A}:p1"]
        self.assertEqual((page_node.depth, page_node.parent_id), (1, doc.id))
        container = nodes[f"lucidchart-shape-{DOC_A}:p1:c1"]
        group = nodes[f"lucidchart-group-{DOC_A}:p1:g1"]
        api = nodes[f"lucidchart-shape-{DOC_A}:p1:s1"]
        database = nodes[f"lucidchart-shape-{DOC_A}:p1:s2"]
        outside = nodes[f"lucidchart-shape-{DOC_A}:p1:s3"]
        self.assertEqual((container.parent_id, container.depth), (page_node.id, 2))
        self.assertEqual(
            (group.parent_id, group.depth, group.resource_type), (container.id, 3, GROUP_TYPE)
        )
        self.assertEqual((api.parent_id, api.depth), (container.id, 3))
        # Listed by the container and by the group inside it: the group is innermost.
        self.assertEqual((database.parent_id, database.depth), (group.id, 4))
        self.assertEqual(
            (outside.parent_id, outside.depth, outside.resource_type), (page_node.id, 2, SHAPE_TYPE)
        )

    def test_a_containment_cycle_fails_the_read(self) -> None:
        fake = FakeLucid()
        fake.documents(document(DOC_A))
        fake.serve(
            DOC_A,
            contents(
                DOC_A,
                page(
                    "p1",
                    shapes=[
                        shape("a", contains={"shapes": ["b"]}),
                        shape("b", contains={"shapes": ["a"]}),
                    ],
                ),
            ),
        )
        reader = connector(fake)
        # In the read, so nothing of the run is staged from a page no tree can be
        # built from.
        with self.assertRaisesRegex(APIError, "containment cycle"):
            reader.fetch_data()

    def test_two_items_of_one_kind_with_one_id_fail_the_read(self) -> None:
        for name, bad in (
            ("shapes", page("p1", shapes=[shape("a", "One"), shape("a", "Two")])),
            (
                "groups",
                page("p1", groups=[{"id": "g", "members": []}, {"id": "g", "members": []}]),
            ),
        ):
            fake = FakeLucid()
            fake.documents(document(DOC_A))
            fake.serve(DOC_A, contents(DOC_A, bad))
            with self.subTest(kind=name), self.assertRaisesRegex(APIError, "with one ID"):
                connector(fake).fetch_data()
        fake = FakeLucid()
        fake.documents(document(DOC_A))
        fake.serve(DOC_A, contents(DOC_A, page("p1"), page("p1", index=1)))
        with self.assertRaisesRegex(APIError, "two pages with one ID"):
            connector(fake).fetch_data()

    def test_a_shape_and_a_group_that_share_an_id_are_two_nodes(self) -> None:
        nodes = self.build(
            page(
                "p1",
                shapes=[shape("x", "Box"), shape("s", "Inner")],
                groups=[{"id": "x", "members": ["s"]}],
            )
        )
        group = nodes[f"lucidchart-group-{DOC_A}:p1:x"]
        box = nodes[f"lucidchart-shape-{DOC_A}:p1:x"]
        self.assertEqual((group.resource_type, box.resource_type), (GROUP_TYPE, SHAPE_TYPE))
        self.assertEqual(nodes[f"lucidchart-shape-{DOC_A}:p1:s"].parent_id, group.id)

    def test_the_innermost_holder_has_the_longest_chain_above_it(self) -> None:
        # "deep" sits two containers down and "wide" one; each lists "s" once.
        nodes = self.build(
            page(
                "p1",
                shapes=[
                    shape("top", "Top", contains={"shapes": ["mid"]}),
                    shape("mid", "Mid", contains={"shapes": ["deep"]}),
                    shape("deep", "Deep", contains={"shapes": ["s"]}),
                    shape("zone", "Zone", contains={"shapes": ["wide"]}),
                    shape("wide", "Wide", contains={"shapes": ["s"]}),
                    shape("s", "Service"),
                ],
            )
        )
        service = nodes[f"lucidchart-shape-{DOC_A}:p1:s"]
        self.assertEqual(service.parent_id, f"lucidchart-shape-{DOC_A}:p1:deep")
        self.assertEqual(service.depth, 5)

    def test_nesting_past_the_model_bound_fails_the_read(self) -> None:
        shapes = [
            shape(f"s{n}", contains={"shapes": [f"s{n + 1}"]} if n < 5 else None) for n in range(6)
        ]
        fake = FakeLucid()
        fake.documents(document(DOC_A))
        fake.serve(DOC_A, contents(DOC_A, page("p1", shapes=shapes)))
        reader = connector(fake)
        with (
            patch.object(lucidchart, "MAX_HIERARCHY_DEPTH", 5),
            self.assertRaisesRegex(APIError, "nests deeper"),
        ):
            reader.fetch_data()

    def test_the_pages_are_released_once_the_tree_is_built(self) -> None:
        fake = FakeLucid()
        fake.documents(document(DOC_A))
        fake.serve(DOC_A, contents(DOC_A, page("p1")))
        reader = connector(fake)
        records = reader.fetch_data()
        self.assertIsNotNone(reader._last_pages)
        self.assertEqual(len(reader.resource_tree_from(records)), 2)
        self.assertIsNone(reader._last_pages)

    def test_names_come_from_text_without_markup(self) -> None:
        nodes = self.build(
            page(
                "p1",
                shapes=[
                    shape("s1", "<b>Order</b>&nbsp;<i>API</i>\n v2"),
                    shape("s2", shape_class="DatabaseBlock"),
                ],
            )
        )
        named = nodes[f"lucidchart-shape-{DOC_A}:p1:s1"]
        self.assertEqual(named.name, "Order API v2")
        self.assertEqual(named.extra_fields["text"], "Order API v2")
        self.assertEqual(named.extra_fields["shape_class"], "ProcessBlock")
        self.assertEqual(nodes[f"lucidchart-shape-{DOC_A}:p1:s2"].name, "DatabaseBlock s2")

    def test_lines_connect_shapes_on_their_page_once(self) -> None:
        nodes = self.build(
            page(
                "p1",
                shapes=[shape("a", "A"), shape("b", "B"), shape("c", "C")],
                groups=[{"id": "g", "members": ["c"]}],
                lines=[
                    line("l1", "a", "b"),
                    line("l2", "a", "b"),
                    line("l3", "a", "a"),
                    line("l4", "a", None),
                    line("l5", "b", "g"),
                    line("l6", "b", "elsewhere"),
                    line("l7", "c", "a"),
                ],
            )
        )
        shape_a = f"lucidchart-shape-{DOC_A}:p1:a"
        shape_b = f"lucidchart-shape-{DOC_A}:p1:b"
        self.assertEqual(nodes[shape_a].connections, [shape_b])
        self.assertEqual(nodes[shape_b].connections, [])
        self.assertEqual(nodes[f"lucidchart-shape-{DOC_A}:p1:c"].connections, [shape_a])

    def test_custom_data_supplies_attributes_dog_tags_and_the_c4_level(self) -> None:
        nodes = self.build(
            page(
                "p1",
                shapes=[
                    shape(
                        "s1",
                        "Orders API",
                        data={
                            "C4 Level": "container",
                            "Owner Email": "team@example.com",
                            "applicationCriticality": "High",
                            "Data_Sensitivity": "Confidential",
                            "dog-tag": "apm00042, TRMP00007",
                            "Team": "Orders",
                        },
                    ),
                    shape("s2", "Box", data={"c4_level": "Box"}),
                ],
            ),
            customAttributes=[
                {"type": "singleLineText", "name": "dog_tag", "value": "APM00001"},
                {"type": "multiSelectDropdown", "name": "Teams", "value": ["a", "b"]},
            ],
        )
        tagged = nodes[f"lucidchart-shape-{DOC_A}:p1:s1"]
        self.assertEqual(tagged.c4_level, "Container")
        fields = tagged.extra_fields
        self.assertEqual(fields["owner_email"], "team@example.com")
        self.assertEqual(fields["application_criticality"], "High")
        self.assertEqual(fields["data_sensitivity"], "Confidential")
        self.assertEqual(fields["c4_level"], "container")
        self.assertEqual(fields["custom_data"]["Team"], "Orders")
        self.assertEqual((fields["dog_tag_apm"], fields["dog_tag_trmp"]), ("APM00042", "TRMP00007"))
        untyped = nodes[f"lucidchart-shape-{DOC_A}:p1:s2"]
        self.assertIsNone(untyped.c4_level)
        self.assertEqual(untyped.extra_fields["c4_level"], "Box")
        self.assertNotIn("dog_tag_apm", untyped.extra_fields)
        self.assertEqual(nodes[f"lucidchart-doc-{DOC_A}"].extra_fields["dog_tag_apm"], "APM00001")

    def test_names_are_as_drawn_and_the_push_qualifies_the_ones_that_repeat(self) -> None:
        nodes = self.build(
            page("p1", title="Prod", shapes=[shape("s1", "Database")]),
            page("p2", title="Test", index=1, shapes=[shape("s1", "Database")]),
        )
        shapes = [n for n in nodes.values() if n.resource_type == SHAPE_TYPE]
        # Bronze and the canonical model take the tree before it is pushed.
        self.assertEqual([n.name for n in shapes], ["Database", "Database"])
        qualify_duplicate_names(list(nodes.values()))
        self.assertEqual(sorted(n.name for n in shapes), ["Database (Prod)", "Database (Test)"])

    def test_long_or_unsafe_ids_become_digests(self) -> None:
        long_id = "x" * 120
        nodes = self.build(page("p1", shapes=[shape(long_id, "Long"), shape("a b", "Space")]))
        shapes = [n for n in nodes.values() if n.resource_type == SHAPE_TYPE]
        self.assertEqual(len(shapes), 2)
        for node in shapes:
            self.assertLessEqual(len(node.id), lucidchart.MAX_NODE_ID_LENGTH)
            self.assertRegex(node.id, r"^lucidchart-shape-[0-9a-f]{32}$")

    def test_records_are_small_and_change_with_the_drawing(self) -> None:
        def read(text: str) -> Dict[str, Any]:
            fake = FakeLucid()
            fake.documents(document(DOC_A))
            fake.serve(DOC_A, contents(DOC_A, page("p1", shapes=[shape("s1", text)])))
            return connector(fake).fetch_data()[0]

        record = read("A")
        self.assertEqual(
            sorted(record), ["attributes", "content_sha256", "fields", "id", "name", "type"]
        )
        self.assertEqual(record["type"], DOCUMENT_TYPE)
        self.assertEqual(read("A")["content_sha256"], record["content_sha256"])
        self.assertNotEqual(read("B")["content_sha256"], record["content_sha256"])

    def test_a_tree_without_a_prior_read_reads_first(self) -> None:
        fake = FakeLucid()
        fake.documents(document(DOC_A))
        fake.serve(DOC_A, contents(DOC_A, page("p1")))
        nodes = connector(fake).resource_tree_from([])
        self.assertEqual(len(nodes), 2)


class TestHelpers(unittest.TestCase):
    def test_node_ids(self) -> None:
        self.assertEqual(node_id("page", DOC_A, "p1"), f"lucidchart-page-{DOC_A}:p1")
        self.assertRegex(node_id("shape", "a/b"), r"^lucidchart-shape-[0-9a-f]{32}$")

    def test_different_parts_never_share_a_node_id(self) -> None:
        # Each pair read the same once joined with "-" or "/".
        for one, other in (
            (("a-b", "c"), ("a", "b-c")),
            (("a/b", "c"), ("a", "b/c")),
            (("a:b", "c"), ("a", "b:c")),
            (("a", ""), ("", "a")),
        ):
            with self.subTest(parts=one):
                self.assertNotEqual(node_id("shape", *one), node_id("shape", *other))
                self.assertEqual(node_id("shape", *one), node_id("shape", *one))

    def test_only_tags_are_stripped_from_text(self) -> None:
        self.assertEqual(plain_text("lag < 5s -> worker"), "lag < 5s -> worker")
        self.assertEqual(plain_text("a <b>bold</b><br/> move"), "a bold move")
        self.assertEqual(plain_text("x <!-- note --> y"), "x y")

    def test_the_name_lucid_answers_goes_before_the_one_it_documents(self) -> None:
        both = {"key": "dog_tag", "name": "label", "value": "APM00042"}
        self.assertEqual(custom_data([both]), {"dog_tag": "APM00042"})
        for blank in ("", "  ", None, 7):
            pair = {"key": blank, "name": "dog_tag", "value": "APM00042"}
            self.assertEqual(custom_data([pair]), {"dog_tag": "APM00042"})
        self.assertEqual(custom_data([{"value": "APM00042"}]), {})

    def test_a_later_pair_wins_even_past_the_bound(self) -> None:
        pairs = [{"name": f"k{n}", "value": "old"} for n in range(lucidchart.MAX_CUSTOM_DATA_PAIRS)]
        pairs += [{"name": "extra", "value": "dropped"}, {"name": "k0", "value": "new"}]
        data = custom_data(pairs)
        self.assertEqual(len(data), lucidchart.MAX_CUSTOM_DATA_PAIRS)
        self.assertEqual(data["k0"], "new")
        self.assertNotIn("extra", data)
        flood = [{"name": "k", "value": "kept"}] * lucidchart.MAX_CUSTOM_DATA_SCANNED
        self.assertEqual(custom_data([*flood, {"name": "k", "value": "unread"}])["k"], "kept")

    def test_credential_named_custom_data_is_redacted(self) -> None:
        data = custom_data(
            [
                {"name": "API Key", "value": "sk-live-1"},
                {"name": "db.password", "value": "hunter2"},
                {"name": "Owner", "value": "team@example.com"},
            ]
        )
        self.assertEqual(data["API Key"], REDACTED)
        self.assertEqual(data["db.password"], REDACTED)
        self.assertEqual(data["Owner"], "team@example.com")
        attributes = lucidchart.custom_attributes([{"name": "access_token", "value": ["a", "b"]}])
        self.assertEqual(attributes["access_token"], REDACTED)

    def test_a_blank_alias_does_not_hide_the_one_with_a_value(self) -> None:
        fields, level = attribute_fields({"C4 Level": " ", "c4_level": "Container"})
        self.assertEqual((fields["c4_level"], level), ("Container", "Container"))

    def test_plain_text_is_bounded_and_single_line(self) -> None:
        self.assertEqual(plain_text("a\u2028b\x00c"), "a b c")
        words = " ".join(["web01.corp.example.com"] * 100)
        cut = plain_text(words)
        self.assertLessEqual(len(cut), lucidchart.MAX_TEXT_LENGTH)
        self.assertTrue(words.startswith(cut + " "), cut[-30:])
        # A first word longer than the bound gives no text, never a part of it.
        self.assertEqual(plain_text("y" * 5000), "")
        self.assertEqual(plain_text(None), "")

    def test_requests_are_spaced_by_the_pacer(self) -> None:
        pacer = lucidchart._Pacer(50)
        started = time.monotonic()
        threads = [threading.Thread(target=pacer.wait) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        # Six turns are five intervals of 20 ms apart, whichever threads take them.
        self.assertGreaterEqual(time.monotonic() - started, 0.09)

    def test_the_retry_backoff_outlasts_the_rate_window(self) -> None:
        reader = LucidchartConnector("k", BASE)
        self.addCleanup(reader.close)
        session = reader._sessions.get()
        adapter = session.get_adapter(BASE)
        assert isinstance(adapter, HTTPAdapter)
        retry: Retry = adapter.max_retries
        self.assertGreaterEqual(retry.backoff_factor, 1.5)
        self.assertIn("POST", retry.allowed_methods or ())
        assert isinstance(session, security.BoundedSession)
        self.assertEqual(session.max_response_bytes, lucidchart.MAX_RESPONSE_BYTES)

    def test_closing_closes_an_injected_session(self) -> None:
        session = MagicMock(spec=requests.Session)
        LucidchartConnector("k", BASE, session=session).close()
        session.close.assert_called_once_with()


class _LucidHandler(BaseHTTPRequestHandler):
    """A Lucid API on the loopback interface: one search page, then contents."""

    documents: List[str] = []
    threads: set[int] = set()
    keys: set[str] = set()

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _answer(self, payload: Any) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        type(self).keys.add(self.headers.get("Authorization") or "")
        self._answer([document(d) for d in type(self).documents])

    def do_GET(self) -> None:
        type(self).keys.add(self.headers.get("Authorization") or "")
        document_id = self.path.split("/")[2]
        time.sleep(0.02)
        self._answer(contents(document_id, page("p1", shapes=[shape("s1", "Service")])))


class TestOverRealHttp(unittest.TestCase):
    """The connector's own sessions and worker threads against a real HTTP server;
    no session double stands between them."""

    def setUp(self) -> None:
        _LucidHandler.documents = [f"{n:08d}-0000-0000-0000-000000000000" for n in range(8)]
        _LucidHandler.keys = set()
        try:
            self.server = ThreadingHTTPServer(("127.0.0.1", 0), _LucidHandler)
        except OSError as error:
            # A sandbox that forbids a listening socket; any other failure is one.
            if isinstance(error, PermissionError):
                self.skipTest("this machine does not permit a listening socket")
            raise
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def loopback(self, session: requests.Session) -> requests.Session:
        """``session`` for the server above: plain HTTP, and nothing of the machine's
        proxy settings, which would send a loopback request to the proxy."""
        self.addCleanup(session.close)
        session.mount("http://", HTTPAdapter())
        session.trust_env = False
        return session

    def test_each_worker_reads_through_a_session_of_its_own(self) -> None:
        injected = self.loopback(requests.Session())
        reader = unpaced(LucidchartConnector("secret-key", self.base, session=injected))
        handed: Dict[int, requests.Session] = {}
        get = reader._sessions.get

        def recording() -> requests.Session:
            session = get()
            handed[threading.get_ident()] = session
            return session

        with patch.object(reader._sessions, "get", side_effect=recording):
            records = reader.fetch_data()
        self.assertEqual([r["id"] for r in records], _LucidHandler.documents)
        self.assertEqual(len(reader.resource_tree_from(records)), 8 * 3)
        self.assertEqual(_LucidHandler.keys, {"Bearer secret-key"})
        workers = {t: s for t, s in handed.items() if t != threading.get_ident()}
        self.assertGreater(len(workers), 1)
        # One session per thread, and never the injected one off its own thread.
        self.assertEqual(len({id(s) for s in handed.values()}), len(handed))
        self.assertNotIn(id(injected), {id(s) for s in workers.values()})

    def test_a_body_past_the_bound_is_refused_while_it_is_read(self) -> None:
        session = self.loopback(security.create_session_with_retries(max_response_bytes=64))
        with self.assertRaises(security.ResponseTooLarge):
            session.get(f"{self.base}/documents/{DOC_A}/contents", timeout=5)
        roomy = self.loopback(security.create_session_with_retries())
        response = roomy.get(f"{self.base}/documents/{DOC_A}/contents", timeout=5)
        self.assertEqual(response.json()["id"], DOC_A)
        self.assertIn(DOC_A, response.text)

    def test_a_worker_s_session_takes_nothing_from_the_environment_either(self) -> None:
        injected = self.loopback(requests.Session())
        self.assertFalse(security.session_like(injected).trust_env)
        bounded = self.loopback(security.create_session_with_retries())
        self.assertFalse(security.session_like(bounded).trust_env)


class TestWhenTheRealServerCannotStart(unittest.TestCase):
    """The real-HTTP classes skip on a machine that forbids a listening socket, and
    on no other failure to start."""

    def set_up_with(self, error: OSError) -> None:
        case = TestOverRealHttp("test_each_worker_reads_through_a_session_of_its_own")
        with patch(f"{__name__}.ThreadingHTTPServer", side_effect=error):
            case.setUp()

    def test_a_refused_listening_socket_skips(self) -> None:
        # OSError builds a PermissionError for EPERM and for EACCES.
        for error in (OSError(errno.EPERM, "not permitted"), OSError(errno.EACCES, "denied")):
            with self.subTest(error=repr(error)), self.assertRaises(unittest.SkipTest):
                self.set_up_with(error)

    def test_any_other_failure_to_start_is_raised(self) -> None:
        with self.assertRaises(OSError) as raised:
            self.set_up_with(OSError(errno.EADDRINUSE, "address in use"))
        self.assertEqual(raised.exception.errno, errno.EADDRINUSE)


class TestOverRealHttpBehindAProxy(TestOverRealHttp):
    """The same reads on a machine whose environment names a proxy and holds
    credentials for the host: neither reaches a loopback request."""

    def setUp(self) -> None:
        super().setUp()
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        netrc = os.path.join(folder, "netrc")
        with open(netrc, "w", encoding="ascii") as handle:
            handle.write("machine 127.0.0.1 login ambient password ambient-password\n")
        os.chmod(netrc, 0o600)
        # Port 9 (discard) answers nothing: a request sent to the proxy fails.
        dead_proxy = "http://127.0.0.1:9"
        environment = {
            "HTTP_PROXY": dead_proxy,
            "HTTPS_PROXY": dead_proxy,
            "http_proxy": dead_proxy,
            "https_proxy": dead_proxy,
            "NO_PROXY": "",
            "no_proxy": "",
            "NETRC": netrc,
        }
        patcher = patch.dict(os.environ, environment)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_session_that_trusts_the_environment_is_sent_to_the_proxy(self) -> None:
        # What the other tests of this class are protected from.
        session = requests.Session()
        self.addCleanup(session.close)
        with self.assertRaises(requests.exceptions.ProxyError):
            session.get(f"{self.base}/documents/{DOC_A}/contents", timeout=5)

    def test_netrc_credentials_never_replace_an_authorization_header(self) -> None:
        url = f"{self.base}/documents/{DOC_A}/contents"
        headers = {"Authorization": "Bearer explicit"}
        # Both sessions trust the environment; the proxy is taken out of it.
        exempt = patch.dict(os.environ, {"NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"})
        exempt.start()
        self.addCleanup(exempt.stop)
        plain = requests.Session()
        self.addCleanup(plain.close)
        plain.get(url, headers=headers, timeout=5)
        self.assertEqual(len(_LucidHandler.keys), 1)
        self.assertTrue(next(iter(_LucidHandler.keys)).startswith("Basic "))
        _LucidHandler.keys = set()
        # A bounded session trusting the same environment keeps the header.
        bounded = security.create_session_with_retries()
        self.addCleanup(bounded.close)
        bounded.mount("http://", HTTPAdapter())
        self.assertTrue(bounded.trust_env)
        bounded.get(url, headers=headers, timeout=5)
        self.assertEqual(_LucidHandler.keys, {"Bearer explicit"})

    def test_a_session_s_own_credentials_are_still_sent(self) -> None:
        bounded = self.loopback(security.create_session_with_retries())
        bounded.auth = ("user", "password")
        bounded.get(f"{self.base}/documents/{DOC_A}/contents", timeout=5)
        self.assertEqual(len(_LucidHandler.keys), 1)
        self.assertTrue(next(iter(_LucidHandler.keys)).startswith("Basic "))


if __name__ == "__main__":
    unittest.main()
