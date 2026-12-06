"""Live contract verification against a real Lucid account.

Every other Lucid test in this suite runs against what Lucid's reference says:
the connector against doubles of its REST API, and the generated packages against
the pinned schema of the Standard Import format. Only this module can confirm that
Lucid's own service agrees, and it is skipped unless you point it at an account:

    export LUCID_CONTRACT_API_KEY=...            # grant DocumentReadonly
    export LUCID_CONTRACT_BASE_URL=https://api.lucid.co   # the default
    export LUCID_CONTRACT_ALLOW_WRITES=yes       # only for the import check
    pytest tests/test_contract_lucid.py -v

The read checks need the key. The import check additionally needs ALLOW_WRITES and
a key with the DocumentEdit grant: it creates one Lucidchart document titled with a
"contract-test-" prefix, reads it back, and moves it to the trash when it ends. Use
a sandbox account, never one whose documents matter.

``TestContractHarness`` runs everywhere: it holds the requests this module sends,
and its skip guards, to what Lucid's reference states.
"""

import os
import unittest
import uuid
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Mapping
from unittest.mock import MagicMock, patch

import requests
from _lucid_schema import document_of
from _testsupport import ConfigSandbox, FakeResponse

from ardoq_sync.architecture import diagrams
from ardoq_sync.config import Config
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.connectors.lucidchart import API_VERSION, PRODUCT, LucidchartConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.setting_parsers import DEFAULT_LUCIDCHART_BASE_URL
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import (
    BoundedSession,
    create_session_with_retries,
    quote_path_segment,
    validate_url,
)

EXAMPLE_REPOSITORY = Path(__file__).resolve().parents[1] / "examples" / "architecture-repository"
TEST_PREFIX = "contract-test-"
PACKAGE_NAME = "workspace.lucid"
IMPORT_MEDIA_TYPE = "x-application/vnd.lucid.standardImport"
HTTP_TIMEOUT = 60
# A refusal's body is shown to whoever runs the check, cut to this.
MAX_SHOWN_BODY = 2000
_YES = ("1", "yes", "true")


def account_configured(env: Mapping[str, str]) -> bool:
    return bool(env.get("LUCID_CONTRACT_API_KEY"))


def writes_allowed(env: Mapping[str, str]) -> bool:
    allowed = env.get("LUCID_CONTRACT_ALLOW_WRITES", "").lower() in _YES
    return account_configured(env) and allowed


def base_url(env: Mapping[str, str]) -> str:
    return validate_url(
        env.get("LUCID_CONTRACT_BASE_URL") or DEFAULT_LUCIDCHART_BASE_URL,
        "LUCID_CONTRACT_BASE_URL",
        allow_query=False,
    ).rstrip("/")


API_KEY = os.getenv("LUCID_CONTRACT_API_KEY", "")
requires_account = unittest.skipUnless(
    account_configured(os.environ), "set LUCID_CONTRACT_API_KEY to run"
)
requires_writes = unittest.skipUnless(
    writes_allowed(os.environ),
    "set LUCID_CONTRACT_API_KEY and LUCID_CONTRACT_ALLOW_WRITES=yes to run",
)


def headers(api_key: str) -> Dict[str, str]:
    return {
        "Authorization": f"Bearer {api_key}",
        "Lucid-Api-Version": API_VERSION,
        "Accept": "application/json",
    }


def import_request(base: str, api_key: str, package: bytes, title: str) -> requests.PreparedRequest:
    """Lucid's Create from Standard Import File request for ``package``."""
    return requests.Request(
        "POST",
        f"{base}/documents",
        headers=headers(api_key),
        files={"file": (PACKAGE_NAME, package, IMPORT_MEDIA_TYPE)},
        data={"title": title, "product": PRODUCT},
    ).prepare()


def trash_request(base: str, api_key: str, document_id: str) -> requests.PreparedRequest:
    """Lucid's Trash Document request."""
    segment = quote_path_segment(document_id, "Lucid document ID")
    return requests.Request(
        "POST", f"{base}/documents/{segment}/trash", headers=headers(api_key)
    ).prepare()


def created_document_id(response: requests.Response) -> str:
    """The ID of the document an import created. A refusal raises with Lucid's own
    words, which name the part of the package its validator did not accept."""
    if response.status_code != 201:
        raise AssertionError(
            f"Lucid answered the import with status {response.status_code}: "
            f"{response.text[:MAX_SHOWN_BODY]}"
        )
    body: object = response.json()
    document_id = body.get("documentId") if is_json_object(body) else None
    if not isinstance(document_id, str) or not document_id:
        raise AssertionError("Lucid created a document without a documentId.")
    return document_id


def tagged_package() -> bytes:
    """The example repository's package, one container carrying dog tags so that the
    read back can look for them."""
    parsed = ArchitectureAsCodeConnector(
        str(EXAMPLE_REPOSITORY), "ws", today=date(2026, 11, 1)
    ).load_manifest()
    tagged = next(r for r in parsed.records if parsed.c4_levels.get(r["id"]) == "Container")
    tagged.setdefault("fields", {})["dog_tag"] = "APM00042, TRMP00007"
    package = diagrams.render_all(parsed, "Customer Platform")[PACKAGE_NAME]
    assert isinstance(package, bytes)
    return package


def by_element(nodes: List[ResourceNode]) -> Dict[str, List[ResourceNode]]:
    """The nodes read back, by the model element their custom data names."""
    found: Dict[str, List[ResourceNode]] = {}
    for node in nodes:
        data: Dict[str, str] = node.extra_fields.get("custom_data") or {}
        if "elementId" in data:
            found.setdefault(data["elementId"], []).append(node)
    return found


class TestContractHarness(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"

    def test_the_checks_are_skipped_without_an_account(self) -> None:
        self.assertFalse(account_configured({}))
        self.assertFalse(account_configured({"LUCID_CONTRACT_API_KEY": ""}))
        self.assertTrue(account_configured({"LUCID_CONTRACT_API_KEY": "k"}))

    def test_the_import_check_needs_the_key_and_an_explicit_yes(self) -> None:
        self.assertFalse(writes_allowed({"LUCID_CONTRACT_ALLOW_WRITES": "yes"}))
        self.assertFalse(writes_allowed({"LUCID_CONTRACT_API_KEY": "k"}))
        for value in ("no", "", "y"):
            env = {"LUCID_CONTRACT_API_KEY": "k", "LUCID_CONTRACT_ALLOW_WRITES": value}
            self.assertFalse(writes_allowed(env), value)
        for value in ("yes", "YES", "true", "1"):
            env = {"LUCID_CONTRACT_API_KEY": "k", "LUCID_CONTRACT_ALLOW_WRITES": value}
            self.assertTrue(writes_allowed(env), value)

    def test_the_base_url_defaults_to_lucid_and_must_be_https(self) -> None:
        self.assertEqual(base_url({}), "https://api.lucid.co")
        self.assertEqual(
            base_url({"LUCID_CONTRACT_BASE_URL": "https://api.lucid.example/"}),
            "https://api.lucid.example",
        )
        with self.assertRaises(ConfigurationError):
            base_url({"LUCID_CONTRACT_BASE_URL": "http://api.lucid.example"})

    def test_the_import_is_the_request_lucid_documents(self) -> None:
        package = tagged_package()
        request = import_request("https://api.lucid.co", "secret", package, "contract-test-1")
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.url, "https://api.lucid.co/documents")
        self.assertEqual(request.headers["Authorization"], "Bearer secret")
        self.assertEqual(request.headers["Lucid-Api-Version"], "1")
        content_type = str(request.headers["Content-Type"])
        self.assertTrue(content_type.startswith("multipart/form-data; boundary="))
        body = request.body
        assert isinstance(body, bytes)
        boundary = content_type.split("boundary=", 1)[1].encode("ascii")
        parts = [part for part in body.split(b"--" + boundary) if part.strip(b"-\r\n")]
        by_name: Dict[str, bytes] = {}
        for part in parts:
            head, _, content = part.partition(b"\r\n\r\n")
            name = head.split(b'name="', 1)[1].split(b'"', 1)[0].decode("ascii")
            by_name[name] = head + b"\r\n\r\n" + content
        self.assertEqual(sorted(by_name), ["file", "product", "title"])
        self.assertIn(b'filename="workspace.lucid"', by_name["file"])
        self.assertIn(b"Content-Type: x-application/vnd.lucid.standardImport", by_name["file"])
        self.assertTrue(by_name["file"].endswith(package + b"\r\n"))
        self.assertTrue(by_name["product"].endswith(b"\r\n\r\nlucidchart\r\n"))
        self.assertTrue(by_name["title"].endswith(b"\r\n\r\ncontract-test-1\r\n"))

    def test_the_trash_request_holds_the_id_as_one_path_segment(self) -> None:
        request = trash_request("https://api.lucid.co", "secret", "a/b")
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.url, "https://api.lucid.co/documents/a%2Fb/trash")
        self.assertEqual(request.headers["Lucid-Api-Version"], "1")
        self.assertIsNone(request.body)

    def test_a_created_document_is_named_by_its_id(self) -> None:
        self.assertEqual(created_document_id(FakeResponse(201, {"documentId": "d-1"})), "d-1")

    def test_a_refused_import_shows_what_lucid_said(self) -> None:
        refused = FakeResponse(400, {"message": "pages[0].shapes[2].style: unknown key"})
        with self.assertRaises(AssertionError) as raised:
            created_document_id(refused)
        self.assertIn("status 400", str(raised.exception))
        self.assertIn("unknown key", str(raised.exception))
        for body in ({}, {"documentId": ""}, {"documentId": 7}, ["d-1"]):
            with self.subTest(body=body):
                with self.assertRaises(AssertionError):
                    created_document_id(FakeResponse(201, body))

    def test_the_package_sent_carries_the_tags_looked_for(self) -> None:
        document = document_of(tagged_package())
        pairs = {
            (pair["key"], pair["value"])
            for page in document["pages"]
            for shape in page["shapes"]
            for pair in shape["customData"]
        }
        self.assertIn(("dogTagApm", "APM00042"), pairs)
        self.assertIn(("dogTagTrmp", "TRMP00007"), pairs)

    def test_read_back_nodes_are_grouped_by_their_element(self) -> None:
        page: Dict[str, Any] = {
            "id": "p1",
            "title": "Context",
            "index": 0,
            "items": {
                "shapes": [
                    {
                        "id": "s1",
                        "class": "DefaultSquareBlock",
                        "textAreas": [{"label": "Text", "text": "Orders"}],
                        "customData": [{"name": "elementId", "value": "orders"}],
                    },
                    {"id": "s2", "class": "DefaultSquareBlock", "customData": []},
                ],
                "lines": [],
                "groups": [],
            },
        }
        session = MagicMock()
        session.post.return_value = FakeResponse(200, [{"documentId": "doc-1", "title": "C4"}])
        session.get.return_value = FakeResponse(200, {"pages": [page]})
        reader = LucidchartConnector("key", "https://api.lucid.co", session=session)
        self.addCleanup(reader.close)
        found = by_element(reader.fetch_resource_tree())
        self.assertEqual(list(found), ["orders"])
        self.assertEqual(len(found["orders"]), 1)


@requires_account
class TestReadContract(unittest.TestCase):
    """Search Documents and Document Contents, as the connector reads them."""

    def setUp(self) -> None:
        self.base = base_url(os.environ)
        self.session = create_session_with_retries()
        self.addCleanup(self.session.close)
        self.reader = LucidchartConnector(API_KEY, self.base)
        self.addCleanup(self.reader.close)

    def test_the_search_answers_an_array_of_documents(self) -> None:
        response = self.session.post(
            f"{self.base}/documents/search",
            json={"product": [PRODUCT]},
            headers=headers(API_KEY),
            timeout=HTTP_TIMEOUT,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("application/json", response.headers.get("Content-Type", ""))
        documents = response.json()
        self.assertIsInstance(documents, list)
        for document in documents:
            self.assertIsInstance(document["documentId"], str)
            self.assertIsInstance(document["title"], str)
            self.assertEqual(document["product"], PRODUCT)
        next_page = response.links.get("next")
        if next_page:
            # Inferred in the REST contract: the next page is the same search.
            self.assertTrue(next_page["url"].startswith(f"{self.base}/documents/search"))

    def test_the_connector_reads_every_page_of_the_search(self) -> None:
        documents = self.reader.search_documents()
        ids = [document["documentId"] for document in documents]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(not document.get("trashed") for document in documents))

    def test_a_document_s_contents_are_pages_of_shapes_lines_and_groups(self) -> None:
        documents = self.reader.search_documents()
        if not documents:
            self.skipTest("the account holds no Lucidchart document to read")
        document_id = documents[0]["documentId"]
        response = self.session.get(
            f"{self.base}/documents/{quote_path_segment(document_id)}/contents",
            headers=headers(API_KEY),
            timeout=HTTP_TIMEOUT,
        )
        self.assertEqual(response.status_code, 200)
        contents = response.json()
        self.assertIsInstance(contents["pages"], list)
        for page in contents["pages"]:
            self.assertIsInstance(page["id"], str)
            self.assertIsInstance(page["title"], str)
            for kind in ("shapes", "lines", "groups"):
                self.assertIsInstance(page["items"][kind], list)
        pages = self.reader.read_pages(document_id)
        assert pages is not None
        self.assertEqual(len(pages), len(contents["pages"]))


@requires_writes
class TestStandardImportContract(ConfigSandbox):
    """Lucid's own validator on a generated package, and the package read back."""

    def setUp(self) -> None:
        super().setUp()
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.base = base_url(os.environ)
        # An import is not sent twice: a second document would be left behind.
        self.session = BoundedSession()
        self.addCleanup(self.session.close)

    def trash(self, document_id: str) -> None:
        response = self.session.send(
            trash_request(self.base, API_KEY, document_id),
            timeout=HTTP_TIMEOUT,
            allow_redirects=False,
        )
        self.assertEqual(response.status_code, 204, response.text[:MAX_SHOWN_BODY])

    def test_lucid_accepts_a_generated_package_and_returns_what_it_held(self) -> None:
        package = tagged_package()
        sent = document_of(package)
        title = f"{TEST_PREFIX}{uuid.uuid4()}"
        response = self.session.send(
            import_request(self.base, API_KEY, package, title),
            timeout=HTTP_TIMEOUT,
            allow_redirects=False,
        )
        document_id = created_document_id(response)
        self.addCleanup(self.trash, document_id)

        reader = LucidchartConnector(API_KEY, self.base)
        self.addCleanup(reader.close)
        listed = [{"documentId": document_id, "title": title, "product": PRODUCT}]
        with patch.object(reader, "search_documents", return_value=listed):
            nodes = reader.fetch_resource_tree()

        pages = [node for node in nodes if node.resource_type == "LucidchartPage"]
        self.assertEqual(
            sorted(page.name for page in pages), sorted(page["title"] for page in sent["pages"])
        )
        found = by_element(nodes)
        sent_levels: Dict[str, str] = {}
        tagged: List[str] = []
        for page in sent["pages"]:
            for shape in page["shapes"]:
                data = {pair["key"]: pair["value"] for pair in shape["customData"]}
                if "elementId" in data and "c4Level" in data:
                    sent_levels[data["elementId"]] = data["c4Level"]
                if data.get("dogTagApm"):
                    tagged.append(data["elementId"])
        # Every element sent comes back, at the level it was sent with.
        self.assertLessEqual(set(sent_levels), set(found))
        for element, level in sent_levels.items():
            for node in found[element]:
                self.assertEqual(node.c4_level, level, element)
        self.assertTrue(tagged)
        for node in found[tagged[0]]:
            self.assertEqual(node.extra_fields["dog_tag_apm"], "APM00042")
            self.assertEqual(node.extra_fields["dog_tag_trmp"], "TRMP00007")
        # A boundary holds what was drawn inside it, and lines join shapes.
        ids = {node.id: node for node in nodes}
        nested = [
            node
            for node in nodes
            if node.parent_id and ids[str(node.parent_id)].resource_type == "LucidchartShape"
        ]
        self.assertTrue(nested)
        self.assertTrue(any(page["lines"] for page in sent["pages"]))
        connected = [node for node in nodes if node.connections]
        self.assertTrue(connected)
        for node in connected:
            for target in node.connections:
                self.assertEqual(ids[target].resource_type, "LucidchartShape")


if __name__ == "__main__":
    unittest.main()
