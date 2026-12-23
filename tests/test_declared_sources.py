"""Sources declared in a mapping file (ADR 0041): the files the parser refuses,
the tree the one reader builds from a file, what fails a read, and when a
declared source is switched on. The HCP Terraform fake answers as HCP Terraform
answered on 2026-12-18."""

import copy
import json
import logging
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

import requests
from _testsupport import FakeFlags, FakeResponse

from ardoq_sync.declared_sources import definition as definitions
from ardoq_sync.declared_sources.definition import (
    DefinitionError,
    load_definition,
    packaged_definitions,
    parse_definition,
)
from ardoq_sync.declared_sources.reader import (
    DeclaredSourceConnector,
    declared_connector,
    value_at,
)
from ardoq_sync.default_registries import DEFAULT_TYPE_REGISTRY, DOG_TAGGED_TYPES
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.source_descriptors import SOURCES_BY_NAME
from ardoq_sync.sync.connector_discovery import discover_connectors
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_TERRAFORM_CLOUD
from ardoq_sync.utils.json_types import is_json_array

BASE_URL = "https://app.terraform.io"
SECRET = "tfc-test-token-value"
TERRAFORM = "TerraformCloud"

MINIMAL: Dict[str, Any] = {
    "schemaVersion": 1,
    "source": TERRAFORM,
    "settings": {"baseUrl": "TERRAFORM_CLOUD_BASE_URL", "token": "TERRAFORM_CLOUD_API_TOKEN"},
    "auth": "bearer",
    "records": "data",
    "collections": [
        {
            "path": "/orgs",
            "type": "Org",
            "ardoqType": "Organisation",
            "id": "id",
            "name": "attributes.name",
            "children": [
                {
                    "path": "/orgs/{Org.id}/teams",
                    "params": {"filter[org]": "{Org.attributes.name}"},
                    "type": "Team",
                    "ardoqType": "Team",
                    "id": "id",
                    "fields": {"size": "attributes.size", "labels": "attributes.labels"},
                    "dogTagTopics": "attributes.labels",
                }
            ],
        }
    ],
}


def minimal(**changes: Any) -> Dict[str, Any]:
    document = copy.deepcopy(MINIMAL)
    document.update(changes)
    return document


def with_collection(**changes: Any) -> Dict[str, Any]:
    """The minimal document with ``changes`` made to its first collection."""
    document = copy.deepcopy(MINIMAL)
    document["collections"][0].update(changes)
    return document


def with_child(**changes: Any) -> Dict[str, Any]:
    document = copy.deepcopy(MINIMAL)
    document["collections"][0]["children"][0].update(changes)
    return document


class TestDefinition(unittest.TestCase):
    def refused(self, pattern: str, document: object) -> None:
        with self.assertRaisesRegex(DefinitionError, pattern):
            parse_definition(document, "example.json")

    def test_a_file_is_read_into_its_collections(self) -> None:
        parsed = parse_definition(MINIMAL)
        self.assertEqual(parsed.source, TERRAFORM)
        self.assertEqual(parsed.accept, "application/json")
        self.assertIsNone(parsed.paging)
        self.assertEqual(parsed.max_records, definitions.DEFAULT_MAX_RECORDS)
        org, team = parsed.all_collections()
        self.assertEqual((org.record_type, org.depth), ("Org", 0))
        self.assertEqual((team.record_type, team.depth), ("Team", 1))
        self.assertEqual(team.params, {"filter[org]": "{Org.attributes.name}"})
        self.assertEqual(
            parsed.type_registry(),
            {"TerraformCloud_Org_0": "Organisation", "TerraformCloud_Team_1": "Team"},
        )

    def test_a_refusal_names_the_file_and_the_place(self) -> None:
        self.refused(r"^example.json: collection Org: ", with_collection(id=7))

    def test_the_file_itself_is_checked(self) -> None:
        cases: Tuple[Tuple[object, str], ...] = (
            ([], "must be an object"),
            (minimal(schemaVersion=2), "schemaVersion must be 1"),
            (minimal(auth="basic"), "auth must be 'bearer'"),
            (minimal(extra=1), "unknown key extra"),
            (minimal(source="9x"), "source is missing or not in the form"),
            (minimal(settings={"baseUrl": "lower", "token": "T"}), "baseUrl is missing"),
            (minimal(settings={"baseUrl": "B", "token": "T", "user": "U"}), "unknown key user"),
            (minimal(accept="text/html; q=1"), "accept is missing"),
            (minimal(records="data[0]"), "records is missing"),
            (minimal(collections=[]), "at least one"),
            (minimal(collections={}), "at least one"),
            (minimal(maxRecords=0), "maxRecords must be a whole number"),
            (minimal(maxRecords=True), "maxRecords must be a whole number"),
        )
        for document, pattern in cases:
            with self.subTest(pattern=pattern):
                self.refused(pattern, document)

    def test_paging_is_checked(self) -> None:
        paging = {"pageParam": "page[number]", "sizeParam": "page[size]"}
        parsed = parse_definition(minimal(paging=paging)).paging
        assert parsed is not None
        self.assertEqual((parsed.size, parsed.next_page, parsed.max_pages), (100, "", 200))
        for change, pattern in (
            ({"pageParam": "a b"}, "pageParam is missing"),
            ({"size": 100_000}, "size must be a whole number from 1 to 1000"),
            ({"maxPages": 0}, "maxPages must be a whole number"),
            ({"nextPage": "meta..next"}, "nextPage must be a path"),
            ({"cursor": "x"}, "unknown key cursor"),
        ):
            with self.subTest(change=change):
                self.refused(pattern, minimal(paging={**paging, **change}))

    def test_a_collection_is_checked(self) -> None:
        for document, pattern in (
            (with_collection(type="org-1"), "type is missing"),
            (with_collection(path="orgs"), "path must start with /"),
            (with_collection(path="/orgs?all=1"), "path must start with /"),
            (with_collection(path="/a/../b"), "path may not climb"),
            (with_collection(path="/orgs/{Team.id}"), "names no collection above"),
            (with_collection(path="/orgs/{id}"), r"placeholder \{id\} is not"),
            (with_collection(ardoqType=" "), "ardoqType must name"),
            (with_collection(name="a b"), "name must name a path"),
            (with_collection(children={}), "children must be a list"),
            (with_collection(fields={"Size": "a"}), "field Size must be a lower-case name"),
            (with_collection(fields={"size": 3}), "field size must name a path"),
            (with_collection(params={"q": 3}), "parameter q must be a short text"),
            (with_collection(params={"q": "{Team.id}"}), "names no collection above"),
            (with_collection(colour="red"), "unknown key colour"),
            (with_child(type="Org"), "collection Org: is declared more than once"),
            (with_child(dogTagTopics="a b"), "dogTagTopics must name a path"),
        ):
            with self.subTest(pattern=pattern):
                self.refused(pattern, document)

    def test_nesting_and_the_number_of_collections_are_bounded(self) -> None:
        def nested(levels: int) -> Dict[str, Any]:
            node: Dict[str, Any] = {}
            for level in reversed(range(levels)):
                node = {
                    "path": "/x",
                    "type": f"T{level}",
                    "ardoqType": "T",
                    "id": "id",
                    "children": [node] if node else [],
                }
            return node

        parse_definition(minimal(collections=[nested(definitions.MAX_DEPTH)]))
        self.refused("nested deeper", minimal(collections=[nested(definitions.MAX_DEPTH + 1)]))
        many = [
            {"path": "/x", "type": f"T{n}", "ardoqType": "T", "id": "id"}
            for n in range(definitions.MAX_COLLECTIONS + 1)
        ]
        self.refused("collections allowed", minimal(collections=many))

    def test_files_are_loaded_from_a_folder_and_one_source_has_one_file(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "a.json").write_text(json.dumps(MINIMAL), encoding="utf-8")
            self.assertEqual(len(packaged_definitions(root)), 1)
            (root / "b.json").write_text(json.dumps(MINIMAL), encoding="utf-8")
            with self.assertRaisesRegex(DefinitionError, "More than one file declares"):
                packaged_definitions(root)
            (root / "c.json").write_text("{", encoding="utf-8")
            with self.assertRaisesRegex(DefinitionError, "c.json: cannot be read as JSON"):
                load_definition(root / "c.json")
            with self.assertRaisesRegex(DefinitionError, "cannot be read as JSON"):
                load_definition(root / "missing.json")


class TestPackagedFiles(unittest.TestCase):
    """Every file shipped in the package is described and maps its types."""

    def test_each_file_declares_a_described_listed_source(self) -> None:
        shipped = packaged_definitions()
        self.assertIn(TERRAFORM, [item.source for item in shipped])
        for item in shipped:
            with self.subTest(source=item.source):
                source = SOURCES_BY_NAME[item.source]
                self.assertTrue(source.listed)
                fields = {field.upper() for field in EngineSettings.__dataclass_fields__}
                self.assertIn(item.base_url_setting, fields)
                self.assertIn(item.token_setting, fields)

    def test_the_type_registry_maps_every_declared_type(self) -> None:
        for item in packaged_definitions():
            for key, ardoq_type in item.type_registry().items():
                self.assertEqual(DEFAULT_TYPE_REGISTRY[key], ardoq_type)
        self.assertEqual(
            DEFAULT_TYPE_REGISTRY["TerraformCloud_TerraformWorkspace_2"], "Terraform Workspace"
        )
        self.assertEqual(DOG_TAGGED_TYPES[TERRAFORM], frozenset({"TerraformWorkspace"}))

    def test_a_token_setting_is_never_shown(self) -> None:
        settings = EngineSettings(terraform_cloud_api_token=SECRET)
        self.assertNotIn(SECRET, repr(settings))


def page(rows: List[Dict[str, Any]], next_page: Optional[int] = None) -> Dict[str, Any]:
    return {"data": rows, "meta": {"pagination": {"next-page": next_page}}}


def workspace(ident: str, name: str, tags: List[str], count: int) -> Dict[str, Any]:
    return {
        "id": ident,
        "type": "workspaces",
        "attributes": {
            "name": name,
            "description": "state only, runs are local",
            "terraform-version": "1.17.3",
            "execution-mode": "local",
            "resource-count": count,
            "locked": False,
            "auto-apply": False,
            "working-directory": None,
            "vcs-repo-identifier": None,
            "tag-names": tags,
            "permissions": {"can-update": True},
        },
    }


def resource(ident: str, address: str, module: str, provider: str, kind: str) -> Dict[str, Any]:
    return {
        "id": ident,
        "type": "workspace-resources",
        "attributes": {
            "address": address,
            "name": address.rsplit(".", 1)[-1],
            "module": module,
            "provider": provider,
            "provider-type": kind,
            "name-index": None,
        },
    }


def live_estate() -> Dict[str, List[Dict[str, Any]]]:
    """Listing path to its rows, as the test organisation answered."""
    return {
        "/api/v2/organizations": [
            {
                "id": "acme",
                "attributes": {
                    "name": "acme",
                    "email": "owner@example.com",
                    "plan-identifier": "free_standard",
                    "managed-resource-count": 3,
                    "default-execution-mode": "remote",
                },
            }
        ],
        "/api/v2/organizations/acme/projects": [
            {
                "id": "prj-1",
                "attributes": {
                    "name": "Default Project",
                    "description": None,
                    "workspace-count": 2,
                },
            }
        ],
        "/api/v2/organizations/acme/workspaces": [
            workspace("ws-b", "payments-azure", ["dog-tag-apm10003", "team-a"], 2),
            workspace("ws-a", "payments-aws", [], 1),
        ],
        "/api/v2/workspaces/ws-b/resources": [
            resource(
                "wsr-2",
                "storage.azurerm_storage_account.this",
                "storage",
                "hashicorp/azurerm",
                "azurerm_storage_account",
            ),
            resource("wsr-1", "random_id.suffix", "root", "hashicorp/random", "random_id"),
        ],
        "/api/v2/workspaces/ws-a/resources": [
            resource("wsr-3", "aws_s3_bucket.data", "root", "hashicorp/aws", "aws_s3_bucket"),
        ],
        "/api/v2/organizations/acme/registry-modules": [],
    }


class FakeSession(requests.Session):
    """Answers each listing from ``estate``, one page of ``page_size`` rows at a
    time, and records every request."""

    def __init__(self, estate: Mapping[str, object], page_size: int = 100) -> None:
        super().__init__()
        self.estate = dict(estate)
        self.page_size = page_size
        self.requested: List[Tuple[str, Dict[str, Any]]] = []
        self.redirects: List[object] = []
        self.closed = False

    def get(self, url: str | bytes, **kwargs: Any) -> requests.Response:  # type: ignore[override]
        path = str(url).removeprefix(BASE_URL)
        params: Dict[str, Any] = dict(kwargs.get("params") or {})
        self.requested.append((path, params))
        self.redirects.append(kwargs.get("allow_redirects"))
        held = self.estate.get(path)
        if isinstance(held, Exception):
            raise held
        if isinstance(held, requests.Response):
            return held
        if not is_json_array(held):
            return FakeResponse(404, {"errors": [{"status": "404"}]})
        number = int(params.get("page[number]", 1))
        start = (number - 1) * self.page_size
        rows: List[Dict[str, Any]] = held[start : start + self.page_size]
        more = start + self.page_size < len(held)
        return FakeResponse(200, page(rows, number + 1 if more else None))

    def close(self) -> None:
        self.closed = True


def terraform() -> definitions.Definition:
    return next(item for item in packaged_definitions() if item.source == TERRAFORM)


def connector(
    estate: Optional[Mapping[str, object]] = None,
    definition: Optional[definitions.Definition] = None,
    page_size: int = 100,
) -> Tuple[DeclaredSourceConnector, FakeSession]:
    session = FakeSession(live_estate() if estate is None else estate, page_size)
    built = DeclaredSourceConnector(definition or terraform(), session, BASE_URL + "/", "ws-ardoq")
    return built, session


class TestTree(unittest.TestCase):
    def test_every_record_becomes_a_node_under_its_parent(self) -> None:
        source, _ = connector()
        nodes = source.fetch_resource_tree()
        shape = [(node.depth, node.resource_type, node.name) for node in nodes]
        self.assertEqual(
            shape,
            [
                (0, "TerraformOrganization", "acme"),
                (1, "TerraformProject", "Default Project"),
                (2, "TerraformWorkspace", "payments-aws"),
                (3, "TerraformResource", "aws_s3_bucket.data"),
                (2, "TerraformWorkspace", "payments-azure"),
                (3, "TerraformResource", "random_id.suffix"),
                (3, "TerraformResource", "storage.azurerm_storage_account.this"),
            ],
        )
        by_id = {node.id: node for node in nodes}
        self.assertEqual(len(by_id), len(nodes))
        for node in nodes:
            self.assertEqual(node.source, TERRAFORM)
            if node.depth:
                self.assertEqual(by_id[str(node.parent_id)].depth, node.depth - 1)
            else:
                self.assertIsNone(node.parent_id)
        self.assertEqual(source.get_ardoq_workspace_id(), "ws-ardoq")
        self.assertEqual(source.fetch_data(), [])
        self.assertIsNone(DeclaredSourceConnector.create(FakeFlags()))

    def test_a_description_longer_than_is_kept_ends_on_a_word(self) -> None:
        # ADR 0067: a text is cut between two words, never inside one.
        estate = live_estate()
        long = "state only " * 90 + "runs are local"
        for rows in estate.values():
            for row in rows:
                if "description" in row.get("attributes", {}):
                    row["attributes"]["description"] = long
        source, _ = connector(estate)
        nodes = {node.name: node for node in source.fetch_resource_tree()}
        self.assertEqual(nodes["payments-azure"].description, "state only " * 90 + "runs are")
        self.assertTrue(long[:1000].endswith("runs are l"))

    def test_a_node_carries_the_named_fields_and_nothing_else(self) -> None:
        source, _ = connector()
        nodes = {node.name: node for node in source.fetch_resource_tree()}
        azure = nodes["payments-azure"]
        self.assertEqual(azure.id, "terraformcloud-terraformworkspace-ws-b")
        self.assertEqual(azure.description, "state only, runs are local")
        self.assertEqual(
            azure.extra_fields,
            {
                "workspace_id": "ws-b",
                "terraform_version": "1.17.3",
                "execution_mode": "local",
                "resource_count": 2,
                "locked": False,
                "auto_apply": False,
                "terraform_tags": ["dog-tag-apm10003", "team-a"],
                "dog_tag_raw": "apm10003",
                "dog_tag_apm": "APM10003",
                "dog_tag_apm_all": ["APM10003"],
            },
        )
        # No tag, so no dog-tag and no empty list; an empty value is not carried.
        self.assertEqual(
            sorted(nodes["payments-aws"].extra_fields),
            [
                "auto_apply",
                "execution_mode",
                "locked",
                "resource_count",
                "terraform_version",
                "workspace_id",
            ],
        )
        self.assertEqual(
            nodes["storage.azurerm_storage_account.this"].extra_fields,
            {
                "address": "storage.azurerm_storage_account.this",
                "module": "storage",
                "provider": "hashicorp/azurerm",
                "provider_type": "azurerm_storage_account",
            },
        )
        # The organisation's address is in the answer and in no field.
        self.assertNotIn("owner@example.com", repr(nodes["acme"]))
        self.assertEqual(nodes["Default Project"].description, "")

    def test_two_reads_of_an_unchanged_source_give_the_same_tree(self) -> None:
        source, _ = connector()
        self.assertEqual(source.fetch_resource_tree(), source.fetch_resource_tree())

    def test_requests_name_their_ancestors_and_follow_no_redirect(self) -> None:
        source, session = connector()
        source.fetch_resource_tree()
        paths = [path for path, _ in session.requested]
        self.assertEqual(
            paths,
            [
                "/api/v2/organizations",
                "/api/v2/organizations/acme/projects",
                "/api/v2/organizations/acme/workspaces",
                "/api/v2/workspaces/ws-a/resources",
                "/api/v2/workspaces/ws-b/resources",
                "/api/v2/organizations/acme/registry-modules",
            ],
        )
        self.assertEqual(
            session.requested[2][1],
            {"filter[project][id]": "prj-1", "page[number]": 1, "page[size]": 100},
        )
        self.assertEqual(set(session.redirects), {False})

    def test_an_ancestor_s_value_is_quoted_into_the_path(self) -> None:
        estate = live_estate()
        estate["/api/v2/organizations"][0]["id"] = "a/b c"
        source, session = connector(estate)
        with self.assertRaises(APIError):
            source.fetch_resource_tree()
        self.assertEqual(session.requested[1][0], "/api/v2/organizations/a%2Fb%20c/projects")

    def test_an_ancestor_that_would_climb_the_path_fails_the_source(self) -> None:
        estate = live_estate()
        estate["/api/v2/organizations"][0]["id"] = ".."
        source, session = connector(estate)
        with self.assertRaisesRegex(APIError, "not a path segment"):
            source.fetch_resource_tree()
        self.assertEqual(len(session.requested), 1)

    def test_a_name_falls_back_to_the_id_and_values_are_read_by_path(self) -> None:
        estate = live_estate()
        del estate["/api/v2/organizations/acme/projects"][0]["attributes"]["name"]
        source, _ = connector(estate)
        self.assertIn("prj-1", [node.name for node in source.fetch_resource_tree()])
        self.assertEqual(value_at({"a": {"b": 2}}, "a.b"), 2)
        self.assertIsNone(value_at({"a": [1]}, "a.b"))
        self.assertIsNone(value_at({"a": {}}, "a.b.c"))


class TestPaging(unittest.TestCase):
    def many(self, count: int) -> Dict[str, List[Dict[str, Any]]]:
        estate = live_estate()
        estate["/api/v2/workspaces/ws-a/resources"] = [
            resource(
                f"wsr-{n:03}", f"null_resource.r{n}", "root", "hashicorp/null", "null_resource"
            )
            for n in range(count)
        ]
        return estate

    def test_every_page_is_read_until_the_answer_names_no_next_one(self) -> None:
        source, session = connector(self.many(5), page_size=2)
        nodes = source.fetch_resource_tree()
        self.assertEqual(sum(1 for node in nodes if node.name.startswith("null_resource")), 5)
        pages = [
            params["page[number]"]
            for path, params in session.requested
            if path == "/api/v2/workspaces/ws-a/resources"
        ]
        self.assertEqual(pages, [1, 2, 3])

    def test_a_listing_that_never_ends_fails_the_source(self) -> None:
        class Endless(FakeSession):
            def get(self, url: str | bytes, **kwargs: Any) -> requests.Response:  # type: ignore[override]
                self.requested.append((str(url), dict(kwargs.get("params") or {})))
                number = int(kwargs["params"]["page[number]"])
                return FakeResponse(200, page([{"id": f"org-{number}"}], number + 1))

        document = copy.deepcopy(MINIMAL)
        document["paging"] = {
            "pageParam": "page[number]",
            "sizeParam": "page[size]",
            "nextPage": "meta.pagination.next-page",
            "maxPages": 3,
        }
        document["collections"][0]["children"] = []
        session = Endless({})
        source = DeclaredSourceConnector(parse_definition(document), session, BASE_URL, "ws")
        with self.assertRaisesRegex(APIError, "needs more than 3 pages"):
            source.fetch_resource_tree()
        self.assertEqual(len(session.requested), 3)

    def test_without_a_next_page_path_a_short_page_ends_the_listing(self) -> None:
        document = copy.deepcopy(MINIMAL)
        document["paging"] = {"pageParam": "page", "sizeParam": "per_page", "size": 2}
        document["collections"][0]["children"] = []
        rows = [{"id": f"org-{n}"} for n in range(4)]

        class Plain(FakeSession):
            def get(self, url: str | bytes, **kwargs: Any) -> requests.Response:  # type: ignore[override]
                params = dict(kwargs.get("params") or {})
                self.requested.append((str(url), params))
                start = (int(params["page"]) - 1) * int(params["per_page"])
                return FakeResponse(200, {"data": rows[start : start + 2]})

        session = Plain({})
        source = DeclaredSourceConnector(parse_definition(document), session, BASE_URL, "ws")
        self.assertEqual(len(source.fetch_resource_tree()), 4)
        # Two full pages, then the empty one that says the listing has ended.
        self.assertEqual([params["page"] for _, params in session.requested], [1, 2, 3])

    def test_a_file_without_paging_asks_once_with_its_own_parameters(self) -> None:
        document = copy.deepcopy(MINIMAL)
        session = FakeSession(
            {
                "/orgs": [{"id": "o1", "attributes": {"name": "One"}}],
                "/orgs/o1/teams": [
                    {"id": "t1", "attributes": {"size": 4, "labels": ["dog-tag-apm00001"]}}
                ],
            }
        )
        source = DeclaredSourceConnector(parse_definition(document), session, BASE_URL, "ws")
        nodes = source.fetch_resource_tree()
        self.assertEqual(
            session.requested, [("/orgs", {}), ("/orgs/o1/teams", {"filter[org]": "One"})]
        )
        self.assertEqual(nodes[1].extra_fields["size"], 4)
        self.assertEqual(nodes[1].extra_fields["dog_tag_apm"], "APM00001")


class TestFailures(unittest.TestCase):
    def fails(self, pattern: str, estate: Mapping[str, object], **kwargs: Any) -> FakeSession:
        source, session = connector(estate, **kwargs)
        with self.assertLogs("ardoq_sync.declared_sources.reader", "INFO") as _:
            logging.getLogger("ardoq_sync.declared_sources.reader").info("start")
            with self.assertRaisesRegex(APIError, pattern):
                source.fetch_resource_tree()
        return session

    def test_an_answer_that_is_not_200_fails_the_source(self) -> None:
        for status in (301, 401, 403, 404, 500):
            with self.subTest(status=status):
                estate = {
                    **live_estate(),
                    "/api/v2/organizations/acme/projects": FakeResponse(status),
                }
                self.fails(f"TerraformProject listing failed: status {status}", estate)

    def test_a_request_that_cannot_be_made_fails_the_source(self) -> None:
        estate = {**live_estate(), "/api/v2/organizations": requests.ConnectionError("refused")}
        source, _ = connector(estate)
        with self.assertLogs("ardoq_sync.declared_sources.reader", "ERROR") as logs:
            with self.assertRaisesRegex(APIError, "TerraformOrganization listing failed"):
                source.fetch_resource_tree()
        self.assertIn("TerraformCloud TerraformOrganization listing failed", logs.output[0])

    def test_an_answer_that_is_not_the_expected_document_fails_the_source(self) -> None:
        for answer in (
            FakeResponse(200, ValueError("no JSON")),
            FakeResponse(200, ["a list"]),
            FakeResponse(200, {"data": {"id": "one"}}),
            FakeResponse(200, {"data": ["text"]}),
            FakeResponse(200, {"items": []}),
        ):
            with self.subTest(answer=answer.text):
                estate = {**live_estate(), "/api/v2/organizations": answer}
                self.fails("malformed TerraformOrganization listing", estate)

    def test_a_record_without_its_id_fails_the_source(self) -> None:
        estate = live_estate()
        del estate["/api/v2/workspaces/ws-a/resources"][0]["id"]
        self.fails("a TerraformResource without its id", estate)

    def test_a_record_returned_twice_fails_the_source(self) -> None:
        estate = live_estate()
        estate["/api/v2/workspaces/ws-a/resources"] *= 2
        self.fails("more than once", estate)

    def test_an_id_too_long_for_a_node_fails_the_source(self) -> None:
        estate = live_estate()
        estate["/api/v2/workspaces/ws-a/resources"][0]["id"] = "w" * 120
        self.fails("longer than the 128 characters", estate)

    def test_more_records_than_the_file_allows_fails_the_source(self) -> None:
        document = json.loads(
            (definitions.DEFINITIONS_DIR / "terraform_cloud.json").read_text(encoding="utf-8")
        )
        document["maxRecords"] = 3
        self.fails("more than the 3 records", live_estate(), definition=parse_definition(document))

    def test_an_ancestor_without_the_value_a_path_needs_fails_the_source(self) -> None:
        document = copy.deepcopy(MINIMAL)
        estate: Dict[str, object] = {"/orgs": [{"id": "o1", "attributes": {}}]}
        session = FakeSession(estate)
        source = DeclaredSourceConnector(parse_definition(document), session, BASE_URL, "ws")
        with self.assertRaisesRegex(APIError, "holds no attributes.name to list under"):
            source.fetch_resource_tree()


def settings(**values: Any) -> EngineSettings:
    given: Dict[str, Any] = {
        "terraform_cloud_base_url": BASE_URL,
        "terraform_cloud_api_token": SECRET,
        "terraform_cloud_ardoq_workspace_id": "ws-terraform",
        **values,
    }
    return EngineSettings(**given)


ON = {FF_CONNECTOR_TERRAFORM_CLOUD: True}


class TestSwitchingOn(unittest.TestCase):
    def test_the_flag_is_off_by_default(self) -> None:
        flags = FakeFlags()
        self.assertIsNone(declared_connector(terraform(), flags, settings()))
        self.assertEqual(flags.calls, [FF_CONNECTOR_TERRAFORM_CLOUD])

    def test_a_configured_source_is_built_with_its_token_in_the_session_only(self) -> None:
        session = FakeSession(live_estate())
        built = declared_connector(terraform(), FakeFlags(**ON), settings(), session)
        assert built is not None
        self.assertEqual(built.source_name, TERRAFORM)
        self.assertEqual(built.get_ardoq_workspace_id(), "ws-terraform")
        self.assertEqual(session.headers["Authorization"], f"Bearer {SECRET}")
        self.assertEqual(session.headers["Accept"], "application/vnd.api+json")
        self.assertNotIn(SECRET, repr(built.__dict__.keys()))
        self.assertEqual(len(built.fetch_resource_tree()), 7)
        built.close()
        self.assertTrue(session.closed)

    def test_without_a_workspace_the_source_is_not_built(self) -> None:
        missing = settings(terraform_cloud_ardoq_workspace_id=None, ardoq_workspace_id="ws-default")
        self.assertIsNone(declared_connector(terraform(), FakeFlags(**ON), missing))

    def test_without_its_address_or_token_the_source_is_skipped_with_a_warning(self) -> None:
        for name in ("terraform_cloud_base_url", "terraform_cloud_api_token"):
            with self.subTest(missing=name):
                with self.assertLogs("ardoq_sync.declared_sources.reader", "WARNING") as logs:
                    built = declared_connector(
                        terraform(), FakeFlags(**ON), settings(**{name: None})
                    )
                self.assertIsNone(built)
                self.assertIn("TERRAFORM_CLOUD_API_TOKEN", logs.output[0])
                self.assertNotIn(SECRET, logs.output[0])

    def test_an_address_that_is_not_safe_to_call_is_refused(self) -> None:
        for address in ("http://app.terraform.io", "https://127.0.0.1", "https://host/?q=1"):
            with self.subTest(address=address):
                unsafe = settings(terraform_cloud_base_url=address)
                with self.assertRaises(ConfigurationError):
                    declared_connector(terraform(), FakeFlags(**ON), unsafe)

    def test_a_file_for_a_source_that_is_not_described_is_refused(self) -> None:
        unknown = parse_definition(minimal(source="Nowhere"))
        with self.assertRaisesRegex(ConfigurationError, "not in the source descriptors"):
            declared_connector(unknown, FakeFlags(**ON), settings())

    def test_discovery_finds_a_declared_source_beside_the_connector_modules(self) -> None:
        log = logging.getLogger("test.declared")
        with self.assertLogs("test.declared", "INFO") as logs:
            found = discover_connectors(FakeFlags(**ON), log, set(), settings())
        try:
            self.assertIn(TERRAFORM, [item.source_name for item in found])
            self.assertIn("Loaded declared source: TerraformCloud", "\n".join(logs.output))
        finally:
            for item in found:
                item.close()

    def test_discovery_stops_the_run_for_an_unsafe_address(self) -> None:
        log = logging.getLogger("test.declared")
        unsafe = settings(terraform_cloud_base_url="http://app.terraform.io")
        with self.assertRaises(ConfigurationError):
            discover_connectors(FakeFlags(**ON), log, set(), unsafe)


if __name__ == "__main__":
    unittest.main()
