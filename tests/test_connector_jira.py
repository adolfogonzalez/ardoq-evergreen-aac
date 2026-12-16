"""The Jira connector: the account's credentials and headers, whole-or-fail project
and epic reads with their page bounds, and the site, project and epic tree with the
dog-tag each epic's labels name (ADR 0034)."""

import base64
import unittest
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import MagicMock

import requests
from _testsupport import ConfigSandbox, FakeFlags, FakeResponse

from ardoq_sync.config import Config
from ardoq_sync.connectors import jira
from ardoq_sync.connectors.jira import (
    EPIC_RESOURCE_TYPE,
    PROJECT_RESOURCE_TYPE,
    SITE_RESOURCE_TYPE,
    JiraConnector,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.feature_flags import FF_CONNECTOR_JIRA

BASE = "https://acme.atlassian.net"
PROJECTS = f"{BASE}/rest/api/3/project/search"
EPICS = f"{BASE}/rest/api/3/search/jql"
LOGGER = "ardoq_sync.connectors.jira.JiraConnector"


def project(key: str, name: str = "", **extra: Any) -> Dict[str, Any]:
    return {"id": key, "key": key, "name": name or f"{key} project", **extra}


def epic(
    key: str,
    summary: str = "",
    labels: Optional[List[Any]] = None,
    category: str = "indeterminate",
    **fields: Any,
) -> Dict[str, Any]:
    return {
        "id": key,
        "key": key,
        "fields": {
            "summary": summary or f"Epic {key}",
            "status": {"name": "In Progress", "statusCategory": {"key": category}},
            "labels": labels or [],
            "project": {"key": key.split("-")[0]},
            **fields,
        },
    }


def project_page(*projects: Dict[str, Any], last: bool = True) -> FakeResponse:
    return FakeResponse(200, {"values": list(projects), "isLast": last})


def epic_page(*epics: Dict[str, Any], token: Optional[str] = None) -> FakeResponse:
    payload: Dict[str, Any] = {"issues": list(epics)}
    if token:
        payload["nextPageToken"] = token
    return FakeResponse(200, payload)


class FakeJira:
    """A session that answers each listing from a queue and records every call."""

    def __init__(self) -> None:
        self.project_pages: List[Any] = [project_page()]
        self.epic_pages: List[Any] = [epic_page()]
        self.calls: List[Tuple[str, Dict[str, Any]]] = []
        self.session = MagicMock(spec=requests.Session)
        self.session.get.side_effect = self._get

    def _get(self, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append((url, kwargs))
        pages = self.project_pages if url == PROJECTS else self.epic_pages
        answer = pages.pop(0) if len(pages) > 1 else pages[0]
        if isinstance(answer, Exception):
            raise answer
        assert isinstance(answer, FakeResponse)
        return answer

    def params(self, url: str) -> List[Dict[str, Any]]:
        return [kwargs["params"] for called, kwargs in self.calls if called == url]


def connector(fake: FakeJira) -> JiraConnector:
    return JiraConnector(fake.session, BASE)


def by_id(nodes: List[ResourceNode]) -> Dict[str, ResourceNode]:
    return {node.id: node for node in nodes}


class TestCreate(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.JIRA_BASE_URL = BASE
        Config.JIRA_USER_EMAIL = "reader@example.com"
        Config.JIRA_API_TOKEN = "token-value"
        Config.JIRA_ARDOQ_WORKSPACE_ID = "ws-jira"
        self.enabled = FakeFlags(**{FF_CONNECTOR_JIRA: True})

    def test_off_unless_the_flag_is_on(self) -> None:
        self.assertIsNone(JiraConnector.create(FakeFlags(), session=MagicMock()))

    def test_off_without_its_own_workspace(self) -> None:
        Config.JIRA_ARDOQ_WORKSPACE_ID = None
        Config.ARDOQ_WORKSPACE_ID = "ws-default"
        self.assertIsNone(JiraConnector.create(self.enabled, session=MagicMock()))

    def test_off_with_a_warning_without_a_url_an_account_or_a_token(self) -> None:
        for name in ("JIRA_BASE_URL", "JIRA_USER_EMAIL", "JIRA_API_TOKEN"):
            before = getattr(Config, name)
            setattr(Config, name, None)
            with self.subTest(setting=name), self.assertLogs(LOGGER, "WARNING"):
                self.assertIsNone(JiraConnector.create(self.enabled, session=MagicMock()))
            setattr(Config, name, before)

    def test_created_with_basic_credentials_and_its_workspace(self) -> None:
        session = MagicMock()
        created = JiraConnector.create(self.enabled, session=session)
        assert isinstance(created, JiraConnector)
        self.assertEqual(created.source_name, "Jira")
        self.assertEqual(created.get_ardoq_workspace_id(), "ws-jira")
        self.assertEqual(created.base_url, BASE)
        self.assertEqual(created.site, "acme.atlassian.net")
        headers = session.headers.update.call_args.args[0]
        scheme, _, encoded = headers["Authorization"].partition(" ")
        self.assertEqual(scheme, "Basic")
        self.assertEqual(
            base64.b64decode(encoded).decode("utf-8"), "reader@example.com:token-value"
        )
        self.assertEqual(headers["Accept"], "application/json")

    def test_a_session_of_its_own_is_built_when_none_is_given(self) -> None:
        created = JiraConnector.create(self.enabled)
        assert isinstance(created, JiraConnector)
        self.addCleanup(created.session.close)
        self.assertTrue(str(created.session.headers["Authorization"]).startswith("Basic "))

    def test_an_unsafe_base_url_stops_the_run(self) -> None:
        for url in ("http://acme.atlassian.net", "https://10.0.0.1", f"{BASE}/?a=1"):
            Config.JIRA_BASE_URL = url
            with self.subTest(url=url), self.assertRaises(ConfigurationError):
                JiraConnector.create(self.enabled, session=MagicMock())

    def test_a_trailing_slash_is_dropped(self) -> None:
        Config.JIRA_BASE_URL = f"{BASE}/"
        created = JiraConnector.create(self.enabled, session=MagicMock())
        assert isinstance(created, JiraConnector)
        self.assertEqual(created.base_url, BASE)


class TestReads(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = FakeJira()
        self.reader = connector(self.fake)

    def test_every_request_has_a_timeout_and_follows_no_redirect(self) -> None:
        self.reader.fetch_resource_tree()
        self.assertEqual([url for url, _ in self.fake.calls], [PROJECTS, EPICS])
        for _, kwargs in self.fake.calls:
            self.assertEqual(kwargs["timeout"], jira.HTTP_TIMEOUT)
            self.assertIs(kwargs["allow_redirects"], False)

    def test_projects_are_read_page_after_page_by_offset(self) -> None:
        self.fake.project_pages = [
            project_page(project("AAA"), last=False),
            project_page(project("BBB")),
        ]
        self.assertEqual([p["key"] for p in self.reader.read_projects()], ["AAA", "BBB"])
        asked = self.fake.params(PROJECTS)
        self.assertEqual([p["startAt"] for p in asked], [0, jira.PROJECTS_PAGE_SIZE])
        self.assertEqual(asked[0]["maxResults"], jira.PROJECTS_PAGE_SIZE)
        self.assertEqual(asked[0]["expand"], "lead,description")

    def test_an_empty_project_page_ends_the_listing(self) -> None:
        self.fake.project_pages = [FakeResponse(200, {"values": []})]
        self.assertEqual(self.reader.read_projects(), [])
        self.assertEqual(len(self.fake.calls), 1)

    def test_a_project_listing_that_never_ends_fails(self) -> None:
        self.fake.project_pages = [project_page(project("AAA"), last=False)]
        with self.assertRaisesRegex(APIError, "more than 200 pages"):
            self.reader.read_projects()
        self.assertEqual(len(self.fake.calls), jira.MAX_PROJECT_PAGES)

    def test_epics_are_read_page_after_page_by_token(self) -> None:
        self.fake.epic_pages = [epic_page(epic("AAA-1"), token="next"), epic_page(epic("AAA-2"))]
        self.assertEqual([e["key"] for e in self.reader.read_epics()], ["AAA-1", "AAA-2"])
        asked = self.fake.params(EPICS)
        self.assertNotIn("nextPageToken", asked[0])
        self.assertEqual(asked[1]["nextPageToken"], "next")
        self.assertEqual(asked[0]["jql"], jira.EPIC_JQL)
        self.assertEqual(asked[0]["fields"], jira.EPIC_FIELDS)
        self.assertEqual(asked[0]["maxResults"], jira.EPICS_PAGE_SIZE)

    def test_an_epic_search_that_never_ends_fails(self) -> None:
        self.fake.epic_pages = [epic_page(epic("AAA-1"), token="again")]
        with self.assertRaisesRegex(APIError, "more than 1000 pages"):
            self.reader.read_epics()
        self.assertEqual(len(self.fake.calls), jira.MAX_EPIC_PAGES)

    def test_any_status_but_200_fails_the_source(self) -> None:
        for status in (204, 301, 401, 403, 404, 429, 500):
            self.fake.project_pages = [FakeResponse(status, {"values": []})]
            with (
                self.subTest(status=status),
                self.assertLogs(LOGGER, "ERROR"),
                self.assertRaisesRegex(APIError, f"status {status}"),
            ):
                self.reader.fetch_resource_tree()

    def test_a_network_error_fails_the_source(self) -> None:
        self.fake.epic_pages = [requests.ConnectionError("refused\nby the host")]
        with self.assertLogs(LOGGER, "ERROR") as logs, self.assertRaises(APIError) as raised:
            self.reader.fetch_resource_tree()
        self.assertIn("epic search failed", str(raised.exception))
        # A line break in what the network said cannot start a log line of its own.
        self.assertNotIn("\n", str(raised.exception))
        self.assertEqual(len(logs.output), 1)

    def test_a_body_that_is_not_json_fails_the_source(self) -> None:
        self.fake.project_pages = [FakeResponse(200, ValueError("no JSON"))]
        with self.assertLogs(LOGGER, "ERROR"), self.assertRaisesRegex(APIError, "malformed"):
            self.reader.read_projects()

    def test_a_body_of_another_shape_fails_the_source(self) -> None:
        shapes: List[Any] = [None, [], {"values": "none"}, {"values": [1]}, {"issues": []}]
        for payload in shapes:
            self.fake.project_pages = [FakeResponse(200, payload)]
            with self.subTest(payload=payload), self.assertRaisesRegex(APIError, "malformed"):
                self.reader.read_projects()

    def test_a_project_or_an_epic_without_a_key_fails_the_source(self) -> None:
        self.fake.project_pages = [project_page({"name": "No key"})]
        with self.assertRaisesRegex(APIError, "project without a key"):
            self.reader.fetch_resource_tree()
        self.fake.project_pages = [project_page(project("AAA"))]
        self.fake.epic_pages = [epic_page({"fields": {}})]
        with self.assertRaisesRegex(APIError, "epic without a key"):
            self.reader.fetch_resource_tree()

    def test_the_flat_catalogue_is_empty(self) -> None:
        self.assertEqual(self.reader.fetch_data(), [])
        self.assertEqual(self.fake.calls, [])


class TestTree(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = FakeJira()
        self.reader = connector(self.fake)

    def tree(self) -> Dict[str, ResourceNode]:
        return by_id(self.reader.fetch_resource_tree())

    def test_a_site_without_projects_is_the_site_alone(self) -> None:
        nodes = self.reader.fetch_resource_tree()
        self.assertEqual(len(nodes), 1)
        site = nodes[0]
        self.assertEqual(site.id, "jira-site-acme.atlassian.net")
        self.assertEqual((site.depth, site.resource_type), (0, SITE_RESOURCE_TYPE))
        self.assertEqual(site.name, "acme.atlassian.net")
        self.assertIsNone(site.parent_id)
        self.assertEqual(site.extra_fields, {"url": BASE})

    def test_projects_hang_under_the_site_and_epics_under_their_project(self) -> None:
        self.fake.project_pages = [project_page(project("BBB"), project("AAA", "Payments"))]
        self.fake.epic_pages = [epic_page(epic("AAA-2", "Second"), epic("AAA-1", "First"))]
        nodes = self.reader.fetch_resource_tree()
        self.assertEqual(
            [node.id for node in nodes],
            [
                "jira-site-acme.atlassian.net",
                "jira-project-acme.atlassian.net-AAA",
                "jira-epic-acme.atlassian.net-AAA-1",
                "jira-epic-acme.atlassian.net-AAA-2",
                "jira-project-acme.atlassian.net-BBB",
            ],
        )
        found = by_id(nodes)
        payments = found["jira-project-acme.atlassian.net-AAA"]
        self.assertEqual((payments.depth, payments.resource_type), (1, PROJECT_RESOURCE_TYPE))
        self.assertEqual(payments.parent_id, "jira-site-acme.atlassian.net")
        self.assertEqual(payments.name, "Payments")
        first = found["jira-epic-acme.atlassian.net-AAA-1"]
        self.assertEqual((first.depth, first.resource_type), (2, EPIC_RESOURCE_TYPE))
        self.assertEqual(first.parent_id, payments.id)
        self.assertEqual(first.name, "First")
        self.assertTrue(all(node.source == "Jira" for node in nodes))

    def test_a_project_carries_what_jira_says_of_it(self) -> None:
        self.fake.project_pages = [
            project_page(
                project(
                    "AAA",
                    description="  Card payments  ",
                    projectTypeKey="software",
                    projectCategory={"name": "Platform"},
                    lead={"displayName": "Ada Lovelace", "emailAddress": "ada@example.com"},
                    archived=True,
                )
            )
        ]
        self.fake.epic_pages = [
            epic_page(epic("AAA-1"), epic("AAA-2", category="done"), epic("AAA-3", category="new"))
        ]
        node = self.tree()["jira-project-acme.atlassian.net-AAA"]
        self.assertEqual(node.description, "Card payments")
        self.assertEqual(
            node.extra_fields,
            {
                "project_key": "AAA",
                "project_type": "software",
                "url": f"{BASE}/browse/AAA",
                "epic_count": 3,
                "open_epic_count": 2,
                "project_category": "Platform",
                "lead_name": "Ada Lovelace",
                "owner_email": "ada@example.com",
                "archived": True,
            },
        )

    def test_a_bare_project_carries_only_its_key_and_counts(self) -> None:
        self.fake.project_pages = [project_page({"key": "AAA", "lead": "nobody"})]
        node = self.tree()["jira-project-acme.atlassian.net-AAA"]
        self.assertEqual(node.name, "AAA")
        self.assertEqual(node.description, "")
        self.assertEqual(
            node.extra_fields,
            {
                "project_key": "AAA",
                "project_type": "",
                "url": f"{BASE}/browse/AAA",
                "epic_count": 0,
                "open_epic_count": 0,
            },
        )

    def test_an_epic_carries_its_status_labels_and_due_date(self) -> None:
        self.fake.project_pages = [project_page(project("AAA"))]
        self.fake.epic_pages = [
            epic_page(
                epic("AAA-1", labels=["zeta", " alpha ", "zeta", 7, ""], duedate="2027-01-31")
            )
        ]
        node = self.tree()["jira-epic-acme.atlassian.net-AAA-1"]
        self.assertEqual(node.description, "Jira epic AAA-1")
        self.assertEqual(
            node.extra_fields,
            {
                "issue_key": "AAA-1",
                "status": "In Progress",
                "status_category": "indeterminate",
                "jira_labels": ["alpha", "zeta"],
                "url": f"{BASE}/browse/AAA-1",
                "due_date": "2027-01-31",
            },
        )

    def test_an_epic_without_fields_is_named_by_its_key(self) -> None:
        self.fake.project_pages = [project_page(project("AAA"))]
        self.fake.epic_pages = [
            epic_page({"key": "AAA-1", "fields": {"project": {"key": "AAA"}, "labels": "x"}})
        ]
        node = self.tree()["jira-epic-acme.atlassian.net-AAA-1"]
        self.assertEqual(node.name, "AAA-1")
        self.assertEqual(node.extra_fields["status"], "")
        self.assertEqual(node.extra_fields["status_category"], "")
        self.assertEqual(node.extra_fields["jira_labels"], [])

    def test_a_dog_tag_label_ties_an_epic_and_its_project_to_an_application(self) -> None:
        self.fake.project_pages = [project_page(project("AAA"), project("BBB"))]
        self.fake.epic_pages = [
            epic_page(
                epic("AAA-1", labels=["dog-tag-apm10001", "backend"]),
                epic("AAA-2", labels=["Dog-Tag-TRMP20002"]),
                epic("BBB-1", labels=["backend"]),
            )
        ]
        found = self.tree()
        first = found["jira-epic-acme.atlassian.net-AAA-1"].extra_fields
        self.assertEqual(first["dog_tag_apm"], "APM10001")
        self.assertNotIn("dog_tag_trmp", first)
        second = found["jira-epic-acme.atlassian.net-AAA-2"].extra_fields
        self.assertEqual(second["dog_tag_trmp"], "TRMP20002")
        both = found["jira-project-acme.atlassian.net-AAA"].extra_fields
        self.assertEqual((both["dog_tag_apm"], both["dog_tag_trmp"]), ("APM10001", "TRMP20002"))
        for untagged in (
            "jira-epic-acme.atlassian.net-BBB-1",
            "jira-project-acme.atlassian.net-BBB",
        ):
            self.assertFalse([key for key in found[untagged].extra_fields if "dog_tag" in key])

    def test_a_label_that_names_no_key_is_reported_as_invalid(self) -> None:
        self.fake.project_pages = [project_page(project("AAA"))]
        self.fake.epic_pages = [epic_page(epic("AAA-1", labels=["dog-tag-payments"]))]
        fields = self.tree()["jira-epic-acme.atlassian.net-AAA-1"].extra_fields
        self.assertEqual(fields["dog_tag_invalid"], ["payments"])
        self.assertNotIn("dog_tag_apm", fields)

    def test_a_repeated_project_or_epic_is_listed_once(self) -> None:
        self.fake.project_pages = [project_page(project("AAA", "First"), project("AAA", "Again"))]
        self.fake.epic_pages = [epic_page(epic("AAA-1"), epic("AAA-1"))]
        nodes = self.reader.fetch_resource_tree()
        self.assertEqual(len(nodes), 3)
        self.assertEqual(nodes[1].name, "First")

    def test_an_epic_of_an_unlisted_project_is_left_out_with_a_warning(self) -> None:
        self.fake.project_pages = [project_page(project("AAA"))]
        self.fake.epic_pages = [epic_page(epic("AAA-1"), epic("ZZZ-1"), {"key": "LOST-1"})]
        with self.assertLogs(LOGGER, "WARNING") as logs:
            nodes = self.reader.fetch_resource_tree()
        self.assertEqual(len(nodes), 3)
        self.assertIn("2 epics belong to no listed project", "\n".join(logs.output))

    def test_a_key_is_percent_encoded_in_its_link(self) -> None:
        self.fake.project_pages = [project_page(project("A/B"))]
        node = self.tree()["jira-project-acme.atlassian.net-A/B"]
        self.assertEqual(node.extra_fields["url"], f"{BASE}/browse/A%2FB")


if __name__ == "__main__":
    unittest.main()
