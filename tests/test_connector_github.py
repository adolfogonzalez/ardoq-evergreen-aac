import base64
import json
import unittest
from typing import Any, Dict, List, Optional, Union
from unittest.mock import MagicMock

import requests
from _testsupport import ConfigSandbox, FakeResponse

from ardoq_sync.config import Config
from ardoq_sync.connectors.github import REPOS_PAGE_SIZE, GitHubConnector
from ardoq_sync.utils.exceptions import APIError, IntegrationError
from ardoq_sync.utils.feature_flags import FF_FEATURE_GITHUB_DEPENDABOT_ALERTS


def encoded_package_json(dependencies: Union[Dict[str, str], List[str]]):
    payload = json.dumps({"dependencies": dependencies}).encode("utf-8")
    return {"content": base64.b64encode(payload).decode("ascii")}


class GitHubTestCase(ConfigSandbox):
    def setUp(self):
        super().setUp()
        self.session = MagicMock()
        self.connector = GitHubConnector(self.session, "acme")
        # Default: no contributors, no package.json.
        self.connector._fetch_contributor_nodes = lambda repo, repo_id: []
        self.connector._fetch_dependency_names = lambda full_name: []

    def repo(self, name: str = "r1", **extra: Any):
        return {"name": name, "full_name": f"acme/{name}", **extra}

    def tree_for(self, repos: List[Any]):
        self.connector._fetch_repositories = lambda: repos
        return {node.id: node for node in self.connector.fetch_resource_tree()}


class TestRepositoryTree(GitHubTestCase):
    def test_organization_root_is_always_present(self):
        nodes = self.tree_for([])
        self.assertIn("github-org-acme", nodes)
        self.assertEqual(nodes["github-org-acme"].depth, 0)

    def test_repositories_hang_off_the_organization(self):
        nodes = self.tree_for([self.repo()])
        self.assertEqual(nodes["github-repo-acme/r1"].parent_id, "github-org-acme")

    def test_repos_missing_identity_fields_are_skipped(self):
        nodes = self.tree_for([{"name": "r1"}, {"full_name": "acme/r2"}, {}])
        self.assertEqual(list(nodes), ["github-org-acme"])

    def test_metadata_is_carried_into_extra_fields(self):
        nodes = self.tree_for([self.repo(html_url="https://gh/acme/r1", open_issues_count=7)])
        extra = nodes["github-repo-acme/r1"].extra_fields
        self.assertEqual(extra["html_url"], "https://gh/acme/r1")
        self.assertEqual(extra["open_issues_count"], 7)

    def test_language_becomes_a_linked_technology_node(self):
        nodes = self.tree_for([self.repo(language="Python")])
        self.assertIn("github-tech-python", nodes)
        self.assertIn("github-tech-python", nodes["github-repo-acme/r1"].connections)


class TestDependencyAttachment(GitHubTestCase):
    def test_dependencies_link_to_the_repository(self):
        # Regression: dependencies were appended to whichever node happened to be
        # last in the list, which was a contributor whenever the repo had any.
        self.connector._fetch_dependency_names = lambda full_name: ["left-pad"]
        nodes = self.tree_for([self.repo()])
        self.assertIn("github-tech-dep-left-pad", nodes["github-repo-acme/r1"].connections)

    def test_dependencies_do_not_leak_onto_contributors(self):
        from ardoq_sync.models import ResourceNode

        self.connector._fetch_dependency_names = lambda full_name: ["left-pad"]
        self.connector._fetch_contributor_nodes = lambda repo, repo_id: [
            ResourceNode(
                id="github-user-bob", name="bob", depth=2, source="GitHub", connections=[repo_id]
            )
        ]
        nodes = self.tree_for([self.repo()])
        self.assertIn("github-tech-dep-left-pad", nodes["github-repo-acme/r1"].connections)
        self.assertNotIn("github-tech-dep-left-pad", nodes["github-user-bob"].connections)


class TestDeduplication(GitHubTestCase):
    def test_a_contributor_across_repos_keeps_every_link(self):
        from ardoq_sync.models import ResourceNode

        self.connector._fetch_contributor_nodes = lambda repo, repo_id: [
            ResourceNode(
                id="github-user-bob", name="bob", depth=2, source="GitHub", connections=[repo_id]
            )
        ]
        nodes = self.tree_for([self.repo("r1"), self.repo("r2")])
        self.assertEqual(
            sorted(nodes["github-user-bob"].connections),
            ["github-repo-acme/r1", "github-repo-acme/r2"],
        )

    def test_a_shared_language_appears_once(self):
        nodes = self.tree_for([self.repo("r1", language="Go"), self.repo("r2", language="Go")])
        self.assertEqual(sum(1 for n in nodes.values() if n.id == "github-tech-go"), 1)

    def test_connections_are_not_duplicated(self):
        from ardoq_sync.models import ResourceNode

        self.connector._fetch_contributor_nodes = lambda repo, repo_id: [
            ResourceNode(
                id="github-user-bob", name="bob", depth=2, source="GitHub", connections=[repo_id]
            ),
            ResourceNode(
                id="github-user-bob", name="bob", depth=2, source="GitHub", connections=[repo_id]
            ),
        ]
        nodes = self.tree_for([self.repo()])
        self.assertEqual(nodes["github-user-bob"].connections, ["github-repo-acme/r1"])


class TestRepositoryPagination(GitHubTestCase):
    def test_pages_until_a_short_page(self):
        self.session.get.side_effect = [
            FakeResponse(payload=[{"name": f"r{i}"} for i in range(REPOS_PAGE_SIZE)]),
            FakeResponse(payload=[{"name": "last"}]),
        ]
        self.assertEqual(len(self.connector._fetch_repositories()), REPOS_PAGE_SIZE + 1)

    def test_pagination_is_bounded(self):
        # Regression: the original loop was `while True` with no cap and hung
        # against a server that always returned a full page.
        self.session.get.return_value = FakeResponse(payload=[{"name": "r"}] * REPOS_PAGE_SIZE)
        with self.assertRaisesRegex(APIError, "more than 100 pages"):
            self.connector._fetch_repositories()
        self.assertEqual(self.session.get.call_count, 100)

    def test_a_failed_page_fails_the_source(self):
        # The pages before it are not the whole organisation.
        self.session.get.side_effect = [
            FakeResponse(payload=[{"name": f"r{i}"} for i in range(REPOS_PAGE_SIZE)]),
            requests.RequestException("rate limited"),
        ]
        with (
            self.assertLogs("ardoq_sync.connectors.github.GitHubConnector", "ERROR"),
            self.assertRaises(APIError) as raised,
        ):
            self.connector._fetch_repositories()
        self.assertIn("page 2", str(raised.exception))

    def test_a_malformed_page_fails_the_source(self):
        self.session.get.return_value = FakeResponse(payload={"message": "Not Found"})
        with self.assertRaises(APIError):
            self.connector._fetch_repositories()

    def test_an_empty_page_ends_the_listing(self):
        self.session.get.return_value = FakeResponse(payload=[])
        self.assertEqual(self.connector._fetch_repositories(), [])


class TestDependencyParsing(GitHubTestCase):
    def setUp(self):
        super().setUp()
        self.connector = GitHubConnector(self.session, "acme")

    def test_reads_package_json_dependencies(self):
        self.session.get.return_value = FakeResponse(
            payload=encoded_package_json({"left-pad": "^1.0.0", "react": "^18"})
        )
        self.assertEqual(
            sorted(self.connector._fetch_dependency_names("acme/r1")), ["left-pad", "react"]
        )

    def test_missing_package_json_yields_nothing(self):
        self.session.get.return_value = FakeResponse(status_code=404)
        self.assertEqual(self.connector._fetch_dependency_names("acme/r1"), [])

    def test_corrupt_content_is_handled(self):
        for payload in (
            {"content": "!!!not-base64!!!"},
            {"content": base64.b64encode(b"{not json").decode("ascii")},
            {},
            ["not", "an", "object"],
        ):
            with self.subTest(payload=payload):
                self.session.get.return_value = FakeResponse(payload=payload)
                with self.assertLogs("ardoq_sync.connectors.github.GitHubConnector", "WARNING"):
                    self.assertEqual(self.connector._fetch_dependency_names("acme/r1"), [])

    def test_a_failed_package_json_read_fails_the_source(self):
        for status in (401, 403, 429, 500):
            with self.subTest(status=status):
                self.session.get.side_effect = None
                self.session.get.return_value = FakeResponse(status_code=status)
                with (
                    self.assertLogs("ardoq_sync.connectors.github.GitHubConnector", "ERROR"),
                    self.assertRaisesRegex(APIError, f"status {status}"),
                ):
                    self.connector._fetch_dependency_names("acme/r1")
        self.session.get.side_effect = requests.ConnectionError("reset")
        with (
            self.assertLogs("ardoq_sync.connectors.github.GitHubConnector", "ERROR"),
            self.assertRaisesRegex(APIError, "reset"),
        ):
            self.connector._fetch_dependency_names("acme/r1")

    def test_a_repository_name_that_could_leave_its_path_is_refused(self):
        for name in (
            "acme/../secrets",
            "../etc",
            "acme",
            "acme/r1/extra",
            "acme/r 1",
            "acme/..",
            "acme/.",
            "acme/r1?x=1",
            "",
        ):
            with self.subTest(name=name), self.assertRaisesRegex(APIError, "Invalid GitHub"):
                self.connector._fetch_dependency_names(name)
        self.session.get.assert_not_called()

    def test_non_object_dependencies_are_ignored(self):
        self.session.get.return_value = FakeResponse(
            payload=encoded_package_json(["not", "an", "object"])
        )
        self.assertEqual(self.connector._fetch_dependency_names("acme/r1"), [])


class TestContributors(GitHubTestCase):
    def test_contributors_link_back_to_the_repo(self):
        connector = GitHubConnector(self.session, "acme")
        self.session.get.return_value = FakeResponse(payload=[{"login": "bob"}])
        nodes = connector._fetch_contributor_nodes(
            {"contributors_url": "https://api.github.com/c"}, "github-repo-acme/r1"
        )
        self.assertEqual(nodes[0].id, "github-user-bob")
        self.assertEqual(nodes[0].connections, ["github-repo-acme/r1"])

    def test_missing_contributors_url_is_handled(self):
        connector = GitHubConnector(self.session, "acme")
        self.assertEqual(connector._fetch_contributor_nodes({}, "repo"), [])

    def test_entries_without_a_login_are_skipped(self):
        connector = GitHubConnector(self.session, "acme")
        self.session.get.return_value = FakeResponse(payload=[{"id": 1}, "oops"])
        self.assertEqual(
            connector._fetch_contributor_nodes(
                {"contributors_url": "https://api.github.com/c"}, "repo"
            ),
            [],
        )

    def test_the_token_goes_only_to_the_api_host(self):
        connector = GitHubConnector(self.session, "acme")
        for url in (
            "https://attacker.example/c",
            "http://api.github.com/c",
            "https://api.github.com.attacker.example/c",
            42,
        ):
            with (
                self.subTest(url=url),
                self.assertLogs("ardoq_sync.connectors.github.GitHubConnector", "ERROR"),
                self.assertRaisesRegex(APIError, "off-host contributors_url"),
            ):
                connector._fetch_contributor_nodes({"contributors_url": url}, "repo")
        self.session.get.assert_not_called()

    def test_an_empty_or_vanished_repository_has_no_contributors(self):
        connector = GitHubConnector(self.session, "acme")
        for status in (204, 404):
            with self.subTest(status=status):
                self.session.get.return_value = FakeResponse(status_code=status)
                self.assertEqual(
                    connector._fetch_contributor_nodes(
                        {"contributors_url": "https://api.github.com/c"}, "repo"
                    ),
                    [],
                )

    def test_a_failed_contributor_read_fails_the_source(self):
        connector = GitHubConnector(self.session, "acme")
        failures: Dict[str, Any] = {
            "unauthorized": FakeResponse(status_code=401),
            "forbidden": FakeResponse(status_code=403),
            "rate limited": FakeResponse(status_code=429),
            "server error": FakeResponse(status_code=502),
            "bad json": FakeResponse(payload=ValueError("bad json")),
            "not a list": FakeResponse(payload={"message": "x"}),
            "network": requests.ConnectionError("reset"),
        }
        for label, outcome in failures.items():
            with self.subTest(label):
                self.session.get.reset_mock()
                if isinstance(outcome, Exception):
                    self.session.get.return_value = None
                    self.session.get.side_effect = outcome
                else:
                    self.session.get.side_effect = None
                    self.session.get.return_value = outcome
                with (
                    self.assertLogs("ardoq_sync.connectors.github.GitHubConnector", "ERROR"),
                    self.assertRaises(APIError),
                ):
                    connector._fetch_contributor_nodes(
                        {"contributors_url": "https://api.github.com/c"}, "repo"
                    )


class TestDependencyRequests(GitHubTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.read: List[str] = []

        def record(full_name: str) -> List[str]:
            self.read.append(full_name)
            return []

        self.connector._fetch_dependency_names = record

    def test_package_json_is_read_only_where_it_may_exist(self) -> None:
        self.tree_for(
            [
                self.repo("web", language="TypeScript"),
                self.repo("api", language="Go"),
                self.repo("docs", language=None),
                self.repo("ui", language="Vue"),
                self.repo("etl", language="Python"),
            ]
        )
        self.assertEqual(self.read, ["acme/web", "acme/docs", "acme/ui"])

    def test_a_repository_with_a_language_and_no_size_yet_is_not_empty(self) -> None:
        # As GitHub answered for a repository pushed to minutes before, on
        # 2026-12-17: its language was set and its size was still 0.
        self.tree_for(
            [
                self.repo("fresh", language="JavaScript", size=0),
                self.repo("empty", language=None, size=0),
                self.repo("other", language="Go", size=0),
            ]
        )
        self.assertEqual(self.read, ["acme/fresh"])


class TestTopics(GitHubTestCase):
    def test_topics_are_carried_into_extra_fields(self):
        nodes = self.tree_for([self.repo(topics=["payments", 7, "c4"])])
        self.assertEqual(nodes["github-repo-acme/r1"].extra_fields["topics"], ["payments", "c4"])

    def test_missing_topics_become_an_empty_list(self):
        nodes = self.tree_for([self.repo()])
        self.assertEqual(nodes["github-repo-acme/r1"].extra_fields["topics"], [])


def alert(repo: str, cve_id: Optional[str], severity: str):
    return {
        "state": "open",
        "repository": {"full_name": f"acme/{repo}"},
        "security_advisory": {"cve_id": cve_id},
        "security_vulnerability": {"severity": severity},
    }


class AlertFlags:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def is_enabled(self, key: str, default: bool = False):
        return self.enabled if key == FF_FEATURE_GITHUB_DEPENDABOT_ALERTS else default


class TestDependabotAlerts(GitHubTestCase):
    def setUp(self):
        super().setUp()
        self.connector._flags = AlertFlags(True)

    def test_alerts_are_off_by_default(self):
        self.connector._flags = AlertFlags(False)
        nodes = self.tree_for([self.repo()])
        self.session.get.assert_not_called()
        self.assertNotIn("dependabot_open_alerts", nodes["github-repo-acme/r1"].extra_fields)

    def test_open_alert_cves_become_known_vulnerabilities(self):
        self.session.get.return_value = FakeResponse(
            payload=[
                alert("r1", "CVE-2021-44228", "critical"),
                alert("r1", "CVE-2021-44228", "high"),
                alert("r1", None, "low"),
                alert("r1", "GHSA-xxxx", "medium"),
                alert("r2", "CVE-2022-0001", "low"),
            ]
        )
        nodes = self.tree_for([self.repo("r1"), self.repo("r2"), self.repo("r3")])
        r1 = nodes["github-repo-acme/r1"]
        self.assertEqual(r1.known_vulnerabilities, ["CVE-2021-44228"])
        self.assertEqual(r1.extra_fields["dependabot_open_alerts"], 4)
        self.assertEqual(r1.extra_fields["dependabot_highest_severity"], "critical")
        r3 = nodes["github-repo-acme/r3"]
        self.assertEqual(r3.extra_fields["dependabot_open_alerts"], 0)
        self.assertEqual(r3.extra_fields["dependabot_highest_severity"], "")

    def test_a_severity_is_read_whatever_its_case_and_left_out_when_unknown(self):
        self.session.get.return_value = FakeResponse(
            payload=[
                alert("r1", "CVE-2021-0001", "LOW"),
                alert("r1", "CVE-2021-0002", " High "),
                alert("r2", "CVE-2021-0003", "critical"),
                alert("r2", "CVE-2021-0004", "moderate"),
            ]
        )
        nodes = self.tree_for([self.repo("r1"), self.repo("r2")])
        self.assertEqual(
            nodes["github-repo-acme/r1"].extra_fields["dependabot_highest_severity"], "high"
        )
        # One open alert of a severity this code does not know: the highest of
        # the others would understate the repository, so none is written.
        r2 = nodes["github-repo-acme/r2"].extra_fields
        self.assertEqual(r2["dependabot_open_alerts"], 2)
        self.assertNotIn("dependabot_highest_severity", r2)

    def test_it_says_when_the_alerts_it_was_asked_for_were_not_loaded(self):
        self.assertEqual(self.connector.unloaded_inputs(), ())
        self.session.get.return_value = FakeResponse(payload=[])
        self.tree_for([self.repo()])
        self.assertEqual(self.connector.unloaded_inputs(), ())
        self.session.get.return_value = FakeResponse(status_code=403)
        with self.assertLogs("ardoq_sync.connectors.github", level="WARNING"):
            nodes = self.tree_for([self.repo()])
        self.assertNotIn("dependabot_open_alerts", nodes["github-repo-acme/r1"].extra_fields)
        self.assertEqual(
            self.connector.unloaded_inputs(),
            ("dependabot_open_alerts", "dependabot_highest_severity"),
        )
        # Switched off, they were not asked for: nothing was left unloaded.
        self.connector._flags = AlertFlags(False)
        self.tree_for([self.repo()])
        self.assertEqual(self.connector.unloaded_inputs(), ())

    def test_only_open_alerts_are_requested(self):
        self.session.get.return_value = FakeResponse(payload=[])
        self.tree_for([])
        url = self.session.get.call_args.args[0]
        params = self.session.get.call_args.kwargs["params"]
        self.assertEqual(url, "https://api.github.com/orgs/acme/dependabot/alerts")
        self.assertEqual(params["state"], "open")

    def test_link_header_pagination_is_followed_on_the_api_host(self):
        next_url = "https://api.github.com/orgs/acme/dependabot/alerts?after=abc"
        self.session.get.side_effect = [
            FakeResponse(
                payload=[alert("r1", "CVE-2021-0001", "low")], links={"next": {"url": next_url}}
            ),
            FakeResponse(payload=[alert("r1", "CVE-2021-0002", "low")]),
        ]
        nodes = self.tree_for([self.repo("r1")])
        self.assertEqual(
            nodes["github-repo-acme/r1"].known_vulnerabilities,
            ["CVE-2021-0001", "CVE-2021-0002"],
        )
        second = self.session.get.call_args_list[1]
        self.assertEqual(second.args[0], next_url)
        self.assertIsNone(second.kwargs["params"])

    def test_pagination_to_another_host_is_refused(self):
        self.session.get.return_value = FakeResponse(
            payload=[alert("r1", "CVE-2021-0001", "low")],
            links={"next": {"url": "https://evil.example.com/steal"}},
        )
        with self.assertLogs("ardoq_sync.connectors.github", level="ERROR"):
            nodes = self.tree_for([self.repo("r1")])
        self.assertEqual(self.session.get.call_count, 1)
        # Some of the alerts would understate the repository's count: none are kept.
        self.assertEqual(nodes["github-repo-acme/r1"].known_vulnerabilities, [])

    def test_a_malformed_page_or_too_many_pages_keep_no_alerts(self) -> None:
        cases: Dict[str, Any] = {
            "malformed": [FakeResponse(payload={"alerts": []})],
            "page limit": [
                FakeResponse(
                    payload=[alert("r1", "CVE-2021-0001", "low")],
                    links={
                        "next": {"url": "https://api.github.com/orgs/acme/dependabot/alerts?p=2"}
                    },
                )
            ]
            * 100,
        }
        for label, pages in cases.items():
            with self.subTest(label):
                self.session.get.reset_mock()
                self.session.get.side_effect = pages
                with self.assertLogs("ardoq_sync.connectors.github", level="ERROR"):
                    self.assertEqual(self.connector._fetch_open_alerts(), {})

    def test_malformed_entries_are_skipped_and_a_malformed_link_ends_paging(self) -> None:
        malformed_link: Any = {"next": {"url": 42}}
        self.session.get.return_value = FakeResponse(
            payload=["not an alert", None, 7, alert("r1", "CVE-2021-0001", "low")],
            links=malformed_link,
        )
        nodes = self.tree_for([self.repo("r1")])
        self.assertEqual(self.session.get.call_count, 1)
        self.assertEqual(nodes["github-repo-acme/r1"].known_vulnerabilities, ["CVE-2021-0001"])

    def test_missing_permission_degrades_to_no_alerts(self):
        for status in (403, 404):
            with self.subTest(status=status):
                self.session.get.return_value = FakeResponse(status_code=status)
                with self.assertLogs("ardoq_sync.connectors.github", level="WARNING"):
                    nodes = self.tree_for([self.repo()])
                self.assertEqual(nodes["github-repo-acme/r1"].known_vulnerabilities, [])

    def test_network_failure_degrades_to_no_alerts(self):
        self.session.get.side_effect = requests.RequestException("down")
        with self.assertLogs("ardoq_sync.connectors.github", level="ERROR"):
            nodes = self.tree_for([self.repo()])
        self.assertIn("github-repo-acme/r1", nodes)


class TestFactory(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.GITHUB_ARDOQ_WORKSPACE_ID = "ws-gh"
        Config.GITHUB_ORG_NAME = "acme"
        Config.GITHUB_API_TOKEN = "tok"  # noqa: S105 - dummy value

    def _flags(self, enabled: bool = True):
        flags = MagicMock()
        flags.is_enabled.return_value = enabled
        return flags

    def test_disabled_flag_returns_none(self):
        self.assertIsNone(GitHubConnector.create(self._flags(False)))

    def test_missing_token_returns_none(self):
        Config.GITHUB_API_TOKEN = None
        self.assertIsNone(GitHubConnector.create(self._flags()))

    def test_missing_org_returns_none(self):
        Config.GITHUB_ORG_NAME = None
        self.assertIsNone(GitHubConnector.create(self._flags()))

    def test_unsafe_org_name_is_rejected(self):
        # The org name is interpolated into the request path.
        Config.GITHUB_ORG_NAME = "acme/../../admin"
        with self.assertLogs("ardoq_sync.utils.security", "WARNING"):
            with self.assertRaises(IntegrationError):
                GitHubConnector.create(self._flags())

    def test_a_source_that_cannot_be_built_is_a_failed_source_not_a_missing_one(self):
        # Swallowed in the factory, the source was simply absent from the run and
        # from what the run reported.
        from ardoq_sync.sync.connector_discovery import discover_connectors

        Config.GITHUB_ORG_NAME = "acme/../../admin"
        failed: set[str] = set()
        log = MagicMock()
        with self.assertLogs("ardoq_sync.utils.security", "WARNING"):
            found = discover_connectors(self._flags(), log, failed)
        self.assertEqual(failed, {"GitHubConnector"})
        self.assertNotIn("GitHub", [c.source_name for c in found])
        for connector in found:
            connector.close()

    def test_valid_configuration_builds_an_authenticated_session(self):
        connector = GitHubConnector.create(self._flags())
        assert connector is not None
        self.assertIn("Authorization", connector.session.headers)


if __name__ == "__main__":
    unittest.main()
