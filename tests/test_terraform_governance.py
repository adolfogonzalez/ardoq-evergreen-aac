"""What HCP Terraform says of how a workspace is run (ADR 0043): its drift, its
last run, the versions of its modules and providers, the registry's newest
version of a module and the workspaces it depends on. The fake answers as HCP
Terraform answered on 2026-12-18."""

import logging
import unittest
from typing import Any, Dict, List, Optional, Tuple

import requests
from _testsupport import FakeFlags, FakeResponse, make_node

from ardoq_sync.connectors import terraform_governance as governance
from ardoq_sync.connectors.terraform_governance import (
    BEHIND,
    CURRENT,
    DRIFTED,
    IN_SYNC,
    NO_MODULES,
    NOT_ASSESSED,
    NOT_REPORTED,
    TerraformGovernanceReader,
    latest_versions,
    module_status,
    stamp_governance,
    used,
    version_of,
)
from ardoq_sync.declared_sources.enrichments import ENRICHMENTS, terraform_cloud_governance
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import FF_FEATURE_TERRAFORM_GOVERNANCE

BASE_URL = "https://app.terraform.io"
LOGGER = "test.TerraformGovernance"
ORG = f"{BASE_URL}/api/v2/organizations/acme"
Key = Tuple[str, str, str]


def page(rows: List[Dict[str, Any]], following: object = None) -> FakeResponse:
    return FakeResponse(200, {"data": rows, "meta": {"pagination": {"next-page": following}}})


def explored(workspace_id: str, **attributes: object) -> Dict[str, Any]:
    return {"id": workspace_id, "attributes": {"external-id": workspace_id, **attributes}}


def registry_module(name: str, *versions: Tuple[str, str]) -> Dict[str, Any]:
    return {
        "id": f"mod-{name}",
        "attributes": {
            "name": name,
            "namespace": "acme",
            "provider": "random",
            "version-statuses": [{"version": v, "status": s} for v, s in versions],
        },
    }


def trigger(source: object) -> Dict[str, Any]:
    return {"id": "rt-1", "relationships": {"sourceable": {"data": {"id": source}}}}


class FakeSession:
    """Answers each listing by its address, its ``type`` and its page number; a
    listing with no answer is empty."""

    def __init__(self, answers: Optional[Dict[Key, object]] = None) -> None:
        self.answers = answers or {}
        self.requested: List[Key] = []

    def get(self, url: str, **kwargs: Any) -> requests.Response:
        params: Dict[str, str] = kwargs["params"]
        assert kwargs["allow_redirects"] is False and kwargs["timeout"] == governance.HTTP_TIMEOUT
        assert params["page[size]"] == str(governance.PAGE_SIZE)
        key = (url, params.get("type", ""), params["page[number]"])
        self.requested.append(key)
        held = self.answers.get(key, page([]))
        if isinstance(held, Exception):
            raise held
        assert isinstance(held, requests.Response)
        return held


def node(node_id: str, name: str, kind: str, parent: Optional[str], **fields: Any) -> ResourceNode:
    made = make_node(
        node_id, name, depth=1, source="TerraformCloud", resource_type=kind, extra_fields=fields
    )
    made.parent_id = parent
    return made


def tree() -> List[ResourceNode]:
    return [
        node("org", "acme", "TerraformOrganization", None),
        node("project", "platform", "TerraformProject", "org"),
        node("mod", "naming", "TerraformModule", "org", namespace="acme", module_provider="random"),
        node("unused", "legacy", "TerraformModule", "org", namespace="acme", module_provider="x"),
        node("a", "network", "TerraformWorkspace", "project", workspace_id="ws-a"),
        node("b", "payments", "TerraformWorkspace", "project", workspace_id="ws-b"),
        node("c", "reports", "TerraformWorkspace", "project", workspace_id="ws-c"),
        node("res", "aws_s3_bucket.d", "TerraformResource", "b"),
    ]


def answers() -> Dict[Key, object]:
    return {
        (f"{ORG}/registry-modules", "", "1"): page(
            [registry_module("naming", ("1.1.0", "ok"), ("1.0.0", "ok"), ("2.0.0", "pending"))]
        ),
        (f"{ORG}/explorer", "workspaces", "1"): page(
            [
                explored("ws-a", drifted=False, **{"current-run-status": "applied"}),
                explored(
                    "ws-b",
                    drifted=True,
                    modules="cloudposse/label/null:0.25.0, acme/naming/random:1.0.0",
                    providers="hashicorp/random:3.6.3",
                    **{
                        "resources-drifted": 2,
                        "checks-failed": 1,
                        "current-run-status": "applied",
                        "current-run-applied-at": "2026-12-18T19:20:17Z",
                    },
                ),
            ]
        ),
        (f"{BASE_URL}/api/v2/workspaces/ws-b/run-triggers", "", "1"): page(
            [trigger("ws-a"), trigger("ws-gone"), trigger(None)]
        ),
        (f"{BASE_URL}/api/v2/workspaces/ws-b/relationships/remote-state-consumers", "", "1"): page(
            [{"id": "ws-c"}, {"id": "ws-b"}, {"id": "ws-gone"}]
        ),
    }


def stamped(
    held: Optional[Dict[Key, object]] = None,
) -> Tuple[Dict[str, ResourceNode], FakeSession]:
    session = FakeSession(answers() if held is None else held)
    nodes = tree()
    stamp_governance(
        nodes, TerraformGovernanceReader(session, f"{BASE_URL}/", logging.getLogger(LOGGER)), _LOG
    )
    return {found.id: found for found in nodes}, session


_LOG = logging.getLogger(LOGGER)


class TestParsing(unittest.TestCase):
    def test_a_released_version_is_compared_by_number(self) -> None:
        self.assertEqual(version_of("1.10.0"), (1, 10, 0))
        self.assertEqual(version_of("v2.1"), (2, 1))
        assert (version_of("1.10.0") or ()) > (version_of("1.9.9") or ())
        for text in (None, 7, "", "1.0.0-rc1", "1.0.0+build", "latest", "1..0", "1.2.3.4.5"):
            with self.subTest(text=text):
                self.assertIsNone(version_of(text))

    def test_an_explorer_list_gives_names_and_versions(self) -> None:
        self.assertEqual(
            used("cloudposse/label/null:0.25.0, acme/naming/random:1.0.0,, bad ,:1,x:"),
            [("acme/naming/random", "1.0.0"), ("cloudposse/label/null", "0.25.0")],
        )
        self.assertEqual(used(None), [])
        self.assertEqual(used("a:1, a:1"), [("a", "1")])
        # A name may hold a colon: the version is what follows the last one.
        self.assertEqual(used("host:8443/acme/naming:1.2.0"), [("host:8443/acme/naming", "1.2.0")])

    def test_the_registry_newest_released_version_is_the_latest(self) -> None:
        modules = [
            registry_module("naming", ("1.1.0", "ok"), ("1.10.0", "ok"), ("2.0.0", "pending")),
            registry_module("draft", ("1.0.0-rc1", "ok")),
            {"id": "mod-bad", "attributes": {"name": "bad", "version-statuses": "none"}},
            {"id": "mod-odd", "attributes": {"version-statuses": [7, {"version": 3}]}},
        ]
        self.assertEqual(latest_versions(modules), {"acme/naming/random": "1.10.0"})

    def test_a_workspace_is_behind_only_on_a_module_the_registry_holds(self) -> None:
        latest = {"acme/naming/random": "1.1.0"}
        self.assertEqual(module_status([("acme/naming/random", "1.0.0")], latest, True), BEHIND)
        self.assertEqual(module_status([("acme/naming/random", "1.1.0")], latest, True), CURRENT)
        self.assertEqual(module_status([("acme/naming/random", "main")], latest, True), CURRENT)
        # A public module is listed and never judged.
        self.assertEqual(module_status([("cloudposse/label/null", "0.1.0")], latest, True), CURRENT)
        self.assertEqual(module_status([], latest, True), NO_MODULES)
        # HCP Terraform knows a workspace's modules only from a run of its own.
        self.assertEqual(module_status([], latest, False), NOT_REPORTED)


class TestStamping(unittest.TestCase):
    def test_a_workspace_carries_its_drift_run_modules_and_providers(self) -> None:
        nodes, _ = stamped()
        self.assertEqual(
            nodes["b"].extra_fields,
            {
                "workspace_id": "ws-b",
                "terraform_drift_status": DRIFTED,
                "terraform_resources_drifted": 2,
                "terraform_checks_failed": 1,
                "terraform_last_run_status": "applied",
                "terraform_last_applied": "2026-12-18T19:20:17Z",
                "terraform_modules": ["acme/naming/random 1.0.0", "cloudposse/label/null 0.25.0"],
                "terraform_providers": ["hashicorp/random 3.6.3"],
                "terraform_module_status": BEHIND,
                "terraform_triggered_by": ["network"],
                "terraform_state_read_by": ["reports"],
            },
        )
        self.assertEqual(nodes["a"].extra_fields["terraform_drift_status"], IN_SYNC)
        self.assertEqual(nodes["a"].extra_fields["terraform_module_status"], NO_MODULES)
        self.assertNotIn("terraform_resources_drifted", nodes["a"].extra_fields)

    def test_a_workspace_the_explorer_does_not_list_says_nothing_of_its_health(self) -> None:
        nodes, _ = stamped()
        self.assertEqual(nodes["c"].extra_fields, {"workspace_id": "ws-c"})
        self.assertEqual(nodes["res"].extra_fields, {})

    def test_unassessed_drift_and_a_workspace_without_a_run(self) -> None:
        held = answers()
        held[(f"{ORG}/explorer", "workspaces", "1")] = page(
            [explored("ws-a", drifted=None, **{"checks-failed": True, "current-run-status": " "})]
        )
        nodes, _ = stamped(held)
        self.assertEqual(
            nodes["a"].extra_fields,
            {
                "workspace_id": "ws-a",
                "terraform_drift_status": NOT_ASSESSED,
                "terraform_module_status": NOT_REPORTED,
            },
        )

    def test_a_registry_module_carries_its_versions_and_who_is_behind(self) -> None:
        nodes, _ = stamped()
        self.assertEqual(
            nodes["mod"].extra_fields,
            {
                "namespace": "acme",
                "module_provider": "random",
                "terraform_latest_version": "1.1.0",
                "terraform_versions_in_use": ["1.0.0"],
                "terraform_workspaces_behind": 1,
            },
        )
        # A module the registry lists no released version of says nothing.
        self.assertEqual(
            nodes["unused"].extra_fields, {"namespace": "acme", "module_provider": "x"}
        )

    def test_dependencies_run_from_the_workspace_depended_on(self) -> None:
        nodes, _ = stamped()
        # The network workspace triggers payments; payments is read by reports and
        # uses the registry module. A workspace is never joined to itself.
        self.assertEqual(nodes["a"].connections, ["b"])
        self.assertEqual(nodes["b"].connections, ["c", "mod"])
        self.assertEqual(nodes["c"].connections, [])

    def test_two_reads_are_equal_and_every_listing_is_asked_once_a_page(self) -> None:
        first, session = stamped()
        second, _ = stamped()
        self.assertEqual(first, second)
        self.assertEqual(len(session.requested), 2 + 2 * 3)
        self.assertEqual(len(set(session.requested)), len(session.requested))

    def test_a_workspace_of_another_organisation_is_left_to_its_own(self) -> None:
        stray = node("stray", "stray", "TerraformWorkspace", "nowhere", workspace_id="ws-a")
        # A parent that leads back to itself ends nowhere, and is not followed for ever.
        loop = node("loop", "loop", "TerraformWorkspace", "loop", workspace_id="ws-b")
        nodes = [*tree()[:4], stray, loop]
        session = FakeSession(answers())
        stamp_governance(nodes, TerraformGovernanceReader(session, BASE_URL, _LOG), _LOG)
        self.assertEqual(stray.extra_fields, {"workspace_id": "ws-a"})
        self.assertEqual(loop.extra_fields, {"workspace_id": "ws-b"})

    def test_a_workspace_without_its_id_fails_the_source(self) -> None:
        nodes = [node("org", "acme", "TerraformOrganization", None)]
        nodes.append(node("a", "network", "TerraformWorkspace", "org"))
        with self.assertRaisesRegex(APIError, "without its ID"):
            stamp_governance(nodes, TerraformGovernanceReader(FakeSession(), BASE_URL, _LOG), _LOG)


class TestListing(unittest.TestCase):
    def read(self, held: Dict[Key, object]) -> List[Dict[str, Any]]:
        reader = TerraformGovernanceReader(FakeSession(held), BASE_URL, _LOG)
        return reader.listing("/api/v2/x", "listing")

    def test_pages_are_followed_to_the_last(self) -> None:
        url = f"{BASE_URL}/api/v2/x"
        rows = self.read(
            {(url, "", "1"): page([{"id": "1"}], 2), (url, "", "2"): page([{"id": "2"}])}
        )
        self.assertEqual([row["id"] for row in rows], ["1", "2"])

    def test_anything_but_a_whole_read_fails(self) -> None:
        url = f"{BASE_URL}/api/v2/x"
        cases: List[Tuple[str, object]] = [
            ("status 403", FakeResponse(403, {"errors": ["no"]})),
            ("malformed listing", FakeResponse(200, ValueError("not json"))),
            ("malformed listing", FakeResponse(200, {"data": {"id": "1"}})),
            ("malformed listing", FakeResponse(200, {"data": ["row"]})),
            ("malformed listing", FakeResponse(200, ["row"])),
            ("does not advance", page([{"id": "1"}], 1)),
            ("does not advance", page([{"id": "1"}], "2")),
            ("does not advance", page([{"id": "1"}], True)),
        ]
        for number, (message, answer) in enumerate(cases):
            with self.subTest(case=number):
                with self.assertRaisesRegex(APIError, message):
                    self.read({(url, "", "1"): answer})
        with self.assertLogs(LOGGER, level="ERROR"), self.assertRaisesRegex(APIError, "down"):
            self.read({(url, "", "1"): requests.ConnectionError("down")})

    def test_a_listing_that_never_ends_fails(self) -> None:
        class Endless(FakeSession):
            def get(self, url: str, **kwargs: Any) -> requests.Response:
                return page([], int(kwargs["params"]["page[number]"]) + 1)

        reader = TerraformGovernanceReader(Endless(), BASE_URL, _LOG)
        with self.assertRaisesRegex(APIError, "longer than 200 pages"):
            reader.listing("/api/v2/x", "listing")


class TestEnrichment(unittest.TestCase):
    def test_it_is_registered_for_the_terraform_source(self) -> None:
        self.assertIn(terraform_cloud_governance, ENRICHMENTS["TerraformCloud"])

    def test_with_the_flag_off_nothing_is_requested(self) -> None:
        for flags in (None, FakeFlags()):
            with self.subTest(flags=flags):
                session, nodes = FakeSession(answers()), tree()
                terraform_cloud_governance(nodes, session, BASE_URL, flags, _LOG)
                self.assertEqual(session.requested, [])
                self.assertEqual(nodes, tree())

    def test_with_the_flag_on_the_tree_is_stamped_and_logged(self) -> None:
        session, nodes = FakeSession(answers()), tree()
        flags = FakeFlags(**{FF_FEATURE_TERRAFORM_GOVERNANCE: True})
        with self.assertLogs(LOGGER, level="INFO") as logs:
            terraform_cloud_governance(nodes, session, BASE_URL, flags, _LOG)
        self.assertIn("reported 2 of 3 workspaces; 1 use a module version behind", logs.output[0])
        self.assertEqual(nodes[5].extra_fields["terraform_module_status"], BEHIND)


if __name__ == "__main__":
    unittest.main()
