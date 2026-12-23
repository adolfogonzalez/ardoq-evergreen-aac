"""The links from a Google Cloud service account to the resources that run as
it (ADR 0055): what an account says of them, which components it is linked to,
and when the links are reconciled or left as they are."""

import logging
import unittest
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest.mock import MagicMock

from _testsupport import ConfigSandbox, FakeFlags, as_mock, echo_targets, make_node, target_calls
from test_manager import StubConnector, TreeStub, bare_manager

from ardoq_sync.architecture.ardoq_blueprint import REFERENCE_TYPES
from ardoq_sync.config import Config
from ardoq_sync.connectors import gcp_identity_facts as facts
from ardoq_sync.gcp_identity_attributes import (
    ACCOUNT_TYPE,
    EXTERNAL_ACCOUNT_TYPE,
    GCP_IDENTITY_ATTRIBUTE_FIELDS,
    GCP_IDENTITY_VIEWPOINTS,
    KEY_TYPE,
    PROJECT_TYPE,
    RESOURCE_LINK_KEY,
    SOURCE,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.ardoq_readiness import REFERENCE_TYPE_SETTINGS
from ardoq_sync.sync.gcp_identity_links import (
    FOUND_NOT_LINKED,
    LINK_STATUS_FIELD,
    LINKED,
    LINKED_BY_DEFAULT,
    NO_RESOURCES,
    NOT_IN_INVENTORY,
    NOT_REPORTED,
    PARTLY_LINKED,
    SOURCE_NOT_READ,
    GcpIdentityLinks,
    gcp_resources,
    runner_link_plans,
    runners,
    stamp_runner_links,
)
from ardoq_sync.sync.link_reconciler import CrossWorkspaceLinkReconciler
from ardoq_sync.sync.link_sets import LinkSet
from ardoq_sync.sync.link_steps import LINK_STEPS_BY_NAME, reconcile_links
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_GCP_IDENTITY

LOGGER = "test.GcpIdentityLinks"
ON = {FF_CONNECTOR_GCP_IDENTITY: True}
WORKSPACES = {SOURCE: "ws-identity", "GCP": "ws-gcp"}
PROJECT = "pay-prod-123456"
VM = f"//compute.googleapis.com/projects/{PROJECT}/zones/us-central1-a/instances/pay-vm"
POOL = f"//container.googleapis.com/projects/{PROJECT}/locations/us/clusters/c/nodePools/p"
GONE = f"//compute.googleapis.com/projects/{PROJECT}/zones/us-central1-a/instances/gone"
APP = f"pay-api@{PROJECT}.iam.gserviceaccount.com"


def workspace_of(source: str) -> Optional[str]:
    return WORKSPACES.get(source)


def resource(full_name: str, name: str) -> ResourceNode:
    return make_node(
        f"gcp#{name}", name, 2, "GCP", resource_type="x", extra_fields={"full_name": full_name}
    )


def gcp_tree() -> List[ResourceNode]:
    return [
        make_node("gcp-root", "Google Cloud", 0, "GCP"),
        resource(VM, "pay-vm"),
        resource(POOL, "p"),
    ]


def project(runners_read: bool = True) -> ResourceNode:
    return make_node(
        "gcpidentity-project",
        "Google Cloud IAM",
        0,
        SOURCE,
        resource_type=PROJECT_TYPE,
        extra_fields={facts.RUNNERS_READ_FIELD: runners_read},
    )


def account(
    name: str,
    *names: str,
    counted: bool = True,
    total: Optional[int] = None,
    defaults: int = 0,
) -> ResourceNode:
    """A service account as the identity source builds it: the names of the
    resources that run as it, how many there are (``total``, when the list of
    names had no room for them all) and, when every resource said which account
    it runs as, their count."""
    fields: Dict[str, Any] = {
        facts.RUNNER_NAMES_FIELD: sorted(names),
        facts.RUNNER_TOTAL_FIELD: len(names) if total is None else total,
        facts.RUNNER_DEFAULTS_FIELD: defaults,
    }
    if counted:
        fields["gcp_used_by_count"] = len(names)
    return make_node(
        f"gcpidentity-account-{name}",
        name,
        1,
        SOURCE,
        resource_type=ACCOUNT_TYPE,
        extra_fields=fields,
    )


class TestWhatTheTreeHolds(unittest.TestCase):
    def test_the_resources_are_found_by_their_full_name_whatever_its_case(self) -> None:
        held = gcp_resources({"GCP": gcp_tree()})
        assert held is not None
        self.assertEqual(sorted(held), sorted([VM.lower(), POOL.lower()]))
        self.assertIsNone(gcp_resources({}))
        found = runners(account(APP, VM.upper(), VM, GONE), held)
        self.assertEqual([node.name for node in found.found], ["pay-vm"])
        self.assertEqual(found.missing, (GONE,))
        self.assertFalse(found.whole)

    def test_the_first_node_under_a_name_is_kept(self) -> None:
        held = gcp_resources({"GCP": [resource(VM, "first"), resource(VM, "second")]})
        assert held is not None
        self.assertEqual(held[VM.lower()].name, "first")


class TestTheStatus(unittest.TestCase):
    def status(self, node: ResourceNode, pushed: Dict[str, Any], linking: bool = True) -> str:
        stamp_runner_links(SOURCE, [project(), node], pushed, linking)
        return str(node.extra_fields[LINK_STATUS_FIELD])

    def test_each_account_says_what_became_of_what_runs_as_it(self) -> None:
        pushed = {"GCP": gcp_tree()}
        self.assertEqual(self.status(account(APP, VM, POOL), pushed), LINKED)
        self.assertEqual(self.status(account(APP, VM, GONE), pushed), PARTLY_LINKED)
        # A resource that names no account runs as it by the documented default:
        # the link is written, and the status says how it is known.
        self.assertEqual(self.status(account(APP, VM, POOL, defaults=1), pushed), LINKED_BY_DEFAULT)
        self.assertEqual(self.status(account(APP, VM, GONE, defaults=1), pushed), PARTLY_LINKED)
        self.assertEqual(self.status(account(APP, VM), pushed, linking=False), FOUND_NOT_LINKED)
        self.assertEqual(self.status(account(APP, GONE), pushed), NOT_IN_INVENTORY)
        self.assertEqual(self.status(account(APP, VM), {}), SOURCE_NOT_READ)
        self.assertEqual(self.status(account(APP), pushed), NO_RESOURCES)

    def test_a_read_that_was_not_whole_is_never_said_to_be_whole(self) -> None:
        pushed = {"GCP": gcp_tree()}
        # Some resource did not say which account it runs as.
        self.assertEqual(self.status(account(APP, counted=False), pushed), NOT_REPORTED)
        self.assertEqual(self.status(account(APP, VM, counted=False), pushed), PARTLY_LINKED)
        # More run as it than the list of names holds.
        cut = account(APP, VM, total=9)
        self.assertEqual(self.status(cut, pushed), PARTLY_LINKED)
        nameless = account(APP, total=3)
        self.assertEqual(self.status(nameless, pushed), NOT_IN_INVENTORY)

    def test_only_this_sources_accounts_are_stamped(self) -> None:
        pushed = {"GCP": gcp_tree()}
        node = account(APP, VM)
        self.assertEqual(stamp_runner_links("EntraID", [node], pushed, True), 0)
        self.assertNotIn(LINK_STATUS_FIELD, node.extra_fields)
        key = make_node("k", "k", 2, SOURCE, resource_type=KEY_TYPE)
        outside = account("deployer@ci.iam.gserviceaccount.com", POOL)
        outside.resource_type = EXTERNAL_ACCOUNT_TYPE
        self.assertEqual(
            stamp_runner_links(SOURCE, [project(), key, node, outside], pushed, True), 2
        )
        self.assertNotIn(LINK_STATUS_FIELD, key.extra_fields)
        self.assertEqual(outside.extra_fields[LINK_STATUS_FIELD], LINKED)

    def test_the_status_is_a_field_and_what_it_is_made_from_is_not(self) -> None:
        self.assertEqual(
            GCP_IDENTITY_ATTRIBUTE_FIELDS[LINK_STATUS_FIELD], "GCP_Resource_Link_Status"
        )
        for hidden in (
            facts.RUNNER_NAMES_FIELD,
            facts.RUNNER_TOTAL_FIELD,
            facts.RUNNER_DEFAULTS_FIELD,
            facts.RUNNERS_READ_FIELD,
        ):
            self.assertNotIn(hidden, GCP_IDENTITY_ATTRIBUTE_FIELDS)

    def test_the_reference_type_is_numeric_and_the_identity_workspaces(self) -> None:
        (entry,) = [entry for entry in REFERENCE_TYPES if entry.key == RESOURCE_LINK_KEY]
        self.assertTrue(entry.numeric)
        self.assertEqual(entry.roles, ("identity",))
        self.assertEqual(
            REFERENCE_TYPE_SETTINGS[RESOURCE_LINK_KEY], "gcp_identity_resource_reference_type"
        )
        ((_, _, _, reference_types),) = GCP_IDENTITY_VIEWPOINTS
        self.assertIn(RESOURCE_LINK_KEY, reference_types)


class TestThePlan(unittest.TestCase):
    def plans(self, *nodes: ResourceNode, pushed: Optional[Dict[str, Any]] = None) -> Any:
        trees = {"GCP": gcp_tree()} if pushed is None else pushed
        return runner_link_plans(list(nodes), trees, workspace_of)

    def test_an_account_is_linked_to_each_resource_found(self) -> None:
        plan = self.plans(project(), account(APP, VM, POOL))["ws-gcp"]
        self.assertEqual(
            [(link.source.name, link.target.name) for link in plan.links],
            [(APP, "p"), (APP, "pay-vm")],
        )
        self.assertEqual((plan.unresolved, plan.owners), ([], {"GCP"}))

    def test_a_name_the_tree_lacks_and_a_cut_list_delete_nothing(self) -> None:
        plan = self.plans(project(), account(APP, VM, GONE))["ws-gcp"]
        self.assertEqual(len(plan.links), 1)
        self.assertEqual(plan.unresolved, [f"{APP} -> {GONE}"])
        cut = self.plans(project(), account(APP, VM, total=9))["ws-gcp"]
        self.assertEqual(cut.unresolved, [f"{APP}: not every resource that runs as it is named"])

    def test_a_resource_that_did_not_say_its_account_deletes_nothing(self) -> None:
        for nodes in ((project(runners_read=False), account(APP, VM)), (account(APP, VM),)):
            plan = self.plans(*nodes)["ws-gcp"]
            self.assertEqual(len(plan.links), 1)
            self.assertEqual(
                plan.unresolved, ["GCPIdentity: a resource did not say which account it runs as"]
            )

    def test_a_project_where_nothing_runs_as_an_account_still_has_an_empty_plan(self) -> None:
        plan = self.plans(project(), account(APP))["ws-gcp"]
        self.assertEqual((plan.links, plan.unresolved, plan.owners), ([], [], {"GCP"}))

    def test_without_the_google_cloud_tree_or_its_workspace_there_is_no_plan(self) -> None:
        node = account(APP, VM)
        self.assertEqual(self.plans(project(), node, pushed={}), {})
        self.assertEqual(
            runner_link_plans([project(), node], {"GCP": gcp_tree()}, lambda source: None), {}
        )


class TestGcpIdentityLinks(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.GCP_IDENTITY_RESOURCE_REFERENCE_TYPE = 17
        self.connectors = [StubConnector(name, workspace=w) for name, w in WORKSPACES.items()]
        self.pushed: Dict[str, List[ResourceNode]] = {
            SOURCE: [project(), account(APP, VM)],
            "GCP": gcp_tree(),
        }

    def links(self, flags: Dict[str, bool]) -> GcpIdentityLinks:
        reconciler = CrossWorkspaceLinkReconciler(
            MagicMock(), FakeFlags(**flags), self.connectors, logging.getLogger(LOGGER)
        )
        as_mock(reconciler.ardoq.reconcile_link_targets).side_effect = echo_targets
        return GcpIdentityLinks(reconciler)

    def calls(self, links: GcpIdentityLinks) -> List[Tuple[str, str, LinkSet]]:
        return target_calls(links.links.ardoq)

    def test_the_google_cloud_workspace_is_reconciled_from_the_identity_workspace(self) -> None:
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed), 0)
        ((source, target, link_set),) = self.calls(links)
        self.assertEqual((source, target), ("ws-identity", "ws-gcp"))
        self.assertEqual(
            (link_set.reference_type, link_set.description), (17, "Is the identity of")
        )
        self.assertEqual(link_set.target_owners, ["GCP"])
        self.assertEqual(len(link_set.links), 1)
        self.assertEqual(link_set.known_unresolved, [])

    def test_a_resource_the_tree_lacks_deletes_no_link_and_is_counted(self) -> None:
        self.pushed[SOURCE] = [project(), account(APP, VM, GONE)]
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed), 1)
        ((_, _, link_set),) = self.calls(links)
        self.assertEqual(link_set.known_unresolved, [f"{APP} -> {GONE}"])

    def test_the_flag_off_reconciles_nothing(self) -> None:
        links = self.links({})
        self.assertEqual(links.reconcile(self.pushed), 0)
        self.assertEqual(self.calls(links), [])

    def test_the_google_cloud_source_off_or_failed_leaves_its_links_as_they_are(self) -> None:
        del self.pushed["GCP"]
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed), 0)
        self.assertEqual(self.calls(links), [])

    def test_a_missing_reference_type_is_said_only_when_there_is_a_link_to_write(self) -> None:
        Config.GCP_IDENTITY_RESOURCE_REFERENCE_TYPE = None
        links = self.links(ON)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            self.assertEqual(links.reconcile(self.pushed), 0)
        self.assertIn("GCP_IDENTITY_RESOURCE_REFERENCE_TYPE", logs.output[0])
        self.assertEqual(self.calls(links), [])
        self.pushed[SOURCE] = [project()]
        quiet = self.links(ON)
        with self.assertNoLogs(LOGGER, "WARNING"):
            self.assertEqual(quiet.reconcile(self.pushed), 0)

    def test_nothing_happens_until_the_identity_tree_is_pushed(self) -> None:
        del self.pushed[SOURCE]
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed), 0)
        self.assertEqual(self.calls(links), [])

    def test_an_identity_source_with_no_workspace_reconciles_nothing(self) -> None:
        self.connectors = [StubConnector("GCP", workspace="ws-gcp")]
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed), 0)
        self.assertEqual(self.calls(links), [])


class TestRunOrder(ConfigSandbox):
    """The identity tree is pushed after the Google Cloud tree, so an account can
    say what that tree holds."""

    def _run(self, trees: Sequence[Any]) -> Tuple[Any, ResourceNode]:
        node = account(APP, VM)
        mgr = bare_manager(
            [TreeStub([project(), node], SOURCE, workspace="ws-identity"), *trees],
            FakeFlags(**{"feature.model_aligner.enabled": False, **ON}),
        )
        mgr.trees.push_model_trees()
        return mgr, node

    def test_the_account_says_what_the_google_cloud_tree_holds(self) -> None:
        Config.GCP_IDENTITY_RESOURCE_REFERENCE_TYPE = 17
        mgr, node = self._run([TreeStub(gcp_tree(), "GCP", workspace="ws-gcp")])
        pushed = [call.args[1] for call in as_mock(mgr.state.ardoq.push_model_tree).call_args_list]
        self.assertEqual(pushed, ["ws-gcp", "ws-identity"])
        self.assertEqual(node.extra_fields[LINK_STATUS_FIELD], LINKED)
        self.assertEqual(mgr.state.failed_sources, set())
        reconcile_links([LINK_STEPS_BY_NAME["gcp_identity"]], mgr.trees.run)
        as_mock(mgr.state.ardoq.reconcile_link_targets).assert_called_once()

    def test_with_no_reference_type_set_the_account_is_not_said_to_be_linked(self) -> None:
        Config.GCP_IDENTITY_RESOURCE_REFERENCE_TYPE = None
        _, node = self._run([TreeStub(gcp_tree(), "GCP", workspace="ws-gcp")])
        self.assertEqual(node.extra_fields[LINK_STATUS_FIELD], FOUND_NOT_LINKED)

    def test_with_the_google_cloud_source_off_the_account_says_it_was_not_read(self) -> None:
        Config.GCP_IDENTITY_RESOURCE_REFERENCE_TYPE = 17
        mgr, node = self._run([])
        self.assertEqual(node.extra_fields[LINK_STATUS_FIELD], SOURCE_NOT_READ)
        reconcile_links([LINK_STEPS_BY_NAME["gcp_identity"]], mgr.trees.run)
        as_mock(mgr.state.ardoq.reconcile_link_targets).assert_not_called()
