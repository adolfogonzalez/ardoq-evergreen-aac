"""The links from HCP Terraform's managed resources to the cloud resources they
are (ADR 0042): which link is planned, which workspaces are spoken for, and when
the links are reconciled."""

import logging
import unittest
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import MagicMock

from _testsupport import (
    ConfigSandbox,
    FakeFlags,
    as_mock,
    echo_targets,
    make_node,
    target_calls,
)
from test_manager import StubConnector, TreeStub, bare_manager

from ardoq_sync.architecture.drift import resource_keys
from ardoq_sync.config import Config
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.link_reconciler import CrossWorkspaceLinkReconciler
from ardoq_sync.sync.link_sets import LinkSet
from ardoq_sync.sync.runtime_resources import RuntimeResourceIndex
from ardoq_sync.sync.terraform_links import (
    LINKED,
    MANAGED,
    NOT_IN_INVENTORY,
    NOT_MANAGED,
    PROVIDER_NOT_READ,
    UNKNOWN,
    ManagedByCode,
    TerraformLinks,
    managed_link_plans,
    stamp_cloud_links,
    stamp_managed_by_code,
)
from ardoq_sync.utils.flag_keys import FF_FEATURE_TERRAFORM_STATE_LINKS
from ardoq_sync.utils.resource_ids import gcp_alias_keys

LOGGER = "test.TerraformLinks"
WORKSPACES = {"TerraformCloud": "ws-tf", "AWS": "ws-aws", "Azure": "ws-azure"}
ON = {FF_FEATURE_TERRAFORM_STATE_LINKS: True}
BUCKET_ARN = "arn:aws:s3:::payments-data"
ACCOUNT_ID = (
    "/subscriptions/0000/resourceGroups/rg-pay/providers/Microsoft.Storage/storageAccounts/stpay"
)


def workspace_of(source: str) -> Optional[str]:
    return WORKSPACES.get(source)


def bucket() -> ResourceNode:
    return make_node(
        "aws-bucket",
        "payments-data",
        depth=2,
        source="AWS",
        resource_type="AWS-S3-Bucket",
        extra_fields={"identifier": "payments-data", "properties": {"Arn": BUCKET_ARN}},
    )


def account() -> ResourceNode:
    return make_node(
        "azure-account",
        "stpay",
        depth=2,
        source="Azure",
        resource_type="microsoft.storage/storageaccounts",
        extra_fields={"azure_id": ACCOUNT_ID.lower()},
    )


def managed(node_id: str, provider: object = None, *ids: object, **extra: Any) -> ResourceNode:
    fields: Dict[str, Any] = dict(extra)
    if provider is not None:
        fields["cloud_provider"] = provider
        fields["cloud_resource_ids"] = list(ids)
    return make_node(
        node_id,
        node_id,
        depth=3,
        source="TerraformCloud",
        resource_type="TerraformResource",
        extra_fields=fields,
    )


def index(*trees: Tuple[str, List[ResourceNode]]) -> RuntimeResourceIndex:
    built = RuntimeResourceIndex()
    for source, nodes in trees:
        built.add_tree(source, nodes)
    return built


BOTH = (("AWS", [bucket()]), ("Azure", [account()]))
TOPIC_NAME = "//pubsub.googleapis.com/projects/P1/topics/orders"


def topic() -> ResourceNode:
    return make_node(
        "gcp-topic",
        "orders",
        depth=2,
        source="GCP",
        resource_type="pubsub.googleapis.com/Topic",
        extra_fields={"full_name": TOPIC_NAME},
    )


def gcp_bucket() -> ResourceNode:
    return make_node(
        "gcp-bucket",
        "pay-data",
        depth=2,
        source="GCP",
        resource_type="storage.googleapis.com/Bucket",
        extra_fields={"full_name": "//storage.googleapis.com/pay-data"},
    )


def region() -> ResourceNode:
    return make_node("aws-region", "eu-west-1", depth=1, source="AWS", resource_type="Region")


def tf_workspace(node_id: str, name: str, **fields: Any) -> ResourceNode:
    return make_node(
        node_id,
        name,
        depth=2,
        source="TerraformCloud",
        resource_type="TerraformWorkspace",
        extra_fields=dict(fields),
    )


def in_workspace(node: ResourceNode, workspace: ResourceNode) -> ResourceNode:
    node.parent_id = workspace.id
    return node


class TestGoogleCloud(unittest.TestCase):
    def test_an_asset_name_is_also_known_without_its_service(self) -> None:
        # As Cloud Asset Inventory named them on 2026-12-18.
        self.assertEqual(gcp_alias_keys(TOPIC_NAME), ("projects/p1/topics/orders",))
        self.assertEqual(gcp_alias_keys("//storage.googleapis.com/pay-data"), ("pay-data",))
        for value in (None, 7, "", "projects/p1/topics/orders", "//pubsub.googleapis.com/"):
            with self.subTest(value=value):
                self.assertEqual(gcp_alias_keys(value), ())
        self.assertEqual(
            resource_keys("gcp", topic()), (TOPIC_NAME.lower(), "projects/p1/topics/orders")
        )

    def test_a_managed_google_cloud_resource_links_by_the_id_state_holds(self) -> None:
        workspaces = {**WORKSPACES, "GCP": "ws-gcp"}
        plans = managed_link_plans(
            [
                managed("tf-topic", "gcp", "projects/p1/topics/orders"),
                managed("tf-bucket", "gcp", "pay-data"),
            ],
            index(("GCP", [topic(), gcp_bucket()])),
            workspaces.get,
        )
        self.assertEqual(
            sorted((link.source.id, link.target.id) for link in plans["ws-gcp"].links),
            [("tf-bucket", "gcp-bucket"), ("tf-topic", "gcp-topic")],
        )


class TestCoverage(unittest.TestCase):
    def _tree(self, state_read: object = True) -> List[ResourceNode]:
        workspace = tf_workspace("ws-1", "payments-prod", state_read=state_read, resource_count=3)
        empty = tf_workspace("ws-2", "empty", state_read=False, resource_count=0)
        return [
            workspace,
            empty,
            in_workspace(
                managed("tf-bucket", "aws", BUCKET_ARN, "payments-data", address="aws_s3_bucket.d"),
                workspace,
            ),
            in_workspace(managed("tf-account", "azure", ACCOUNT_ID), workspace),
            in_workspace(managed("tf-role", "aws", "role-not-listed"), workspace),
            in_workspace(managed("tf-random"), workspace),
        ]

    def test_a_cloud_resource_says_which_code_manages_it(self) -> None:
        code = ManagedByCode.of(self._tree())
        self.assertTrue(code.complete)
        nodes = [bucket(), region()]
        other = make_node(
            "aws-queue",
            "queue",
            depth=2,
            source="AWS",
            resource_type="AWS-SQS-Queue",
            extra_fields={"identifier": "queue"},
        )
        self.assertEqual(stamp_managed_by_code("AWS", [*nodes, other], code), 1)
        self.assertEqual(nodes[0].extra_fields["managed_by_code"], MANAGED)
        self.assertEqual(nodes[0].extra_fields["terraform_workspace"], "payments-prod")
        self.assertEqual(nodes[0].extra_fields["terraform_address"], "aws_s3_bucket.d")
        self.assertEqual(other.extra_fields["managed_by_code"], NOT_MANAGED)
        self.assertNotIn("terraform_workspace", other.extra_fields)
        # A region is no resource, and says nothing.
        self.assertNotIn("managed_by_code", nodes[1].extra_fields)
        azure = account()
        self.assertEqual(stamp_managed_by_code("Azure", [azure], code), 1)
        # A resource without an address is named by its node.
        self.assertEqual(azure.extra_fields["terraform_address"], "tf-account")

    def test_an_unread_state_leaves_the_unmatched_unknown(self) -> None:
        code = ManagedByCode.of(self._tree(state_read=False))
        self.assertFalse(code.complete)
        node = make_node(
            "aws-queue",
            "queue",
            depth=2,
            source="AWS",
            resource_type="AWS-SQS-Queue",
            extra_fields={"identifier": "queue"},
        )
        stamp_managed_by_code("AWS", [node], code)
        self.assertEqual(node.extra_fields["managed_by_code"], UNKNOWN)

    def test_nothing_is_said_without_the_terraform_tree_or_of_another_source(self) -> None:
        code = ManagedByCode.of(self._tree())
        for source, managed_by in (("AWS", None), ("VMware", code), ("GitHub", code)):
            with self.subTest(source=source):
                node = bucket()
                self.assertEqual(stamp_managed_by_code(source, [node], managed_by), 0)
                self.assertNotIn("managed_by_code", node.extra_fields)

    def test_malformed_ids_manage_nothing(self) -> None:
        workspace = tf_workspace("ws-1", "w", state_read=True, resource_count=1)
        code = ManagedByCode.of(
            [
                workspace,
                in_workspace(managed("a", "aws", 7, "", None), workspace),
                in_workspace(managed("b", "aws", cloud_resource_ids="not-a-list"), workspace),
                managed("orphan", "aws", "payments-data"),
            ]
        )
        # A resource whose workspace is not in the tree still manages what it names.
        self.assertEqual(dict(code.managers), {("aws", "payments-data"): ("", "orphan")})

    def test_a_managed_resource_says_whether_the_inventory_holds_it(self) -> None:
        nodes = self._tree()
        found = stamp_cloud_links("TerraformCloud", nodes, index(("AWS", [bucket()])))
        self.assertEqual(found, 1)
        by_id = {node.id: node.extra_fields for node in nodes}
        self.assertEqual(by_id["tf-bucket"]["cloud_link_status"], LINKED)
        self.assertEqual(by_id["tf-bucket"]["cloud_resource_name"], "payments-data")
        self.assertEqual(by_id["tf-role"]["cloud_link_status"], NOT_IN_INVENTORY)
        self.assertNotIn("cloud_resource_name", by_id["tf-role"])
        self.assertEqual(by_id["tf-account"]["cloud_link_status"], PROVIDER_NOT_READ)
        # A resource of no cloud provider, and a workspace, say nothing.
        self.assertNotIn("cloud_link_status", by_id["tf-random"])
        self.assertNotIn("cloud_link_status", by_id["ws-1"])
        self.assertEqual(stamp_cloud_links("AWS", nodes, index(("AWS", [bucket()]))), 0)


class TestPlans(unittest.TestCase):
    def test_a_managed_resource_links_to_the_resource_one_of_its_ids_names(self) -> None:
        nodes = [
            # The ARN is tried first and the bucket's name second: either finds it.
            managed("tf-bucket", "aws", "arn:aws:s3:::unknown", "payments-data"),
            # An ARM ID is found whatever its case.
            managed("tf-account", "azure", ACCOUNT_ID),
        ]
        plans = managed_link_plans(nodes, index(*BOTH), workspace_of)
        self.assertEqual(
            {
                workspace: [(link.source.id, link.target.id) for link in plan.links]
                for workspace, plan in plans.items()
            },
            {
                "ws-aws": [("tf-bucket", "aws-bucket")],
                "ws-azure": [("tf-account", "azure-account")],
            },
        )
        self.assertEqual(plans["ws-aws"].owners, {"AWS"})
        self.assertEqual(plans["ws-azure"].owners, {"Azure"})

    def test_a_resource_the_inventory_lacks_is_not_linked_and_not_unresolved(self) -> None:
        nodes = [
            managed("tf-role", "aws", "arn:aws:iam::1:role/x"),
            managed("tf-random"),
            managed("tf-odd", "aws", 7),
            managed("tf-broken", 9, "payments-data"),
            managed("tf-text", cloud_provider="aws", cloud_resource_ids="payments-data"),
            make_node("ws", "ws", source="TerraformCloud", resource_type="TerraformWorkspace"),
        ]
        plans = managed_link_plans(nodes, index(*BOTH), workspace_of)
        self.assertEqual([plan.links for plan in plans.values()], [[], []])
        self.assertEqual([plan.unresolved for plan in plans.values()], [[], []])

    def test_a_provider_that_was_not_pushed_is_left_alone(self) -> None:
        nodes = [managed("tf-account", "azure", ACCOUNT_ID)]
        plans = managed_link_plans(nodes, index(("AWS", [bucket()])), workspace_of)
        # Azure's links are kept as they are; the AWS workspace's last links go.
        self.assertEqual(sorted(plans), ["ws-aws"])
        self.assertEqual(plans["ws-aws"].links, [])

    def test_a_provider_with_no_workspace_is_left_out(self) -> None:
        plans = managed_link_plans(
            [managed("tf-bucket", "aws", "payments-data")], index(*BOTH), {"Azure": "ws-azure"}.get
        )
        self.assertEqual(sorted(plans), ["ws-azure"])


class TestTerraformLinks(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.TERRAFORM_CLOUD_MANAGED_REFERENCE_TYPE = 14
        self.connectors = [StubConnector(name, workspace=w) for name, w in WORKSPACES.items()]
        self.index = index(*BOTH)
        self.pushed: Dict[str, List[ResourceNode]] = {
            "TerraformCloud": [
                managed("tf-bucket", "aws", BUCKET_ARN),
                managed("tf-account", "azure", ACCOUNT_ID),
            ],
            "AWS": [bucket()],
            "Azure": [account()],
        }

    def links(self, flags: Dict[str, bool]) -> TerraformLinks:
        reconciler = CrossWorkspaceLinkReconciler(
            MagicMock(), FakeFlags(**flags), self.connectors, logging.getLogger(LOGGER)
        )
        as_mock(reconciler.ardoq.reconcile_link_targets).side_effect = echo_targets
        return TerraformLinks(reconciler)

    def calls(self, links: TerraformLinks) -> List[Tuple[str, str, LinkSet]]:
        return target_calls(links.links.ardoq)

    def test_each_provider_workspace_is_reconciled_from_the_terraform_workspace(self) -> None:
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed, self.index), 0)
        as_mock(links.links.ardoq.reconcile_link_targets).assert_called_once()
        calls = self.calls(links)
        self.assertEqual(
            [(source, target) for source, target, _ in calls],
            [("ws-tf", "ws-aws"), ("ws-tf", "ws-azure")],
        )
        for (_, _, link_set), owner in zip(calls, ("AWS", "Azure"), strict=True):
            self.assertEqual((link_set.reference_type, link_set.description), (14, "Manages"))
            self.assertEqual(link_set.target_owners, [owner])
            self.assertEqual(len(link_set.links), 1)
            self.assertEqual(list(link_set.known_unresolved), [])

    def test_the_flag_off_reconciles_nothing(self) -> None:
        links = self.links({})
        self.assertEqual(links.reconcile(self.pushed, self.index), 0)
        self.assertEqual(self.calls(links), [])

    def test_a_missing_reference_type_is_said_and_skipped(self) -> None:
        Config.TERRAFORM_CLOUD_MANAGED_REFERENCE_TYPE = None
        links = self.links(ON)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            self.assertEqual(links.reconcile(self.pushed, self.index), 0)
        self.assertIn("TERRAFORM_CLOUD_MANAGED_REFERENCE_TYPE", logs.output[0])
        self.assertEqual(self.calls(links), [])

    def test_nothing_happens_until_the_terraform_tree_is_pushed(self) -> None:
        del self.pushed["TerraformCloud"]
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed, self.index), 0)
        self.assertEqual(self.calls(links), [])

    def test_nothing_happens_without_the_terraform_connector(self) -> None:
        self.connectors = [c for c in self.connectors if c.source_name != "TerraformCloud"]
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed, self.index), 0)
        self.assertEqual(self.calls(links), [])

    def test_a_failing_environment_is_logged_and_never_raised(self) -> None:
        links = self.links(ON)
        as_mock(links.links.ardoq.reconcile_link_targets).side_effect = RuntimeError("x")
        with self.assertLogs(LOGGER, "WARNING") as logs:
            self.assertEqual(links.reconcile(self.pushed, self.index), 0)
        self.assertIn("Terraform link reconciliation failed for ws-a", "\n".join(logs.output))


if __name__ == "__main__":
    unittest.main()


class TestRunOrder(ConfigSandbox):
    """The HCP Terraform tree is read before the providers' and pushed after them."""

    def _run(self, terraform: Any, flags: Dict[str, bool]) -> Tuple[Any, ResourceNode, TreeStub]:
        cloud = bucket()
        workspace = tf_workspace("ws-1", "payments-prod", state_read=True, resource_count=1)
        tree = [workspace, in_workspace(managed("tf-bucket", "aws", BUCKET_ARN), workspace)]
        source = TreeStub(
            tree if terraform is None else terraform, "TerraformCloud", workspace="ws-tf"
        )
        mgr = bare_manager(
            [source, TreeStub([cloud], "AWS", workspace="ws-aws")],
            FakeFlags(**{"feature.model_aligner.enabled": False, **flags}),
        )
        mgr.trees.push_model_trees()
        return mgr, cloud, source

    def test_both_sides_say_what_the_other_holds(self) -> None:
        mgr, cloud, source = self._run(None, ON)
        pushed = [call.args[1] for call in as_mock(mgr.state.ardoq.push_model_tree).call_args_list]
        self.assertEqual(pushed, ["ws-aws", "ws-tf"])
        self.assertEqual(cloud.extra_fields["managed_by_code"], MANAGED)
        self.assertEqual(cloud.extra_fields["terraform_workspace"], "payments-prod")
        assert isinstance(source.tree, list)
        self.assertEqual(source.tree[1].extra_fields["cloud_link_status"], LINKED)
        self.assertEqual(mgr.state.failed_sources, set())

    def test_with_the_links_off_nothing_is_said(self) -> None:
        mgr, cloud, source = self._run(None, {})
        self.assertEqual(as_mock(mgr.state.ardoq.push_model_tree).call_count, 2)
        self.assertNotIn("managed_by_code", cloud.extra_fields)
        assert isinstance(source.tree, list)
        self.assertNotIn("cloud_link_status", source.tree[1].extra_fields)

    def test_an_unreadable_terraform_tree_fails_its_source_and_says_nothing(self) -> None:
        with self.assertLogs("test.SyncManager", level="ERROR") as logs:
            mgr, cloud, _ = self._run(RuntimeError("down"), ON)
        self.assertIn("[TerraformCloud] Model-tree read failed", "\n".join(logs.output))
        self.assertEqual(mgr.state.failed_sources, {"TerraformCloud"})
        self.assertEqual(mgr.state.failed_trees, {"TerraformCloud"})
        pushed = [call.args[1] for call in as_mock(mgr.state.ardoq.push_model_tree).call_args_list]
        self.assertEqual(pushed, ["ws-aws"])
        self.assertNotIn("managed_by_code", cloud.extra_fields)

    def test_a_terraform_source_that_already_failed_is_not_read(self) -> None:
        source = TreeStub([tf_workspace("ws-1", "w")], "TerraformCloud", workspace="ws-tf")
        mgr = bare_manager(
            [source, StubConnector(name="Flat")],
            FakeFlags(**{"feature.model_aligner.enabled": False, **ON}),
        )
        mgr.state.failed_sources.add("TerraformCloud")
        mgr.trees.push_model_trees()
        as_mock(mgr.state.ardoq.push_model_tree).assert_not_called()
