"""The links from an AWS IAM role to the resources that run as it (ADR 0054):
what a role says of them, which components it is linked to, and when the links
are reconciled or left as they are."""

import logging
import unittest
from dataclasses import replace
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest.mock import MagicMock

from _testsupport import ConfigSandbox, FakeFlags, as_mock, echo_targets, make_node, target_calls
from test_manager import StubConnector, TreeStub, bare_manager

from ardoq_sync.architecture.ardoq_blueprint import REFERENCE_TYPES, build_blueprint
from ardoq_sync.aws_iam_attributes import (
    AWS_IAM_ATTRIBUTE_FIELDS,
    AWS_IAM_VIEWPOINTS,
    PRODUCT_AWS_IDENTITY,
    RESOURCE_LINK_KEY,
)
from ardoq_sync.config import Config
from ardoq_sync.connectors.identity_values import bounded
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.ardoq_readiness import REFERENCE_TYPE_SETTINGS
from ardoq_sync.sync.aws_iam_links import (
    APPLICATIONS_FIELD,
    FOUND_NOT_LINKED,
    LINK_STATUS_FIELD,
    LINKED,
    NOT_IN_INVENTORY,
    SOURCE_NOT_READ,
    AwsIamLinks,
    resource_link_plans,
    runs_as,
    stamp_role_resources,
)
from ardoq_sync.sync.link_reconciler import CrossWorkspaceLinkReconciler
from ardoq_sync.sync.link_sets import LinkSet
from ardoq_sync.sync.link_steps import LINK_STEPS_BY_NAME, reconcile_links
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_AWS_IAM

LOGGER = "test.AwsIamLinks"
SOURCE = "AwsIam"
ON = {FF_CONNECTOR_AWS_IAM: True}
WORKSPACES = {SOURCE: "ws-identity", "AWS": "ws-aws"}
ACCOUNT = "111122223333"
OTHER_ACCOUNT = "444455556666"


def workspace_of(source: str) -> Optional[str]:
    return WORKSPACES.get(source)


def arn(resource: str, account: str = ACCOUNT) -> str:
    return f"arn:aws:iam::{account}:{resource}"


def resource(name: str, named: object = None, apm: str = "") -> ResourceNode:
    """A resource of the AWS tree, which names what it runs as when it runs as anything."""
    fields: Dict[str, Any] = {}
    if named is not None:
        fields["runs_as_identity"] = named
    if apm:
        fields["dog_tag_apm"] = apm
    return make_node(f"aws#{name}", name, 2, "AWS", resource_type="AWS-X", extra_fields=fields)


def role(name: str, *profiles: str, **more: Any) -> ResourceNode:
    """A role as the IAM source builds it: its ARN and the profiles it is in."""
    fields: Dict[str, Any] = {"aws_iam_arn": arn(f"role/{name}")}
    if profiles:
        fields["aws_iam_instance_profiles"] = list(profiles)
    fields.update(more)
    return make_node(
        f"aws-iam-{ACCOUNT}#role/{name}",
        name,
        1,
        SOURCE,
        resource_type="AwsIamRole",
        extra_fields=fields,
    )


def user(name: str) -> ResourceNode:
    return make_node(
        f"aws-iam-{ACCOUNT}#id/{name}",
        name,
        1,
        SOURCE,
        resource_type="AwsIamUser",
        extra_fields={"aws_iam_arn": arn(f"user/{name}")},
    )


def aws_tree() -> List[ResourceNode]:
    return [
        make_node("aws", "account", 0, "AWS", resource_type="AWSAccount"),
        resource("fn-pay", arn("role/pay-api"), "APM10001"),
        resource("fn-refund", arn("role/pay-api"), "APM10002"),
        resource("vm-web", "instance-profile/web-profile"),
        resource("vm-batch", arn("instance-profile/teams/batch-profile")),
        resource("bucket"),
    ]


def stamped(node: ResourceNode, pushed: Dict[str, List[ResourceNode]], linking: bool = True) -> str:
    stamp_role_resources(SOURCE, [node], pushed, linking)
    status: str = node.extra_fields[LINK_STATUS_FIELD]
    return status


class TestRunsAs(unittest.TestCase):
    def found(self, *nodes: ResourceNode, tree: Optional[List[ResourceNode]] = None) -> Any:
        held = runs_as(list(nodes), {"AWS": aws_tree() if tree is None else tree})
        assert held is not None
        return held

    def test_a_role_is_found_by_its_arn_and_by_each_profile_it_is_in(self) -> None:
        pay, web, batch = role("pay-api"), role("web", "web-profile"), role("b", "batch-profile")
        held = self.found(pay, web, batch, role("idle"), user("ada"))
        names = {key: [node.name for node in nodes] for key, nodes in held.found.items()}
        self.assertEqual(
            names,
            {pay.id: ["fn-pay", "fn-refund"], web.id: ["vm-web"], batch.id: ["vm-batch"]},
        )
        self.assertEqual(held.unknown, {})

    def test_another_account_s_role_or_profile_and_a_stranger_s_text_name_nothing(self) -> None:
        tree = [
            resource("a", arn("role/pay-api", OTHER_ACCOUNT)),
            resource("b", arn("instance-profile/web-profile", OTHER_ACCOUNT)),
            resource("c", arn("user/pay-api")),
            resource("d", "web-profile"),
            resource("e", 7),
            resource("f", "arn:aws:iam:::instance-profile/web-profile"),
        ]
        held = self.found(role("pay-api"), role("web", "web-profile"), tree=tree)
        self.assertEqual(held.found, {})

    def test_a_profile_named_without_an_account_needs_a_tree_of_one_account(self) -> None:
        tree = [resource("vm", "instance-profile/web-profile")]
        self.assertEqual(self.found(tree=tree).found, {})
        elsewhere = role("other", "web-profile")
        elsewhere.extra_fields["aws_iam_arn"] = arn("role/other", OTHER_ACCOUNT)
        held = self.found(role("web"), elsewhere, tree=tree)
        self.assertEqual(held.found, {})

    def test_what_two_roles_answer_to_names_neither_and_both_say_so(self) -> None:
        first, second = role("web", "shared"), role("api", "shared")
        tree = [resource("vm", "instance-profile/shared"), resource("fn", arn("role/api"))]
        held = self.found(first, second, tree=tree)
        self.assertEqual([node.name for node in held.found[second.id]], ["fn"])
        self.assertNotIn(first.id, held.found)
        self.assertEqual(set(held.unknown), {first.id, second.id})

    def test_a_cut_list_of_profiles_and_an_arn_without_an_account_are_not_known(self) -> None:
        many = role("web", *bounded([f"p{n:03}" for n in range(60)]))
        broken = role("broken", aws_iam_arn="role/broken")
        held = self.found(many, broken, tree=[resource("vm", "instance-profile/p001")])
        self.assertEqual([node.name for node in held.found[many.id]], ["vm"])
        self.assertEqual(
            held.unknown,
            {
                many.id: "web: not every instance profile is named",
                broken.id: "broken: its ARN names no account",
            },
        )

    def test_without_the_aws_tree_nothing_is_known(self) -> None:
        self.assertIsNone(runs_as([role("pay-api")], {}))


class TestStamping(unittest.TestCase):
    def test_each_role_says_what_became_of_what_runs_as_it(self) -> None:
        pushed = {"AWS": aws_tree()}
        self.assertEqual(stamped(role("pay-api"), pushed), LINKED)
        self.assertEqual(stamped(role("pay-api"), pushed, linking=False), FOUND_NOT_LINKED)
        self.assertEqual(stamped(role("idle"), pushed), NOT_IN_INVENTORY)
        self.assertEqual(stamped(role("idle"), {}), SOURCE_NOT_READ)
        cut = role("web", *bounded([f"p{n:03}" for n in range(60)]))
        self.assertEqual(stamped(cut, pushed), "Not reported")

    def test_the_role_names_the_applications_of_the_resources_found(self) -> None:
        node = role("pay-api", **{APPLICATIONS_FIELD: ["stale"]})
        self.assertEqual(stamp_role_resources(SOURCE, [node], {"AWS": aws_tree()}, True), 1)
        self.assertEqual(node.extra_fields[APPLICATIONS_FIELD], ["APM10001", "APM10002"])
        stamp_role_resources(SOURCE, [node], {}, True)
        self.assertNotIn(APPLICATIONS_FIELD, node.extra_fields)

    def test_only_the_iam_source_s_roles_are_stamped(self) -> None:
        other = role("pay-api")
        self.assertEqual(stamp_role_resources("AWS", [other], {"AWS": aws_tree()}, True), 0)
        self.assertNotIn(LINK_STATUS_FIELD, other.extra_fields)
        person = user("ada")
        self.assertEqual(stamp_role_resources(SOURCE, [person], {"AWS": aws_tree()}, True), 0)
        self.assertNotIn(LINK_STATUS_FIELD, person.extra_fields)

    def test_the_fields_have_names_in_ardoq(self) -> None:
        self.assertEqual(
            AWS_IAM_ATTRIBUTE_FIELDS[LINK_STATUS_FIELD], "AWS_IAM_Resource_Link_Status"
        )
        self.assertEqual(
            AWS_IAM_ATTRIBUTE_FIELDS[APPLICATIONS_FIELD], "AWS_IAM_Resource_Applications"
        )


class TestPlans(unittest.TestCase):
    def plans(self, *nodes: ResourceNode, pushed: Optional[Dict[str, Any]] = None) -> Any:
        trees = {"AWS": aws_tree()} if pushed is None else pushed
        return resource_link_plans(list(nodes), trees, workspace_of)

    def test_a_role_is_linked_to_each_resource_that_runs_as_it(self) -> None:
        plan = self.plans(role("pay-api"), role("web", "web-profile"), user("ada"))["ws-aws"]
        self.assertEqual(
            [(link.source.name, link.target.name) for link in plan.links],
            [("pay-api", "fn-pay"), ("pay-api", "fn-refund"), ("web", "vm-web")],
        )
        self.assertEqual((plan.unresolved, plan.owners), ([], {"AWS"}))

    def test_a_role_of_which_it_cannot_be_said_deletes_nothing(self) -> None:
        cut = role("web", *bounded([f"p{n:03}" for n in range(60)]))
        plan = self.plans(role("pay-api"), cut)["ws-aws"]
        self.assertEqual(len(plan.links), 2)
        self.assertEqual(plan.unresolved, ["web: not every instance profile is named"])

    def test_an_account_nothing_runs_in_still_has_an_empty_plan(self) -> None:
        plan = self.plans(role("idle"))["ws-aws"]
        self.assertEqual((plan.links, plan.unresolved, plan.owners), ([], [], {"AWS"}))

    def test_without_the_aws_tree_or_its_workspace_there_is_no_plan(self) -> None:
        node = role("pay-api")
        self.assertEqual(self.plans(node, pushed={}), {})
        self.assertEqual(resource_link_plans([node], {"AWS": aws_tree()}, lambda source: None), {})


class TestAwsIamLinks(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.AWS_IAM_RESOURCE_REFERENCE_TYPE = 17
        self.connectors = [StubConnector(name, workspace=w) for name, w in WORKSPACES.items()]
        self.pushed: Dict[str, List[ResourceNode]] = {
            SOURCE: [role("pay-api")],
            "AWS": aws_tree(),
        }

    def links(self, flags: Dict[str, bool]) -> AwsIamLinks:
        reconciler = CrossWorkspaceLinkReconciler(
            MagicMock(), FakeFlags(**flags), self.connectors, logging.getLogger(LOGGER)
        )
        as_mock(reconciler.ardoq.reconcile_link_targets).side_effect = echo_targets
        return AwsIamLinks(reconciler)

    def calls(self, links: AwsIamLinks) -> List[Tuple[str, str, LinkSet]]:
        return target_calls(links.links.ardoq)

    def test_the_aws_workspace_is_reconciled_from_the_identity_workspace(self) -> None:
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed), 0)
        ((source, target, link_set),) = self.calls(links)
        self.assertEqual((source, target), ("ws-identity", "ws-aws"))
        self.assertEqual((link_set.reference_type, link_set.description), (17, "Is identity of"))
        self.assertEqual(link_set.target_owners, ["AWS"])
        self.assertEqual(len(link_set.links), 2)
        self.assertEqual(link_set.known_unresolved, [])

    def test_a_role_that_is_not_known_deletes_no_link_and_is_counted(self) -> None:
        cut = role("web", *bounded([f"p{n:03}" for n in range(60)]))
        self.pushed[SOURCE] = [role("pay-api"), cut]
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed), 1)
        ((_, _, link_set),) = self.calls(links)
        self.assertEqual(link_set.known_unresolved, ["web: not every instance profile is named"])

    def test_the_flag_off_reconciles_nothing(self) -> None:
        links = self.links({})
        self.assertEqual(links.reconcile(self.pushed), 0)
        self.assertEqual(self.calls(links), [])

    def test_the_aws_source_off_or_failed_leaves_its_links_as_they_are(self) -> None:
        del self.pushed["AWS"]
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed), 0)
        self.assertEqual(self.calls(links), [])

    def test_a_missing_reference_type_is_said_only_when_there_is_a_link_to_write(self) -> None:
        Config.AWS_IAM_RESOURCE_REFERENCE_TYPE = None
        links = self.links(ON)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            self.assertEqual(links.reconcile(self.pushed), 0)
        self.assertIn("AWS_IAM_RESOURCE_REFERENCE_TYPE", logs.output[0])
        self.assertEqual(self.calls(links), [])
        self.pushed[SOURCE] = [role("idle")]
        quiet = self.links(ON)
        with self.assertNoLogs(LOGGER, "WARNING"):
            self.assertEqual(quiet.reconcile(self.pushed), 0)

    def test_nothing_happens_until_the_iam_tree_is_pushed(self) -> None:
        del self.pushed[SOURCE]
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed), 0)
        self.assertEqual(self.calls(links), [])

    def test_an_iam_source_with_no_workspace_reconciles_nothing(self) -> None:
        self.connectors = [StubConnector("AWS", workspace="ws-aws")]
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed), 0)
        self.assertEqual(self.calls(links), [])


class TestRunOrder(ConfigSandbox):
    """The IAM tree is pushed after the AWS tree, so a role can say what that
    tree holds."""

    def _run(self, trees: Sequence[Any]) -> Tuple[Any, ResourceNode]:
        node = role("pay-api")
        mgr = bare_manager(
            [TreeStub([node], SOURCE, workspace="ws-identity"), *trees],
            FakeFlags(**{"feature.model_aligner.enabled": False, **ON}),
        )
        mgr.trees.push_model_trees()
        return mgr, node

    def test_the_role_says_what_the_aws_tree_holds(self) -> None:
        Config.AWS_IAM_RESOURCE_REFERENCE_TYPE = 17
        mgr, node = self._run([TreeStub(aws_tree(), "AWS", workspace="ws-aws")])
        pushed = [call.args[1] for call in as_mock(mgr.state.ardoq.push_model_tree).call_args_list]
        self.assertEqual(pushed, ["ws-aws", "ws-identity"])
        self.assertEqual(node.extra_fields[LINK_STATUS_FIELD], LINKED)
        self.assertEqual(node.extra_fields[APPLICATIONS_FIELD], ["APM10001", "APM10002"])
        self.assertEqual(mgr.state.failed_sources, set())
        as_mock(mgr.state.ardoq.reconcile_link_targets).side_effect = echo_targets
        reconcile_links([LINK_STEPS_BY_NAME["aws_iam"]], mgr.trees.run)
        ((source, target, link_set),) = target_calls(mgr.state.ardoq)
        self.assertEqual((source, target, len(link_set.links)), ("ws-identity", "ws-aws", 2))

    def test_with_no_reference_type_set_the_role_is_not_said_to_be_linked(self) -> None:
        Config.AWS_IAM_RESOURCE_REFERENCE_TYPE = None
        _, node = self._run([TreeStub(aws_tree(), "AWS", workspace="ws-aws")])
        self.assertEqual(node.extra_fields[LINK_STATUS_FIELD], FOUND_NOT_LINKED)

    def test_with_the_aws_source_off_the_role_says_it_was_not_read(self) -> None:
        Config.AWS_IAM_RESOURCE_REFERENCE_TYPE = 17
        mgr, node = self._run([])
        self.assertEqual(node.extra_fields[LINK_STATUS_FIELD], SOURCE_NOT_READ)
        reconcile_links([LINK_STEPS_BY_NAME["aws_iam"]], mgr.trees.run)
        as_mock(mgr.state.ardoq.reconcile_link_targets).assert_not_called()


class TestUnreadKinds(ConfigSandbox):
    """A source that could not list a kind of component keeps Ardoq's components
    of that kind, and what it did read is published (sync/unread_kinds.py)."""

    def _run(self, held: List[Dict[str, Any]]) -> Any:
        node = ResourceNode(id="t", name="account", depth=0, source=SOURCE)
        stub = TreeStub([node], SOURCE, workspace="ws-identity")
        stub._report = replace(stub._report, unread_resource_types=frozenset({"AwsIamUser"}))
        mgr = bare_manager([stub], FakeFlags())
        as_mock(mgr.state.ardoq.fetch_components).return_value = held
        mgr.trees.push_model_trees()
        return mgr

    def test_a_read_that_spared_components_is_published_and_says_how_many(self) -> None:
        held = [
            {"_id": "u1", "name": "ada", "description": "x\n\nSource: AwsIam | Type: AwsIamUser"}
        ]
        with self.assertLogs(level=logging.WARNING) as logs:
            mgr = self._run(held)
        self.assertIn("could not be listed", "".join(logs.output))
        as_mock(mgr.state.ardoq.delete_owned_components).assert_not_called()
        self.assertNotIn(SOURCE, mgr.state.withheld_this_run)
        self.assertIn(SOURCE, mgr.state.pushed_trees)
        kept = mgr.state.unread_kinds[f"ws-identity|{SOURCE}"]["kinds"]["AwsIamUser"]
        self.assertEqual((kept["state"], kept["count"]), ("spared", 1))
        self.assertEqual(mgr.state.failed_sources, set())

    def test_a_read_that_spared_nothing_is_the_estate(self) -> None:
        mgr = self._run([])
        self.assertNotIn(SOURCE, mgr.state.withheld_this_run)
        self.assertIn(SOURCE, mgr.state.pushed_trees)


class TestBlueprint(unittest.TestCase):
    def test_the_reference_type_is_the_identity_workspace_s_and_numeric(self) -> None:
        (declared,) = [entry for entry in REFERENCE_TYPES if entry.key == RESOURCE_LINK_KEY]
        self.assertEqual((declared.numeric, declared.roles), (True, ("identity",)))
        self.assertEqual(declared.expected_name, "Is Identity Of")
        self.assertEqual(
            REFERENCE_TYPE_SETTINGS[RESOURCE_LINK_KEY], "aws_iam_resource_reference_type"
        )

    def test_the_viewpoint_follows_a_role_to_what_runs_as_it(self) -> None:
        ((name, _, _, references),) = AWS_IAM_VIEWPOINTS
        self.assertEqual(references, ("contains", "connects", RESOURCE_LINK_KEY))
        blueprint = build_blueprint(products=(PRODUCT_AWS_IDENTITY,))
        (viewpoint,) = [entry for entry in blueprint["viewpoints"] if entry["name"] == name]
        self.assertEqual(viewpoint["referenceTypes"], ["contains", "connects", RESOURCE_LINK_KEY])
