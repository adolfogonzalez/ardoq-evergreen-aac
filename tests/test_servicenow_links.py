"""ServiceNow's cross-workspace links: Discovery CIs to the cloud, VMware and Ansible
components they are, and Business Applications and Technology Products to every
pushed component whose dog-tag names them (ADR 0022)."""

import logging
import unittest
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from unittest.mock import MagicMock

from _testsupport import (
    ConfigSandbox,
    FakeFlags,
    as_mock,
    echo_targets,
    make_node,
    target_calls,
)
from test_manager import StubConnector

from ardoq_sync.architecture.drift import resource_keys
from ardoq_sync.config import Config
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.link_reconciler import CrossWorkspaceLinkReconciler
from ardoq_sync.sync.link_sets import LinkSet
from ardoq_sync.sync.runtime_resources import RuntimeResourceIndex
from ardoq_sync.sync.servicenow_links import (
    ServiceNowLinks,
    discovery_link_plans,
    dog_tag_link_plans,
)
from ardoq_sync.utils.dog_tag import (
    DOG_TAG_APM_ALL_FIELD,
    DOG_TAG_APM_FIELD,
    DOG_TAG_TRMP_ALL_FIELD,
    DOG_TAG_TRMP_FIELD,
)
from ardoq_sync.utils.flag_keys import FF_FEATURE_DOG_TAG_LINKS, FF_FEATURE_SERVICENOW_RUNTIME_LINKS

LOGGER = "test.ServiceNowLinks"
WORKSPACES = {"ServiceNow": "ws-snow", "AWS": "ws-cloud", "VMware": "ws-dc", "Ansible": "ws-cm"}
ALL_ON = {FF_FEATURE_SERVICENOW_RUNTIME_LINKS: True, FF_FEATURE_DOG_TAG_LINKS: True}


def workspace_of(source: str) -> Optional[str]:
    return WORKSPACES.get(source)


def ec2(instance_id: str = "i-0abc", **extra: Any) -> ResourceNode:
    arn = f"arn:aws:ec2:eu-west-1:123456789012:instance/{instance_id}"
    return make_node(
        f"aws-{instance_id}",
        instance_id,
        depth=2,
        source="AWS",
        resource_type="AWS-EC2-Instance",
        extra_fields={"identifier": instance_id, "properties": {"Arn": arn}, **extra},
    )


def vm(vmware_id: str = "vm-101", uuid: str = "4210-ABCD") -> ResourceNode:
    return make_node(
        f"vmware-{vmware_id}",
        vmware_id,
        depth=3,
        source="VMware",
        resource_type="VMwareVirtualMachine",
        extra_fields={"vmware_id": vmware_id, "instance_uuid": uuid},
    )


def host(name: str = "web-01", fqdn: str = "web-01.example.com") -> ResourceNode:
    return make_node(
        f"ansible-{name}",
        name,
        depth=2,
        source="Ansible",
        resource_type="AWXHost",
        extra_fields={"fqdn": fqdn, "ansible_host": "10.0.0.5"},
    )


def ci(sys_id: str, *bindings: str) -> ResourceNode:
    return make_node(
        f"servicenow-{sys_id}",
        f"CI {sys_id}",
        depth=2,
        source="ServiceNow",
        resource_type="cmdb_ci_vm_instance",
        extra_fields={"runtime_bindings": list(bindings)},
    )


def app(sys_id: str, apm: str) -> ResourceNode:
    return make_node(
        f"servicenow-{sys_id}",
        f"App {apm}",
        depth=2,
        source="ServiceNow",
        resource_type="BusinessApplication",
        extra_fields={DOG_TAG_APM_FIELD: apm, DOG_TAG_APM_ALL_FIELD: [apm]},
    )


def tagged(node_id: str, source: str, *apm: str) -> ResourceNode:
    fields: Dict[str, Any] = {}
    if apm:
        fields = {DOG_TAG_APM_FIELD: apm[0], DOG_TAG_APM_ALL_FIELD: list(apm)}
    return make_node(node_id, node_id, depth=2, source=source, extra_fields=fields)


class TestResourceKeys(unittest.TestCase):
    def test_a_vmware_machine_is_known_by_its_instance_uuid_too(self) -> None:
        self.assertEqual(resource_keys("vmware", vm()), ("vm-101", "4210-abcd"))

    def test_an_aws_resource_is_known_by_its_arn_and_its_resource_part(self) -> None:
        self.assertEqual(
            resource_keys("aws", ec2()),
            ("i-0abc", "arn:aws:ec2:eu-west-1:123456789012:instance/i-0abc"),
        )

    def test_a_node_without_its_provider_id_has_no_keys(self) -> None:
        self.assertEqual(resource_keys("aws", make_node(extra_fields={})), ())

    def test_an_arn_that_is_no_aws_arn_is_ignored(self) -> None:
        node = ec2(properties={"Arn": "urn:other:thing"})
        self.assertEqual(resource_keys("aws", node), ("i-0abc",))


class TestDiscoveredIndex(unittest.TestCase):
    def setUp(self) -> None:
        self.index = RuntimeResourceIndex()
        self.index.add_tree("AWS", [ec2()])
        self.index.add_tree("VMware", [vm()])
        self.index.add_tree("Ansible", [host(), make_node("group", "web", source="Ansible")])

    def test_ansible_counts_as_discovered_but_not_as_a_runtime_provider(self) -> None:
        self.assertEqual(self.index.discovered_providers, {"aws", "vmware", "ansible"})
        self.assertEqual(self.index.providers, {"aws", "vmware"})

    def test_every_alternate_key_finds_its_node_whatever_the_case(self) -> None:
        for provider, key, expected in (
            ("vmware", "4210-ABCD", "vmware-vm-101"),
            ("aws", "ARN:AWS:EC2:EU-WEST-1:123456789012:INSTANCE/I-0ABC", "aws-i-0abc"),
            ("ansible", "WEB-01.example.com", "ansible-web-01"),
            ("ansible", "10.0.0.5", "ansible-web-01"),
            ("ansible", "web-01", "ansible-web-01"),
        ):
            with self.subTest(key):
                found = self.index.discovered(provider, key)
                self.assertEqual(found.id if found else None, expected)

    def test_only_ansible_hosts_are_indexed(self) -> None:
        self.assertIsNone(self.index.discovered("ansible", "web"))


class TestSerialNumberLinks(unittest.TestCase):
    """A machine's serial number names its Ansible host (ADR 0032)."""

    def setUp(self) -> None:
        self.index = RuntimeResourceIndex()
        named = host()
        named.extra_fields["serial_number"] = " CZ1234ABCD "
        placeholder = host("web-02", "web-02.example.com")
        placeholder.extra_fields["serial_number"] = "To Be Filled By O.E.M."
        self.index.add_tree("Ansible", [named, placeholder])

    def item(self, sys_id: str, serial: object, *bindings: str) -> ResourceNode:
        node = ci(sys_id, *bindings)
        node.extra_fields["serial_number"] = serial
        return node

    def test_an_item_links_to_the_host_of_its_serial_number(self) -> None:
        plans = discovery_link_plans([self.item("1", "cz1234abcd")], self.index, workspace_of)
        (plan,) = plans.values()
        (link,) = plan.links
        self.assertEqual((link.source.id, link.target.id), ("servicenow-1", "ansible-web-01"))
        self.assertEqual(plan.unresolved, [])

    def test_a_host_named_by_fqdn_and_serial_is_linked_once(self) -> None:
        item = self.item("1", "CZ1234ABCD", "ansible|web-01.example.com")
        (plan,) = discovery_link_plans([item], self.index, workspace_of).values()
        self.assertEqual(len(plan.links), 1)

    def test_a_kept_item_with_the_serial_of_a_host_holds_the_links_to_ansible(self) -> None:
        for serial, held in (("cz1234abcd", 1), ("ZZ99999999", 0), (None, 0)):
            with self.subTest(serial=serial):
                (plan,) = discovery_link_plans(
                    [], self.index, workspace_of, [self.item("1", serial)]
                ).values()
                self.assertEqual((plan.links, len(plan.kept_records)), ([], held))

    def test_a_placeholder_or_unknown_serial_links_nothing_and_is_not_unresolved(self) -> None:
        items = [
            self.item("1", "to be filled by o.e.m."),
            self.item("2", "ZZ99999999"),
            self.item("3", None),
            self.item("4", 12345678),
            self.item("5", "abc"),
        ]
        (plan,) = discovery_link_plans(items, self.index, workspace_of).values()
        self.assertEqual((plan.links, plan.unresolved), ([], []))
        self.assertIsNone(self.index.host_by_serial("To Be Filled By O.E.M."))


class TestDiscoveryPlans(unittest.TestCase):
    def setUp(self) -> None:
        self.index = RuntimeResourceIndex()
        self.index.add_tree("AWS", [ec2()])
        self.index.add_tree("VMware", [vm()])

    def test_each_ci_links_to_the_component_it_names(self) -> None:
        cis = [ci("1", "aws|i-0abc"), ci("2", "vmware|4210-abcd")]
        plans = discovery_link_plans(cis, self.index, workspace_of)
        self.assertEqual(sorted(plans), ["ws-cloud", "ws-dc"])
        (cloud,) = plans["ws-cloud"].links
        self.assertEqual((cloud.source.id, cloud.target.id), ("servicenow-1", "aws-i-0abc"))
        self.assertEqual(plans["ws-cloud"].owners, {"AWS"})
        self.assertEqual(plans["ws-dc"].links[0].target.id, "vmware-vm-101")

    def test_a_ci_naming_nothing_this_run_found_is_unresolved(self) -> None:
        plans = discovery_link_plans([ci("1", "aws|i-gone")], self.index, workspace_of)
        self.assertEqual(plans["ws-cloud"].links, [])
        (unresolved,) = plans["ws-cloud"].unresolved
        self.assertIn("CI 1 -> aws i-gone", unresolved)

    def test_a_provider_that_was_not_pushed_is_left_alone(self) -> None:
        plans = discovery_link_plans([ci("1", "oci|ocid1.instance")], self.index, workspace_of)
        self.assertNotIn("oci", str(plans))
        self.assertEqual({w: p.links for w, p in plans.items()}, {"ws-cloud": [], "ws-dc": []})

    def test_a_malformed_binding_is_skipped(self) -> None:
        node = ci("1")
        node.extra_fields["runtime_bindings"] = "aws|i-0abc"
        plans = discovery_link_plans([node, ci("2", "aws|")], self.index, workspace_of)
        self.assertEqual(sum(len(p.links) + len(p.unresolved) for p in plans.values()), 0)


class TestDogTagPlans(unittest.TestCase):
    FIELDS = (DOG_TAG_APM_FIELD, DOG_TAG_APM_ALL_FIELD)

    def plans(self, pushed: Mapping[str, Sequence[ResourceNode]]) -> Dict[str, Any]:
        owners = [app("a1", "APM00001"), app("a2", "APM00002")]
        return dog_tag_link_plans(owners, pushed, workspace_of, self.FIELDS)

    def test_every_tagged_node_links_from_each_application_it_names(self) -> None:
        plans = self.plans({"AWS": [tagged("aws-1", "AWS", "APM00001", "APM00002")]})
        links = plans["ws-cloud"].links
        self.assertEqual(
            [(link.source.id, link.target.id) for link in links],
            [("servicenow-a1", "aws-1"), ("servicenow-a2", "aws-1")],
        )
        self.assertEqual(plans["ws-cloud"].owners, {"AWS"})

    def test_a_tag_no_application_holds_is_unresolved(self) -> None:
        plans = self.plans({"VMware": [tagged("vm-1", "VMware", "APM09999")]})
        self.assertEqual(plans["ws-dc"].links, [])
        self.assertIn("vm-1 -> APM09999", plans["ws-dc"].unresolved[0])

    def test_the_applications_themselves_are_never_targets(self) -> None:
        plans = self.plans({"ServiceNow": [app("a1", "APM00001")]})
        self.assertEqual(plans["ws-snow"].links, [])
        self.assertEqual(plans["ws-snow"].unresolved, [])

    def test_a_key_two_applications_hold_links_neither(self) -> None:
        # The second holder silently replaced the first.
        owners = [app("a1", "APM00001"), app("a9", "APM00001")]
        pushed = {"AWS": [tagged("aws-1", "AWS", "APM00001")]}
        plan = dog_tag_link_plans(owners, pushed, workspace_of, self.FIELDS)["ws-cloud"]
        self.assertEqual(plan.links, [])
        self.assertIn("2 ServiceNow records hold this key", plan.unresolved[0])

    def test_an_application_standardized_on_a_product_links_from_it(self) -> None:
        # Every application was skipped as an owner type, so no
        # application reached its Technology Product.
        product = make_node(
            "servicenow-p1",
            "Product",
            depth=2,
            source="ServiceNow",
            resource_type="TechnologyProduct",
            extra_fields={DOG_TAG_TRMP_FIELD: "TRMP00001", DOG_TAG_TRMP_ALL_FIELD: ["TRMP00001"]},
        )
        application = make_node(
            "servicenow-a1",
            "App",
            depth=2,
            source="ServiceNow",
            resource_type="BusinessApplication",
            extra_fields={DOG_TAG_TRMP_FIELD: "TRMP00001", DOG_TAG_TRMP_ALL_FIELD: ["TRMP00001"]},
        )
        fields = (DOG_TAG_TRMP_FIELD, DOG_TAG_TRMP_ALL_FIELD)
        pushed = {"ServiceNow": [product, application]}
        plan = dog_tag_link_plans([product], pushed, workspace_of, fields)["ws-snow"]
        self.assertEqual(
            [(link.source.id, link.target.id) for link in plan.links],
            [("servicenow-p1", "servicenow-a1")],
        )

    def test_untagged_nodes_and_unknown_sources_are_skipped(self) -> None:
        plans = self.plans({"AWS": [tagged("aws-2", "AWS")], "Nowhere": [tagged("x", "Nowhere")]})
        self.assertEqual(list(plans), ["ws-cloud"])
        self.assertEqual(plans["ws-cloud"].links, [])


class TestAiLinks(ConfigSandbox):
    """AI Control Tower records in the existing links (ADR 0030)."""

    ARN = "arn:aws:bedrock:eu-west-1:123456789012:agent/AB12CD34EF"

    def agent(self) -> ResourceNode:
        return make_node(
            "aws-AB12CD34EF",
            "claims",
            depth=2,
            source="AWS",
            resource_type="AWS-Bedrock-Agent",
            extra_fields={"identifier": "AB12CD34EF", "properties": {"Arn": self.ARN}},
        )

    def ai_ci(self, sys_id: str, binding: str) -> ResourceNode:
        return make_node(
            f"servicenow-{sys_id}",
            f"AI {sys_id}",
            depth=2,
            source="ServiceNow",
            resource_type="cmdb_ci_function_ai",
            extra_fields={
                "runtime_bindings": [binding],
                DOG_TAG_APM_FIELD: "APM00001",
                DOG_TAG_APM_ALL_FIELD: ["APM00001"],
            },
        )

    def model(self, sys_id: str, trmp: str, resource_type: str = "AIProductModel") -> ResourceNode:
        return make_node(
            f"servicenow-{sys_id}",
            f"Model {trmp}",
            depth=2,
            source="ServiceNow",
            resource_type=resource_type,
            extra_fields={DOG_TAG_TRMP_FIELD: trmp, DOG_TAG_TRMP_ALL_FIELD: [trmp]},
        )

    def test_an_ai_ci_is_linked_to_the_bedrock_agent_its_arn_names(self) -> None:
        index = RuntimeResourceIndex()
        index.add_tree("AWS", [self.agent()])
        cis = [
            self.ai_ci("1", f"aws|{self.ARN}"),
            self.ai_ci("2", "aws|arn:aws:bedrock:x:1:agent/GONE"),
        ]
        plan = discovery_link_plans(cis, index, workspace_of)["ws-cloud"]
        self.assertEqual(
            [(link.source.id, link.target.id) for link in plan.links],
            [("servicenow-1", "aws-AB12CD34EF")],
        )
        self.assertEqual(len(plan.unresolved), 1)

    def test_an_ai_product_model_owns_its_trmp_key(self) -> None:
        Config.SERVICENOW_DOG_TAG_TECH_PRODUCT_REFERENCE_TYPE = 13
        Config.SERVICENOW_DOG_TAG_APP_REFERENCE_TYPE = 12
        Config.SERVICENOW_DISCOVERY_RUNTIME_REFERENCE_TYPE = None
        tagged_agent = self.agent()
        tagged_agent.extra_fields.update(
            {DOG_TAG_TRMP_FIELD: "TRMP70001", DOG_TAG_TRMP_ALL_FIELD: ["TRMP70001", "TRMP70002"]}
        )
        pushed: Dict[str, List[ResourceNode]] = {
            "ServiceNow": [
                self.model("m1", "TRMP70001"),
                # Two owners of one key, a model and a product: it links nothing.
                self.model("m2", "TRMP70002"),
                self.model("p2", "TRMP70002", "TechnologyProduct"),
                app("a1", "APM00001"),
                self.ai_ci("1", f"aws|{self.ARN}"),
                make_node(
                    "servicenow-d1",
                    "Claims Assistant",
                    depth=2,
                    source="ServiceNow",
                    resource_type="AIDigitalAsset",
                    extra_fields={
                        DOG_TAG_APM_FIELD: "APM00001",
                        DOG_TAG_APM_ALL_FIELD: ["APM00001"],
                    },
                ),
            ],
            "AWS": [tagged_agent],
        }
        connectors = [StubConnector(name, workspace=w) for name, w in WORKSPACES.items()]
        reconciler = CrossWorkspaceLinkReconciler(
            MagicMock(), FakeFlags(**ALL_ON), connectors, logging.getLogger(LOGGER)
        )
        as_mock(reconciler.ardoq.reconcile_link_targets).side_effect = echo_targets
        links = ServiceNowLinks(reconciler)
        links.reconcile(pushed, RuntimeResourceIndex())
        found = {
            (link_set.reference_type, link.source.id, link.target.id)
            for _, _, link_set in target_calls(links.links.ardoq)
            for link in link_set.links
        }
        self.assertIn((13, "servicenow-m1", "aws-AB12CD34EF"), found)
        self.assertFalse({f for f in found if f[1] in ("servicenow-m2", "servicenow-p2")})
        # The Business Application is linked to the AI CI tagged with its key.
        self.assertIn((12, "servicenow-a1", "servicenow-1"), found)
        # And to the AI digital asset tagged with it.
        self.assertIn((12, "servicenow-a1", "servicenow-d1"), found)


class TestServiceNowLinks(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.SERVICENOW_DISCOVERY_RUNTIME_REFERENCE_TYPE = 11
        Config.SERVICENOW_DOG_TAG_APP_REFERENCE_TYPE = 12
        Config.SERVICENOW_DOG_TAG_TECH_PRODUCT_REFERENCE_TYPE = 13
        self.connectors = [StubConnector(name, workspace=w) for name, w in WORKSPACES.items()]
        self.index = RuntimeResourceIndex()
        self.index.add_tree("AWS", [ec2()])
        self.pushed: Dict[str, List[ResourceNode]] = {
            "ServiceNow": [ci("1", "aws|i-0abc"), app("a1", "APM00001")],
            "AWS": [tagged("aws-1", "AWS", "APM00001")],
        }

    def links(self, flags: Dict[str, bool]) -> ServiceNowLinks:
        reconciler = CrossWorkspaceLinkReconciler(
            MagicMock(), FakeFlags(**flags), self.connectors, logging.getLogger(LOGGER)
        )
        as_mock(reconciler.ardoq.reconcile_link_targets).side_effect = echo_targets
        return ServiceNowLinks(reconciler)

    def calls(self, links: ServiceNowLinks) -> List[Tuple[str, str, LinkSet]]:
        return target_calls(links.links.ardoq)

    def sets(self, links: ServiceNowLinks) -> List[LinkSet]:
        return [link_set for _, _, link_set in self.calls(links)]

    def test_every_kind_reaches_every_workspace_in_one_pass(self) -> None:
        links = self.links(ALL_ON)
        self.assertEqual(links.reconcile(self.pushed, self.index), 0)
        # One call, however many workspaces and kinds of link: the ServiceNow
        # workspace's references are read once.
        as_mock(links.links.ardoq.reconcile_link_targets).assert_called_once()
        self.assertEqual(
            sorted({(source, target) for source, target, _ in self.calls(links)}),
            [("ws-snow", "ws-cloud"), ("ws-snow", "ws-snow")],
        )
        cloud = [link_set for _, target, link_set in self.calls(links) if target == "ws-cloud"]
        self.assertEqual(
            [(link_set.reference_type, link_set.description) for link_set in cloud],
            [(11, "Discovered as"), (12, "Supported by"), (13, "Standardized on")],
        )
        self.assertTrue(all(link_set.target_template is None for link_set in cloud))
        self.assertEqual(cloud[0].target_owners, ["AWS"])
        self.assertEqual(len(cloud[0].links), 1)

    def held_by(self, kept: Mapping[str, Sequence[ResourceNode]]) -> Dict[Tuple[str, int], int]:
        """By workspace and type of link, for how many kept records its links are
        held, where there is one."""
        links = self.links(ALL_ON)
        self.assertEqual(links.reconcile(self.pushed, self.index, kept), 0)
        return {
            (target, link_set.reference_type): link_set.kept_records
            for _, target, link_set in self.calls(links)
            if link_set.kept_records
        }

    def test_an_item_the_run_keeps_states_no_link_and_holds_those_of_its_workspace(self) -> None:
        """ServiceNow held it back, so it is not in the tree, and the name it was last
        read under may be another component's by now (ADR 0085)."""
        held = self.pushed["ServiceNow"].pop(0)
        links = self.links(ALL_ON)
        links.reconcile(self.pushed, self.index, {"ServiceNow": [held]})
        found = {(t, s.reference_type): s for _, t, s in self.calls(links)}
        self.assertEqual(found["ws-cloud", 11].links, [])
        self.assertEqual(self.held_by({}), {})
        self.assertEqual(self.held_by({"ServiceNow": [held]}), {("ws-cloud", 11): 1})
        # A resource of a provider that was not pushed holds nothing.
        self.assertEqual(self.held_by({"ServiceNow": [ci("9", "oci|ocid1.instance")]}), {})

    def test_a_kept_record_with_a_dog_tag_holds_the_links_to_it(self) -> None:
        for source, workspace in (("ServiceNow", "ws-snow"), ("AWS", "ws-cloud")):
            with self.subTest(source=source):
                kept = {source: [tagged("k", source, "APM00001"), tagged("n", source)]}
                self.assertEqual(self.held_by(kept), {(workspace, 12): 1})
        # An application's own key is not a dog-tag.
        self.assertEqual(self.held_by({"ServiceNow": [app("a2", "APM00002")]}), {})

    def test_the_product_links_reach_only_trmp_tags(self) -> None:
        links = self.links(ALL_ON)
        links.reconcile(self.pushed, self.index)
        products = [s for s in self.sets(links) if s.reference_type == 13]
        self.assertTrue(products)
        self.assertTrue(all(link_set.links == [] for link_set in products))

    def test_unresolved_bindings_and_tags_are_counted(self) -> None:
        self.pushed["AWS"].append(tagged("aws-2", "AWS", "APM07777"))
        self.pushed["ServiceNow"].append(ci("2", "aws|i-gone"))
        links = self.links(ALL_ON)
        self.assertEqual(links.reconcile(self.pushed, self.index), 2)

    def test_each_flag_turns_its_links_off(self) -> None:
        for flags, kinds in (
            ({FF_FEATURE_SERVICENOW_RUNTIME_LINKS: True}, {11}),
            ({FF_FEATURE_DOG_TAG_LINKS: True}, {12, 13}),
            ({}, set[int]()),
        ):
            with self.subTest(flags=flags):
                links = self.links(flags)
                with self.assertLogs(LOGGER, "INFO"):
                    links.reconcile(self.pushed, self.index)
                self.assertEqual({s.reference_type for s in self.sets(links)}, kinds)

    def test_a_missing_reference_type_skips_its_kind(self) -> None:
        Config.SERVICENOW_DOG_TAG_APP_REFERENCE_TYPE = None
        links = self.links(ALL_ON)
        links.reconcile(self.pushed, self.index)
        self.assertNotIn(12, {s.reference_type for s in self.sets(links)})

    def test_nothing_happens_until_the_servicenow_tree_is_pushed(self) -> None:
        del self.pushed["ServiceNow"]
        links = self.links(ALL_ON)
        self.assertEqual(links.reconcile(self.pushed, self.index), 0)
        self.assertEqual(self.calls(links), [])

    def test_a_failing_environment_is_logged_and_never_raised(self) -> None:
        self.pushed["ServiceNow"].append(ci("2", "aws|i-gone"))
        links = self.links(ALL_ON)
        as_mock(links.links.ardoq.reconcile_link_targets).side_effect = RuntimeError("x")
        with self.assertLogs(LOGGER, "ERROR") as logs:
            self.assertEqual(links.reconcile(self.pushed, self.index), 1)
        self.assertIn("ServiceNow link reconciliation failed for ws-cloud", logs.output[0])


if __name__ == "__main__":
    unittest.main()
