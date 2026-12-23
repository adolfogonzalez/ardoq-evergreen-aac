"""The links from an Oracle Cloud dynamic group to the resources it admits
(ADR 0056): what a group says of them, which components it is linked to, and
when the links are reconciled or left as they are."""

import logging
import unittest
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest.mock import MagicMock

from _fake_ardoq import BASE_URL, FakeArdoq, fake_session
from _testsupport import ConfigSandbox, FakeFlags, as_mock, echo_targets, make_node, target_calls
from test_manager import StubConnector, TreeStub, bare_manager

from ardoq_sync.architecture.ardoq_blueprint import REFERENCE_TYPES, build_blueprint
from ardoq_sync.config import Config
from ardoq_sync.connectors import oci_identity_facts as facts
from ardoq_sync.models import ResourceNode
from ardoq_sync.oci_identity_attributes import (
    DYNAMIC_GROUP_TYPE,
    OCI_IDENTITY_ATTRIBUTE_FIELDS,
    OCI_IDENTITY_VIEWPOINTS,
    PRODUCT_OCI_IDENTITY,
    RESOURCE_LINK_KEY,
    SOURCE,
    TENANCY_TYPE,
)
from ardoq_sync.sync.ardoq_readiness import REFERENCE_TYPE_SETTINGS
from ardoq_sync.sync.client import ArdoqClient
from ardoq_sync.sync.link_reconciler import CrossWorkspaceLinkReconciler
from ardoq_sync.sync.link_sets import LinkSet
from ardoq_sync.sync.link_steps import LINK_STEPS_BY_NAME, reconcile_links
from ardoq_sync.sync.oci_identity_links import (
    APPLICATIONS_FIELD,
    FOUND_NOT_LINKED,
    LINK_STATUS_FIELD,
    LINKED,
    NO_RESOURCES,
    NOT_IN_INVENTORY,
    PARTLY_LINKED,
    RULE_NOT_RESOLVED,
    SOURCE_NOT_READ,
    OciIdentityLinks,
    admitted,
    oci_resources,
    resource_link_plans,
    stamp_admitted_resources,
)
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_OCI_IDENTITY

LOGGER = "test.OciIdentityLinks"
ON = {FF_CONNECTOR_OCI_IDENTITY: True}
WORKSPACES = {SOURCE: "ws-identity", "OCI": "ws-oci"}
INSTANCE = "ocid1.instance.oc1.iad.anuwcljtinstance"
BUCKET = "ocid1.bucket.oc1.iad.aaaaaaaabucket"
GONE = "ocid1.instance.oc1.iad.anuwcljtgone"


def workspace_of(source: str) -> Optional[str]:
    return WORKSPACES.get(source)


def resource(ocid: str, name: str, apm: str = "") -> ResourceNode:
    fields: Dict[str, Any] = {"oci_id": ocid}
    if apm:
        fields["dog_tag_apm"] = apm
    return make_node(f"t#ad#{name}", name, 2, "OCI", resource_type="Instance", extra_fields=fields)


def group(name: str, *ocids: str, resolution: str = facts.RESOLVED, **more: Any) -> ResourceNode:
    """A dynamic group as the identity source builds it: a resolved rule carries
    the count and the OCIDs it admits; any other carries neither."""
    fields: Dict[str, Any] = {"oci_identity_rule_resolution": resolution}
    if resolution == facts.RESOLVED:
        fields["oci_identity_matched_count"] = len(ocids)
        if ocids:
            fields[facts.MATCHED_IDS_FIELD] = sorted(ocids)
    fields.update(more)
    return make_node(
        f"ociidentity-dynamic-group-{name}",
        name,
        1,
        SOURCE,
        resource_type=DYNAMIC_GROUP_TYPE,
        extra_fields=fields,
    )


def tenancy(groups_read: bool = True) -> ResourceNode:
    return make_node(
        "ociidentity-tenancy-t",
        "tenancy",
        0,
        SOURCE,
        resource_type=TENANCY_TYPE,
        extra_fields={facts.DYNAMIC_GROUPS_READ_FIELD: groups_read},
    )


def oci_tree() -> List[ResourceNode]:
    root = make_node("t", "tenancy", 0, "OCI", resource_type="OCITenancy")
    return [root, resource(INSTANCE, "vm-pay", "APM10001"), resource(BUCKET, "logs")]


def stamped(node: ResourceNode, pushed: Dict[str, List[ResourceNode]], linking: bool = True) -> str:
    stamp_admitted_resources(SOURCE, [node], pushed, linking)
    status: str = node.extra_fields[LINK_STATUS_FIELD]
    return status


class TestAdmitted(unittest.TestCase):
    def test_the_oci_tree_is_read_by_ocid_whatever_its_case_and_without_its_groupings(self) -> None:
        held = oci_resources({"OCI": oci_tree()})
        assert held is not None
        self.assertEqual(sorted(held), sorted([INSTANCE, BUCKET]))
        self.assertIsNone(oci_resources({"AWS": []}))
        upper = group("g", INSTANCE.upper())
        self.assertEqual([node.name for node in admitted(upper, held).found], ["vm-pay"])

    def test_a_resource_named_twice_is_found_once_and_a_stranger_is_missing(self) -> None:
        held = oci_resources({"OCI": oci_tree()}) or {}
        node = group("g", INSTANCE, GONE)
        node.extra_fields[facts.MATCHED_IDS_FIELD] = [INSTANCE, INSTANCE.upper(), GONE]
        found = admitted(node, held)
        self.assertEqual([n.name for n in found.found], ["vm-pay"])
        self.assertEqual(found.missing, (GONE,))
        # The count says two and the list holds three: the list is not trusted as whole.
        self.assertTrue(found.cut)
        self.assertFalse(found.whole)

    def test_a_list_that_is_malformed_names_nothing_and_is_not_whole(self) -> None:
        held = oci_resources({"OCI": oci_tree()}) or {}
        for ids in ("ocid1.instance", [1, None, ""], None):
            node = group("g", INSTANCE)
            node.extra_fields[facts.MATCHED_IDS_FIELD] = ids
            with self.subTest(ids=ids):
                found = admitted(node, held)
                self.assertEqual((found.found, found.missing, found.cut), ((), (), True))


class TestStamping(unittest.TestCase):
    def test_each_group_says_what_became_of_what_it_admits(self) -> None:
        pushed = {"OCI": oci_tree()}
        self.assertEqual(stamped(group("g", INSTANCE, BUCKET), pushed), LINKED)
        self.assertEqual(stamped(group("g", INSTANCE, GONE), pushed), PARTLY_LINKED)
        self.assertEqual(stamped(group("g", GONE), pushed), NOT_IN_INVENTORY)
        self.assertEqual(stamped(group("g"), pushed), NO_RESOURCES)
        self.assertEqual(stamped(group("g", INSTANCE), pushed, linking=False), FOUND_NOT_LINKED)
        self.assertEqual(
            stamped(group("g", resolution=facts.NOT_RESOLVED), pushed), RULE_NOT_RESOLVED
        )
        self.assertEqual(
            stamped(group("g", resolution=facts.NOT_REPORTED), pushed), facts.NOT_REPORTED
        )

    def test_without_the_oci_tree_the_group_says_so_and_names_no_application(self) -> None:
        stale: Dict[str, Any] = {APPLICATIONS_FIELD: ["APM99999"]}
        for pushed in ({}, {"AWS": oci_tree()}):
            node = group("g", INSTANCE, **stale)
            self.assertEqual(stamped(node, pushed), SOURCE_NOT_READ)
            self.assertNotIn(APPLICATIONS_FIELD, node.extra_fields)
        # A rule that was not resolved says so first: the OCI tree would not change it.
        self.assertEqual(stamped(group("g", resolution=facts.NOT_RESOLVED), {}), RULE_NOT_RESOLVED)

    def test_a_list_cut_at_its_bound_is_partly_linked_never_linked(self) -> None:
        node = group("g", INSTANCE, oci_identity_matched_count=5000)
        self.assertEqual(stamped(node, {"OCI": oci_tree()}), PARTLY_LINKED)

    def test_the_group_names_the_applications_of_the_resources_found(self) -> None:
        node = group("g", INSTANCE, BUCKET)
        self.assertEqual(stamp_admitted_resources(SOURCE, [node], {"OCI": oci_tree()}, True), 1)
        self.assertEqual(node.extra_fields[APPLICATIONS_FIELD], ["APM10001"])
        untagged = group("g", BUCKET)
        stamp_admitted_resources(SOURCE, [untagged], {"OCI": oci_tree()}, True)
        self.assertNotIn(APPLICATIONS_FIELD, untagged.extra_fields)

    def test_only_the_identity_source_s_dynamic_groups_are_stamped(self) -> None:
        user = make_node("u", "user", 1, SOURCE, resource_type="OciUser")
        other = group("g", INSTANCE)
        other.source = "OCI"
        self.assertEqual(
            stamp_admitted_resources(SOURCE, [user, other], {"OCI": oci_tree()}, True), 0
        )
        self.assertEqual(
            stamp_admitted_resources("OCI", [group("g")], {"OCI": oci_tree()}, True), 0
        )
        for node in (user, other):
            self.assertNotIn(LINK_STATUS_FIELD, node.extra_fields)

    def test_the_fields_have_names_in_ardoq_and_the_list_of_ocids_has_none(self) -> None:
        for name in (LINK_STATUS_FIELD, APPLICATIONS_FIELD):
            self.assertIn(name, OCI_IDENTITY_ATTRIBUTE_FIELDS)
        self.assertNotIn(facts.MATCHED_IDS_FIELD, OCI_IDENTITY_ATTRIBUTE_FIELDS)
        self.assertNotIn(facts.DYNAMIC_GROUPS_READ_FIELD, OCI_IDENTITY_ATTRIBUTE_FIELDS)


class TestApplications(unittest.TestCase):
    def test_an_application_is_named_once_however_many_of_its_resources_are_admitted(self) -> None:
        ocids = [f"ocid1.instance.oc1.iad.vm{number}" for number in range(3)]
        tree = [
            make_node("t", "tenancy", 0, "OCI", resource_type="OCITenancy"),
            *(resource(ocid, f"vm-{n}", "APM10001") for n, ocid in enumerate(ocids)),
            resource(BUCKET, "logs", "APM20002"),
        ]
        node = group("g", *ocids, BUCKET)
        stamp_admitted_resources(SOURCE, [node], {"OCI": tree}, True)
        self.assertEqual(node.extra_fields[APPLICATIONS_FIELD], ["APM10001", "APM20002"])

    def test_repeats_never_push_an_application_out_of_a_bounded_list(self) -> None:
        # Sixty resources of three applications: before, the repeats filled the
        # list and it ended by saying there were more.
        ocids = [f"ocid1.instance.oc1.iad.vm{number:02d}" for number in range(60)]
        tree = [resource(ocid, f"vm-{n}", f"APM1000{n % 3}") for n, ocid in enumerate(ocids)]
        node = group("g", *ocids)
        stamp_admitted_resources(SOURCE, [node], {"OCI": tree}, True)
        self.assertEqual(
            node.extra_fields[APPLICATIONS_FIELD], ["APM10000", "APM10001", "APM10002"]
        )


class TestInPart(unittest.TestCase):
    """Resources found by a reader not shown to see every resource may not be all
    of them: they are linked, and nothing is deleted on their word."""

    def in_part(self) -> ResourceNode:
        more: Dict[str, Any] = {facts.MATCHED_IDS_FIELD: [INSTANCE]}
        return group("g", resolution=facts.RESOLVED_IN_PART, **more)

    def test_a_group_resolved_in_part_is_partly_linked_and_deletes_nothing(self) -> None:
        node = self.in_part()
        pushed = {"OCI": oci_tree()}
        self.assertEqual(stamp_admitted_resources(SOURCE, [node], pushed, True), 1)
        self.assertEqual(node.extra_fields[LINK_STATUS_FIELD], PARTLY_LINKED)
        self.assertEqual(node.extra_fields[APPLICATIONS_FIELD], ["APM10001"])
        plan = resource_link_plans([tenancy(), node], pushed, workspace_of)["ws-oci"]
        self.assertEqual(len(plan.links), 1)
        self.assertEqual(plan.unresolved, ["g: not every admitted resource is named"])

    def test_without_a_reference_type_it_is_found_and_not_linked(self) -> None:
        node = self.in_part()
        stamp_admitted_resources(SOURCE, [node], {"OCI": oci_tree()}, False)
        self.assertEqual(node.extra_fields[LINK_STATUS_FIELD], FOUND_NOT_LINKED)


class TestPlans(unittest.TestCase):
    def plans(self, *nodes: ResourceNode, pushed: Optional[Dict[str, Any]] = None) -> Any:
        trees = {"OCI": oci_tree()} if pushed is None else pushed
        return resource_link_plans(list(nodes), trees, workspace_of)

    def test_a_group_is_linked_to_each_resource_found(self) -> None:
        plan = self.plans(tenancy(), group("g", INSTANCE, BUCKET))["ws-oci"]
        self.assertEqual(
            [(link.source.name, link.target.name) for link in plan.links],
            [("g", "logs"), ("g", "vm-pay")],
        )
        self.assertEqual((plan.unresolved, plan.owners), ([], {"OCI"}))

    def test_an_ocid_the_tree_lacks_and_a_cut_list_delete_nothing(self) -> None:
        plan = self.plans(tenancy(), group("g", INSTANCE, GONE))["ws-oci"]
        self.assertEqual(len(plan.links), 1)
        # A count and the group's name, never the OCID: what is unresolved is logged.
        self.assertEqual(plan.unresolved, ["g: 1 admitted resource(s) are not in the OCI tree"])
        cut = self.plans(tenancy(), group("g", INSTANCE, oci_identity_matched_count=9))["ws-oci"]
        self.assertEqual(cut.unresolved, ["g: not every admitted resource is named"])

    def test_a_rule_or_an_inventory_that_was_not_read_deletes_nothing(self) -> None:
        plan = self.plans(tenancy(), group("g", resolution=facts.NOT_REPORTED))["ws-oci"]
        self.assertEqual(plan.links, [])
        self.assertEqual(plan.unresolved, ["g: its rule or the inventory was not read"])

    def test_dynamic_groups_that_were_not_listed_delete_nothing(self) -> None:
        for nodes in ((tenancy(groups_read=False),), ()):
            plan = self.plans(*nodes)["ws-oci"]
            self.assertEqual(plan.unresolved, ["OCIIdentity: the dynamic groups were not listed"])

    def test_a_group_carried_from_an_earlier_read_makes_no_link_and_removes_none(self) -> None:
        carried = group("old", INSTANCE, BUCKET, not_read_since="2026-12-01")
        fresh = group("g", INSTANCE)
        for groups_read in (False, True):
            with self.subTest(groups_read=groups_read):
                plan = self.plans(tenancy(groups_read), carried, fresh)["ws-oci"]
                # Only the group read this run is linked.
                self.assertEqual(
                    [(link.source.name, link.target.name) for link in plan.links], [("g", "vm-pay")]
                )
                # And the plan is unresolved, so the links the carried group had stay.
                self.assertIn(
                    "OCIIdentity: 1 dynamic group(s) were not read this run; the links they "
                    "had are kept",
                    plan.unresolved,
                )
        # It says nothing of this run's OCI tree either.
        pushed = {"OCI": oci_tree()}
        carried.extra_fields["oci_identity_resource_applications"] = ["APM00001"]
        self.assertEqual(stamped(carried, pushed), facts.NOT_REPORTED)
        self.assertNotIn("oci_identity_resource_applications", carried.extra_fields)
        self.assertEqual(stamped(group("g", INSTANCE, BUCKET), pushed), LINKED)

    def test_a_rule_that_is_not_resolved_names_nothing_and_blocks_nothing(self) -> None:
        plan = self.plans(tenancy(), group("g", resolution=facts.NOT_RESOLVED))["ws-oci"]
        self.assertEqual((plan.links, plan.unresolved), ([], []))

    def test_a_tenancy_with_no_dynamic_group_still_has_an_empty_plan(self) -> None:
        plan = self.plans(tenancy())["ws-oci"]
        self.assertEqual((plan.links, plan.unresolved, plan.owners), ([], [], {"OCI"}))

    def test_without_the_oci_tree_or_its_workspace_there_is_no_plan(self) -> None:
        node = group("g", INSTANCE)
        self.assertEqual(self.plans(tenancy(), node, pushed={}), {})
        self.assertEqual(
            resource_link_plans([tenancy(), node], {"OCI": oci_tree()}, lambda source: None), {}
        )


class TestOciIdentityLinks(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.OCI_IDENTITY_RESOURCE_REFERENCE_TYPE = 17
        self.connectors = [StubConnector(name, workspace=w) for name, w in WORKSPACES.items()]
        self.pushed: Dict[str, List[ResourceNode]] = {
            SOURCE: [tenancy(), group("g", INSTANCE)],
            "OCI": oci_tree(),
        }

    def links(self, flags: Dict[str, bool]) -> OciIdentityLinks:
        reconciler = CrossWorkspaceLinkReconciler(
            MagicMock(), FakeFlags(**flags), self.connectors, logging.getLogger(LOGGER)
        )
        as_mock(reconciler.ardoq.reconcile_link_targets).side_effect = echo_targets
        return OciIdentityLinks(reconciler)

    def calls(self, links: OciIdentityLinks) -> List[Tuple[str, str, LinkSet]]:
        return target_calls(links.links.ardoq)

    def test_the_oci_workspace_is_reconciled_from_the_identity_workspace(self) -> None:
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed), 0)
        ((source, target, link_set),) = self.calls(links)
        self.assertEqual((source, target), ("ws-identity", "ws-oci"))
        self.assertEqual((link_set.reference_type, link_set.description), (17, "Admits"))
        self.assertEqual(link_set.target_owners, ["OCI"])
        self.assertEqual(len(link_set.links), 1)
        self.assertEqual(link_set.known_unresolved, [])

    def test_a_resource_the_tree_lacks_deletes_no_link_and_is_counted(self) -> None:
        self.pushed[SOURCE] = [tenancy(), group("g", INSTANCE, GONE)]
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed), 1)
        ((_, _, link_set),) = self.calls(links)
        self.assertEqual(
            link_set.known_unresolved, ["g: 1 admitted resource(s) are not in the OCI tree"]
        )

    def test_the_flag_off_reconciles_nothing(self) -> None:
        links = self.links({})
        self.assertEqual(links.reconcile(self.pushed), 0)
        self.assertEqual(self.calls(links), [])

    def test_the_oci_source_off_or_failed_leaves_its_links_as_they_are(self) -> None:
        del self.pushed["OCI"]
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed), 0)
        self.assertEqual(self.calls(links), [])

    def test_a_missing_reference_type_is_said_only_when_there_is_a_link_to_write(self) -> None:
        Config.OCI_IDENTITY_RESOURCE_REFERENCE_TYPE = None
        links = self.links(ON)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            self.assertEqual(links.reconcile(self.pushed), 0)
        self.assertIn("OCI_IDENTITY_RESOURCE_REFERENCE_TYPE", logs.output[0])
        self.assertEqual(self.calls(links), [])
        self.pushed[SOURCE] = [tenancy()]
        quiet = self.links(ON)
        with self.assertNoLogs(LOGGER, "WARNING"):
            self.assertEqual(quiet.reconcile(self.pushed), 0)

    def test_nothing_happens_until_the_identity_tree_is_pushed(self) -> None:
        del self.pushed[SOURCE]
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed), 0)
        self.assertEqual(self.calls(links), [])

    def test_an_identity_source_with_no_workspace_reconciles_nothing(self) -> None:
        self.connectors = [StubConnector("OCI", workspace="ws-oci")]
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed), 0)
        self.assertEqual(self.calls(links), [])


class TestNoOcidIsLogged(ConfigSandbox):
    """Through the fake Ardoq and the client that logs what is unresolved."""

    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        Config.OCI_IDENTITY_RESOURCE_REFERENCE_TYPE = 17

    def test_a_link_run_with_every_kind_of_unresolved_end_logs_no_ocid(self) -> None:
        server = FakeArdoq()
        workspaces = {
            SOURCE: server.create_workspace("Identity"),
            "OCI": server.create_workspace("OCI"),
        }
        client = ArdoqClient(
            base_url_override=BASE_URL, token_override="t", session=fake_session(server)
        )
        identity = [
            tenancy(),
            group("missing-some", INSTANCE, GONE, "ocid1.fnfunc.oc1.iad.alsogone"),
            group("cut", BUCKET, oci_identity_matched_count=9),
            group("unread", resolution=facts.NOT_REPORTED),
            group("whole", INSTANCE, BUCKET),
        ]
        # Two components under one name: the link to it matches two and is unresolved.
        twin = resource("ocid1.instance.oc1.iad.twin", "vm-pay")
        twin.id = "t#ad#vm-pay-2"
        pushed = {SOURCE: identity, "OCI": [*oci_tree(), twin]}
        with self.assertLogs(level=logging.DEBUG) as logs:
            client.push_model_tree(pushed["OCI"], workspaces["OCI"])
            client.push_model_tree(identity, workspaces[SOURCE])
            connectors = [StubConnector(name, workspace=w) for name, w in workspaces.items()]
            # One environment answers as the client of several does.
            one: Any = client
            reconciler = CrossWorkspaceLinkReconciler(
                one, FakeFlags(**ON), connectors, logging.getLogger(LOGGER)
            )
            unresolved = OciIdentityLinks(reconciler).reconcile(pushed)
        logged = "\n".join(logs.output)
        self.assertGreater(unresolved, 0)
        # The run did say what is unresolved, by group and by count.
        self.assertIn("Unresolved cross-workspace links", logged)
        self.assertIn("missing-some: 2 admitted resource(s) are not in the OCI tree", logged)
        self.assertNotIn("ocid1", logged.lower())
        for record in logs.records:
            self.assertNotIn("ocid1", str(record.args).lower())


class TestRunOrder(ConfigSandbox):
    """The identity tree is pushed after the OCI tree, so a dynamic group can say
    what that tree holds."""

    def _run(self, trees: Sequence[Any]) -> Tuple[Any, ResourceNode]:
        node = group("g", INSTANCE)
        mgr = bare_manager(
            [TreeStub([tenancy(), node], SOURCE, workspace="ws-identity"), *trees],
            FakeFlags(**{"feature.model_aligner.enabled": False, **ON}),
        )
        mgr.trees.push_model_trees()
        return mgr, node

    def test_the_group_says_what_the_oci_tree_holds(self) -> None:
        Config.OCI_IDENTITY_RESOURCE_REFERENCE_TYPE = 17
        mgr, node = self._run([TreeStub(oci_tree(), "OCI", workspace="ws-oci")])
        pushed = [call.args[1] for call in as_mock(mgr.state.ardoq.push_model_tree).call_args_list]
        self.assertEqual(pushed, ["ws-oci", "ws-identity"])
        self.assertEqual(node.extra_fields[LINK_STATUS_FIELD], LINKED)
        self.assertEqual(node.extra_fields[APPLICATIONS_FIELD], ["APM10001"])
        self.assertEqual(mgr.state.failed_sources, set())

    def test_with_no_reference_type_set_the_group_is_not_said_to_be_linked(self) -> None:
        Config.OCI_IDENTITY_RESOURCE_REFERENCE_TYPE = None
        _, node = self._run([TreeStub(oci_tree(), "OCI", workspace="ws-oci")])
        self.assertEqual(node.extra_fields[LINK_STATUS_FIELD], FOUND_NOT_LINKED)

    def test_with_the_oci_source_off_the_group_says_it_was_not_read(self) -> None:
        Config.OCI_IDENTITY_RESOURCE_REFERENCE_TYPE = 17
        mgr, node = self._run([])
        self.assertEqual(node.extra_fields[LINK_STATUS_FIELD], SOURCE_NOT_READ)
        reconcile_links([LINK_STEPS_BY_NAME["oci_identity"]], mgr.trees.run)
        as_mock(mgr.state.ardoq.reconcile_link_targets).assert_not_called()


class TestBlueprint(unittest.TestCase):
    def test_the_reference_type_is_the_identity_workspace_s_and_numeric(self) -> None:
        (declared,) = [entry for entry in REFERENCE_TYPES if entry.key == RESOURCE_LINK_KEY]
        self.assertEqual((declared.numeric, declared.roles), (True, ("identity",)))
        self.assertEqual(declared.expected_name, "Admits")
        self.assertEqual(
            REFERENCE_TYPE_SETTINGS[RESOURCE_LINK_KEY], "oci_identity_resource_reference_type"
        )

    def test_the_viewpoint_walks_from_an_application_to_the_policy(self) -> None:
        ((_, _, types, references),) = OCI_IDENTITY_VIEWPOINTS
        for name in (
            "Business Application",
            "Infrastructure CI",
            "OCI Dynamic Group",
            "OCI Policy",
        ):
            self.assertIn(name, types)
        self.assertEqual(
            references, ("contains", "connects", RESOURCE_LINK_KEY, "servicenowDogTagAppLink")
        )
        blueprint = build_blueprint(products=(PRODUCT_OCI_IDENTITY,))
        (viewpoint,) = [
            entry
            for entry in blueprint["viewpoints"]
            if entry["name"] == "Oracle Cloud Identity and Access"
        ]
        self.assertIn("Infrastructure CI", viewpoint["componentTypes"])
        self.assertNotIn(
            "Oracle Cloud Identity and Access",
            [entry["name"] for entry in build_blueprint()["viewpoints"]],
        )


if __name__ == "__main__":
    unittest.main()
