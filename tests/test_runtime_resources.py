"""Runtime hydration and runtime links: this run's discovered cloud and VMware nodes,
indexed by the IDs runtime bindings name, stamped onto the architecture nodes bound
to them, and linked to those nodes across workspaces in Ardoq."""

import json
import logging
import os
import tempfile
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

from ardoq_sync.architecture.c4 import RuntimeBinding
from ardoq_sync.architecture.drift import resource_key
from ardoq_sync.config import Config
from ardoq_sync.connectors.architecture_as_code import (
    ArchitectureAsCodeConnector,
    component_node_id,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.link_reconciler import CrossWorkspaceLinkReconciler
from ardoq_sync.sync.link_sets import LinkSet
from ardoq_sync.sync.link_steps import LINK_STEPS_BY_NAME, reconcile_links
from ardoq_sync.sync.runtime_resources import (
    PROVIDER_SOURCES,
    RuntimeLink,
    RuntimeResourceIndex,
    hydrate_runtime_nodes,
    hydrate_software_inputs,
)
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_ARCHITECTURE_RUNTIME_LINKS,
    FF_FEATURE_MODEL_ALIGNER,
)

LOGGER = "test.RuntimeLinks"
FLAG_ON = {FF_FEATURE_ARCHITECTURE_RUNTIME_LINKS: True}


def bucket(resource_id: str = "Bucket-1", **extra: Any) -> ResourceNode:
    return make_node(
        f"aws-{resource_id}",
        resource_id.lower(),
        depth=2,
        source="AWS",
        resource_type="AWS-S3-Bucket",
        extra_fields={"identifier": resource_id, "region": "eu-west-1", **extra},
    )


def vm(resource_id: str = "vm-101") -> ResourceNode:
    return make_node(
        f"vmware-{resource_id}",
        resource_id,
        depth=3,
        source="VMware",
        resource_type="VMwareVirtualMachine",
        extra_fields={"vmware_id": resource_id, "datacenter_name": "DC1"},
    )


def node(element_id: str, **extra: Any) -> ResourceNode:
    return make_node(
        component_node_id(element_id),
        element_id,
        source="ArchitectureAsCode",
        c4_level="InfrastructureNode",
        extra_fields=dict(extra),
    )


class TestResourceKey(unittest.TestCase):
    def test_the_key_is_the_provider_id_field_lower_cased(self) -> None:
        self.assertEqual(resource_key("aws", {"identifier": "Bucket-1"}), "bucket-1")
        self.assertEqual(resource_key("vmware", {"vmware_id": "vm-101"}), "vm-101")
        self.assertIsNone(resource_key("aws", {"identifier": ""}))
        self.assertIsNone(resource_key("aws", {"azure_id": "x"}))
        self.assertIsNone(resource_key("aws", "not a mapping"))

    def test_a_binding_finds_its_node_whatever_the_case(self) -> None:
        binding = RuntimeBinding("aws", "BUCKET-1")
        self.assertEqual(binding.key[1], resource_key("aws", {"identifier": "bucket-1"}))


class TestRuntimeResourceIndex(unittest.TestCase):
    def test_runtime_providers_are_indexed_and_other_sources_ignored(self) -> None:
        index = RuntimeResourceIndex()
        index.add_tree("AWS", [bucket(), make_node("aws-root", "Account", source="AWS")])
        index.add_tree("GitHub", [make_node("repo", "repo", source="GitHub")])
        self.assertEqual(index.providers, frozenset({"aws"}))
        self.assertEqual(index.resolve(RuntimeBinding("aws", "bucket-1")), bucket())
        self.assertIsNone(index.resolve(RuntimeBinding("aws", "missing")))
        self.assertIsNone(index.resolve(RuntimeBinding("azure", "bucket-1")))

    def test_a_later_tree_of_the_provider_replaces_the_earlier(self) -> None:
        index = RuntimeResourceIndex()
        index.add_tree("AWS", [bucket("old")])
        index.add_tree("AWS", [bucket("new")])
        self.assertIsNone(index.resolve(RuntimeBinding("aws", "old")))
        self.assertIsNotNone(index.resolve(RuntimeBinding("aws", "new")))

    def test_every_runtime_provider_has_a_source(self) -> None:
        from ardoq_sync.architecture.c4 import RUNTIME_PROVIDERS
        from ardoq_sync.sync.threat_engine import CLOUD_SOURCES

        self.assertEqual(set(PROVIDER_SOURCES), set(RUNTIME_PROVIDERS))
        self.assertEqual(set(PROVIDER_SOURCES.values()), set(CLOUD_SOURCES))


class TestHydration(unittest.TestCase):
    def setUp(self) -> None:
        from ardoq_sync.architecture.technology_products import enrich_resource_nodes

        self.bucket = bucket()
        enrich_resource_nodes([self.bucket])
        self.index = RuntimeResourceIndex()
        self.index.add_tree("AWS", [self.bucket])

    def test_a_discovered_resource_is_copied_onto_its_node(self) -> None:
        bound = node("storage")
        matched = hydrate_runtime_nodes([(bound, RuntimeBinding("aws", "bucket-1"))], self.index)
        self.assertEqual(matched, 1)
        self.assertEqual(
            bound.extra_fields,
            {
                "runtime_provider": "aws",
                "runtime_resource_id": "bucket-1",
                "runtime_resource_name": "bucket-1",
                "runtime_region": "eu-west-1",
                "technology_product": "Amazon S3 Bucket",
                "technology_product_id": "product-aws-s3-bucket",
                "technology_category": "Storage",
                "technology_vendor": "Amazon Web Services",
            },
        )

    def test_where_a_resource_is_active_is_copied_and_never_replaces_a_declaration(self) -> None:
        self.bucket.extra_fields.update(
            active_state="ACTIVE", hosting_site="eu-west-1", hosting_unit="eu-west-1a"
        )
        bound = node("storage", hosting_site="Declared")
        hydrate_runtime_nodes([(bound, RuntimeBinding("aws", "bucket-1"))], self.index)
        self.assertEqual(bound.extra_fields["active_state"], "ACTIVE")
        self.assertEqual(bound.extra_fields["hosting_site"], "Declared")
        self.assertEqual(bound.extra_fields["hosting_unit"], "eu-west-1a")
        self.assertEqual(self.bucket.extra_fields["hosting_site"], "eu-west-1")

    def test_an_undiscovered_resource_still_records_the_binding(self) -> None:
        bound = node("storage")
        matched = hydrate_runtime_nodes([(bound, RuntimeBinding("vmware", "vm-9"))], self.index)
        self.assertEqual(matched, 0)
        self.assertEqual(
            bound.extra_fields, {"runtime_provider": "vmware", "runtime_resource_id": "vm-9"}
        )

    def test_declared_fields_are_never_replaced(self) -> None:
        bound = node("storage", technology_product="Declared", runtime_region="Declared")
        hydrate_runtime_nodes([(bound, RuntimeBinding("aws", "bucket-1"))], self.index)
        self.assertEqual(bound.extra_fields["technology_product"], "Declared")
        self.assertEqual(bound.extra_fields["runtime_region"], "Declared")
        self.assertEqual(bound.extra_fields["technology_vendor"], "Amazon Web Services")


def item(sys_id: str, *bindings: str, serial: Optional[str] = None) -> ResourceNode:
    fields: Dict[str, Any] = {
        "runtime_bindings": list(bindings),
        "vr_open_vit_count": 3,
        "vr_remediation_status": "PAST_DUE_TTR",
    }
    if serial is not None:
        fields["serial_number"] = serial
    return make_node(
        f"servicenow-{sys_id}",
        sys_id,
        depth=2,
        source="ServiceNow",
        resource_type="cmdb_ci_linux_server",
        extra_fields=fields,
        technologies=[{"name": "PostgreSQL", "version": "16", "cpe": "cpe:2.3:a:pg:pg:16"}],
        known_vulnerabilities=["CVE-2024-3094", "CVE-2023-0001"],
    )


def awx_host(name: str = "web-01", **extra: Any) -> ResourceNode:
    return make_node(
        f"ansible-{name}",
        name,
        depth=2,
        source="Ansible",
        resource_type="AWXHost",
        extra_fields={"fqdn": f"{name}.example.com", **extra},
    )


class TestSoftwareInputs(unittest.TestCase):
    """What ServiceNow holds for a resource reaches the node another source reads
    of it (ADR 0032)."""

    def setUp(self) -> None:
        self.index = RuntimeResourceIndex()
        self.index.add_inventory(
            [
                item("c1", "aws|bucket-1", "ansible|web-01.example.com"),
                item("c2", "vmware|vm-101"),
                item("c3", serial="CZ1234ABCD"),
                # No technology and no CVE ID: nothing to give.
                make_node("servicenow-c4", "c4", extra_fields={"runtime_bindings": ["aws|b-2"]}),
            ]
        )

    def test_a_provider_node_takes_the_technologies_and_cve_ids_of_its_item(self) -> None:
        nodes = [bucket(), bucket("Bucket-9"), bucket("B-2")]
        self.assertEqual(hydrate_software_inputs("AWS", nodes, self.index), 1)
        self.assertEqual([t["name"] for t in nodes[0].technologies], ["PostgreSQL"])
        self.assertEqual(nodes[0].known_vulnerabilities, ["CVE-2024-3094", "CVE-2023-0001"])
        for other in nodes[1:]:
            self.assertEqual((other.technologies, other.known_vulnerabilities), ([], []))

    def test_no_count_and_no_status_is_copied(self) -> None:
        for source, nodes in (("AWS", [bucket()]), ("VMware", [vm()]), ("Ansible", [awx_host()])):
            before = [dict(node.extra_fields) for node in nodes]
            self.assertEqual(hydrate_software_inputs(source, nodes, self.index), 1, source)
            self.assertEqual([dict(node.extra_fields) for node in nodes], before)
            self.assertFalse([name for name in nodes[0].extra_fields if name.startswith("vr_")])

    def test_an_ansible_host_is_found_by_name_or_by_serial_number(self) -> None:
        by_serial = awx_host("db-07", serial_number=" cz1234abcd ")
        placeholder = awx_host("db-08", serial_number="Default string")
        group = make_node("ansible-group", "web-01.example.com", source="Ansible")
        nodes = [awx_host(), by_serial, placeholder, group]
        self.assertEqual(hydrate_software_inputs("Ansible", nodes, self.index), 2)
        self.assertEqual(by_serial.known_vulnerabilities, ["CVE-2024-3094", "CVE-2023-0001"])
        self.assertEqual(placeholder.technologies, [])
        self.assertEqual(group.technologies, [])

    def test_an_architecture_node_takes_those_of_the_resource_it_is_bound_to(self) -> None:
        bound, unbound = node("storage"), node("other")
        links = [
            (bound, RuntimeBinding("aws", "Bucket-1")),
            (unbound, RuntimeBinding("aws", "bucket-404")),
        ]
        self.assertEqual(hydrate_software_inputs("ArchitectureAsCode", [], self.index, links), 1)
        self.assertEqual(bound.known_vulnerabilities, ["CVE-2024-3094", "CVE-2023-0001"])
        self.assertEqual(unbound.known_vulnerabilities, [])

    def test_a_node_keeps_what_it_has_within_fifty_and_two_hundred(self) -> None:
        own = bucket()
        own.technologies = [{"name": "postgresql", "version": "16"}, {"name": "nginx"}]
        own.known_vulnerabilities = ["CVE-2020-0001", "CVE-2024-3094"]
        held = (own.technologies, own.known_vulnerabilities)
        hydrate_software_inputs("AWS", [own], self.index)
        self.assertEqual([t["name"] for t in own.technologies], ["postgresql", "nginx"])
        self.assertEqual(
            own.known_vulnerabilities, ["CVE-2020-0001", "CVE-2024-3094", "CVE-2023-0001"]
        )
        # The lists a copy may share are replaced, never changed in place.
        self.assertEqual(held[1], ["CVE-2020-0001", "CVE-2024-3094"])
        full = bucket()
        full.technologies = [{"name": f"t{n}"} for n in range(50)]
        full.known_vulnerabilities = [f"CVE-2025-{10000 + n}" for n in range(199)]
        hydrate_software_inputs("AWS", [full], self.index)
        self.assertEqual(len(full.technologies), 50)
        self.assertEqual(len(full.known_vulnerabilities), 200)
        self.assertEqual(full.known_vulnerabilities[-1], "CVE-2024-3094")

    def test_other_sources_and_an_empty_inventory_change_nothing(self) -> None:
        nodes = [make_node("github-repo-x", "bucket-1", source="GitHub")]
        self.assertEqual(hydrate_software_inputs("GitHub", nodes, self.index), 0)
        self.assertEqual(
            hydrate_software_inputs("ServiceNow", [item("c1", "aws|x")], self.index), 0
        )
        self.assertEqual(hydrate_software_inputs("AWS", [bucket()], RuntimeResourceIndex()), 0)

    def test_a_later_inventory_replaces_the_earlier(self) -> None:
        self.index.add_inventory([])
        self.assertIsNone(self.index.software_inputs("aws", ["bucket-1"]))


class TestRuntimeLinkPlans(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.ARCHITECTURE_RUNTIME_REFERENCE_TYPE = 10
        self.architecture = ArchitectureAsCodeConnector("unused", "ws-arch")
        self.aws = StubConnector("AWS", workspace="ws-cloud")
        self.vmware = StubConnector("VMware", workspace="ws-dc")
        self.index = RuntimeResourceIndex()
        self.index.add_tree("AWS", [bucket()])
        self.index.add_tree("VMware", [vm()])
        self.storage, self.host = node("storage"), node("host")
        self.bindings = [
            (self.storage, RuntimeBinding("aws", "bucket-1")),
            (self.host, RuntimeBinding("vmware", "vm-101")),
        ]

    def reconciler(self, flags: Dict[str, bool]) -> CrossWorkspaceLinkReconciler:
        return CrossWorkspaceLinkReconciler(
            MagicMock(),
            FakeFlags(**flags),
            [self.architecture, self.aws, self.vmware],
            logging.getLogger(LOGGER),
        )

    def calls(self, links: CrossWorkspaceLinkReconciler) -> List[Tuple[str, str, LinkSet]]:
        return target_calls(links.ardoq)

    def test_every_target_workspace_is_reconciled_in_one_pass_with_its_owner(self) -> None:
        # A pass for each target read the architecture workspace's references
        # again after the batch of the target before it.
        links = self.reconciler(FLAG_ON)
        links.reconcile_runtime_links(self.bindings, self.index)
        as_mock(links.ardoq.reconcile_link_targets).assert_called_once()
        as_mock(links.ardoq.reconcile_cross_workspace_links).assert_not_called()
        calls = self.calls(links)
        self.assertEqual(
            [(source, target) for source, target, _ in calls],
            [("ws-arch", "ws-cloud"), ("ws-arch", "ws-dc")],
        )
        cloud = calls[0][2]
        self.assertEqual(
            [(link.source, link.target) for link in cloud.links], [(self.storage, bucket())]
        )
        self.assertEqual((cloud.reference_type, cloud.target_template), (10, None))
        self.assertEqual(cloud.description, "Realized by runtime resource")
        self.assertEqual(cloud.target_owners, ["AWS"])
        self.assertEqual(cloud.known_unresolved, [])
        self.assertEqual(calls[1][2].target_owners, ["VMware"])

    def test_an_undiscovered_resource_blocks_stale_deletion_in_its_workspace(self) -> None:
        missing = node("gone")
        plans = self.reconciler(FLAG_ON).runtime_link_plans(
            [*self.bindings, (missing, RuntimeBinding("aws", "bucket-9"))], self.index
        )
        self.assertEqual(len(plans["ws-cloud"].unresolved), 1)
        self.assertIn("gone -> aws bucket-9", plans["ws-cloud"].unresolved[0])
        self.assertEqual(plans["ws-dc"].unresolved, [])

    def test_a_provider_that_was_not_pushed_keeps_its_links(self) -> None:
        index = RuntimeResourceIndex()
        index.add_tree("AWS", [bucket()])
        plans = self.reconciler(FLAG_ON).runtime_link_plans(self.bindings, index)
        self.assertEqual(list(plans), ["ws-cloud"])

    def test_a_pushed_provider_with_no_bindings_has_its_links_removed(self) -> None:
        plans = self.reconciler(FLAG_ON).runtime_link_plans([], self.index)
        self.assertEqual({w: p.links for w, p in plans.items()}, {"ws-cloud": [], "ws-dc": []})

    def test_providers_sharing_a_workspace_are_reconciled_together(self) -> None:
        self.vmware._workspace = "ws-cloud"
        links = self.reconciler(FLAG_ON)
        links.reconcile_runtime_links(self.bindings, self.index)
        ((_, _, link_set),) = self.calls(links)
        self.assertEqual(link_set.target_owners, ["AWS", "VMware"])
        self.assertEqual(len(link_set.links), 2)

    def test_nothing_is_reconciled_without_its_preconditions(self) -> None:
        cases: Dict[str, Tuple[Dict[str, bool], Optional[List[RuntimeLink]]]] = {
            "the architecture tree was not pushed": (FLAG_ON, None),
            "the flag is off": ({}, self.bindings),
        }
        for name, (flags, bindings) in cases.items():
            with self.subTest(name):
                links = self.reconciler(flags)
                links.reconcile_runtime_links(bindings, self.index)
                self.assertEqual(self.calls(links), [])

    def test_a_missing_reference_type_is_warned_about(self) -> None:
        Config.ARCHITECTURE_RUNTIME_REFERENCE_TYPE = None
        links = self.reconciler(FLAG_ON)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            links.reconcile_runtime_links(self.bindings, self.index)
        self.assertIn("ARCHITECTURE_RUNTIME_REFERENCE_TYPE", logs.records[0].getMessage())
        self.assertEqual(self.calls(links), [])

    def test_a_failing_environment_is_logged_and_never_raised(self) -> None:
        links = self.reconciler(FLAG_ON)
        as_mock(links.ardoq.reconcile_link_targets).side_effect = RuntimeError("down")
        with self.assertLogs(LOGGER, "ERROR") as logs:
            links.reconcile_runtime_links(self.bindings, self.index)
        self.assertEqual(
            [record.getMessage() for record in logs.records],
            [
                "Runtime link reconciliation failed for ws-cloud: down",
                "Runtime link reconciliation failed for ws-dc: down",
            ],
        )

    def test_a_workspace_that_fails_costs_the_others_nothing(self) -> None:
        self.bindings.append((node("gone"), RuntimeBinding("aws", "bucket-9")))
        links = self.reconciler(FLAG_ON)

        def cloud_is_down(source: str, targets: Any) -> Any:
            if any(workspace == "ws-cloud" for workspace, _ in targets):
                raise RuntimeError("down")
            return echo_targets(source, targets)

        as_mock(links.ardoq.reconcile_link_targets).side_effect = cloud_is_down
        with self.assertLogs(LOGGER, "WARNING") as logs:
            unresolved = links.reconcile_runtime_links(self.bindings, self.index)
        # What ws-cloud could not link is still counted; ws-dc was reconciled alone.
        self.assertEqual(unresolved, 1)
        self.assertEqual([record.levelname for record in logs.records], ["WARNING", "ERROR"])
        self.assertIn("reconciling each alone", logs.records[0].getMessage())
        self.assertEqual(
            [
                [w for w, _ in call.args[1]]
                for call in as_mock(links.ardoq.reconcile_link_targets).call_args_list
            ],
            [["ws-cloud", "ws-dc"], ["ws-cloud"], ["ws-dc"]],
        )


class TestManagerRuntimeFlow(ConfigSandbox):
    """A sync's tree pushes: cloud trees first, then the hydrated architecture tree,
    then the runtime links."""

    def setUp(self) -> None:
        super().setUp()
        Config.ARCHITECTURE_RUNTIME_REFERENCE_TYPE = 10
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        manifest = os.path.join(directory.name, "manifest.json")
        with open(manifest, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "schemaVersion": 2,
                    "components": [
                        {
                            "id": "orders-storage",
                            "name": "Orders storage",
                            "type": "Storage",
                            "c4Level": "InfrastructureNode",
                            "runtime": {"provider": "aws", "resourceId": "bucket-1"},
                        }
                    ],
                },
                handle,
            )
        self.architecture = ArchitectureAsCodeConnector(manifest, "ws-arch")
        self.aws = TreeStub([bucket()], "AWS", workspace="ws-cloud")
        flags = FakeFlags(**{FF_FEATURE_MODEL_ALIGNER: False, **FLAG_ON})
        self.mgr = bare_manager([self.architecture, self.aws], flags)

    def pushed(self) -> List[List[ResourceNode]]:
        return [
            call.args[0] for call in as_mock(self.mgr.state.ardoq.push_model_tree).call_args_list
        ]

    def test_the_architecture_tree_is_pushed_last_and_hydrated(self) -> None:
        self.mgr.trees.push_model_trees()
        cloud, architecture = self.pushed()
        self.assertEqual([n.source for n in cloud], ["AWS"])
        (storage,) = architecture
        self.assertEqual(storage.extra_fields["runtime_resource_name"], "bucket-1")
        self.assertEqual(storage.extra_fields["technology_product"], "Amazon S3 Bucket")
        self.assertEqual(cloud[0].extra_fields["technology_category"], "Storage")

    def test_bronze_keeps_the_records_as_read(self) -> None:
        self.mgr.trees.push_model_trees()
        written = {
            call.args[0]: call.args[1]
            for call in as_mock(self.mgr.state.store.write_source_raw).call_args_list
        }
        (aws_record,) = written["AWS_tree"]
        self.assertNotIn("technology_product", aws_record["extra_fields"])
        (storage_record,) = written["ArchitectureAsCode_tree"]
        self.assertNotIn("runtime_resource_name", storage_record["extra_fields"])

    def test_runtime_links_follow_the_pushes(self) -> None:
        self.mgr.trees.push_model_trees()
        reconcile_links([LINK_STEPS_BY_NAME["runtime"]], self.mgr.trees.run)
        ((source_ws, target_ws, link_set),) = target_calls(self.mgr.state.ardoq)
        (link,) = link_set.links
        self.assertEqual(
            (link.source.id, link.target.id), (component_node_id("orders-storage"), "aws-Bucket-1")
        )
        self.assertEqual((source_ws, target_ws), ("ws-arch", "ws-cloud"))

    def test_a_failed_architecture_tree_leaves_runtime_links_alone(self) -> None:
        os.remove(self.architecture.manifest_path)
        with self.assertLogs("test.SyncManager", "ERROR"):
            self.mgr.trees.push_model_trees()
        self.assertIsNone(self.mgr.state.runtime_bindings)
        reconcile_links([LINK_STEPS_BY_NAME["runtime"]], self.mgr.trees.run)
        as_mock(self.mgr.state.ardoq.reconcile_link_targets).assert_not_called()

    def test_each_run_starts_with_an_empty_index(self) -> None:
        self.mgr.trees.push_model_trees()
        self.mgr.state.connectors.remove(self.aws)
        self.mgr.trees.push_model_trees()
        self.assertEqual(self.mgr.state.runtime_index.providers, frozenset())


class TestManagerSoftwareInputs(ConfigSandbox):
    """A sync gives a discovered resource what ServiceNow holds for it, after the
    Bronze copy and before threat intelligence (ADR 0032)."""

    def setUp(self) -> None:
        super().setUp()
        self.servicenow = TreeStub([item("c1", "aws|bucket-1")], "ServiceNow", workspace="ws-snow")
        self.aws = TreeStub([bucket(), bucket("Bucket-2")], "AWS", workspace="ws-cloud")
        flags = FakeFlags(**{FF_FEATURE_MODEL_ALIGNER: False})
        # Listed last, and still pushed first.
        self.mgr = bare_manager([self.aws, self.servicenow], flags)

    def test_the_cloud_node_is_hydrated_and_bronze_keeps_what_was_read(self) -> None:
        seen: List[List[str]] = []

        def enrich(nodes: List[ResourceNode]) -> Any:
            seen.append([cve for n in nodes for cve in n.known_vulnerabilities])
            return nodes, MagicMock(complete=True)

        self.mgr.state.intel_enricher = MagicMock()
        self.mgr.state.intel_enricher.enrich.side_effect = enrich
        self.mgr.trees.push_model_trees()
        pushed = [
            call.args[0] for call in as_mock(self.mgr.state.ardoq.push_model_tree).call_args_list
        ]
        self.assertEqual([tree[0].source for tree in pushed], ["ServiceNow", "AWS"])
        named, other = pushed[1]
        self.assertEqual(named.known_vulnerabilities, ["CVE-2024-3094", "CVE-2023-0001"])
        self.assertEqual([t["name"] for t in named.technologies], ["PostgreSQL"])
        self.assertEqual(other.known_vulnerabilities, [])
        self.assertFalse([name for name in named.extra_fields if name.startswith("vr_")])
        # Threat intelligence was given the hydrated nodes.
        self.assertEqual(seen[-1], ["CVE-2024-3094", "CVE-2023-0001"])
        written = {
            call.args[0]: call.args[1]
            for call in as_mock(self.mgr.state.store.write_source_raw).call_args_list
        }
        for record in written["AWS_tree"]:
            self.assertEqual((record["technologies"], record["known_vulnerabilities"]), ([], []))

    def test_without_a_servicenow_tree_no_node_is_changed(self) -> None:
        self.mgr.state.connectors.remove(self.servicenow)
        self.mgr.trees.push_model_trees()
        (cloud,) = [
            call.args[0] for call in as_mock(self.mgr.state.ardoq.push_model_tree).call_args_list
        ]
        for found in cloud:
            self.assertEqual((found.technologies, found.known_vulnerabilities), ([], []))


if __name__ == "__main__":
    unittest.main()
