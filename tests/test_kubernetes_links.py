"""The links from a Kubernetes cluster to the cloud resources it runs on
(ADR 0052): what a node listing says of the machines, which inventory resources
a cluster is linked to, what the cluster says of it, and when the links are
reconciled."""

import json
import logging
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from unittest.mock import MagicMock, patch

from _testsupport import (
    ConfigSandbox,
    FakeFlags,
    as_mock,
    echo_targets,
    make_node,
    target_calls,
)
from test_manager import StubConnector, TreeStub, bare_manager

from ardoq_sync.architecture.ardoq_blueprint import (
    build_blueprint,
    field_sources,
    requirement_for,
)
from ardoq_sync.architecture.ardoq_use_cases import SERVICENOW_PRODUCTS, expected_report_names
from ardoq_sync.architecture.network_exposure_catalogue import INTERNET_RESOURCE_TYPE
from ardoq_sync.config import Config
from ardoq_sync.connectors import aws, azure, gcp
from ardoq_sync.connectors.kubernetes_nodes import (
    MAX_FIELD_TEXT,
    MAX_INSTANCE_ID,
    MAX_NODE_IDS,
    MAX_PROVIDER_ID,
    MAX_TEXT,
    cloud_instance,
    cluster_fields,
    node_facts,
    safe_text,
)
from ardoq_sync.connectors.managed_clusters import (
    CONTROL_PLANE_FIELD,
    MAX_ADDRESS,
    address,
    aws_control_plane,
    azure_control_plane,
    control_plane,
    gcp_control_plane,
    held_endpoints,
    held_node_group,
    links_on,
)
from ardoq_sync.data_architecture.rules import default_rules
from ardoq_sync.data_architecture.stamps import stamp_data_architecture
from ardoq_sync.default_registries import (
    DEFAULT_ATTRIBUTE_REGISTRY,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.kubernetes_attributes import (
    CLUSTER_FIELD,
    KUBERNETES_ATTRIBUTE_FIELDS,
    KUBERNETES_CLUSTER_ATTRIBUTES,
    PRODUCT_KUBERNETES,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.registries import RegistryManager
from ardoq_sync.security_findings.catalog import FINDING_TYPE
from ardoq_sync.sync.ardoq_readiness import PRODUCT_FLAGS
from ardoq_sync.sync.gated_defaults import GATED_DEFAULTS, ardoq_settings
from ardoq_sync.sync.kubernetes_links import (
    FOUND_NOT_LINKED,
    LINKED,
    LINKED_ON_WORD,
    NOT_CONFIRMED,
    NOT_IN_INVENTORY,
    PARTLY_LINKED,
    PROVIDER_NOT_READ,
    CloudFooting,
    CloudInventory,
    KubernetesLinks,
    cloud_footing,
    cloud_link_plans,
    stamp_cloud_footing,
)
from ardoq_sync.sync.link_reconciler import CrossWorkspaceLinkReconciler
from ardoq_sync.sync.link_sets import LinkSet
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.runtime_resources import RuntimeResourceIndex
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_DATA_ARCHITECTURE,
    FF_FEATURE_GKE_CLUSTER_CONTENTS_EXCLUDED,
    FF_FEATURE_KUBERNETES_CLOUD_LINKS,
    FF_FEATURE_NETWORK_EXPOSURE,
)

LOGGER = "test.KubernetesLinks"
ON = {FF_FEATURE_KUBERNETES_CLOUD_LINKS: True}
EXCLUDED = {FF_FEATURE_GKE_CLUSTER_CONTENTS_EXCLUDED: True}
WORKSPACES = {
    "Kubernetes": "ws-k8s",
    "GCP": "ws-gcp",
    "AWS": "ws-aws",
    "Azure": "ws-azure",
    "OCI": "ws-oci",
}

# The shapes below are the ones read live from GKE, EKS and AKS on 2026-12-18,
# with the names of the test estate replaced (OKE: tests/test_oci_details.py).
GKE_PROVIDER_ID = "gce://pay-project/us-central1-a/gke-pay-default-pool-1a2b"
GKE_INSTANCE_ID = "projects/pay-project/zones/us-central1-a/instances/gke-pay-default-pool-1a2b"
GKE_INSTANCE_NAME = "//compute.googleapis.com/" + GKE_INSTANCE_ID
GKE_CLUSTER_NAME = (
    "//container.googleapis.com/projects/pay-project/zones/us-central1-a/clusters/pay"
)
EKS_PROVIDER_ID = "aws:///us-east-2a/i-0abc123def4567890"
EKS_INSTANCE_ID = "i-0abc123def4567890"
EKS_ENDPOINT = "https://0123456789ABCDEF.gr7.us-east-2.eks.amazonaws.com"
# A GKE cluster is read from its IP address, and an AKS cluster from its FQDN
# with the port, as their kubeconfigs were written live.
GKE_ENDPOINT = "203.0.113.10"
GKE_SERVER = "https://203.0.113.10"
GKE_DNS_ENDPOINT = "gke-0123456789abcdef-123456789012.us-central1-a.gke.goog"
# The endpoint fields of a zonal cluster's document as Cloud Asset search
# returned them live, and as it returned them in the first half minute after
# the cluster was made, before its addresses were there.
GKE_DOCUMENT: Dict[str, Any] = {
    "endpoint": GKE_ENDPOINT,
    "privateClusterConfig": {"privateEndpoint": "10.128.0.6", "publicEndpoint": GKE_ENDPOINT},
    "controlPlaneEndpointsConfig": {
        "dnsEndpointConfig": {
            "allowExternalTraffic": False,
            "enableK8sTokensViaDns": False,
            "enableK8sCertsViaDns": False,
            "endpoint": GKE_DNS_ENDPOINT,
        },
        "ipEndpointsConfig": {
            "publicEndpoint": GKE_ENDPOINT,
            "enabled": True,
            "enablePublicEndpoint": True,
            "privateEndpoint": "10.128.0.6",
            "authorizedNetworksConfig": {},
        },
    },
    "masterAuth": {"clusterCaCertificate": "x"},
    "status": "RUNNING",
}
GKE_DOCUMENT_BEFORE_ITS_ADDRESSES: Dict[str, Any] = {
    "privateClusterConfig": {},
    "controlPlaneEndpointsConfig": {
        "dnsEndpointConfig": {
            "allowExternalTraffic": False,
            "enableK8sTokensViaDns": False,
            "enableK8sCertsViaDns": False,
            "endpoint": GKE_DNS_ENDPOINT,
        },
        "ipEndpointsConfig": {"enabled": True, "enablePublicEndpoint": True},
    },
    "masterAuth": {"clusterCaCertificate": "x"},
}
GKE_ADDRESSES = ["203.0.113.10:443", "10.128.0.6:443", f"{GKE_DNS_ENDPOINT}:443"]
AKS_FQDN = "aks-pay-dns-1a2b3c4d.hcp.eastus.azmk8s.io"
AKS_SERVER = f"https://{AKS_FQDN}:443"
AKS_NODE_GROUP = "MC_rg-pay_aks-pay_eastus"
SERVERS = {"gcp": GKE_SERVER, "aws": EKS_ENDPOINT, "azure": AKS_SERVER}
OKE_INSTANCE_ID = "ocid1.instance.oc1.iad.anuwcljtexample"
AKS_SCALE_SET = (
    "/subscriptions/s1/resourcegroups/mc_rg-pay_aks-pay_eastus/providers/"
    "microsoft.compute/virtualmachinescalesets/aks-nodepool1-1-vmss"
)
AKS_PROVIDER_ID = (
    "azure:///subscriptions/s1/resourceGroups/mc_rg-pay_aks-pay_eastus/providers/"
    "Microsoft.Compute/virtualMachineScaleSets/aks-nodepool1-1-vmss/virtualMachines/"
)


def workspace_of(source: str) -> Optional[str]:
    return WORKSPACES.get(source)


def kube_node(provider_id: object, labels: Dict[str, str], **info: str) -> Dict[str, Any]:
    return {
        "metadata": {"labels": labels},
        "spec": {"providerID": provider_id},
        "status": {"nodeInfo": info},
    }


def gke_node(name: str = "gke-pay-default-pool-1a2b", pool: str = "default-pool") -> Dict[str, Any]:
    return kube_node(
        f"gce://pay-project/us-central1-a/{name}",
        {
            "cloud.google.com/gke-nodepool": pool,
            "node.kubernetes.io/instance-type": "e2-small",
        },
        kubeletVersion="v1.36.6-gke.1146000",
        osImage="Container-Optimized OS from Google",
        architecture="amd64",
    )


def cluster(
    node_id: str = "k8s-pay", provider: object = "gcp", *ids: object, **own: object
) -> ResourceNode:
    """A cluster node as the connector builds it: everything it says of what it
    runs on under its one structured field, read from the server the managed
    cluster of its provider is at. ``own`` overrides or adds a key."""
    held: Dict[str, Any] = {}
    if provider is not None:
        held = {
            "cloud_provider": provider,
            "cloud_node_ids": list(ids),
            "cloud_node_counts": [1] * len(ids),
            "cloud_nodes_total": len(ids),
        }
    held.update(own)
    server = held.pop("server", SERVERS.get(provider) if isinstance(provider, str) else None)
    fields: Dict[str, Any] = {CLUSTER_FIELD: held}
    if server is not None:
        fields["server"] = server
    return make_node(
        node_id,
        node_id,
        depth=0,
        source="Kubernetes",
        resource_type="KubernetesCluster",
        extra_fields=fields,
    )


def own_fields(node: ResourceNode) -> Dict[str, Any]:
    held: Dict[str, Any] = node.extra_fields[CLUSTER_FIELD]
    return held


def gke_instance(
    node_id: str = "gcp-vm", cluster_name: object = "pay", full_name: str = GKE_INSTANCE_NAME
) -> ResourceNode:
    return make_node(
        node_id,
        "gke-pay-default-pool-1a2b",
        depth=2,
        source="GCP",
        resource_type="compute.googleapis.com/Instance",
        extra_fields={
            "full_name": full_name,
            "labels": {"goog-k8s-cluster-name": cluster_name, "goog-k8s-node-pool-name": "p"},
        },
    )


def gke_cluster(
    node_id: str = "gcp-cluster",
    name: str = "pay",
    full_name: str = GKE_CLUSTER_NAME,
    document: Optional[Dict[str, Any]] = None,
) -> ResourceNode:
    """A GKE cluster as the Google Cloud source keeps it with the flag on."""
    held = gcp_control_plane(GKE_DOCUMENT if document is None else document)
    fields: Dict[str, Any] = {"full_name": full_name}
    if held:
        fields[CONTROL_PLANE_FIELD] = held
    return make_node(
        node_id,
        name,
        depth=2,
        source="GCP",
        resource_type="container.googleapis.com/Cluster",
        extra_fields=fields,
    )


def eks_instance(
    tags: Optional[Dict[str, str]] = None, region: str = "us-east-2", kind: str = "AWS-EC2-Instance"
) -> ResourceNode:
    return make_node(
        "aws-vm",
        EKS_INSTANCE_ID,
        depth=2,
        source="AWS",
        resource_type=kind,
        extra_fields={
            "identifier": EKS_INSTANCE_ID,
            "region": region,
            "tags": {"aws:eks:cluster-name": "pay"} if tags is None else tags,
        },
    )


def eks_cluster(
    name: str = "pay",
    region: str = "us-east-2",
    endpoint: Optional[str] = EKS_ENDPOINT,
    node_id: str = "aws-eks",
) -> ResourceNode:
    fields: Dict[str, Any] = {"identifier": "pay", "region": region}
    if endpoint is not None:
        fields["properties"] = {"Endpoint": endpoint}
        held = aws_control_plane(fields["properties"])
        if held:
            fields[CONTROL_PLANE_FIELD] = held
    return make_node(
        node_id, name, depth=2, source="AWS", resource_type="AWS-EKS-Cluster", extra_fields=fields
    )


def aks_scale_set(
    group: object = "mc_rg-pay_aks-pay_eastus",
    azure_id: str = AKS_SCALE_SET,
    tags: Optional[Dict[str, str]] = None,
) -> ResourceNode:
    """A scale set of an AKS cluster as the Azure source read one live: no tag
    names the cluster, and it sits in the cluster's node resource group."""
    return make_node(
        "az-vmss",
        "aks-nodepool1-1-vmss",
        depth=2,
        source="Azure",
        resource_type="microsoft.compute/virtualmachinescalesets",
        extra_fields={
            "azure_id": azure_id,
            "resource_group": group,
            "tags": {"aks-managed-poolName": "nodepool1"} if tags is None else tags,
        },
    )


def aks_cluster(
    node_id: str = "az-aks",
    name: str = "aks-pay",
    subscription: str = "S1",
    properties: Optional[Dict[str, Any]] = None,
) -> ResourceNode:
    """An AKS cluster as the Azure source keeps it with the flag on."""
    if properties is None:
        properties = {"fqdn": AKS_FQDN, "nodeResourceGroup": AKS_NODE_GROUP}
    fields: Dict[str, Any] = {
        "azure_id": f"/subscriptions/{subscription}/resourceGroups/RG-pay/providers/"
        f"Microsoft.ContainerService/managedClusters/{name}",
        "resource_group": "RG-pay",
        "location": "eastus",
    }
    held = azure_control_plane(properties)
    if held:
        fields[CONTROL_PLANE_FIELD] = held
    return make_node(
        node_id,
        # As shown in Ardoq, where another source holds the same name.
        f"{name} (Azure)",
        depth=2,
        source="Azure",
        resource_type="microsoft.containerservice/managedclusters",
        extra_fields=fields,
    )


PLAIN_INSTANCE_ID = "projects/pay-project/zones/us-central1-a/instances/kubeadm-1"


def plain_instance(
    node_id: str = "gcp-plain", instance_id: str = PLAIN_INSTANCE_ID
) -> ResourceNode:
    """A virtual machine no managed service marks: a self-managed cluster's."""
    return make_node(
        node_id,
        instance_id.rsplit("/", 1)[-1],
        depth=2,
        source="GCP",
        resource_type="compute.googleapis.com/Instance",
        extra_fields={"full_name": "//compute.googleapis.com/" + instance_id, "labels": {}},
    )


def index(*trees: Tuple[str, List[ResourceNode]]) -> RuntimeResourceIndex:
    built = RuntimeResourceIndex()
    for source, nodes in trees:
        built.add_tree(source, nodes)
    return built


def inventory(*trees: Tuple[str, List[ResourceNode]]) -> CloudInventory:
    return CloudInventory(index(*trees), dict(trees))


def footing(node: ResourceNode, *trees: Tuple[str, List[ResourceNode]]) -> CloudFooting:
    found = cloud_footing(node, inventory(*trees))
    assert found is not None
    return found


KUBERNETES_FIELD_NAMES = frozenset(
    {
        "Kubernetes_Cloud_Cluster_Name",
        "Kubernetes_Cloud_Link_Status",
        "Kubernetes_Cloud_Nodes_Linked",
        "Kubernetes_Cloud_Nodes_Total",
        "Kubernetes_Cloud_Provider",
        "Kubernetes_Distribution",
        "Kubernetes_Kubelet_Versions",
        "Kubernetes_Node_Architectures",
        "Kubernetes_Node_Instance_Types",
        "Kubernetes_Node_OS_Images",
        "Kubernetes_Node_Pools",
        "Kubernetes_Version",
    }
)


class TestCloudInstance(unittest.TestCase):
    def test_each_provider_s_node_names_the_instance_its_inventory_holds(self) -> None:
        self.assertEqual(cloud_instance(GKE_PROVIDER_ID), ("gcp", GKE_INSTANCE_ID))
        self.assertEqual(cloud_instance(EKS_PROVIDER_ID), ("aws", EKS_INSTANCE_ID))
        self.assertEqual(cloud_instance(AKS_PROVIDER_ID + "0"), ("azure", AKS_SCALE_SET))
        standalone = (
            "azure:///subscriptions/S1/resourceGroups/RG/providers/"
            "Microsoft.Compute/virtualMachines/VM-1"
        )
        self.assertEqual(
            cloud_instance(standalone),
            (
                "azure",
                "/subscriptions/s1/resourcegroups/rg/providers/"
                "microsoft.compute/virtualmachines/vm-1",
            ),
        )
        self.assertEqual(cloud_instance(OKE_INSTANCE_ID), ("oci", OKE_INSTANCE_ID))
        self.assertEqual(cloud_instance("oci://" + OKE_INSTANCE_ID), ("oci", OKE_INSTANCE_ID))
        self.assertEqual(cloud_instance(f"  {EKS_PROVIDER_ID} "), ("aws", EKS_INSTANCE_ID))

    def test_a_node_of_no_known_cloud_names_nothing(self) -> None:
        nothing: Tuple[object, ...] = (
            None,
            7,
            "",
            "kind://docker/kind/kind-control-plane",
            "k3s://node-1",
            "gce://only-a-project",
            "aws:///us-east-2a/not-an-instance",
            "ocid1.volume.oc1.iad.example",
        )
        for value in nothing:
            self.assertIsNone(cloud_instance(value), value)

    def test_only_a_virtual_machine_or_scale_set_id_is_an_azure_instance(self) -> None:
        group = "azure:///subscriptions/s1/resourceGroups/rg/providers/"
        others = (
            group + "Microsoft.KeyVault/vaults/secrets",
            group + "Microsoft.Storage/storageAccounts/pay",
            group + "Microsoft.Compute/disks/os-disk",
            group + "Microsoft.Compute/virtualMachines/vm/extensions/agent",
            group + "Microsoft.Compute/virtualMachines/vm\x1b[2J",
            group + "Microsoft.Compute/virtualMachines/=HYPERLINK(1)",
            "azure:///subscriptions/s1",
        )
        for value in others:
            self.assertIsNone(cloud_instance(value), value)

    def test_an_id_is_bounded_and_written_as_its_provider_writes_it(self) -> None:
        group = "azure:///subscriptions/s1/resourceGroups/rg/providers/Microsoft.Compute/"
        fits = group + "virtualMachines/" + "v" * 400
        found = cloud_instance(fits)
        assert found is not None
        self.assertLessEqual(len(found[1]), MAX_INSTANCE_ID)
        self.assertIsNone(cloud_instance(group + "virtualMachines/" + "v" * MAX_INSTANCE_ID))
        self.assertIsNone(cloud_instance(group + "virtualMachines/" + "v" * MAX_PROVIDER_ID))
        for odd in ("gce://p/z/n\nrm", "gce://p/z/NAME", "aws:///z/i-0abc123def456789g"):
            self.assertIsNone(cloud_instance(odd), odd)


class TestNodeFacts(unittest.TestCase):
    def test_the_nodes_say_their_pools_versions_and_machines(self) -> None:
        facts = node_facts([gke_node(), gke_node("gke-pay-default-pool-3c4d", "spot")])
        self.assertEqual(facts["node_pools"], ["default-pool", "spot"])
        self.assertEqual(facts["kubelet_versions"], ["v1.36.6-gke.1146000"])
        self.assertEqual(facts["node_os_images"], ["Container-Optimized OS from Google"])
        self.assertEqual(facts["node_architectures"], ["amd64"])
        self.assertEqual(facts["node_instance_types"], ["e2-small"])
        self.assertEqual(facts["cloud_provider"], "gcp")
        self.assertEqual(
            facts["cloud_node_ids"],
            [
                GKE_INSTANCE_ID,
                "projects/pay-project/zones/us-central1-a/instances/gke-pay-default-pool-3c4d",
            ],
        )
        self.assertEqual(facts["cloud_node_counts"], [1, 1])
        self.assertEqual(facts["cloud_nodes_total"], 2)
        self.assertNotIn("cloud_nodes_elsewhere", facts)

    def test_each_managed_service_names_its_pool_in_its_own_label(self) -> None:
        for label, pool in (
            ("cloud.google.com/gke-nodepool", "default-pool"),
            ("eks.amazonaws.com/nodegroup", "pool-a"),
            ("kubernetes.azure.com/agentpool", "nodepool1"),
        ):
            self.assertEqual(node_facts([kube_node(None, {label: pool})]), {"node_pools": [pool]})
        self.assertEqual(node_facts([kube_node(None, {"name": "oke-pool"})]), {})

    def test_an_oke_node_names_its_pool_in_an_annotation(self) -> None:
        # As read live: no label names the pool, and the ID has no scheme.
        node = kube_node(OKE_INSTANCE_ID, {})
        node["metadata"]["annotations"] = {
            "oci.oraclecloud.com/node-pool-id": "ocid1.nodepool.oc1.iad.pool"
        }
        facts = node_facts([node])
        self.assertEqual(facts["node_pools"], ["ocid1.nodepool.oc1.iad.pool"])
        self.assertEqual(
            (facts["cloud_provider"], facts["cloud_node_ids"]), ("oci", [OKE_INSTANCE_ID])
        )

    def test_nodes_with_nothing_to_say_leave_every_field_out(self) -> None:
        self.assertEqual(node_facts([]), {})
        self.assertEqual(node_facts([{}, {"metadata": "x", "spec": 7, "status": None}]), {})
        self.assertEqual(node_facts([{"metadata": {"labels": "x"}, "status": {"nodeInfo": 7}}]), {})

    def test_nodes_of_two_clouds_follow_the_majority_and_count_the_rest(self) -> None:
        mixed = [gke_node(), gke_node("gke-pay-default-pool-3c4d"), kube_node(EKS_PROVIDER_ID, {})]
        facts = node_facts(mixed)
        self.assertEqual(facts["cloud_provider"], "gcp")
        self.assertEqual(len(facts["cloud_node_ids"]), 2)
        self.assertEqual((facts["cloud_nodes_total"], facts["cloud_nodes_elsewhere"]), (2, 1))

    def test_nodes_split_evenly_between_two_clouds_name_no_provider(self) -> None:
        facts = node_facts([gke_node(), kube_node(EKS_PROVIDER_ID, {})])
        self.assertNotIn("cloud_provider", facts)
        self.assertNotIn("cloud_node_ids", facts)
        self.assertEqual(facts["cloud_nodes_elsewhere"], 2)

    def test_nodes_are_counted_before_the_list_is_capped(self) -> None:
        many = [gke_node(f"gke-pay-{number:04d}") for number in range(MAX_NODE_IDS + 700)]
        facts = node_facts(many)
        self.assertEqual(len(facts["cloud_node_ids"]), MAX_NODE_IDS)
        self.assertEqual(len(facts["cloud_node_counts"]), MAX_NODE_IDS)
        self.assertEqual(facts["cloud_nodes_total"], MAX_NODE_IDS + 700)

    def test_a_scale_set_counts_each_of_its_nodes(self) -> None:
        nodes = [kube_node(AKS_PROVIDER_ID + str(number), {}) for number in range(100)]
        facts = node_facts(nodes)
        self.assertEqual(facts["cloud_node_ids"], [AKS_SCALE_SET])
        self.assertEqual(facts["cloud_node_counts"], [100])
        self.assertEqual(facts["cloud_nodes_total"], 100)

    def test_a_text_a_node_reports_is_printable_and_no_formula(self) -> None:
        self.assertEqual(safe_text("Ubuntu\x1b[2J 24.04\x00\n"), "Ubuntu[2J 24.04")
        for start in "=+-@":
            self.assertEqual(safe_text(f" {start}HYPERLINK(1)"), f"'{start}HYPERLINK(1)")
        self.assertEqual(len(safe_text("x" * 5000)), MAX_TEXT)
        others: Tuple[object, ...] = (None, 7, ["x"], "\x07\x1b")
        for other in others:
            self.assertEqual(safe_text(other), "")
        node = kube_node(
            None,
            {"eks.amazonaws.com/nodegroup": "=cmd|' /C calc'!A0"},
            osImage='=HYPERLINK("http://x","y")',
            kubeletVersion="v1.37.3\x1b]0;x\x07",
            architecture="@amd64",
        )
        facts = node_facts([node])
        self.assertEqual(facts["node_os_images"], ['\'=HYPERLINK("http://x","y")'])
        self.assertEqual(facts["kubelet_versions"], ["v1.37.3]0;x"])
        self.assertEqual(facts["node_architectures"], ["'@amd64"])
        self.assertEqual(facts["node_pools"], ["'=cmd|' /C calc'!A0"])

    def test_everything_the_cluster_says_is_under_its_one_field(self) -> None:
        facts = {"kubernetes_version": "v1.36.6-gke.1146000\n", "distribution": "GKE", "region": 7}
        fields = cluster_fields(facts, [gke_node()])
        self.assertEqual(list(fields), [CLUSTER_FIELD])
        held = fields[CLUSTER_FIELD]
        self.assertEqual(held["kubernetes_version"], "v1.36.6-gke.1146000")
        self.assertEqual(held["distribution"], "GKE")
        self.assertEqual(held["cloud_provider"], "gcp")
        self.assertNotIn("region", held)
        self.assertEqual(cluster_fields({}, []), {CLUSTER_FIELD: {}})

    def test_each_list_a_field_shows_is_one_text_of_whole_values(self) -> None:
        nodes = [gke_node(), gke_node("gke-pay-default-pool-3c4d", "spot")]
        held = cluster_fields({}, nodes)[CLUSTER_FIELD]
        self.assertEqual(held["node_pools"], "default-pool, spot")
        self.assertEqual(held["node_architectures"], "amd64")
        self.assertIsInstance(held["cloud_node_ids"], list)
        long = [kube_node(None, {}, osImage=f"{number:02d}" + "x" * 250) for number in range(50)]
        images = cluster_fields({}, long)[CLUSTER_FIELD]["node_os_images"]
        self.assertLessEqual(len(images), MAX_FIELD_TEXT)
        self.assertEqual([len(image) for image in images.split(", ")], [252] * 7)


class TestFooting(unittest.TestCase):
    def test_a_cluster_stands_on_its_instances_and_their_managed_cluster(self) -> None:
        vm, managed = gke_instance(), gke_cluster()
        found = footing(cluster("k", "gcp", GKE_INSTANCE_ID), ("GCP", [vm, managed]))
        self.assertEqual(found.instances, (vm,))
        self.assertEqual((found.cluster_name, found.cluster), ("pay", managed))
        self.assertEqual(found.targets, (managed, vm))
        self.assertEqual((found.missing, found.nodes_found), ((), 1))

    def test_a_managed_cluster_is_matched_by_its_identifier_not_its_display_name(self) -> None:
        # The aligner qualifies a name another source holds: "pay" is shown as
        # "pay (GCP)". The provider's own name is unchanged.
        vm, managed = gke_instance(), gke_cluster(name="pay (GCP)")
        found = footing(cluster("k", "gcp", GKE_INSTANCE_ID), ("GCP", [vm, managed]))
        self.assertEqual((found.cluster_name, found.cluster), ("pay", managed))
        decoy = make_node(
            "gcp-decoy",
            "pay",
            depth=2,
            source="GCP",
            resource_type="container.googleapis.com/Cluster",
            extra_fields={"full_name": GKE_CLUSTER_NAME.replace("clusters/pay", "clusters/other")},
        )
        found = footing(cluster("k", "gcp", GKE_INSTANCE_ID), ("GCP", [vm, decoy]))
        self.assertEqual((found.cluster_name, found.cluster, found.targets), (None, None, ()))

    def test_instances_that_disagree_or_say_nothing_name_no_managed_cluster(self) -> None:
        other_id = "projects/pay-project/zones/us-central1-a/instances/other"
        other = gke_instance("gcp-other", "shop", "//compute.googleapis.com/" + other_id)
        node = cluster("k", "gcp", GKE_INSTANCE_ID, other_id)
        found = footing(node, ("GCP", [gke_instance(), other, gke_cluster()]))
        self.assertEqual((found.cluster_name, found.cluster, found.targets), (None, None, ()))
        self.assertEqual(found.unconfirmed, (GKE_INSTANCE_ID, other_id))
        # A mark that names nothing is still the mark of a managed cluster's node.
        for label in (None, "", 7):
            found = footing(
                cluster("k", "gcp", GKE_INSTANCE_ID),
                ("GCP", [gke_instance("v", label), gke_cluster()]),
            )
            self.assertEqual((found.cluster, found.targets), (None, ()))
            self.assertEqual(found.unconfirmed, (GKE_INSTANCE_ID,))

    def test_a_managed_cluster_elsewhere_is_not_the_instances_cluster(self) -> None:
        node = cluster("k", "gcp", GKE_INSTANCE_ID)
        for elsewhere in (
            "//container.googleapis.com/projects/other-project/zones/us-central1-a/clusters/pay",
            "//container.googleapis.com/projects/pay-project/locations/europe-west1/clusters/pay",
            "//container.googleapis.com/projects/pay-project/zones/us-east1-b/clusters/pay",
            "not a name",
        ):
            found = footing(node, ("GCP", [gke_instance(), gke_cluster(full_name=elsewhere)]))
            self.assertEqual((found.cluster_name, found.cluster), (None, None), elsewhere)
            self.assertEqual((found.targets, found.unconfirmed), ((), (GKE_INSTANCE_ID,)))
        regional = GKE_CLUSTER_NAME.replace("zones/us-central1-a", "locations/us-central1")
        managed = gke_cluster(full_name=regional)
        self.assertIs(footing(node, ("GCP", [gke_instance(), managed])).cluster, managed)
        # The same name in two regions: only the instances' own is a candidate.
        far = gke_cluster(
            "gcp-far", full_name=GKE_CLUSTER_NAME.replace("us-central1-a", "europe-west1-b")
        )
        near = gke_cluster()
        self.assertIs(footing(node, ("GCP", [gke_instance(), far, near])).cluster, near)
        odd = gke_instance(full_name="//compute.googleapis.com/odd")
        self.assertIsNone(footing(cluster("k", "gcp", "odd"), ("GCP", [odd, near])).cluster)

    def test_two_managed_clusters_that_fit_are_not_guessed_between(self) -> None:
        tree = [gke_instance(), gke_cluster("a"), gke_cluster("b")]
        found = footing(cluster("k", "gcp", GKE_INSTANCE_ID), ("GCP", tree))
        self.assertEqual((found.cluster_name, found.cluster), (None, None))
        self.assertEqual((found.targets, found.unconfirmed), ((), (GKE_INSTANCE_ID,)))

    def test_the_node_a_type_is_grouped_under_is_no_managed_cluster(self) -> None:
        grouping = make_node(
            "aws-us-east-2#AWS-EKS-Cluster",
            "AWS-EKS-Cluster",
            depth=1,
            source="AWS",
            resource_type="AWS-EKS-Cluster",
            extra_fields={"region": "us-east-2"},
        )
        vm = eks_instance({"aws:eks:cluster-name": "AWS-EKS-Cluster"})
        found = footing(cluster("k", "aws", EKS_INSTANCE_ID), ("AWS", [vm, grouping]))
        self.assertEqual((found.cluster_name, found.cluster, found.targets), (None, None, ()))
        self.assertEqual(inventory(("AWS", [vm, grouping])).managed_clusters("aws"), [])

    def test_an_id_that_is_no_machine_of_the_inventory_is_not_linked(self) -> None:
        vault_id = (
            "/subscriptions/s1/resourcegroups/rg/providers/microsoft.compute/virtualmachines/v"
        )
        vault = make_node(
            "az-vault",
            "secrets",
            depth=2,
            source="Azure",
            resource_type="microsoft.keyvault/vaults",
            extra_fields={"azure_id": vault_id},
        )
        found = footing(cluster("k", "azure", vault_id), ("Azure", [vault]))
        self.assertEqual((found.targets, found.missing, found.nodes_found), ((), (vault_id,), 0))
        bucket = eks_instance(kind="AWS-S3-Bucket")
        found = footing(cluster("k", "aws", EKS_INSTANCE_ID), ("AWS", [bucket]))
        self.assertEqual((found.targets, found.missing), ((), (EKS_INSTANCE_ID,)))

    def test_a_cluster_of_no_cloud_or_of_an_unread_provider_has_no_footing(self) -> None:
        read_trees = [("GCP", [gke_instance()])]
        read = inventory(*read_trees)
        self.assertIsNone(cloud_footing(cluster("k", None), read))
        self.assertIsNone(cloud_footing(cluster("k", "aws", EKS_INSTANCE_ID), read))
        self.assertIsNone(cloud_footing(cluster("k", "nowhere", "x"), read))
        self.assertIsNone(cloud_footing(cluster("k", 7, "x"), read))
        self.assertIsNone(cloud_footing(cluster("k", "gcp", cloud_node_ids="text"), read))
        elsewhere = make_node("ns", "ns", source="Kubernetes", resource_type="KubernetesNamespace")
        elsewhere.extra_fields[CLUSTER_FIELD] = own_fields(cluster("k", "gcp", GKE_INSTANCE_ID))
        self.assertIsNone(cloud_footing(elsewhere, read))
        flat = make_node("k", "k", source="Kubernetes", resource_type="KubernetesCluster")
        flat.extra_fields.update({"cloud_provider": "gcp", "cloud_node_ids": [GKE_INSTANCE_ID]})
        self.assertIsNone(cloud_footing(flat, read))
        odd = footing(cluster("k", "gcp", "projects/p/zones/z/instances/gone", 7, ""), *read_trees)
        self.assertEqual((odd.targets, len(odd.missing)), ((), 1))

    def test_the_managed_clusters_are_found_once_per_provider(self) -> None:
        read = inventory(("GCP", [gke_instance(), gke_cluster()]))
        first = read.managed_clusters("gcp")
        self.assertIs(read.managed_clusters("gcp"), first)
        self.assertEqual(read.managed_clusters("oci"), [])
        with patch.object(CloudInventory, "managed_clusters", return_value=first) as asked:
            for number in range(5):
                cloud_footing(cluster(f"k{number}", "gcp", GKE_INSTANCE_ID), read)
        self.assertEqual(asked.call_count, 5)


class TestStamping(unittest.TestCase):
    def stamp(
        self, nodes: Sequence[ResourceNode], *trees: Tuple[str, List[ResourceNode]], on: bool = True
    ) -> int:
        return stamp_cloud_footing("Kubernetes", nodes, inventory(*trees), on)

    def test_a_cluster_says_what_the_inventory_holds_of_it(self) -> None:
        linked = cluster("linked", "gcp", GKE_INSTANCE_ID)
        gone = cluster("gone", "gcp", "projects/p/zones/z/instances/gone")
        unread = cluster("unread", "aws", EKS_INSTANCE_ID)
        bare = cluster("bare", None)
        namespace = make_node("ns", "ns", source="Kubernetes", resource_type="KubernetesNamespace")
        nodes = [linked, gone, unread, bare, namespace]
        self.assertEqual(self.stamp(nodes, ("GCP", [gke_instance(), gke_cluster()])), 1)
        self.assertEqual(own_fields(linked)["cloud_link_status"], LINKED)
        self.assertEqual(own_fields(linked)["cloud_cluster_name"], "pay")
        self.assertEqual(own_fields(linked)["cloud_nodes_linked"], 1)
        self.assertEqual(own_fields(gone)["cloud_link_status"], NOT_IN_INVENTORY)
        self.assertEqual(own_fields(gone)["cloud_nodes_linked"], 0)
        self.assertNotIn("cloud_cluster_name", own_fields(gone))
        self.assertEqual(own_fields(unread)["cloud_link_status"], PROVIDER_NOT_READ)
        self.assertNotIn("cloud_nodes_linked", own_fields(unread))
        self.assertEqual(own_fields(bare), {})
        self.assertEqual(namespace.extra_fields, {})

    def test_some_of_the_instances_found_is_partly_linked(self) -> None:
        node = cluster("k", "gcp", GKE_INSTANCE_ID, "projects/p/zones/z/instances/gone")
        self.assertEqual(self.stamp([node], ("GCP", [gke_instance(), gke_cluster()])), 1)
        self.assertEqual(own_fields(node)["cloud_link_status"], PARTLY_LINKED)
        self.assertEqual(own_fields(node)["cloud_nodes_linked"], 1)

    def test_more_nodes_than_the_list_holds_is_partly_linked(self) -> None:
        capped = cluster("k", "gcp", GKE_INSTANCE_ID, cloud_nodes_total=1200)
        elsewhere = cluster("m", "gcp", GKE_INSTANCE_ID, cloud_nodes_elsewhere=3)
        self.stamp([capped, elsewhere], ("GCP", [gke_instance(), gke_cluster()]))
        self.assertEqual(own_fields(capped)["cloud_link_status"], PARTLY_LINKED)
        self.assertEqual(own_fields(capped)["cloud_nodes_linked"], 1)
        self.assertEqual(own_fields(elsewhere)["cloud_link_status"], PARTLY_LINKED)

    def test_a_scale_set_s_nodes_are_each_counted_as_linked(self) -> None:
        tree = [aks_scale_set(), aks_cluster()]
        node = cluster("k", "azure", AKS_SCALE_SET, cloud_node_counts=[100], cloud_nodes_total=100)
        self.stamp([node], ("Azure", tree))
        self.assertEqual(own_fields(node)["cloud_nodes_linked"], 100)
        self.assertEqual(own_fields(node)["cloud_link_status"], LINKED)
        odd = cluster("o", "azure", AKS_SCALE_SET, cloud_node_counts=["x"], cloud_nodes_total=True)
        self.stamp([odd], ("Azure", tree))
        self.assertEqual(own_fields(odd)["cloud_nodes_linked"], 1)

    def test_without_a_reference_type_the_cluster_is_found_not_linked(self) -> None:
        node = cluster("k", "gcp", GKE_INSTANCE_ID)
        tree = [gke_instance(), gke_cluster()]
        self.assertEqual(self.stamp([node], ("GCP", tree), on=False), 1)
        self.assertEqual(own_fields(node)["cloud_link_status"], FOUND_NOT_LINKED)
        gone = cluster("g", "gcp", "projects/p/zones/z/instances/gone")
        self.stamp([gone], ("GCP", [gke_instance()]), on=False)
        self.assertEqual(own_fields(gone)["cloud_link_status"], NOT_IN_INVENTORY)

    def test_another_source_s_tree_is_left_alone(self) -> None:
        node = cluster("k", "gcp", GKE_INSTANCE_ID)
        read = inventory(("GCP", [gke_instance()]))
        self.assertEqual(stamp_cloud_footing("GCP", [node], read, True), 0)
        self.assertNotIn("cloud_link_status", own_fields(node))


class TestPlans(unittest.TestCase):
    def test_a_cluster_links_to_its_managed_cluster_and_each_instance(self) -> None:
        vm, managed = gke_instance(), gke_cluster()
        node = cluster("k", "gcp", GKE_INSTANCE_ID)
        plans = cloud_link_plans(
            [node, cluster("bare", None)], inventory(("GCP", [vm, managed])), workspace_of
        )
        self.assertEqual(list(plans), ["ws-gcp"])
        plan = plans["ws-gcp"]
        self.assertEqual(
            [(link.source.id, link.target.id) for link in plan.links],
            [("k", "gcp-cluster"), ("k", "gcp-vm")],
        )
        self.assertEqual((plan.owners, plan.unresolved), ({"GCP"}, []))

    def test_an_id_the_inventory_lacks_blocks_the_deletion_of_links(self) -> None:
        gone = "projects/p/zones/z/instances/gone"
        node = cluster("k", "gcp", GKE_INSTANCE_ID, gone)
        read = inventory(("GCP", [gke_instance(), gke_cluster()]))
        plans = cloud_link_plans([node], read, workspace_of)
        self.assertEqual(len(plans["ws-gcp"].links), 2)
        self.assertEqual(plans["ws-gcp"].unresolved, [f"k -> {gone}"])

    def test_a_cluster_with_nodes_elsewhere_blocks_every_plan(self) -> None:
        read = inventory(("GCP", [gke_instance(), gke_cluster()]), ("AWS", [eks_instance()]))
        for node in (
            cluster("k", "gcp", GKE_INSTANCE_ID, cloud_nodes_elsewhere=1),
            cluster("k", "gcp", GKE_INSTANCE_ID, cloud_nodes_total=900),
            cluster("k", None, cloud_nodes_elsewhere=2),
        ):
            plans = cloud_link_plans([node], read, workspace_of)
            for workspace in ("ws-gcp", "ws-aws"):
                self.assertEqual(
                    plans[workspace].unresolved, ["k: not every node's instance is named"]
                )
        whole = cloud_link_plans([cluster("k", "gcp", GKE_INSTANCE_ID)], read, workspace_of)
        self.assertEqual([plan.unresolved for plan in whole.values()], [[], []])

    def test_a_read_provider_with_no_cluster_on_it_still_has_an_empty_plan(self) -> None:
        plans = cloud_link_plans([], inventory(("GCP", [gke_instance()])), workspace_of)
        self.assertEqual(plans["ws-gcp"].links, [])
        self.assertEqual(plans["ws-gcp"].owners, {"GCP"})

    def test_a_provider_with_no_workspace_or_not_pushed_is_left_out(self) -> None:
        node = cluster("k", "gcp", GKE_INSTANCE_ID)
        read = inventory(("GCP", [gke_instance()]))
        self.assertEqual(cloud_link_plans([node], read, lambda source: None), {})
        self.assertEqual(cloud_link_plans([node], inventory(), workspace_of), {})


class TestKubernetesLinks(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.KUBERNETES_CLOUD_REFERENCE_TYPE = 16
        self.connectors = [StubConnector(name, workspace=w) for name, w in WORKSPACES.items()]
        vm, managed = gke_instance(), gke_cluster()
        self.index = index(("GCP", [vm, managed]))
        self.pushed: Dict[str, List[ResourceNode]] = {
            "Kubernetes": [cluster("k", "gcp", GKE_INSTANCE_ID)],
            "GCP": [vm, managed],
        }

    def links(self, flags: Dict[str, bool]) -> KubernetesLinks:
        reconciler = CrossWorkspaceLinkReconciler(
            MagicMock(), FakeFlags(**flags), self.connectors, logging.getLogger(LOGGER)
        )
        as_mock(reconciler.ardoq.reconcile_link_targets).side_effect = echo_targets
        return KubernetesLinks(reconciler)

    def calls(self, links: KubernetesLinks) -> List[Tuple[str, str, LinkSet]]:
        return target_calls(links.links.ardoq)

    def test_the_provider_s_workspace_is_reconciled_from_the_kubernetes_workspace(self) -> None:
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed, self.index), 0)
        ((source, target, link_set),) = self.calls(links)
        self.assertEqual((source, target), ("ws-k8s", "ws-gcp"))
        self.assertEqual((link_set.reference_type, link_set.description), (16, "Runs on"))
        self.assertEqual(link_set.target_owners, ["GCP"])
        self.assertEqual(len(link_set.links), 2)
        self.assertEqual(link_set.known_unresolved, [])

    def test_an_instance_the_inventory_lacks_deletes_no_link(self) -> None:
        gone = "projects/p/zones/z/instances/gone"
        self.pushed["Kubernetes"] = [cluster("k", "gcp", GKE_INSTANCE_ID, gone)]
        links = self.links(ON)
        links.reconcile(self.pushed, self.index)
        ((_, _, link_set),) = self.calls(links)
        self.assertEqual(link_set.known_unresolved, [f"k -> {gone}"])

    def test_the_flag_off_reconciles_nothing(self) -> None:
        links = self.links({})
        self.assertEqual(links.reconcile(self.pushed, self.index), 0)
        self.assertEqual(self.calls(links), [])

    def test_a_missing_reference_type_is_said_and_skipped(self) -> None:
        Config.KUBERNETES_CLOUD_REFERENCE_TYPE = None
        links = self.links(ON)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            self.assertEqual(links.reconcile(self.pushed, self.index), 0)
        self.assertIn("KUBERNETES_CLOUD_REFERENCE_TYPE", logs.output[0])
        self.assertEqual(self.calls(links), [])

    def test_nothing_happens_until_the_kubernetes_tree_is_pushed(self) -> None:
        del self.pushed["Kubernetes"]
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed, self.index), 0)
        self.assertEqual(self.calls(links), [])

    def test_nothing_happens_without_the_kubernetes_connector(self) -> None:
        self.connectors = [c for c in self.connectors if c.source_name != "Kubernetes"]
        links = self.links(ON)
        self.assertEqual(links.reconcile(self.pushed, self.index), 0)
        self.assertEqual(self.calls(links), [])

    def test_a_failing_environment_is_logged_and_never_raised(self) -> None:
        links = self.links(ON)
        as_mock(links.links.ardoq.reconcile_link_targets).side_effect = RuntimeError("x")
        with self.assertLogs(LOGGER, "WARNING") as logs:
            self.assertEqual(links.reconcile(self.pushed, self.index), 0)
        self.assertIn("Kubernetes cloud link reconciliation failed", "\n".join(logs.output))


def field_mask(paths: List[str]) -> SimpleNamespace:
    return SimpleNamespace(paths=paths)


def asset(name: str, asset_type: str) -> SimpleNamespace:
    return SimpleNamespace(
        name=name,
        asset_type=asset_type,
        display_name=name.rsplit("/", 1)[-1],
        location="us-central1-a",
        labels={},
        versioned_resources=[],
        tags=[],
        effective_tags=[],
    )


class TestClusterContents(ConfigSandbox):
    """Cloud Asset Inventory lists what runs inside a GKE cluster beside the
    project's own resources; the asset types here are the ones a live search
    returned on 2026-12-18."""

    INSIDE = (
        "k8s.io/Pod",
        "k8s.io/Node",
        "k8s.io/Namespace",
        "apps.k8s.io/DaemonSet",
        "rbac.authorization.k8s.io/ClusterRole",
        "admissionregistration.k8s.io/ValidatingWebhookConfiguration",
    )
    OUTSIDE = (
        "container.googleapis.com/Cluster",
        "container.googleapis.com/NodePool",
        "compute.googleapis.com/Instance",
        "notk8s.io/Thing",
        "k8s.io.example.com/Thing",
    )

    def setUp(self) -> None:
        super().setUp()
        masks = SimpleNamespace(FieldMask=field_mask)
        patcher = patch.object(gcp, "field_mask_pb2", masks)
        patcher.start()
        self.addCleanup(patcher.stop)

    def types_read(self, flags: Optional[FakeFlags]) -> List[str]:
        client = MagicMock()
        client.search_all_resources.return_value = iter(
            [
                asset(f"{GKE_CLUSTER_NAME}/k8s/{number}", kind)
                for number, kind in enumerate(self.INSIDE + self.OUTSIDE)
            ]
        )
        found = gcp.GCPConnector(client, "pay-project", flags=flags).fetch_data()
        return [str(record["assetType"]) for record in found]

    def test_what_runs_inside_a_cluster_is_recognised_by_its_api_group(self) -> None:
        for kind in self.INSIDE:
            self.assertTrue(gcp.in_cluster_asset(kind), kind)
        others: Tuple[object, ...] = (*self.OUTSIDE, None, 7, "")
        for other in others:
            self.assertFalse(gcp.in_cluster_asset(other), other)

    def test_with_its_own_flag_on_it_is_left_to_the_kubernetes_source(self) -> None:
        with self.assertLogs("ardoq_sync.connectors.gcp.GCPConnector", "INFO") as logs:
            self.assertEqual(self.types_read(FakeFlags(**EXCLUDED)), list(self.OUTSIDE))
        self.assertIn("Left 6 objects inside GKE clusters", "\n".join(logs.output))

    def test_with_its_flag_off_the_inventory_is_read_as_before(self) -> None:
        # The links' flag alone changes nothing in the inventory: an estate whose
        # Kubernetes source does not read a GKE cluster keeps what it had.
        for flags in (None, FakeFlags(), FakeFlags(**ON)):
            self.assertEqual(self.types_read(flags), list(self.INSIDE + self.OUTSIDE))

    def test_what_is_left_out_is_bounded_like_what_is_kept(self) -> None:
        client = MagicMock()
        client.search_all_resources.return_value = iter(
            [asset(f"{GKE_CLUSTER_NAME}/k8s/{number}", "k8s.io/Pod") for number in range(4)]
        )
        connector = gcp.GCPConnector(client, "pay-project", flags=FakeFlags(**EXCLUDED))
        with patch.object(gcp.GCPConnector, "MAX_RESOURCES", 3):
            with self.assertLogs("ardoq_sync.connectors.gcp.GCPConnector", "ERROR") as logs:
                with self.assertRaises(APIError) as raised:
                    connector.fetch_data()
        self.assertIn("more than 3 objects inside GKE clusters", str(raised.exception))
        self.assertIn("more than 3 objects inside GKE clusters", "\n".join(logs.output))


class TestManagedClustersOfAzure(unittest.TestCase):
    """AKS puts no cluster name on a scale set; the scale set sits in the resource
    group the cluster keeps its nodes in. The shapes are those read live."""

    def scale_set(
        self, group: object = "mc_rg-pay_aks-pay_eastus", azure_id: str = AKS_SCALE_SET
    ) -> ResourceNode:
        return aks_scale_set(group, azure_id)

    def managed(
        self,
        node_id: str = "az-aks",
        name: str = "aks-pay",
        subscription: str = "S1",
        properties: Optional[Dict[str, Any]] = None,
    ) -> ResourceNode:
        return aks_cluster(node_id, name, subscription, properties)

    def footing(self, vm: ResourceNode, *clusters: ResourceNode) -> Tuple[Any, ...]:
        found = footing(cluster("k", "azure", AKS_SCALE_SET), ("Azure", [vm, *clusters]))
        return (found.cluster_name, found.cluster)

    def test_the_scale_set_s_group_is_the_one_the_cluster_keeps_its_nodes_in(self) -> None:
        managed = self.managed()
        other = self.managed(
            "az-other", "aks-other", properties={"fqdn": "o.example", "nodeResourceGroup": "mc_o"}
        )
        self.assertEqual(self.footing(self.scale_set(), managed, other), ("aks-pay", managed))

    def test_the_group_is_the_one_the_cluster_itself_names(self) -> None:
        # An operator may name the node resource group; the cluster says which.
        custom = self.managed(properties={"fqdn": AKS_FQDN, "nodeResourceGroup": "RG-Nodes"})
        vm = self.scale_set("rg-nodes")
        self.assertEqual(self.footing(vm, custom), ("aks-pay", custom))
        # The service's usual name proves nothing where the cluster names none.
        unnamed = self.managed(properties={"fqdn": AKS_FQDN})
        self.assertEqual(self.footing(self.scale_set(), unnamed), (None, None))

    def test_a_group_no_cluster_names_or_two_fit_finds_no_cluster(self) -> None:
        self.assertEqual(self.footing(self.scale_set("rg-custom"), self.managed()), (None, None))
        self.assertEqual(self.footing(self.scale_set(None), self.managed()), (None, None))
        twice = (self.managed("a"), self.managed("b"))
        self.assertEqual(self.footing(self.scale_set(), *twice), (None, None))

    def test_a_cluster_of_another_subscription_is_not_the_scale_set_s(self) -> None:
        self.assertEqual(
            self.footing(self.scale_set(), self.managed(subscription="s2")), (None, None)
        )
        unplaced = self.scale_set(azure_id="aks-nodepool1-1-vmss")
        found = cloud_footing(
            cluster("k", "azure", "aks-nodepool1-1-vmss"),
            inventory(("Azure", [unplaced, self.managed()])),
        )
        assert found is not None
        self.assertIsNone(found.cluster)

    def test_an_instance_no_cluster_is_named_by_is_linked_alone(self) -> None:
        vm = make_node(
            "oci-vm",
            "oke-node",
            depth=2,
            source="OCI",
            resource_type="Instance",
            extra_fields={"oci_id": OKE_INSTANCE_ID},
        )
        found = footing(cluster("k", "oci", OKE_INSTANCE_ID), ("OCI", [vm]))
        self.assertEqual((found.targets, found.cluster_name), ((vm,), None))


class Refused(Exception):
    """What botocore raises when AWS refuses the caller, as Cloud Control answered
    live for a reader without ``eks:ListClusters``."""

    def __init__(self, code: object) -> None:
        super().__init__(f"An error occurred ({code}) when calling the ListResources operation")
        self.response = {"Error": {"Code": code}}


class TestManagedClustersOfAws(unittest.TestCase):
    LOGGER = "ardoq_sync.connectors.aws.AWSConnector"

    def connector(self, last: Any, flags: Optional[FakeFlags]) -> Tuple[aws.AWSConnector, Any]:
        client = MagicMock()
        good = MagicMock()
        good.paginate.return_value = []
        client.get_paginator.side_effect = [good] * len(aws.TARGET_RESOURCE_TYPES) + [last]
        return aws.AWSConnector(client, "us-east-2", flags=flags), client

    def test_the_cluster_type_is_listed_only_with_the_flag_on(self) -> None:
        self.assertEqual(aws.MANAGED_KUBERNETES_TYPES, ("AWS::EKS::Cluster",))
        for flags in (None, FakeFlags()):
            self.assertEqual(
                self.connector(None, flags)[0].resource_types(), aws.TARGET_RESOURCE_TYPES
            )
        on = self.connector(None, FakeFlags(**ON))[0].resource_types()
        self.assertEqual(on, (*aws.TARGET_RESOURCE_TYPES, "AWS::EKS::Cluster"))

    def test_a_reader_refused_the_clusters_fails_the_source(self) -> None:
        # Clusters that were not read must never pass for clusters that are gone:
        # the refusal seen live fails the source like any other type's failure.
        for error in (
            Refused("AccessDeniedException"),
            Refused("ThrottlingException"),
            Refused(7),
            RuntimeError("down"),
        ):
            with self.subTest(error=error):
                connector, _ = self.connector(error, FakeFlags(**ON))
                with self.assertLogs(self.LOGGER, "ERROR"):
                    with self.assertRaises(APIError) as raised:
                        connector.fetch_data()
                self.assertIn("AWS::EKS::Cluster", str(raised.exception))
        self.assertFalse(hasattr(aws, "access_denied"))

    def test_an_eks_cluster_stands_on_its_instance_and_names_its_cluster(self) -> None:
        vm, managed = eks_instance(), eks_cluster(name="pay (AWS)")
        node = cluster("k", "aws", EKS_INSTANCE_ID, server=EKS_ENDPOINT.lower() + "/")
        found = footing(node, ("AWS", [vm, managed]))
        self.assertEqual(found.targets, (managed, vm))
        self.assertEqual(found.cluster_name, "pay")
        # An inventory that lists no cluster cannot confirm the instance's mark:
        # nothing is linked and no cluster is named.
        self.assertEqual(
            stamp_cloud_footing("Kubernetes", [node], inventory(("AWS", [vm])), True), 0
        )
        self.assertNotIn("cloud_cluster_name", own_fields(node))
        self.assertEqual(own_fields(node)["cloud_nodes_linked"], 0)
        self.assertEqual(own_fields(node)["cloud_link_status"], NOT_CONFIRMED)

    def test_the_endpoint_is_read_by_the_cluster_s_own_read_and_kept(self) -> None:
        # Seen live as the reader: Cloud Control lists a cluster by its name alone,
        # and the read of the cluster itself returns the endpoint among its properties.
        self.assertIn("AWS::EKS::Cluster", aws.DETAIL_READ_TYPES)
        listing = MagicMock()
        listing.paginate.return_value = [
            {"ResourceDescriptions": [{"Identifier": "pay", "Properties": '{"Name": "pay"}'}]}
        ]
        connector, client = self.connector(listing, FakeFlags(**ON))
        described = {
            "Name": "pay",
            "Arn": "arn:aws:eks:us-east-2:111122223333:cluster/pay",
            "Endpoint": EKS_ENDPOINT,
            "CertificateAuthorityData": "x" * 1500,
            "CertificateAuthority": {"Data": "x" * 1500},
            "ResourcesVpcConfig": {"EndpointPublicAccess": True, "EndpointPrivateAccess": False},
            "RoleArn": "arn:aws:iam::111122223333:role/pay-cluster",
            "Tags": [{"Key": "purpose", "Value": "test"}],
            "Version": "1.37",
        }
        client.get_resource.return_value = {
            "ResourceDescription": {"Identifier": "pay", "Properties": json.dumps(described)}
        }
        records = connector.fetch_data()
        client.get_resource.assert_called_once_with(TypeName="AWS::EKS::Cluster", Identifier="pay")
        instance = {
            "TypeName": "AWS::EC2::Instance",
            "Identifier": EKS_INSTANCE_ID,
            "Properties": {
                "InstanceId": EKS_INSTANCE_ID,
                "Tags": [
                    {"Key": "aws:eks:cluster-name", "Value": "pay"},
                    {"Key": "eks:cluster-name", "Value": "pay"},
                    {"Key": "eks:nodegroup-name", "Value": "pool-a"},
                ],
            },
        }
        tree = connector.resource_tree_from([instance, *records])
        managed = next(n for n in tree if n.resource_type == "AWS-EKS-Cluster" and n.depth == 2)
        self.assertEqual(
            managed.extra_fields[CONTROL_PLANE_FIELD],
            {"endpoints": ["0123456789abcdef.gr7.us-east-2.eks.amazonaws.com:443"]},
        )
        for server, linked in (
            (EKS_ENDPOINT, True),
            (EKS_ENDPOINT + ":443/", True),
            ("https://attacker.example.com", False),
        ):
            found = footing(cluster("k", "aws", EKS_INSTANCE_ID, server=server), ("AWS", tree))
            self.assertEqual(found.cluster is managed, linked, server)
            self.assertEqual(len(found.targets), 2 if linked else 0, server)
        # As the listing alone gives it, the cluster confirms nothing.
        listed = connector.resource_tree_from(
            [instance, {"TypeName": "AWS::EKS::Cluster", "Identifier": "pay", "Properties": {}}]
        )
        self.assertNotIn(CONTROL_PLANE_FIELD, listed[-1].extra_fields)
        found = footing(cluster("k", "aws", EKS_INSTANCE_ID), ("AWS", listed))
        self.assertEqual((found.targets, found.unconfirmed), ((), (EKS_INSTANCE_ID,)))

    def test_only_the_reserved_aws_tag_names_the_cluster(self) -> None:
        # ``eks:cluster-name`` and ``Name`` are tags anyone may set; ``aws:`` keys
        # are AWS's own.
        vm = eks_instance({"eks:cluster-name": "pay", "Name": "pay", "alpha.eksctl.io": "pay"})
        found = footing(cluster("k", "aws", EKS_INSTANCE_ID), ("AWS", [vm, eks_cluster()]))
        self.assertEqual((found.cluster_name, found.cluster), (None, None))
        self.assertEqual(found.targets, (vm,))

    def test_a_cluster_of_another_region_is_not_the_instance_s(self) -> None:
        node = cluster("k", "aws", EKS_INSTANCE_ID, server=EKS_ENDPOINT)
        far = eks_cluster(region="eu-west-1")
        found = footing(node, ("AWS", [eks_instance(), far]))
        self.assertEqual((found.cluster_name, found.cluster, found.targets), (None, None, ()))
        near = eks_cluster(node_id="aws-near")
        self.assertIs(footing(node, ("AWS", [eks_instance(), far, near])).cluster, near)
        nowhere = footing(node, ("AWS", [eks_instance(region=""), eks_cluster(region="")]))
        self.assertIsNone(nowhere.cluster)

    def test_a_managed_cluster_with_no_endpoint_held_confirms_nothing(self) -> None:
        node = cluster("k", "aws", EKS_INSTANCE_ID)
        for endpoint in (None, "", "not an address/with/a/path"):
            bare = eks_cluster(endpoint=endpoint)
            found = footing(node, ("AWS", [eks_instance(), bare]))
            self.assertEqual((found.cluster, found.targets), (None, ()), endpoint)
            self.assertEqual(found.unconfirmed, (EKS_INSTANCE_ID,))
        odd = eks_cluster()
        odd.extra_fields[CONTROL_PLANE_FIELD] = "text"
        self.assertIsNone(footing(node, ("AWS", [eks_instance(), odd])).cluster)
        odd.extra_fields[CONTROL_PLANE_FIELD] = {"endpoints": "text"}
        self.assertIsNone(footing(node, ("AWS", [eks_instance(), odd])).cluster)
        # A cluster with no server recorded cannot be any managed cluster.
        unknown = cluster("k", "aws", EKS_INSTANCE_ID, server="")
        self.assertIsNone(footing(unknown, ("AWS", [eks_instance(), eks_cluster()])).cluster)


class TestForeignClaims(unittest.TestCase):
    """A cluster read from one server whose nodes name the instances of another
    cluster: on every provider nothing is linked, no cluster is named, the
    instances are unresolved and the cluster says it was not confirmed."""

    ATTACKER = "https://attacker.example.com"

    def refused(
        self, provider: str, instance_id: str, source: str, tree: List[ResourceNode]
    ) -> None:
        node = cluster("k8s-attacker", provider, instance_id, server=self.ATTACKER)
        read = inventory((source, tree))
        found = cloud_footing(node, read)
        assert found is not None
        self.assertEqual((found.targets, found.cluster_name), ((), None))
        self.assertEqual(found.unconfirmed, (instance_id,))
        self.assertEqual(stamp_cloud_footing("Kubernetes", [node], read, True), 0)
        self.assertEqual(own_fields(node)["cloud_link_status"], NOT_CONFIRMED)
        self.assertEqual(own_fields(node)["cloud_nodes_linked"], 0)
        self.assertNotIn("cloud_cluster_name", own_fields(node))
        # Whether or not a reference type is set, the status is the same.
        stamp_cloud_footing("Kubernetes", [node], read, False)
        self.assertEqual(own_fields(node)["cloud_link_status"], NOT_CONFIRMED)
        plan = cloud_link_plans([node], read, workspace_of)[WORKSPACES[source]]
        self.assertEqual(plan.links, [])
        self.assertEqual(plan.unresolved, [f"k8s-attacker -> {instance_id}"])

    def test_a_foreign_cluster_inherits_no_gke_cluster(self) -> None:
        self.refused("gcp", GKE_INSTANCE_ID, "GCP", [gke_instance(), gke_cluster()])

    def test_a_foreign_cluster_inherits_no_aks_cluster(self) -> None:
        self.refused("azure", AKS_SCALE_SET, "Azure", [aks_scale_set(), aks_cluster()])
        # A scale set with no tag at all is still the cluster's by its group.
        bare = aks_scale_set(tags={})
        self.refused("azure", AKS_SCALE_SET, "Azure", [bare, aks_cluster()])

    def test_an_instance_is_dropped_when_the_endpoint_disproves_the_claim(self) -> None:
        self.refused("aws", EKS_INSTANCE_ID, "AWS", [eks_instance(), eks_cluster()])

    def test_an_inventory_that_holds_no_endpoint_fails_closed(self) -> None:
        # Read from the right server, and still not confirmed: nothing says so.
        for provider, instance_id, source, tree in (
            ("gcp", GKE_INSTANCE_ID, "GCP", [gke_instance(), gke_cluster(document={})]),
            (
                "azure",
                AKS_SCALE_SET,
                "Azure",
                [aks_scale_set(), aks_cluster(properties={"nodeResourceGroup": AKS_NODE_GROUP})],
            ),
            ("aws", EKS_INSTANCE_ID, "AWS", [eks_instance(), eks_cluster(endpoint=None)]),
        ):
            with self.subTest(provider=provider):
                node = cluster("k", provider, instance_id)
                found = footing(node, (source, tree))
                self.assertEqual((found.targets, found.cluster_name), ((), None))
                self.assertEqual(found.unconfirmed, (instance_id,))

    def test_a_label_alone_names_no_managed_cluster(self) -> None:
        # ``goog-k8s-cluster-name`` can be set by whoever may label an instance:
        # a virtual machine labelled as cluster pay's is linked only to a cluster
        # read from pay's own address.
        labelled = gke_instance("gcp-labelled")
        tree = [labelled, gke_cluster()]
        self.refused("gcp", GKE_INSTANCE_ID, "GCP", tree)
        own = footing(cluster("k", "gcp", GKE_INSTANCE_ID), ("GCP", tree))
        self.assertEqual(own.targets, (tree[1], labelled))

    def test_instances_of_no_managed_cluster_are_linked_on_the_nodes_word(self) -> None:
        vm = plain_instance()
        node = cluster("kubeadm", "gcp", PLAIN_INSTANCE_ID, server=self.ATTACKER)
        read = inventory(("GCP", [vm, gke_instance(), gke_cluster()]))
        found = cloud_footing(node, read)
        assert found is not None
        self.assertEqual((found.targets, found.cluster, found.unconfirmed), ((vm,), None, ()))
        self.assertEqual(stamp_cloud_footing("Kubernetes", [node], read, True), 1)
        self.assertEqual(own_fields(node)["cloud_link_status"], LINKED_ON_WORD)
        self.assertNotIn("cloud_cluster_name", own_fields(node))
        plan = cloud_link_plans([node], read, workspace_of)["ws-gcp"]
        self.assertEqual([link.target.id for link in plan.links], ["gcp-plain"])
        self.assertEqual(plan.unresolved, [])
        stamp_cloud_footing("Kubernetes", [node], read, False)
        self.assertEqual(own_fields(node)["cloud_link_status"], FOUND_NOT_LINKED)
        # One node on a managed cluster's instance, and the plain one is not
        # linked either: the cluster is not what its nodes say.
        mixed = cluster("m", "gcp", PLAIN_INSTANCE_ID, GKE_INSTANCE_ID, server=self.ATTACKER)
        found = cloud_footing(mixed, read)
        assert found is not None
        self.assertEqual(found.targets, ())
        self.assertEqual(found.unconfirmed, (PLAIN_INSTANCE_ID, GKE_INSTANCE_ID))


class TestInstanceLookup(unittest.TestCase):
    def test_a_resource_that_shares_an_instance_s_id_hides_nothing(self) -> None:
        # A bucket named as the instance, earlier in the tree.
        bucket = eks_instance(kind="AWS-S3-Bucket")
        bucket.id = "aws-bucket"
        vm, managed = eks_instance(), eks_cluster()
        read = inventory(("AWS", [bucket, vm, managed]))
        self.assertIs(read.index.discovered("aws", EKS_INSTANCE_ID), bucket)
        self.assertIs(read.instance("aws", EKS_INSTANCE_ID.upper()), vm)
        node = cluster("k", "aws", EKS_INSTANCE_ID)
        found = cloud_footing(node, read)
        assert found is not None
        self.assertEqual((found.targets, found.missing), ((managed, vm), ()))
        stamp_cloud_footing("Kubernetes", [node], read, True)
        self.assertEqual(own_fields(node)["cloud_link_status"], LINKED)
        self.assertIsNone(read.instance("aws", "i-0000000000000000"))
        self.assertIsNone(inventory(("OCI", [])).instance("oci", "x"))

    def test_a_google_instance_is_found_by_its_name_without_the_service(self) -> None:
        read = inventory(("GCP", [gke_instance()]))
        self.assertIsNotNone(read.instance("gcp", GKE_INSTANCE_ID))
        self.assertIsNotNone(read.instance("gcp", GKE_INSTANCE_NAME))


class TestOtherFeaturesNodes(unittest.TestCase):
    """A cloud tree also holds nodes that are no resource of the cloud: a security
    finding (ADR 0048) and the internet (ADR 0049). Neither is a machine, a
    managed cluster or the end of a link, whatever it carries."""

    CASES = (
        ("gcp", GKE_INSTANCE_ID, "GCP", gke_instance, gke_cluster),
        ("aws", EKS_INSTANCE_ID, "AWS", eks_instance, eks_cluster),
        ("azure", AKS_SCALE_SET, "Azure", aks_scale_set, aks_cluster),
    )

    @staticmethod
    def posing(node: ResourceNode, kind: str) -> ResourceNode:
        """``node`` with everything it carries, typed as ``kind``."""
        return replace(node, id=f"{node.id}-{kind}", resource_type=kind)

    def test_neither_is_an_instance_a_managed_cluster_or_a_link_target(self) -> None:
        for provider, instance_id, source, make_instance, make_cluster in self.CASES:
            vm, managed = make_instance(), make_cluster()
            others = [
                self.posing(node, kind)
                for kind in (FINDING_TYPE, INTERNET_RESOURCE_TYPE)
                for node in (vm, managed)
            ]
            with self.subTest(provider=provider, held="beside the resources"):
                read = inventory((source, [*others, vm, managed]))
                self.assertIs(read.instance(provider, instance_id), vm)
                self.assertEqual(read.managed_clusters(provider), [managed])
                node = cluster("k", provider, instance_id)
                found = cloud_footing(node, read)
                assert found is not None
                self.assertEqual(found.targets, (managed, vm))
                plan = cloud_link_plans([node], read, lambda _: "ws")["ws"]
                self.assertEqual({id(link.target) for link in plan.links}, {id(vm), id(managed)})
            with self.subTest(provider=provider, held="alone"):
                read = inventory((source, others))
                self.assertIsNone(read.instance(provider, instance_id))
                self.assertEqual(read.managed_clusters(provider), [])
                node = cluster("k", provider, instance_id)
                stamp_cloud_footing("Kubernetes", [node], read, True)
                self.assertEqual(own_fields(node)["cloud_link_status"], NOT_IN_INVENTORY)
                self.assertEqual(own_fields(node)["cloud_nodes_linked"], 0)
                plan = cloud_link_plans([node], read, lambda _: "ws")["ws"]
                self.assertEqual(plan.links, [])


class TestScorecardLeavesTheFootingAlone(unittest.TestCase):
    def test_no_scoring_rule_reads_a_cluster_s_footing(self) -> None:
        # The link status says how much evidence ties a cluster to its machines,
        # not how well the cluster is run: no rule of ADR 0050 scores it.
        rules_file = Path(aws.__file__).parents[1] / "architecture" / "scorecard_rules.json"
        rules = json.loads(rules_file.read_text(encoding="ascii"))["rules"]
        self.assertTrue(rules)
        for rule in rules:
            self.assertNotIn(rule["field"], KUBERNETES_CLUSTER_ATTRIBUTES, rule["id"])
            self.assertFalse(rule["field"].startswith(CLUSTER_FIELD), rule["id"])
            applies = rule.get("appliesTo", {}).get("resourceTypes", [])
            self.assertNotIn("KubernetesCluster", applies, rule["id"])


class TestEveryNode(unittest.TestCase):
    def test_nodes_that_name_no_instance_are_counted(self) -> None:
        nodes = [
            gke_node("a"),
            kube_node("gce://Pay-Project/us-central1-a/b", {}),
            kube_node("", {}),
            # A Fargate node, as EKS writes one: no instance stands under it.
            kube_node("aws:///us-east-2a/1a2b3c4d5e-6f/fargate-ip-10-0-0-1", {}),
            kube_node(None, {}),
        ]
        facts = node_facts(nodes)
        self.assertEqual((facts["cloud_nodes_total"], facts["cloud_nodes_unnamed"]), (1, 4))
        self.assertNotIn("cloud_nodes_unnamed", node_facts([gke_node("a"), gke_node("b")]))
        # A cluster on no cloud at all says nothing of it.
        self.assertNotIn("cloud_nodes_unnamed", node_facts([kube_node("kind://x", {})]))

    def test_a_cluster_with_nodes_that_name_no_instance_is_partly_linked(self) -> None:
        read = inventory(("GCP", [gke_instance(), gke_cluster()]))
        node = cluster("k", "gcp", GKE_INSTANCE_ID, cloud_nodes_unnamed=4)
        stamp_cloud_footing("Kubernetes", [node], read, True)
        self.assertEqual(own_fields(node)["cloud_link_status"], PARTLY_LINKED)
        self.assertEqual(own_fields(node)["cloud_nodes_linked"], 1)
        # Such a node holds no link, so it keeps none from being deleted.
        self.assertEqual(cloud_link_plans([node], read, workspace_of)["ws-gcp"].unresolved, [])
        whole = cluster("w", "gcp", GKE_INSTANCE_ID, cloud_nodes_unnamed=0)
        stamp_cloud_footing("Kubernetes", [whole], read, True)
        self.assertEqual(own_fields(whole)["cloud_link_status"], LINKED)


class TestAddresses(unittest.TestCase):
    def test_one_server_written_two_ways_is_one_address(self) -> None:
        host = "0123456789abcdef.gr7.us-east-2.eks.amazonaws.com:443"
        for written in (
            EKS_ENDPOINT,
            EKS_ENDPOINT + ":443",
            EKS_ENDPOINT.lower() + "/",
            f"  {EKS_ENDPOINT}:443/ ",
            EKS_ENDPOINT[len("https://") :],
            EKS_ENDPOINT[len("https://") :] + ".",
        ):
            self.assertEqual(address(written), host, written)
        self.assertEqual(address(GKE_ENDPOINT), "203.0.113.10:443")
        self.assertEqual(address("https://203.0.113.10:6443"), "203.0.113.10:6443")
        self.assertEqual(address("2001:db8::1"), "2001:db8::1:443")
        self.assertEqual(address("https://[2001:db8::1]:8443"), "2001:db8::1:8443")
        self.assertEqual(address("http://k.example"), "k.example:80")
        self.assertNotEqual(address("https://k.example:6443"), address("https://k.example"))

    def test_what_is_no_server_s_address_is_none(self) -> None:
        nothing: Tuple[object, ...] = (
            None,
            7,
            "",
            "  ",
            "https://",
            "ftp://k.example",
            "https://k.example/k8s/clusters/c-1",
            "https://k.example?x=1",
            "https://k.example#x",
            "https://user@k.example",
            "https://k.example:port",
            "https://[::1",
            "x" * 600,
        )
        for value in nothing:
            self.assertEqual(address(value), "", value)
        longest = "x" * (MAX_ADDRESS - len(".example")) + ".example"
        self.assertEqual(address(longest), longest + ":443")
        self.assertEqual(address("x" + longest), "")

    def test_the_field_holds_addresses_and_the_node_group(self) -> None:
        held = control_plane([EKS_ENDPOINT, EKS_ENDPOINT + ":443", None, "a/b"], " RG-Nodes ")
        self.assertEqual(
            held,
            {
                "endpoints": ["0123456789abcdef.gr7.us-east-2.eks.amazonaws.com:443"],
                "node_resource_group": "rg-nodes",
            },
        )
        self.assertEqual(control_plane([], None), {})
        self.assertEqual(len(control_plane(f"h{n}.example" for n in range(20))["endpoints"]), 8)
        self.assertEqual(held_endpoints({CONTROL_PLANE_FIELD: held}), tuple(held["endpoints"]))
        self.assertEqual(held_node_group({CONTROL_PLANE_FIELD: held}), "rg-nodes")
        for odd in ({}, {CONTROL_PLANE_FIELD: "x"}, {CONTROL_PLANE_FIELD: {"endpoints": [7, ""]}}):
            self.assertEqual((held_endpoints(odd), held_node_group(odd)), ((), ""))

    def test_each_provider_s_own_fields_are_read(self) -> None:
        self.assertEqual(aws_control_plane({"Name": "pay"}), {})
        self.assertEqual(
            azure_control_plane(
                {"fqdn": AKS_FQDN, "privateFQDN": "p.privatelink.eastus.azmk8s.io", "x": 1}
            )["endpoints"],
            [f"{AKS_FQDN}:443", "p.privatelink.eastus.azmk8s.io:443"],
        )
        document = {
            "endpoint": GKE_ENDPOINT,
            "privateClusterConfig": {"privateEndpoint": "10.0.0.2", "publicEndpoint": GKE_ENDPOINT},
            "controlPlaneEndpointsConfig": {
                "dnsEndpointConfig": {"endpoint": "gke-1a2b.us-central1.gke.goog"},
                "ipEndpointsConfig": "text",
            },
        }
        self.assertEqual(
            gcp_control_plane(document)["endpoints"],
            ["203.0.113.10:443", "10.0.0.2:443", "gke-1a2b.us-central1.gke.goog:443"],
        )

    def test_a_server_written_with_its_port_is_the_managed_cluster_s(self) -> None:
        vm, managed = eks_instance(), eks_cluster()
        for server in (EKS_ENDPOINT + ":443", EKS_ENDPOINT.upper().replace("HTTPS", "https") + "/"):
            node = cluster("k", "aws", EKS_INSTANCE_ID, server=server)
            self.assertIs(footing(node, ("AWS", [vm, managed])).cluster, managed, server)
        # The AKS kubeconfig names the port; the inventory holds the bare name.
        tree = [aks_scale_set(), aks_cluster()]
        found = footing(cluster("k", "azure", AKS_SCALE_SET, server=AKS_SERVER), ("Azure", tree))
        self.assertIs(found.cluster, tree[1])

    def test_a_zonal_cluster_with_nodes_in_another_zone_of_its_region_is_found(self) -> None:
        other_zone = "projects/pay-project/zones/us-central1-b/instances/gke-pay-default-pool-9z"
        vm = gke_instance(full_name="//compute.googleapis.com/" + other_zone)
        managed = gke_cluster()
        found = footing(cluster("k", "gcp", other_zone), ("GCP", [vm, managed]))
        self.assertEqual(found.targets, (managed, vm))
        regional = gke_cluster(
            full_name=GKE_CLUSTER_NAME.replace("zones/us-central1-a", "locations/us-central1")
        )
        self.assertIs(
            footing(cluster("k", "gcp", other_zone), ("GCP", [vm, regional])).cluster, regional
        )


class TestControlPlaneIsKept(ConfigSandbox):
    """Each cloud source keeps a managed cluster's addresses only with the flag
    on, from the read it already makes."""

    AKS_PROPERTIES = {
        # The keys the live cluster's record held on 2026-12-18.
        "fqdn": AKS_FQDN,
        "azurePortalFQDN": "aks-pay-dns-1a2b3c4d.portal.hcp.eastus.azmk8s.io",
        "nodeResourceGroup": AKS_NODE_GROUP,
        "kubernetesVersion": "1.36",
        "agentPoolProfiles": [{"name": "nodepool1"}],
    }

    def azure_tree(self, flags: Optional[FakeFlags]) -> List[ResourceNode]:
        client = MagicMock()
        client.resources.return_value = SimpleNamespace(
            data=[
                {
                    "id": "/subscriptions/S1/resourceGroups/RG-pay/providers/"
                    "Microsoft.ContainerService/managedClusters/aks-pay",
                    "name": "aks-pay",
                    "type": "Microsoft.ContainerService/managedClusters",
                    "location": "eastus",
                    "resourceGroup": "rg-pay",
                    "tags": {},
                    "properties": dict(self.AKS_PROPERTIES),
                },
                {
                    "id": "/subscriptions/S1/resourceGroups/MC_rg-pay_aks-pay_eastus/providers/"
                    "Microsoft.Compute/virtualMachineScaleSets/aks-nodepool1-1-vmss",
                    "name": "aks-nodepool1-1-vmss",
                    "type": "microsoft.compute/virtualmachinescalesets",
                    "location": "eastus",
                    "resourceGroup": "mc_rg-pay_aks-pay_eastus",
                    "tags": {"aks-managed-poolName": "nodepool1"},
                    "properties": {"fqdn": "not-a-cluster.example"},
                },
            ],
            skip_token=None,
        )
        with (
            patch.object(azure, "QueryRequest", MagicMock()),
            patch.object(azure, "QueryRequestOptions", MagicMock()),
        ):
            return azure.AzureConnector(client, "s1", flags=flags).fetch_resource_tree()

    def test_azure_keeps_the_fqdn_and_the_node_resource_group(self) -> None:
        tree = self.azure_tree(FakeFlags(**ON))
        held = [n.extra_fields.get(CONTROL_PLANE_FIELD) for n in tree if n.depth == 2]
        self.assertEqual(
            held,
            [
                {
                    "endpoints": [f"{AKS_FQDN}:443"],
                    "node_resource_group": "mc_rg-pay_aks-pay_eastus",
                },
                None,
            ],
        )
        node = cluster("k", "azure", AKS_SCALE_SET)
        found = footing(node, ("Azure", tree))
        self.assertEqual((found.cluster_name, len(found.targets)), ("aks-pay", 2))
        foreign = cluster("f", "azure", AKS_SCALE_SET, server="https://attacker.example.com")
        self.assertEqual(footing(foreign, ("Azure", tree)).targets, ())
        for flags in (None, FakeFlags()):
            off = self.azure_tree(flags)
            self.assertFalse(any(CONTROL_PLANE_FIELD in n.extra_fields for n in off))

    def test_what_exposure_and_the_data_stamps_read_keeps_its_shape(self) -> None:
        # Network exposure (ADR 0049) judges the same trees and the data stamps
        # (ADR 0051) are laid over them: this flag adds the cluster's addresses
        # and changes nothing else either of them reads or writes.
        others = {FF_FEATURE_NETWORK_EXPOSURE: True, FF_FEATURE_DATA_ARCHITECTURE: True}
        builders: Tuple[Callable[[FakeFlags], List[ResourceNode]], ...] = (
            self.azure_tree,
            lambda flags: self.gcp_tree(flags, GKE_DOCUMENT),
            self.aws_tree,
        )
        for build in builders:
            without, with_links = build(FakeFlags(**others)), build(FakeFlags(**others, **ON))
            for tree in (without, with_links):
                stamp_data_architecture(tree, default_rules())
            kept = [node for node in with_links if CONTROL_PLANE_FIELD in node.extra_fields]
            self.assertEqual(len(kept), 1)
            for node in kept:
                del node.extra_fields[CONTROL_PLANE_FIELD]
            # AWS lists its managed clusters only with the flag on: they are the
            # one thing more in its tree.
            rest = [node for node in with_links if node.resource_type != "AWS-EKS-Cluster"]
            self.assertEqual(rest, [n for n in without if n.resource_type != "AWS-EKS-Cluster"])
            self.assertFalse(any(CONTROL_PLANE_FIELD in node.extra_fields for node in without))

    def aws_tree(self, flags: FakeFlags) -> List[ResourceNode]:
        records = [
            {
                "TypeName": "AWS::EC2::Instance",
                "Identifier": EKS_INSTANCE_ID,
                "Properties": {
                    "InstanceId": EKS_INSTANCE_ID,
                    "Tags": [{"Key": "aws:eks:cluster-name", "Value": "pay"}],
                },
            },
            {
                "TypeName": "AWS::EKS::Cluster",
                "Identifier": "pay",
                "Properties": {"Name": "pay", "Endpoint": EKS_ENDPOINT},
            },
            {"TypeName": "AWS::S3::Bucket", "Identifier": "b", "Properties": {"BucketName": "b"}},
        ]
        if not links_on(flags):
            records = [record for record in records if record["TypeName"] != "AWS::EKS::Cluster"]
        return aws.AWSConnector(MagicMock(), "us-east-2", flags=flags).resource_tree_from(records)

    def test_a_cluster_just_made_is_not_confirmed_by_its_ip_address(self) -> None:
        # Seen live: for half a minute Cloud Asset search held the document
        # without the cluster's IP addresses. Nothing is linked until they are there.
        tree = self.gcp_tree(FakeFlags(**ON), GKE_DOCUMENT_BEFORE_ITS_ADDRESSES)
        held = [n.extra_fields.get(CONTROL_PLANE_FIELD) for n in tree if n.depth == 2]
        self.assertEqual(held, [{"endpoints": [f"{GKE_DNS_ENDPOINT}:443"]}, None])
        node = cluster("k", "gcp", GKE_INSTANCE_ID)
        stamp_cloud_footing("Kubernetes", [node], inventory(("GCP", tree)), True)
        self.assertEqual(own_fields(node)["cloud_link_status"], NOT_CONFIRMED)
        self.assertEqual(footing(node, ("GCP", tree)).targets, ())

    def gcp_tree(self, flags: Optional[FakeFlags], document: Any) -> List[ResourceNode]:
        managed = asset(GKE_CLUSTER_NAME, "container.googleapis.com/Cluster")
        managed.versioned_resources = [SimpleNamespace(version="v1", resource=document)]
        vm = asset(GKE_INSTANCE_NAME, "compute.googleapis.com/Instance")
        vm.labels = {"goog-k8s-cluster-name": "pay"}
        vm.versioned_resources = [SimpleNamespace(version="v1", resource={"endpoint": "9.9.9.9"})]
        client = MagicMock()
        client.search_all_resources.return_value = iter([managed, vm])
        masks = SimpleNamespace(FieldMask=field_mask)
        with patch.object(gcp, "field_mask_pb2", masks):
            return gcp.GCPConnector(client, "pay-project", flags=flags).fetch_resource_tree()

    def test_google_cloud_keeps_the_cluster_s_endpoints(self) -> None:
        document = GKE_DOCUMENT
        tree = self.gcp_tree(FakeFlags(**ON), document)
        held = [n.extra_fields.get(CONTROL_PLANE_FIELD) for n in tree if n.depth == 2]
        self.assertEqual(held, [{"endpoints": GKE_ADDRESSES}, None])
        for server in (GKE_SERVER, f"https://{GKE_DNS_ENDPOINT}", "https://10.128.0.6:443"):
            found = footing(cluster("k", "gcp", GKE_INSTANCE_ID, server=server), ("GCP", tree))
            self.assertEqual((found.cluster_name, len(found.targets)), ("pay", 2), server)
        foreign = cluster("f", "gcp", GKE_INSTANCE_ID, server="https://attacker.example.com")
        self.assertEqual(footing(foreign, ("GCP", tree)).targets, ())
        for flags in (None, FakeFlags()):
            off = self.gcp_tree(flags, document)
            self.assertFalse(any(CONTROL_PLANE_FIELD in n.extra_fields for n in off))
        # A record without the cluster's document holds no address.
        documents: Tuple[object, ...] = ({}, "text")
        for empty in documents:
            bare = self.gcp_tree(FakeFlags(**ON), empty)
            self.assertFalse(any(CONTROL_PLANE_FIELD in n.extra_fields for n in bare))
            self.assertEqual(
                footing(cluster("k", "gcp", GKE_INSTANCE_ID), ("GCP", bare)).targets, ()
            )


class TestOwnFields(ConfigSandbox):
    """The cluster's fields are the feature's own, addressed by a path no tag can
    supply, and wanted only with the feature's product on."""

    FIELDS = set(KUBERNETES_ATTRIBUTE_FIELDS.values())

    def test_every_attribute_is_a_path_of_the_cluster_s_one_field(self) -> None:
        self.assertEqual(self.FIELDS, KUBERNETES_FIELD_NAMES)
        self.assertEqual(len(self.FIELDS), len(KUBERNETES_ATTRIBUTE_FIELDS))
        for key, name in KUBERNETES_ATTRIBUTE_FIELDS.items():
            self.assertTrue(key.startswith(CLUSTER_FIELD + "."), key)
            self.assertTrue(name.startswith("Kubernetes_"), name)
            self.assertEqual(DEFAULT_ATTRIBUTE_REGISTRY[key], name)
        for bare in ("distribution", "node_pools", "cloud_cluster_name", "kubernetes_version"):
            self.assertNotIn(bare, DEFAULT_ATTRIBUTE_REGISTRY)

    def test_the_cluster_s_fields_are_its_own_and_no_other_source_s(self) -> None:
        carried = field_sources()
        for name in self.FIELDS:
            self.assertEqual(carried[name], ("Kubernetes",), name)
        for shared in ("Cloud_Provider", "Cloud_Link_Status"):
            self.assertNotIn("Kubernetes", carried[shared])
        for source in ("AWS", "GCP", "Azure", "OCI", "TerraformCloud"):
            self.assertEqual(ArdoqModelMapper.default_owned_fields(source) & self.FIELDS, set())

    def test_with_the_flag_off_the_sync_neither_writes_nor_empties_the_fields(self) -> None:
        registry, defaults = RegistryManager.merged_attributes({})
        full = EngineSettings(attribute_registry=registry, attribute_registry_defaults=defaults)
        owned = ArdoqModelMapper.default_owned_fields
        self.assertEqual(owned("Kubernetes", full) & self.FIELDS, self.FIELDS)
        self.assertIn(
            (FF_FEATURE_KUBERNETES_CLOUD_LINKS, tuple(KUBERNETES_ATTRIBUTE_FIELDS)), GATED_DEFAULTS
        )
        for flags in (FakeFlags(), FakeFlags(**EXCLUDED)):
            off = ardoq_settings(flags, full)
            self.assertEqual(owned("Kubernetes", off) & self.FIELDS, set())
            self.assertEqual(ArdoqModelMapper.owned_fields(off) & self.FIELDS, set())
            self.assertEqual(set(off.attribute_registry.values()) & self.FIELDS, set())
            self.assertEqual(set(off.attribute_registry) & set(KUBERNETES_ATTRIBUTE_FIELDS), set())
        on = ardoq_settings(FakeFlags(**ON), full)
        self.assertEqual(owned("Kubernetes", on) & self.FIELDS, self.FIELDS)
        # A field an operator's own registry maps stays the operator's.
        key = "kubernetes_cluster.distribution"
        registry, defaults = RegistryManager.merged_attributes({key: "Kubernetes_Distribution"})
        mapped = EngineSettings(attribute_registry=registry, attribute_registry_defaults=defaults)
        self.assertIn(key, ardoq_settings(FakeFlags(), mapped).attribute_registry)

    def test_a_tag_named_as_a_cluster_attribute_publishes_no_field(self) -> None:
        tagged = make_node(
            "vm",
            "vm",
            source="AWS",
            resource_type="AWS-EC2-Instance",
            extra_fields={
                "tags": {
                    "distribution": "EKS",
                    "kubernetes_version": "v9",
                    "node_pools": "x",
                    "kubernetes_cluster.distribution": "EKS",
                    "kubernetes_cluster.cloud_link_status": "Linked",
                },
                "labels": {"kubernetes_cluster.cloud_cluster_name": "pay"},
            },
        )
        # A mapper that withholds no default, so a field a tag reached would show:
        # the cluster's own field does.
        registry, _ = RegistryManager.merged_attributes({})
        mapper = ArdoqModelMapper(
            EngineSettings(attribute_registry=registry, attribute_registry_defaults=frozenset())
        )
        own = mapper._build_mapped_fields(cluster("k", "aws", EKS_INSTANCE_ID, distribution="EKS"))
        self.assertEqual(own["Kubernetes_Distribution"], "EKS")
        mapped = mapper._build_mapped_fields(tagged)
        self.assertEqual(set(mapped) & self.FIELDS, set())
        flat = ArdoqModelMapper._flatten_extra_fields(tagged.extra_fields)
        self.assertEqual(flat["tags.kubernetes_cluster.distribution"], "EKS")
        self.assertEqual(flat["distribution"], "EKS")
        self.assertNotIn("kubernetes_cluster.distribution", flat)
        # The cluster's own field is what the path names, whatever a tag says.
        node = cluster("k", "aws", EKS_INSTANCE_ID, distribution="EKS")
        node.extra_fields["tags"] = {"kubernetes_cluster.distribution": "forged"}
        flat = ArdoqModelMapper._flatten_extra_fields(node.extra_fields)
        self.assertEqual(flat["kubernetes_cluster.distribution"], "EKS")

    def test_the_product_is_switched_on_by_the_feature_s_flag(self) -> None:
        self.assertIn(PRODUCT_KUBERNETES, SERVICENOW_PRODUCTS)
        self.assertIn((PRODUCT_KUBERNETES, FF_FEATURE_KUBERNETES_CLOUD_LINKS), PRODUCT_FLAGS)

    def test_the_fields_are_wanted_only_with_the_product_and_on_the_cluster(self) -> None:
        off = {entry.name for entry in requirement_for("kubernetes").fields}
        self.assertEqual(off & self.FIELDS, set())
        on = {
            entry.name: entry.component_types
            for entry in requirement_for("kubernetes", (PRODUCT_KUBERNETES,)).fields
        }
        self.assertEqual(set(on) & self.FIELDS, self.FIELDS)
        for name in self.FIELDS:
            self.assertEqual(on[name], ("Kubernetes Cluster",), name)
        for role in ("aws", "gcp", "azure", "terraform_cloud"):
            wanted = {entry.name for entry in requirement_for(role, (PRODUCT_KUBERNETES,)).fields}
            self.assertEqual(wanted & self.FIELDS, set(), role)

    def test_the_report_and_viewpoint_are_wanted_only_with_the_product(self) -> None:
        report, viewpoint = "Kubernetes Cluster Footing", "Kubernetes Workload to Cloud"
        self.assertNotIn(report, expected_report_names())
        self.assertNotIn(report, expected_report_names(("ham", "sam", "vr", "rotation")))
        self.assertIn(report, expected_report_names((PRODUCT_KUBERNETES,)))
        off, on = build_blueprint(), build_blueprint(products=(PRODUCT_KUBERNETES,))
        self.assertNotIn(viewpoint, [entry["name"] for entry in off["viewpoints"]])
        self.assertIn(viewpoint, [entry["name"] for entry in on["viewpoints"]])
        self.assertNotIn(report, [entry["name"] for entry in off["reports"]])
        self.assertIn(report, [entry["name"] for entry in on["reports"]])
        # The hybrid hosting use case is as it was: no Kubernetes workspace or field.
        hosting = next(entry for entry in off["useCases"] if entry["id"] == "UC-06")
        self.assertNotIn("kubernetes", hosting["workspaces"])
        self.assertEqual([name for name in hosting["fields"] if "Kubernetes" in name], [])
        self.assertEqual(len(off["viewpoints"]) + 1, len(on["viewpoints"]))

    def test_the_viewpoint_starts_at_what_leads_to_a_workload_on_every_flavour(self) -> None:
        # Meant for every estate with the product, OpenShift or not: an Ingress
        # and the Service behind it are what the Kubernetes source pushes of
        # any cluster (ADR 0036), so the viewpoint asks for no type or
        # reference a tenant with the Kubernetes workspace lacks.
        on = build_blueprint(products=(PRODUCT_KUBERNETES,))
        (viewpoint,) = [
            entry for entry in on["viewpoints"] if entry["name"] == "Kubernetes Workload to Cloud"
        ]
        self.assertEqual(
            viewpoint["componentTypes"],
            [
                "Ingress",
                "Service Endpoint",
                "Workload",
                "Namespace",
                "Kubernetes Cluster",
                "Infrastructure CI",
            ],
        )
        self.assertEqual(
            viewpoint["referenceTypes"], ["contains", "connects", "kubernetesCloudLink"]
        )
        plain = requirement_for("kubernetes")
        self.assertLessEqual({"Ingress", "Service Endpoint"}, set(plain.component_types))
        self.assertIn("connects", [kind.key for kind in plain.reference_types])


class TestRunOrder(ConfigSandbox):
    """The Kubernetes tree is pushed after the providers', so it can say what they
    hold."""

    def _run(self, flags: Dict[str, bool]) -> Tuple[Any, ResourceNode]:
        node = cluster("k", "gcp", GKE_INSTANCE_ID)
        mgr = bare_manager(
            [
                TreeStub([node], "Kubernetes", workspace="ws-k8s"),
                TreeStub([gke_instance(), gke_cluster()], "GCP", workspace="ws-gcp"),
            ],
            FakeFlags(**{"feature.model_aligner.enabled": False, **flags}),
        )
        mgr.trees.push_model_trees()
        return mgr, node

    def test_the_cluster_says_what_the_provider_s_tree_holds(self) -> None:
        Config.KUBERNETES_CLOUD_REFERENCE_TYPE = 16
        mgr, node = self._run(ON)
        pushed = [call.args[1] for call in as_mock(mgr.state.ardoq.push_model_tree).call_args_list]
        self.assertEqual(pushed, ["ws-gcp", "ws-k8s"])
        self.assertEqual(own_fields(node)["cloud_link_status"], LINKED)
        self.assertEqual(own_fields(node)["cloud_cluster_name"], "pay")
        self.assertEqual(mgr.state.failed_sources, set())

    def test_with_no_reference_type_set_the_cluster_is_not_said_to_be_linked(self) -> None:
        Config.KUBERNETES_CLOUD_REFERENCE_TYPE = None
        _, node = self._run(ON)
        self.assertEqual(own_fields(node)["cloud_link_status"], FOUND_NOT_LINKED)

    def test_with_the_flag_off_nothing_is_said(self) -> None:
        mgr, node = self._run({})
        self.assertEqual(as_mock(mgr.state.ardoq.push_model_tree).call_count, 2)
        self.assertNotIn("cloud_link_status", own_fields(node))


if __name__ == "__main__":
    unittest.main()
