"""Azure Red Hat OpenShift and Red Hat OpenShift Service on AWS (ADR 0063): what
the Azure source keeps of an Azure Red Hat OpenShift cluster, which managed
service the cloud inventory shows an OpenShift cluster to be, and that the
feature's fields are its own and written only with its flag on.

The Azure shapes are those of Microsoft's resource reference, not of a live
cluster."""

import unittest
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags, make_node
from test_kubernetes_links import (
    EKS_INSTANCE_ID,
    cluster,
    eks_cluster,
    eks_instance,
    footing,
    inventory,
)

from ardoq_sync.architecture.ardoq_blueprint import (
    build_blueprint,
    field_sources,
    requirement_for,
)
from ardoq_sync.architecture.ardoq_use_cases import SERVICENOW_PRODUCTS, expected_report_names
from ardoq_sync.architecture.technology_products import classify_technology_product
from ardoq_sync.connectors import azure
from ardoq_sync.connectors.aro_clusters import (
    ARO_CLUSTER_TYPE,
    ARO_HCP_CLUSTER_TYPE,
    ARO_NODE_POOL_TYPE,
    MAX_PROFILES,
    NODE_POOL_FIELD,
    TRUNCATED,
    aro_control_plane,
    aro_fields,
    aro_hcp_control_plane,
    aro_hcp_fields,
    cluster_control_plane,
    cluster_fields,
    node_pool_facts,
    with_node_pools,
)
from ardoq_sync.connectors.kubernetes_openshift import MANAGED_NOT_CONFIRMED
from ardoq_sync.connectors.managed_clusters import CONTROL_PLANE_FIELD
from ardoq_sync.default_registries import (
    DEFAULT_ATTRIBUTE_REGISTRY,
    DEFAULT_TYPE_REGISTRY,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.feature_manifest import FLAG_NEEDS, in_effect
from ardoq_sync.masking.classification import load_classification
from ardoq_sync.masking.pseudonyms import KIND_PLAIN, KIND_TEXT, KIND_UNCLASSIFIED
from ardoq_sync.models import ResourceNode
from ardoq_sync.openshift_attributes import (
    ARO_LEAVES,
    CLUSTER_MANAGER_RECORD_LEAF,
    NOT_REPORTED,
    OPENSHIFT_ACCOUNT_ID_FIELDS,
    OPENSHIFT_ATTRIBUTE_FIELDS,
    OPENSHIFT_ATTRIBUTES,
    OPENSHIFT_AZURE_ATTRIBUTES,
    OPENSHIFT_BROADCASTS,
    OPENSHIFT_CLUSTER_MANAGER_ATTRIBUTES,
    OPENSHIFT_CLUSTER_MANAGER_FIELDS,
    OPENSHIFT_HOSTNAME_FIELDS,
    OPENSHIFT_KUBERNETES_ATTRIBUTES,
    OPENSHIFT_PERSON_NAME_FIELDS,
    OPENSHIFT_PLATFORM_ATTRIBUTES,
    OPENSHIFT_PRODUCT_FIELDS,
    OPENSHIFT_REPORT_NAMES,
    OPENSHIFT_REPORT_PRODUCTS,
    OPENSHIFT_RESOURCE_NAME_FIELDS,
    OPENSHIFT_VIEWPOINTS,
    OPERATOR_COMPONENT,
    PLATFORM_FIELD,
    PRODUCT_CLUSTER_MANAGER,
    PRODUCT_OPENSHIFT,
    ROSA_BY_TAGS,
    ROSA_REPORT,
)
from ardoq_sync.registries import RegistryManager
from ardoq_sync.sync.ardoq_readiness import (
    PRODUCT_FLAGS,
    REFERENCE_TYPE_SETTINGS,
    products_switched_on,
)
from ardoq_sync.sync.gated_defaults import GATED_DEFAULTS, ardoq_settings
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.openshift_links import (
    ARO,
    MANAGED_SERVICE_FIELD,
    ROSA,
    ROSA_TAGS,
    stamp_managed_service,
)
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_LUCIDCHART,
    FF_FEATURE_CANONICAL_DATA_MODEL,
    FF_FEATURE_KUBERNETES_CLOUD_LINKS,
    FF_FEATURE_KUBERNETES_OPENSHIFT,
    FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE,
    FF_FEATURE_MERGED_RECORD,
    FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER,
    FF_FEATURE_VMWARE_AZURE_MIGRATE,
    FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES,
)

OPENSHIFT_ON = {FF_FEATURE_KUBERNETES_OPENSHIFT: True}
BOTH_ON = {FF_FEATURE_KUBERNETES_OPENSHIFT: True, FF_FEATURE_KUBERNETES_CLOUD_LINKS: True}
LINKS_ON = {FF_FEATURE_KUBERNETES_CLOUD_LINKS: True}

ARO_API_URL = "https://api.pay1a2b3c.eastus.aroapp.io:6443/"
ARO_SERVER = "https://api.pay1a2b3c.eastus.aroapp.io:6443"
ARO_GROUP = "aro-pay1a2b3c"
ARO_ID = (
    "/subscriptions/S1/resourceGroups/RG-pay/providers/"
    "Microsoft.RedHatOpenShift/openShiftClusters/aro-pay"
)
ARO_VM_ID = (
    f"/subscriptions/s1/resourceGroups/{ARO_GROUP}/providers/"
    "Microsoft.Compute/virtualMachines/aro-pay-worker-eastus1-abcde"
)
# Stand-ins for what must never be kept.
PULL_SECRET = "pull-secret-stand-in"  # noqa: S105
CLIENT_SECRET = "client-secret-stand-in"  # noqa: S105


def aro_properties() -> Dict[str, Any]:
    """The properties of Microsoft's reference for
    ``Microsoft.RedHatOpenShift/openShiftClusters`` (API version 2023-11-22)."""
    return {
        "provisioningState": "Succeeded",
        "clusterProfile": {
            "domain": "pay1a2b3c",
            "version": "4.17.27",
            "fipsValidatedModules": "Disabled",
            "resourceGroupId": f"/subscriptions/S1/resourceGroups/{ARO_GROUP}",
            "pullSecret": PULL_SECRET,
        },
        "servicePrincipalProfile": {"clientId": "client-id", "clientSecret": CLIENT_SECRET},
        "consoleProfile": {"url": "https://console-openshift-console.apps.pay1a2b3c.example/"},
        "apiserverProfile": {"visibility": "Private", "url": ARO_API_URL, "ip": "10.0.0.4"},
        "ingressProfiles": [{"name": "default", "visibility": "Public", "ip": "20.0.0.4"}],
        "networkProfile": {
            "podCidr": "10.128.0.0/14",
            "serviceCidr": "172.30.0.0/16",
            "outboundType": "Loadbalancer",
        },
        "masterProfile": {
            "vmSize": "Standard_D8s_v3",
            "subnetId": "/subscriptions/S1/x/master",
            "encryptionAtHost": "Disabled",
        },
        "workerProfiles": [
            {
                "name": "worker",
                "vmSize": "Standard_D4s_v3",
                "diskSizeGB": 128,
                "count": 3,
                "encryptionAtHost": "Disabled",
            },
            {"name": "infra", "vmSize": "Standard_E4s_v3", "count": 2},
        ],
    }


def aro_resource(properties: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return {
        "id": ARO_ID,
        "name": "aro-pay",
        "type": "Microsoft.RedHatOpenShift/openShiftClusters",
        "location": "eastus",
        "resourceGroup": "rg-pay",
        "tags": {},
        "properties": aro_properties() if properties is None else properties,
    }


def aro_machine() -> Dict[str, Any]:
    return {
        "id": ARO_VM_ID,
        "name": "aro-pay-worker-eastus1-abcde",
        "type": "microsoft.compute/virtualmachines",
        "location": "eastus",
        "resourceGroup": ARO_GROUP,
        "tags": {},
        "properties": {},
    }


HCP_API_URL = "https://api.payhcp.eastus.aroapp-hcp.example:443"
HCP_GROUP = "aro-hcp-pay-1a2b"
HCP_ID = (
    "/subscriptions/S1/resourceGroups/RG-pay/providers/"
    "Microsoft.RedHatOpenShift/hcpOpenShiftClusters/aro-hcp-pay"
)
HCP_VM_ID = (
    f"/subscriptions/s1/resourceGroups/{HCP_GROUP}/providers/"
    "Microsoft.Compute/virtualMachines/aro-hcp-pay-workers-abcde"
)
KEY_NAME = "etcd-key-stand-in"
POOL_KEY_SET = "/subscriptions/S1/x/diskEncryptionSets/pool-key-set-stand-in"
IDENTITY = "/subscriptions/S1/resourceGroups/RG-pay/providers/x/userAssignedIdentities/operator"


def hcp_properties() -> Dict[str, Any]:
    """The properties of Microsoft's reference for
    ``Microsoft.RedHatOpenShift/hcpOpenShiftClusters`` (API version 2026-10-01)."""
    return {
        "provisioningState": "Succeeded",
        "version": {"id": "4.19", "channelGroup": "stable"},
        "dns": {"baseDomainPrefix": "payhcp"},
        "network": {
            "networkType": "OVNKubernetes",
            "podCidr": "10.128.0.0/14",
            "serviceCidr": "172.30.0.0/16",
            "machineCidr": "10.0.0.0/16",
            "hostPrefix": 23,
        },
        "api": {"url": HCP_API_URL, "visibility": "Public", "authorizedCidrs": ["203.0.113.0/24"]},
        "ingress": {"type": "Private"},
        "platform": {
            "managedResourceGroup": HCP_GROUP,
            "subnetId": "/subscriptions/S1/x/workers",
            "outboundType": "LoadBalancer",
            "networkSecurityGroupId": "/subscriptions/S1/x/nsg",
            "operatorsAuthentication": {
                "userAssignedIdentities": {"serviceManagedIdentity": IDENTITY}
            },
        },
        "etcd": {
            "dataEncryption": {
                "keyManagementMode": "CustomerManaged",
                "customerManaged": {"kms": {"activeKey": {"name": KEY_NAME, "version": "1"}}},
            }
        },
        "clusterImageRegistry": {"state": "Enabled"},
        "cryptoRestrictions": "FIPS",
    }


def hcp_resource() -> Dict[str, Any]:
    return {
        "id": HCP_ID,
        "name": "aro-hcp-pay",
        "type": "Microsoft.RedHatOpenShift/hcpOpenShiftClusters",
        "location": "eastus",
        "resourceGroup": "rg-pay",
        "tags": {},
        "properties": hcp_properties(),
    }


def hcp_machine() -> Dict[str, Any]:
    return {
        "id": HCP_VM_ID,
        "name": "aro-hcp-pay-workers-abcde",
        "type": "microsoft.compute/virtualmachines",
        "location": "eastus",
        "resourceGroup": HCP_GROUP,
        "tags": {},
        "properties": {},
    }


def hcp_pool(name: str, cluster_id: str = HCP_ID, **properties: Any) -> Dict[str, Any]:
    """A node pool as Microsoft's reference for
    ``Microsoft.RedHatOpenShift/hcpOpenShiftClusters/nodePools`` describes it
    (API version 2026-10-01): a fixed number of machines unless told to scale."""
    held: Dict[str, Any] = {
        "provisioningState": "Succeeded",
        "version": {"id": "4.19.7", "channelGroup": "stable"},
        "platform": {
            "vmSize": "Standard_D8s_v3",
            "enableEncryptionAtHost": True,
            "availabilityZone": "1",
            "subnetId": "/subscriptions/S1/x/workers",
            "osDisk": {"sizeGiB": 64, "encryptionSetId": POOL_KEY_SET},
        },
        "replicas": 3,
        "autoRepair": True,
        "labels": [{"key": "team", "value": "pay"}],
        **properties,
    }
    return {
        "id": f"{cluster_id}/nodePools/{name}",
        "name": name,
        "type": "Microsoft.RedHatOpenShift/hcpOpenShiftClusters/nodePools",
        "location": "eastus",
        "resourceGroup": "rg-pay",
        "tags": {},
        "properties": held,
    }


def scaled_pool(name: str, low: int, high: int) -> Dict[str, Any]:
    pool = hcp_pool(name, autoScaling={"min": low, "max": high})
    del pool["properties"]["replicas"]
    return pool


def hcp_fields_of(flags: Optional[FakeFlags], *pools: Dict[str, Any]) -> Dict[str, Any]:
    tree = azure_tree(flags, *pools[:1], hcp_resource(), *pools[1:])
    node = next(n for n in tree if n.resource_type.lower() == ARO_HCP_CLUSTER_TYPE)
    held: Dict[str, Any] = node.extra_fields[PLATFORM_FIELD]
    return held


def azure_tree(flags: Optional[FakeFlags], *resources: Dict[str, Any]) -> List[ResourceNode]:
    client = MagicMock()
    client.resources.return_value = SimpleNamespace(data=list(resources), skip_token=None)
    with (
        patch.object(azure, "QueryRequest", MagicMock()),
        patch.object(azure, "QueryRequestOptions", MagicMock()),
    ):
        return azure.AzureConnector(client, "s1", flags=flags).fetch_resource_tree()


def azure_records(flags: Optional[FakeFlags], *resources: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The flat records the Azure source reads, which Bronze keeps."""
    client = MagicMock()
    client.resources.return_value = SimpleNamespace(data=list(resources), skip_token=None)
    with (
        patch.object(azure, "QueryRequest", MagicMock()),
        patch.object(azure, "QueryRequestOptions", MagicMock()),
    ):
        return azure.AzureConnector(client, "s1", flags=flags).fetch_data()


def openshift_cluster(provider: str, instance_id: str, server: str) -> ResourceNode:
    """An OpenShift cluster as the Kubernetes source leaves it: its managed
    service not yet confirmed."""
    node = cluster("ocp", provider, instance_id, server=server)
    node.extra_fields[PLATFORM_FIELD] = {MANAGED_SERVICE_FIELD: MANAGED_NOT_CONFIRMED}
    return node


def managed(node: ResourceNode) -> object:
    held: Dict[str, Any] = node.extra_fields[PLATFORM_FIELD]
    return held[MANAGED_SERVICE_FIELD]


def rosa_instance(tags: Optional[Dict[str, str]] = None) -> ResourceNode:
    return eks_instance(dict(ROSA_TAGS) if tags is None else tags)


SECOND_INSTANCE_ID = "i-0fedcba9876543210"


def second_instance(tags: Dict[str, str]) -> ResourceNode:
    """Another instance of the same cluster, as the AWS source reads it."""
    return make_node(
        "aws-vm-2",
        SECOND_INSTANCE_ID,
        depth=2,
        source="AWS",
        resource_type="AWS-EC2-Instance",
        extra_fields={"identifier": SECOND_INSTANCE_ID, "region": "us-east-2", "tags": tags},
    )


def on_two_instances() -> ResourceNode:
    node = cluster(
        "ocp", "aws", EKS_INSTANCE_ID, SECOND_INSTANCE_ID, server="https://api.pay.example:6443"
    )
    node.extra_fields[PLATFORM_FIELD] = {MANAGED_SERVICE_FIELD: MANAGED_NOT_CONFIRMED}
    return node


OPENSHIFT_FIELD_NAMES = frozenset(
    {
        "ARO_API_Server_Visibility",
        "ARO_Encryption_At_Host",
        "ARO_FIPS_Validated_Modules",
        "ARO_Ingress_Visibility",
        "ARO_Master_VM_Size",
        "ARO_Outbound_Type",
        "ARO_Pod_CIDR",
        "ARO_Provisioning_State",
        "ARO_Service_CIDR",
        "ARO_Version",
        "ARO_Worker_Count",
        "ARO_Worker_Profiles",
        "OpenShift_Cluster_ID",
        "OpenShift_Cluster_Manager_Record",
        "OpenShift_Cluster_Operators",
        "OpenShift_Control_Plane_Topology",
        "OpenShift_Degraded_Machine_Config_Pools",
        "OpenShift_Degraded_Operators",
        "OpenShift_Image_Registry_State",
        "OpenShift_Infrastructure_Name",
        "OpenShift_Infrastructure_Platform",
        "OpenShift_Infrastructure_Topology",
        "OpenShift_Installed_Operators",
        "OpenShift_Latest_Available_Update",
        "OpenShift_Machine_Config_Pools",
        "OpenShift_Machine_Sets",
        "OpenShift_Machines_Desired",
        "OpenShift_Machines_Ready",
        "OpenShift_Managed_Service",
        "OpenShift_Operator_Approval",
        "OpenShift_Operator_Catalog_Source",
        "OpenShift_Operator_Channel",
        "OpenShift_Operator_Display_Name",
        "OpenShift_Operator_Health",
        "OpenShift_Operator_Installed_CSV",
        "OpenShift_Operator_Package",
        "OpenShift_Operator_Phase",
        "OpenShift_Operator_Subscription_State",
        "OpenShift_Operator_Version",
        "OpenShift_Project_Display_Name",
        "OpenShift_Project_Requester",
        "OpenShift_Registries_Allowed",
        "OpenShift_Registries_Blocked",
        "OpenShift_Registries_Insecure",
        "OpenShift_Registry_External_Hostnames",
        "OpenShift_Registry_Internal_Hostname",
        "OpenShift_Route_Admission",
        "OpenShift_Route_Host",
        "OpenShift_Route_Insecure_Traffic",
        "OpenShift_Route_Path",
        "OpenShift_Route_TLS_Termination",
        "OpenShift_Route_Target_Services",
        "OpenShift_Unavailable_Operators",
        "OpenShift_Update_Available",
        "OpenShift_Update_Channel",
        "OpenShift_Update_History",
        "OpenShift_Version",
        "ROSA_API_Listening",
        "ROSA_AWS_Account_ID",
        "ROSA_Available_Upgrades",
        "ROSA_Channel_Group",
        "ROSA_Cluster_Manager_ID",
        "ROSA_Cluster_Name",
        "ROSA_Control_Plane",
        "ROSA_FIPS",
        "ROSA_Ingress_Listening",
        "ROSA_Limited_Support_Reasons",
        "ROSA_Multi_AZ",
        "ROSA_Private_Link",
        "ROSA_Region",
        "ROSA_State",
        "ROSA_Version",
        "ROSA_Worker_Count",
        "ROSA_Worker_Pools",
    }
)


CLUSTER_MANAGER_FIELD_NAMES = frozenset(
    {
        "OpenShift_Cluster_Manager_Record",
        "ROSA_API_Listening",
        "ROSA_AWS_Account_ID",
        "ROSA_Available_Upgrades",
        "ROSA_Channel_Group",
        "ROSA_Cluster_Manager_ID",
        "ROSA_Cluster_Name",
        "ROSA_Control_Plane",
        "ROSA_FIPS",
        "ROSA_Ingress_Listening",
        "ROSA_Limited_Support_Reasons",
        "ROSA_Multi_AZ",
        "ROSA_Private_Link",
        "ROSA_Region",
        "ROSA_State",
        "ROSA_Version",
        "ROSA_Worker_Count",
        "ROSA_Worker_Pools",
    }
)


OPENSHIFT_REPORTS = frozenset(
    {
        "Azure Red Hat OpenShift Clusters",
        "OpenShift Cluster Updates and Operator Health",
        "OpenShift Installed Operators",
        "OpenShift Routes Without TLS",
        "Red Hat OpenShift Service on AWS Clusters",
    }
)


class TestAroFields(unittest.TestCase):
    def test_the_named_properties_are_kept(self) -> None:
        self.assertEqual(
            aro_fields(aro_properties()),
            {
                "aro_version": "4.17.27",
                "aro_provisioning_state": "Succeeded",
                "aro_api_visibility": "Private",
                "aro_ingress_visibility": "Public",
                "aro_master_vm_size": "Standard_D8s_v3",
                "aro_worker_profiles": "infra: 2 Standard_E4s_v3, worker: 3 Standard_D4s_v3",
                "aro_worker_count": 5,
                "aro_pod_cidr": "10.128.0.0/14",
                "aro_service_cidr": "172.30.0.0/16",
                "aro_outbound_type": "Loadbalancer",
                "aro_fips": "Disabled",
                "aro_encryption_at_host": "Disabled",
            },
        )

    def test_every_field_is_one_the_registry_maps(self) -> None:
        self.assertEqual(set(aro_fields(aro_properties())), set(ARO_LEAVES))

    def test_no_secret_of_the_cluster_is_kept(self) -> None:
        for held in (aro_fields(aro_properties()), aro_control_plane(aro_properties())):
            text = repr(held)
            self.assertNotIn(PULL_SECRET, text)
            self.assertNotIn(CLIENT_SECRET, text)
            self.assertNotIn("client-id", text)

    def test_what_azure_does_not_say_is_not_reported(self) -> None:
        for properties in ({}, {"clusterProfile": "x", "workerProfiles": "y", "masterProfile": 3}):
            found = aro_fields(properties)
            self.assertNotIn("aro_worker_count", found)
            self.assertEqual(set(found.values()), {NOT_REPORTED})

    def test_differing_profiles_say_mixed(self) -> None:
        properties = aro_properties()
        properties["ingressProfiles"].append({"name": "internal", "visibility": "Private"})
        properties["workerProfiles"][0]["encryptionAtHost"] = "Enabled"
        found = aro_fields(properties)
        self.assertEqual(found["aro_ingress_visibility"], "Mixed")
        self.assertEqual(found["aro_encryption_at_host"], "Mixed")

    def test_a_count_that_is_no_number_counts_nothing(self) -> None:
        properties = aro_properties()
        properties["workerProfiles"] = [
            {"name": "a", "count": True},
            {"name": "b", "count": -4},
            {"name": "c", "count": "7"},
            "not a profile",
        ]
        found = aro_fields(properties)
        self.assertEqual(found["aro_worker_count"], 0)
        self.assertEqual(found["aro_worker_profiles"], "a: 0, b: 0, c: 0")

    def test_the_profiles_read_are_bounded_and_the_field_says_so(self) -> None:
        properties = aro_properties()
        total = MAX_PROFILES + 20
        properties["workerProfiles"] = [
            {"name": f"w{number:03}", "count": 1} for number in range(total)
        ]
        with self.assertLogs("ardoq_sync.connectors.aro_clusters", "WARNING") as logged:
            found = aro_fields(properties)
        self.assertEqual(len(logged.output), 1)
        # A count of the first profiles alone would be read as the cluster's.
        self.assertNotIn("aro_worker_count", found)
        self.assertTrue(
            found["aro_worker_profiles"].endswith(f"({TRUNCATED}: {MAX_PROFILES} of {total})")
        )
        properties["workerProfiles"] = properties["workerProfiles"][:MAX_PROFILES]
        with self.assertNoLogs("ardoq_sync.connectors.aro_clusters", "WARNING"):
            self.assertEqual(aro_fields(properties)["aro_worker_count"], MAX_PROFILES)

    def test_the_workers_it_runs_now_are_read_before_those_it_was_installed_with(self) -> None:
        # Azure keeps the profiles a cluster was installed with as they were;
        # what its machine sets hold now is the read-only workerProfilesStatus,
        # here as the 2023-11-22 reference's example has it.
        properties = aro_properties()
        properties["workerProfilesStatus"] = [
            {"name": f"worker{zone}", "vmSize": "Standard_D2s_v3", "diskSizeGB": 128, "count": 1}
            for zone in (3, 1, 2)
        ]
        found = aro_fields(properties)
        self.assertEqual(
            found["aro_worker_profiles"],
            "worker1: 1 Standard_D2s_v3, worker2: 1 Standard_D2s_v3, worker3: 1 Standard_D2s_v3",
        )
        self.assertEqual(found["aro_worker_count"], 3)
        # Encryption at host is set when the cluster is installed: it is read
        # from the profiles the cluster was created with, whatever the status says.
        self.assertEqual(found["aro_encryption_at_host"], "Disabled")
        for row in properties["workerProfilesStatus"]:
            row["encryptionAtHost"] = "Enabled"
        self.assertEqual(aro_fields(properties)["aro_encryption_at_host"], "Disabled")
        # Without it, or with nothing in it, the profiles it was installed with.
        for status in (None, [], "not a list", ["not a profile"]):
            properties["workerProfilesStatus"] = status
            found = aro_fields(properties)
            self.assertEqual(
                found["aro_worker_profiles"], "infra: 2 Standard_E4s_v3, worker: 3 Standard_D4s_v3"
            )
            self.assertEqual(found["aro_worker_count"], 5)

    def test_a_cluster_as_resource_graph_answered_one(self) -> None:
        # Read on 2026-12-27: the profiles are the machine sets, and neither the
        # status nor three of the settings is there. The cluster's own record
        # gave a set scaled to no machines without a count.
        properties = aro_properties()
        properties.pop("workerProfilesStatus", None)
        properties["clusterProfile"].pop("fipsValidatedModules", None)
        properties["networkProfile"].pop("outboundType", None)
        properties["masterProfile"].pop("encryptionAtHost", None)
        properties["workerProfiles"] = [
            {"name": "shop-worker-eastus1", "vmSize": "Standard_D4s_v5", "count": 1},
            {"name": "shop-worker-eastus2", "vmSize": "Standard_D4s_v5"},
        ]
        found = aro_fields(properties)
        self.assertEqual(
            found["aro_worker_profiles"],
            "shop-worker-eastus1: 1 Standard_D4s_v5, shop-worker-eastus2: 0 Standard_D4s_v5",
        )
        self.assertEqual(found["aro_worker_count"], 1)
        for name in ("aro_fips", "aro_outbound_type", "aro_encryption_at_host"):
            self.assertEqual(found[name], NOT_REPORTED, name)

    def test_the_profiles_kept_beyond_the_bound_are_the_first_by_name(self) -> None:
        total = MAX_PROFILES + 20
        rows = [{"name": f"w{number:03}", "count": 1} for number in range(total)]
        for key in ("workerProfiles", "workerProfilesStatus"):
            kept: List[str] = []
            for order in (rows, rows[::-1], rows[30:] + rows[:30]):
                properties = aro_properties()
                properties[key] = list(order)
                with self.assertLogs("ardoq_sync.connectors.aro_clusters", "WARNING"):
                    kept.append(aro_fields(properties)["aro_worker_profiles"])
            self.assertEqual(len(set(kept)), 1, key)
            self.assertTrue(kept[0].startswith("w000: 1, w001: 1"), key)
            self.assertIn(f"w{MAX_PROFILES - 1:03}: 1 (", kept[0])

    def test_a_formula_or_a_control_character_is_not_kept_as_written(self) -> None:
        properties = aro_properties()
        properties["clusterProfile"]["version"] = "=cmd()\x00"
        version: str = aro_fields(properties)["aro_version"]
        self.assertFalse(version.startswith("="))
        self.assertNotIn("\x00", version)

    def test_the_control_plane_is_the_api_server_and_the_machines_group(self) -> None:
        self.assertEqual(
            aro_control_plane(aro_properties()),
            {
                "endpoints": ["api.pay1a2b3c.eastus.aroapp.io:6443"],
                "node_resource_group": ARO_GROUP,
            },
        )

    def test_a_resource_group_id_in_another_form_names_no_group(self) -> None:
        for group in (None, 7, "", "aro-pay", "/subscriptions/S1", ARO_ID, "/a/b/resourceGroups/c"):
            properties = aro_properties()
            properties["clusterProfile"]["resourceGroupId"] = group
            self.assertNotIn("node_resource_group", aro_control_plane(properties), group)
        self.assertEqual(aro_control_plane({}), {})


class TestHostedControlPlanes(ConfigSandbox):
    """Azure Red Hat OpenShift with hosted control planes: the same fields where
    the meaning is the same, and the same confirmation."""

    def test_the_same_fields_say_what_the_cluster_s_record_holds(self) -> None:
        self.assertEqual(
            aro_hcp_fields(hcp_properties()),
            {
                "aro_version": "4.19",
                "aro_provisioning_state": "Succeeded",
                "aro_api_visibility": "Public",
                "aro_ingress_visibility": "Private",
                "aro_master_vm_size": NOT_REPORTED,
                "aro_worker_profiles": NOT_REPORTED,
                "aro_pod_cidr": "10.128.0.0/14",
                "aro_service_cidr": "172.30.0.0/16",
                "aro_outbound_type": "LoadBalancer",
                "aro_fips": "Enabled",
                "aro_encryption_at_host": NOT_REPORTED,
            },
        )
        self.assertLessEqual(set(aro_hcp_fields(hcp_properties())), set(ARO_LEAVES))

    def test_the_restrictions_are_said_as_the_fips_setting_is(self) -> None:
        for held, said in (("None", "Disabled"), ("Other", NOT_REPORTED), (None, NOT_REPORTED)):
            properties = hcp_properties()
            properties["cryptoRestrictions"] = held
            self.assertEqual(aro_hcp_fields(properties)["aro_fips"], said)
        self.assertEqual(set(aro_hcp_fields({}).values()), {NOT_REPORTED})

    def test_neither_an_identity_nor_a_key_is_kept(self) -> None:
        for held in (aro_hcp_fields(hcp_properties()), aro_hcp_control_plane(hcp_properties())):
            self.assertNotIn(KEY_NAME, repr(held))
            self.assertNotIn(IDENTITY, repr(held))

    def test_the_control_plane_is_the_api_server_and_the_managed_group(self) -> None:
        self.assertEqual(
            aro_hcp_control_plane(hcp_properties()),
            {
                "endpoints": ["api.payhcp.eastus.aroapp-hcp.example:443"],
                "node_resource_group": HCP_GROUP,
            },
        )
        self.assertEqual(aro_hcp_control_plane({}), {})

    def test_each_kind_of_cluster_is_read_by_its_own_shape(self) -> None:
        self.assertEqual(
            cluster_fields(ARO_HCP_CLUSTER_TYPE, hcp_properties()),
            aro_hcp_fields(hcp_properties()),
        )
        self.assertEqual(
            cluster_fields(ARO_CLUSTER_TYPE, aro_properties()), aro_fields(aro_properties())
        )
        self.assertEqual(
            cluster_control_plane(ARO_CLUSTER_TYPE, aro_properties()),
            aro_control_plane(aro_properties()),
        )
        self.assertEqual(cluster_fields("microsoft.compute/virtualmachines", hcp_properties()), {})
        self.assertEqual(cluster_control_plane("other", hcp_properties()), {})

    def test_the_azure_source_keeps_it_by_the_same_flags(self) -> None:
        def node(flags: Optional[FakeFlags]) -> ResourceNode:
            tree = azure_tree(flags, hcp_resource(), hcp_machine())
            return next(n for n in tree if n.resource_type.lower() == ARO_HCP_CLUSTER_TYPE)

        for flags in (None, FakeFlags(), FakeFlags(**LINKS_ON)):
            self.assertNotIn(PLATFORM_FIELD, node(flags).extra_fields)
            self.assertNotIn(CONTROL_PLANE_FIELD, node(flags).extra_fields)
        on = node(FakeFlags(**OPENSHIFT_ON))
        self.assertEqual(on.extra_fields[PLATFORM_FIELD], aro_hcp_fields(hcp_properties()))
        self.assertNotIn(CONTROL_PLANE_FIELD, on.extra_fields)
        both = node(FakeFlags(**BOTH_ON))
        self.assertEqual(
            both.extra_fields[CONTROL_PLANE_FIELD], aro_hcp_control_plane(hcp_properties())
        )
        for held in azure_tree(FakeFlags(**BOTH_ON), hcp_resource(), hcp_machine()):
            self.assertNotIn(KEY_NAME, repr(held.extra_fields))
            self.assertNotIn(IDENTITY, repr(held.extra_fields))

    def test_a_cluster_confirmed_to_be_the_resource_says_the_service(self) -> None:
        tree = azure_tree(FakeFlags(**BOTH_ON), hcp_resource(), hcp_machine())
        node = openshift_cluster("azure", HCP_VM_ID, HCP_API_URL)
        found = footing(node, ("Azure", tree))
        self.assertEqual(found.cluster_name, "aro-hcp-pay")
        self.assertEqual(stamp_managed_service("Kubernetes", [node], inventory(("Azure", tree))), 1)
        self.assertEqual(managed(node), ARO)
        other = openshift_cluster("azure", HCP_VM_ID, "https://api.other.example:443")
        self.assertEqual(
            stamp_managed_service("Kubernetes", [other], inventory(("Azure", tree))), 0
        )
        self.assertEqual(managed(other), MANAGED_NOT_CONFIRMED)


class TestNodePools(ConfigSandbox):
    """A hosted cluster's workers are its node pools, records of their own in
    the same answer: they are summed onto the cluster."""

    def test_a_pool_says_its_machines_their_size_and_their_encryption(self) -> None:
        self.assertEqual(
            node_pool_facts(hcp_pool("workers")["properties"]),
            {
                "replicas": 3,
                "min": None,
                "max": None,
                "vm_size": "Standard_D8s_v3",
                "encryption": "Enabled",
            },
        )
        self.assertEqual(
            node_pool_facts(scaled_pool("burst", 2, 6)["properties"]),
            {
                "replicas": None,
                "min": 2,
                "max": 6,
                "vm_size": "Standard_D8s_v3",
                "encryption": "Enabled",
            },
        )
        self.assertEqual(
            node_pool_facts({"replicas": True, "platform": {"enableEncryptionAtHost": "yes"}}),
            {"replicas": None, "min": None, "max": None, "vm_size": "", "encryption": ""},
        )
        self.assertEqual(node_pool_facts({"replicas": -1})["replicas"], None)

    def test_the_pools_are_summed_onto_their_cluster(self) -> None:
        fields = hcp_fields_of(
            FakeFlags(**OPENSHIFT_ON),
            hcp_pool("workers"),
            hcp_pool("infra", replicas=2, platform={"vmSize": "Standard_E4s_v3"}),
        )
        self.assertEqual(
            fields["aro_worker_profiles"], "infra: 2 Standard_E4s_v3, workers: 3 Standard_D8s_v3"
        )
        self.assertEqual(fields["aro_worker_count"], 5)
        self.assertEqual(fields["aro_encryption_at_host"], "Enabled")
        self.assertEqual(fields["aro_master_vm_size"], NOT_REPORTED)
        self.assertEqual(fields["aro_version"], "4.19")
        self.assertLessEqual(set(fields), set(ARO_LEAVES))

    def test_a_pool_that_scales_says_its_range_and_leaves_no_count(self) -> None:
        fields = hcp_fields_of(
            FakeFlags(**OPENSHIFT_ON),
            hcp_pool("workers", platform={"vmSize": "Standard_D8s_v3"}),
            scaled_pool("burst", 2, 6),
        )
        self.assertEqual(
            fields["aro_worker_profiles"],
            "burst: 2 to 6 autoscaled Standard_D8s_v3, workers: 3 Standard_D8s_v3",
        )
        self.assertNotIn("aro_worker_count", fields)
        self.assertEqual(fields["aro_encryption_at_host"], "Enabled")

    def test_pools_that_differ_in_encryption_say_mixed(self) -> None:
        plain = hcp_pool(
            "plain", platform={"vmSize": "Standard_D8s_v3", "enableEncryptionAtHost": False}
        )
        fields = hcp_fields_of(FakeFlags(**OPENSHIFT_ON), hcp_pool("workers"), plain)
        self.assertEqual(fields["aro_encryption_at_host"], "Mixed")
        alone = hcp_fields_of(FakeFlags(**OPENSHIFT_ON), plain)
        self.assertEqual(alone["aro_encryption_at_host"], "Disabled")

    def test_a_pool_that_says_neither_is_not_reported(self) -> None:
        pool = hcp_pool("bare", platform={})
        del pool["properties"]["replicas"]
        fields = hcp_fields_of(FakeFlags(**OPENSHIFT_ON), pool)
        self.assertEqual(fields["aro_worker_profiles"], f"bare: {NOT_REPORTED}")
        self.assertNotIn("aro_worker_count", fields)
        self.assertEqual(fields["aro_encryption_at_host"], NOT_REPORTED)

    def test_a_cluster_with_no_pool_returned_stays_not_reported(self) -> None:
        other = hcp_pool("workers", cluster_id=HCP_ID + "-other")
        for pools in ((), (other,)):
            fields = hcp_fields_of(FakeFlags(**OPENSHIFT_ON), *pools)
            self.assertEqual(fields, aro_hcp_fields(hcp_properties()))

    def test_the_cluster_is_found_whatever_the_case_of_the_ids(self) -> None:
        pool = hcp_pool("Workers")
        pool["id"] = pool["id"].upper()
        fields = hcp_fields_of(FakeFlags(**OPENSHIFT_ON), pool)
        self.assertEqual(fields["aro_worker_profiles"], "workers: 3 Standard_D8s_v3")

    def test_an_id_of_another_form_names_no_cluster(self) -> None:
        for held in (None, 7, HCP_ID, HCP_ID + "/nodePools/", HCP_ID + "/nodePools/a/b"):
            pool = hcp_pool("workers")
            pool["id"] = held
            records: List[Dict[str, Any]] = [
                {**pool, NODE_POOL_FIELD: node_pool_facts(pool["properties"])},
                {
                    "id": HCP_ID,
                    "type": ARO_HCP_CLUSTER_TYPE,
                    PLATFORM_FIELD: aro_hcp_fields(hcp_properties()),
                },
            ]
            with_node_pools(records)
            self.assertEqual(records[1][PLATFORM_FIELD], aro_hcp_fields(hcp_properties()))
            self.assertNotIn(NODE_POOL_FIELD, records[0])

    def test_a_classic_cluster_takes_no_pool(self) -> None:
        records: List[Dict[str, Any]] = [
            {"id": HCP_ID, "type": ARO_CLUSTER_TYPE, PLATFORM_FIELD: aro_fields(aro_properties())},
            {
                "id": HCP_ID + "/nodePools/workers",
                NODE_POOL_FIELD: node_pool_facts(hcp_pool("workers")["properties"]),
            },
            {"id": HCP_ID, "type": ARO_HCP_CLUSTER_TYPE},
        ]
        with_node_pools(records)
        self.assertEqual(records[0][PLATFORM_FIELD], aro_fields(aro_properties()))
        self.assertNotIn(PLATFORM_FIELD, records[2])

    def test_the_pools_summed_are_bounded_and_the_field_says_so(self) -> None:
        total = MAX_PROFILES + 5
        pools = [hcp_pool(f"pool-{index:03d}") for index in range(total)]
        with self.assertLogs("ardoq_sync.connectors.aro_clusters", "WARNING") as logged:
            fields = hcp_fields_of(FakeFlags(**OPENSHIFT_ON), *pools)
        self.assertEqual(len(logged.output), 1)
        self.assertNotIn("aro_worker_count", fields)
        self.assertTrue(
            fields["aro_worker_profiles"].endswith(f"({TRUNCATED}: {MAX_PROFILES} of {total})")
        )
        with self.assertNoLogs("ardoq_sync.connectors.aro_clusters", "WARNING"):
            fields = hcp_fields_of(FakeFlags(**OPENSHIFT_ON), *pools[:MAX_PROFILES])
        self.assertEqual(fields["aro_worker_count"], 3 * MAX_PROFILES)

    def test_the_pools_kept_beyond_the_bound_are_the_first_by_name(self) -> None:
        total = MAX_PROFILES + 5
        pools = [hcp_pool(f"pool-{index:03d}") for index in range(total)]
        kept: List[str] = []
        for order in (pools, pools[::-1]):
            with self.assertLogs("ardoq_sync.connectors.aro_clusters", "WARNING"):
                kept.append(hcp_fields_of(FakeFlags(**OPENSHIFT_ON), *order)["aro_worker_profiles"])
        self.assertEqual(kept[0], kept[1])
        self.assertTrue(kept[0].startswith("pool-000: 3"))

    def test_a_pool_returned_twice_is_one_pool(self) -> None:
        pools = [hcp_pool(f"pool-{index:03d}") for index in range(MAX_PROFILES + 1)]
        # Beyond the bound as within it, a pool is counted once.
        with self.assertLogs("ardoq_sync.connectors.aro_clusters", "WARNING"):
            fields = hcp_fields_of(FakeFlags(**OPENSHIFT_ON), *pools, pools[-1], pools[0])
        self.assertTrue(
            fields["aro_worker_profiles"].endswith(
                f"({TRUNCATED}: {MAX_PROFILES} of {MAX_PROFILES + 1})"
            )
        )
        with self.assertNoLogs("ardoq_sync.connectors.aro_clusters", "WARNING"):
            fields = hcp_fields_of(
                FakeFlags(**OPENSHIFT_ON), *pools[:MAX_PROFILES], pools[MAX_PROFILES - 1]
            )
        self.assertEqual(fields["aro_worker_count"], 3 * MAX_PROFILES)

    def test_with_the_flag_off_no_record_read_keeps_a_pool_s_facts(self) -> None:
        # The flat records are what Bronze keeps: no field of the feature is
        # there either.
        for flags in (None, FakeFlags(), FakeFlags(**LINKS_ON)):
            for record in azure_records(flags, hcp_resource(), hcp_pool("workers")):
                self.assertNotIn(NODE_POOL_FIELD, record)
                self.assertNotIn(PLATFORM_FIELD, record)
        with_flag = azure_records(FakeFlags(**OPENSHIFT_ON), hcp_resource(), hcp_pool("workers"))
        self.assertTrue(any(PLATFORM_FIELD in record for record in with_flag))
        self.assertFalse(any(NODE_POOL_FIELD in record for record in with_flag))

    def test_an_entry_that_is_no_record_is_passed_by(self) -> None:
        records: List[object] = [
            "not a record",
            None,
            7,
            ["id"],
            {"id": HCP_ID, "type": ARO_HCP_CLUSTER_TYPE, PLATFORM_FIELD: {}},
            {
                "id": HCP_ID + "/nodePools/workers",
                NODE_POOL_FIELD: node_pool_facts(hcp_pool("workers")["properties"]),
            },
        ]
        with_node_pools(records)
        cluster_record: Any = records[4]
        self.assertEqual(cluster_record[PLATFORM_FIELD]["aro_worker_count"], 3)

    def test_a_formula_in_a_size_is_not_kept_as_written(self) -> None:
        pool = hcp_pool("workers", platform={"vmSize": "=HYPERLINK(1)\x07"})
        fields = hcp_fields_of(FakeFlags(**OPENSHIFT_ON), pool)
        self.assertNotIn("\x07", fields["aro_worker_profiles"])
        self.assertNotIn(" =", fields["aro_worker_profiles"])

    def test_with_the_flag_off_nothing_of_a_pool_is_kept(self) -> None:
        for flags in (None, FakeFlags(), FakeFlags(**LINKS_ON)):
            tree = azure_tree(flags, hcp_resource(), hcp_pool("workers"))
            for node in tree:
                self.assertNotIn(PLATFORM_FIELD, node.extra_fields)
                self.assertNotIn(NODE_POOL_FIELD, node.extra_fields)

    def test_no_node_keeps_a_pool_s_facts_or_its_key_set(self) -> None:
        tree = azure_tree(FakeFlags(**BOTH_ON), hcp_resource(), hcp_pool("workers"))
        pool = next(n for n in tree if n.resource_type.lower() == ARO_NODE_POOL_TYPE)
        self.assertNotIn(NODE_POOL_FIELD, pool.extra_fields)
        self.assertNotIn(PLATFORM_FIELD, pool.extra_fields)
        for node in tree:
            self.assertNotIn(POOL_KEY_SET, repr(node.extra_fields))
            self.assertNotIn("subnetId", repr(node.extra_fields))


class TestAzureSource(ConfigSandbox):
    """The Azure source keeps the cluster's fields only with the feature's flag,
    and its API server only with the cloud links' flag too."""

    def cluster_node(self, flags: Optional[FakeFlags]) -> ResourceNode:
        tree = azure_tree(flags, aro_resource(), aro_machine())
        return next(node for node in tree if node.resource_type.lower() == ARO_CLUSTER_TYPE)

    def test_with_the_flag_on_the_cluster_carries_its_fields(self) -> None:
        node = self.cluster_node(FakeFlags(**OPENSHIFT_ON))
        self.assertEqual(node.extra_fields[PLATFORM_FIELD], aro_fields(aro_properties()))
        self.assertNotIn(CONTROL_PLANE_FIELD, node.extra_fields)

    def test_with_both_flags_on_it_keeps_its_api_server_too(self) -> None:
        node = self.cluster_node(FakeFlags(**BOTH_ON))
        self.assertEqual(
            node.extra_fields[CONTROL_PLANE_FIELD], aro_control_plane(aro_properties())
        )

    def test_with_the_flag_off_nothing_of_it_is_kept(self) -> None:
        for flags in (None, FakeFlags(), FakeFlags(**LINKS_ON)):
            node = self.cluster_node(flags)
            self.assertNotIn(PLATFORM_FIELD, node.extra_fields)
            self.assertNotIn(CONTROL_PLANE_FIELD, node.extra_fields)

    def test_no_secret_reaches_any_node(self) -> None:
        for flags in (None, FakeFlags(**BOTH_ON)):
            for node in azure_tree(flags, aro_resource(), aro_machine()):
                text = repr(node.extra_fields)
                self.assertNotIn(PULL_SECRET, text)
                self.assertNotIn(CLIENT_SECRET, text)

    def test_another_resource_is_given_no_field(self) -> None:
        other = aro_machine()
        other["properties"] = aro_properties()
        (node,) = [n for n in azure_tree(FakeFlags(**BOTH_ON), other) if n.depth == 2]
        self.assertNotIn(PLATFORM_FIELD, node.extra_fields)

    def test_the_fields_are_mapped_to_the_cluster_s_ardoq_fields(self) -> None:
        node = self.cluster_node(FakeFlags(**OPENSHIFT_ON))
        registry, _ = RegistryManager.merged_attributes({})
        mapper = ArdoqModelMapper(
            EngineSettings(attribute_registry=registry, attribute_registry_defaults=frozenset())
        )
        mapped = mapper._build_mapped_fields(node)
        self.assertEqual(mapped["ARO_Version"], "4.17.27")
        self.assertEqual(mapped["ARO_Worker_Count"], 5)
        self.assertEqual(mapped["ARO_API_Server_Visibility"], "Private")


class TestManagedService(ConfigSandbox):
    def aro_trees(self, flags: FakeFlags) -> List[ResourceNode]:
        return azure_tree(flags, aro_resource(), aro_machine())

    def test_a_cluster_confirmed_to_be_the_azure_resource_says_so(self) -> None:
        tree = self.aro_trees(FakeFlags(**BOTH_ON))
        node = openshift_cluster("azure", ARO_VM_ID, ARO_SERVER)
        found = footing(node, ("Azure", tree))
        self.assertIsNotNone(found.cluster)
        self.assertEqual(found.cluster_name, "aro-pay")
        self.assertEqual(len(found.instances), 1)
        self.assertEqual(stamp_managed_service("Kubernetes", [node], inventory(("Azure", tree))), 1)
        self.assertEqual(managed(node), ARO)

    def test_a_cluster_read_from_another_server_is_not_confirmed(self) -> None:
        tree = self.aro_trees(FakeFlags(**BOTH_ON))
        node = openshift_cluster("azure", ARO_VM_ID, "https://api.other.example:6443")
        self.assertEqual(footing(node, ("Azure", tree)).targets, ())
        self.assertEqual(stamp_managed_service("Kubernetes", [node], inventory(("Azure", tree))), 0)
        self.assertEqual(managed(node), MANAGED_NOT_CONFIRMED)

    def test_without_the_azure_fields_the_machines_confirm_nothing(self) -> None:
        # The cloud links alone keep no address of the cluster, so its machines
        # are plain virtual machines and nothing says which service it is.
        tree = self.aro_trees(FakeFlags(**LINKS_ON))
        node = openshift_cluster("azure", ARO_VM_ID, ARO_SERVER)
        self.assertIsNone(footing(node, ("Azure", tree)).cluster)
        stamp_managed_service("Kubernetes", [node], inventory(("Azure", tree)))
        self.assertEqual(managed(node), MANAGED_NOT_CONFIRMED)

    def test_instances_that_all_carry_red_hat_s_tags_are_the_service_by_its_tags(self) -> None:
        node = openshift_cluster("aws", EKS_INSTANCE_ID, "https://api.pay.example:6443")
        stock = inventory(("AWS", [rosa_instance()]))
        self.assertEqual(stamp_managed_service("Kubernetes", [node], stock), 1)
        # A value of its own: tags are evidence and not Red Hat's record.
        self.assertEqual(managed(node), ROSA_BY_TAGS)
        self.assertNotEqual(ROSA_BY_TAGS, ROSA)

    def test_one_instance_without_both_tags_leaves_the_cluster_not_confirmed(self) -> None:
        for tags in ({}, {"red-hat-managed": "true"}, {"red-hat-clustertype": "rosa"}):
            node = on_two_instances()
            stock = inventory(("AWS", [rosa_instance(), second_instance(tags)]))
            self.assertEqual(stamp_managed_service("Kubernetes", [node], stock), 0, tags)
            self.assertEqual(managed(node), MANAGED_NOT_CONFIRMED)
        node = on_two_instances()
        stock = inventory(("AWS", [rosa_instance(), second_instance(dict(ROSA_TAGS))]))
        self.assertEqual(stamp_managed_service("Kubernetes", [node], stock), 1)
        self.assertEqual(managed(node), ROSA_BY_TAGS)

    def test_an_instance_the_inventory_lacks_leaves_the_cluster_not_confirmed(self) -> None:
        # The instance not found may carry no tag at all.
        node = on_two_instances()
        stock = inventory(("AWS", [rosa_instance()]))
        self.assertEqual(footing(node, ("AWS", [rosa_instance()])).missing, (SECOND_INSTANCE_ID,))
        self.assertEqual(stamp_managed_service("Kubernetes", [node], stock), 0)
        self.assertEqual(managed(node), MANAGED_NOT_CONFIRMED)

    def test_tags_say_nothing_against_a_record_that_does_not_list_the_cluster(self) -> None:
        node = openshift_cluster("aws", EKS_INSTANCE_ID, "https://api.pay.example:6443")
        node.extra_fields[PLATFORM_FIELD][CLUSTER_MANAGER_RECORD_LEAF] = "Not listed"
        stamp_managed_service("Kubernetes", [node], inventory(("AWS", [rosa_instance()])))
        self.assertEqual(managed(node), ROSA_BY_TAGS)

    def test_a_cluster_red_hat_s_record_names_is_never_written_over(self) -> None:
        on_aws = openshift_cluster("aws", EKS_INSTANCE_ID, "https://api.pay.example:6443")
        on_azure = openshift_cluster("azure", ARO_VM_ID, ARO_SERVER)
        for node in (on_aws, on_azure):
            node.extra_fields[PLATFORM_FIELD].update(
                {MANAGED_SERVICE_FIELD: ROSA, CLUSTER_MANAGER_RECORD_LEAF: "Found"}
            )
        stock = inventory(
            ("AWS", [rosa_instance()]), ("Azure", self.aro_trees(FakeFlags(**BOTH_ON)))
        )
        self.assertEqual(stamp_managed_service("Kubernetes", [on_aws, on_azure], stock), 0)
        self.assertEqual((managed(on_aws), managed(on_azure)), (ROSA, ROSA))

    def test_an_instance_without_both_tags_confirms_nothing(self) -> None:
        for tags in (
            {},
            {"red-hat-managed": "true"},
            {"red-hat-clustertype": "rosa"},
            {"red-hat-managed": "false", "red-hat-clustertype": "rosa"},
            {"red-hat-managed": "true", "red-hat-clustertype": "osd"},
            {"red-hat-managed": True, "red-hat-clustertype": "rosa"},
        ):
            node = openshift_cluster("aws", EKS_INSTANCE_ID, "https://api.pay.example:6443")
            instance = eks_instance({})
            instance.extra_fields["tags"] = tags
            stock = inventory(("AWS", [instance]))
            self.assertEqual(stamp_managed_service("Kubernetes", [node], stock), 0, tags)
            self.assertEqual(managed(node), MANAGED_NOT_CONFIRMED)

    def test_tags_that_are_no_mapping_confirm_nothing(self) -> None:
        node = openshift_cluster("aws", EKS_INSTANCE_ID, "https://api.pay.example:6443")
        instance = eks_instance({})
        instance.extra_fields["tags"] = ["red-hat-managed", "red-hat-clustertype"]
        stamp_managed_service("Kubernetes", [node], inventory(("AWS", [instance])))
        self.assertEqual(managed(node), MANAGED_NOT_CONFIRMED)

    def test_an_eks_cluster_s_instances_are_not_the_service(self) -> None:
        tags = {**ROSA_TAGS, "aws:eks:cluster-name": "pay"}
        node = openshift_cluster("aws", EKS_INSTANCE_ID, "https://api.pay.example:6443")
        stock = inventory(("AWS", [rosa_instance(tags), eks_cluster()]))
        self.assertEqual(stamp_managed_service("Kubernetes", [node], stock), 0)
        self.assertEqual(managed(node), MANAGED_NOT_CONFIRMED)

    def test_an_instance_the_inventory_lacks_confirms_nothing(self) -> None:
        node = openshift_cluster("aws", "i-0fffffffffffffff0", "https://api.pay.example:6443")
        stock = inventory(("AWS", [rosa_instance()]))
        self.assertEqual(stamp_managed_service("Kubernetes", [node], stock), 0)
        self.assertEqual(managed(node), MANAGED_NOT_CONFIRMED)

    def test_a_provider_not_read_this_run_confirms_nothing(self) -> None:
        node = openshift_cluster("aws", EKS_INSTANCE_ID, "https://api.pay.example:6443")
        self.assertEqual(stamp_managed_service("Kubernetes", [node], inventory()), 0)
        self.assertEqual(managed(node), MANAGED_NOT_CONFIRMED)

    def test_only_an_openshift_cluster_of_the_kubernetes_tree_is_stamped(self) -> None:
        stock = inventory(("AWS", [rosa_instance()]))
        plain = cluster("k", "aws", EKS_INSTANCE_ID)
        self.assertEqual(stamp_managed_service("Kubernetes", [plain], stock), 0)
        self.assertNotIn(PLATFORM_FIELD, plain.extra_fields)
        odd = cluster("o", "aws", EKS_INSTANCE_ID)
        odd.extra_fields[PLATFORM_FIELD] = "not a field"
        self.assertEqual(stamp_managed_service("Kubernetes", [odd], stock), 0)
        node = openshift_cluster("aws", EKS_INSTANCE_ID, "https://api.pay.example:6443")
        self.assertEqual(stamp_managed_service("AWS", [node], stock), 0)
        self.assertEqual(managed(node), MANAGED_NOT_CONFIRMED)
        namespace = make_node(
            "ns",
            "ns",
            depth=1,
            source="Kubernetes",
            resource_type="Namespace",
            extra_fields={PLATFORM_FIELD: {"project_requester": "someone"}},
        )
        self.assertEqual(stamp_managed_service("Kubernetes", [namespace], stock), 0)
        self.assertNotIn(MANAGED_SERVICE_FIELD, namespace.extra_fields[PLATFORM_FIELD])


class TestOwnFields(ConfigSandbox):
    """The fields are the feature's own, addressed by a path no tag can supply,
    and written and wanted only with the feature's flag and product on."""

    FIELDS = set(OPENSHIFT_ATTRIBUTE_FIELDS.values())
    KUBERNETES = {OPENSHIFT_ATTRIBUTE_FIELDS[key] for key in OPENSHIFT_KUBERNETES_ATTRIBUTES}
    AZURE = {OPENSHIFT_ATTRIBUTE_FIELDS[key] for key in OPENSHIFT_AZURE_ATTRIBUTES}
    MANAGER = set(OPENSHIFT_CLUSTER_MANAGER_FIELDS)

    def test_every_attribute_is_a_path_of_the_one_field(self) -> None:
        self.assertEqual(self.FIELDS, OPENSHIFT_FIELD_NAMES)
        self.assertEqual(len(self.FIELDS), len(OPENSHIFT_ATTRIBUTE_FIELDS))
        self.assertEqual(self.MANAGER, CLUSTER_MANAGER_FIELD_NAMES)
        self.assertLess(self.MANAGER, self.FIELDS)
        self.assertEqual(set(OPENSHIFT_PRODUCT_FIELDS), self.FIELDS)
        self.assertEqual(set(OPENSHIFT_ATTRIBUTES), set(OPENSHIFT_ATTRIBUTE_FIELDS))
        for key, name in OPENSHIFT_ATTRIBUTE_FIELDS.items():
            self.assertTrue(key.startswith(PLATFORM_FIELD + "."), key)
            self.assertTrue(name.startswith(("OpenShift_", "ROSA_", "ARO_")), name)
            self.assertEqual(DEFAULT_ATTRIBUTE_REGISTRY[key], name)

    def test_each_field_is_its_source_s_and_no_other_s(self) -> None:
        carried = field_sources()
        for name in self.KUBERNETES:
            self.assertEqual(carried[name], ("Kubernetes",), name)
        for name in self.AZURE:
            self.assertEqual(carried[name], ("Azure",), name)
        registry, defaults = RegistryManager.merged_attributes({})
        full = EngineSettings(attribute_registry=registry, attribute_registry_defaults=defaults)
        owned = ArdoqModelMapper.default_owned_fields
        self.assertEqual(owned("Kubernetes", full) & self.FIELDS, self.KUBERNETES)
        self.assertEqual(owned("Azure", full) & self.FIELDS, self.AZURE)
        for source in ("AWS", "GCP", "OCI", "TerraformCloud"):
            self.assertEqual(owned(source, full) & self.FIELDS, set(), source)

    def test_with_the_flag_off_the_sync_neither_writes_nor_empties_the_fields(self) -> None:
        registry, defaults = RegistryManager.merged_attributes({})
        full = EngineSettings(attribute_registry=registry, attribute_registry_defaults=defaults)
        owned = ArdoqModelMapper.default_owned_fields
        self.assertIn(
            (FF_FEATURE_KUBERNETES_OPENSHIFT, OPENSHIFT_PLATFORM_ATTRIBUTES), GATED_DEFAULTS
        )
        self.assertIn(
            (FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER, OPENSHIFT_CLUSTER_MANAGER_ATTRIBUTES),
            GATED_DEFAULTS,
        )
        self.assertEqual(
            {*OPENSHIFT_PLATFORM_ATTRIBUTES, *OPENSHIFT_CLUSTER_MANAGER_ATTRIBUTES},
            set(OPENSHIFT_ATTRIBUTES),
        )
        for flags in (FakeFlags(), FakeFlags(**LINKS_ON)):
            off = ardoq_settings(flags, full)
            for source in ("Kubernetes", "Azure"):
                self.assertEqual(owned(source, off) & self.FIELDS, set())
            self.assertEqual(ArdoqModelMapper.owned_fields(off) & self.FIELDS, set())
            self.assertEqual(set(off.attribute_registry.values()) & self.FIELDS, set())
            self.assertEqual(set(off.attribute_registry) & set(OPENSHIFT_ATTRIBUTE_FIELDS), set())
        # The fields Red Hat's record fills are the cluster manager flag's: an
        # estate that does not read it is never written "Not reported" there.
        on = ardoq_settings(FakeFlags(**OPENSHIFT_ON), full)
        self.assertEqual(owned("Kubernetes", on) & self.FIELDS, self.KUBERNETES - self.MANAGER)
        self.assertEqual(owned("Azure", on) & self.FIELDS, self.AZURE)
        both = ardoq_settings(
            FakeFlags(**OPENSHIFT_ON, **{FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER: True}), full
        )
        self.assertEqual(owned("Kubernetes", both) & self.FIELDS, self.KUBERNETES)
        # Alone, the cluster manager's flag reads nothing, so it writes nothing.
        alone = ardoq_settings(FakeFlags(**{FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER: True}), full)
        self.assertEqual(owned("Kubernetes", alone) & self.FIELDS, set())
        # A field an operator's own registry maps stays the operator's.
        key = "openshift_platform.version"
        registry, defaults = RegistryManager.merged_attributes({key: "OpenShift_Version"})
        mapped = EngineSettings(attribute_registry=registry, attribute_registry_defaults=defaults)
        self.assertIn(key, ardoq_settings(FakeFlags(), mapped).attribute_registry)

    def test_a_tag_named_as_a_path_of_the_field_publishes_no_field(self) -> None:
        tagged = make_node(
            "vm",
            "vm",
            source="AWS",
            resource_type="AWS-EC2-Instance",
            extra_fields={
                "tags": {
                    "openshift_platform.version": "9.9.9",
                    "openshift_platform.managed_service": ROSA,
                    "route_host": "forged.example",
                },
                "labels": {"openshift_platform.route_host": "forged.example"},
            },
        )
        registry, _ = RegistryManager.merged_attributes({})
        mapper = ArdoqModelMapper(
            EngineSettings(attribute_registry=registry, attribute_registry_defaults=frozenset())
        )
        self.assertEqual(set(mapper._build_mapped_fields(tagged)) & self.FIELDS, set())
        flat = ArdoqModelMapper._flatten_extra_fields(tagged.extra_fields)
        self.assertNotIn("openshift_platform.version", flat)
        self.assertEqual(flat["tags.openshift_platform.version"], "9.9.9")
        # The cluster's own field is what the path names, whatever a tag says.
        node = cluster("k", "aws", EKS_INSTANCE_ID)
        node.extra_fields[PLATFORM_FIELD] = {"version": "4.17.3"}
        node.extra_fields["tags"] = {"openshift_platform.version": "forged"}
        flat = ArdoqModelMapper._flatten_extra_fields(node.extra_fields)
        self.assertEqual(flat["openshift_platform.version"], "4.17.3")
        self.assertEqual(mapper._build_mapped_fields(node)["OpenShift_Version"], "4.17.3")

    def test_a_leaf_of_the_field_is_not_taken_for_another_attribute(self) -> None:
        # ``version`` and ``channel`` are names other sources' records use.
        flat = ArdoqModelMapper._flatten_extra_fields(
            {PLATFORM_FIELD: {"version": "4.17.3", "channel": "stable-4.17"}}
        )
        self.assertNotIn("version", flat)
        self.assertNotIn("channel", flat)
        self.assertEqual(flat["openshift_platform.channel"], "stable-4.17")

    def test_the_fields_that_name_a_person_or_a_host_are_listed_by_name(self) -> None:
        self.assertEqual(OPENSHIFT_PERSON_NAME_FIELDS, ("OpenShift_Project_Requester",))
        self.assertLessEqual(
            {*OPENSHIFT_PERSON_NAME_FIELDS, *OPENSHIFT_HOSTNAME_FIELDS}, self.KUBERNETES
        )
        self.assertEqual(
            set(OPENSHIFT_HOSTNAME_FIELDS),
            {
                "OpenShift_Route_Host",
                "OpenShift_Route_Admission",
                "OpenShift_Registries_Allowed",
                "OpenShift_Registries_Blocked",
                "OpenShift_Registries_Insecure",
                "OpenShift_Registry_Internal_Hostname",
                "OpenShift_Registry_External_Hostnames",
            },
        )
        self.assertEqual(OPENSHIFT_RESOURCE_NAME_FIELDS, ("ROSA_Cluster_Name",))
        self.assertLessEqual(set(OPENSHIFT_RESOURCE_NAME_FIELDS), self.KUBERNETES)
        self.assertEqual(OPENSHIFT_ACCOUNT_ID_FIELDS, ("ROSA_AWS_Account_ID",))
        self.assertLessEqual(set(OPENSHIFT_ACCOUNT_ID_FIELDS), self.KUBERNETES)

    def test_masking_takes_each_field_listed_by_name_for_sensitive(self) -> None:
        # The classification of environment masking (ADR 0061) is what masks:
        # each field listed above is sensitive there, a field that may hold
        # one host among others' words is free text, and so is the registry's
        # internal host name, the same service address on every cluster; every
        # other is a value masked whole.
        kinds = load_classification().field_kinds(DEFAULT_ATTRIBUTE_REGISTRY)
        listed = (
            *OPENSHIFT_PERSON_NAME_FIELDS,
            *OPENSHIFT_HOSTNAME_FIELDS,
            *OPENSHIFT_RESOURCE_NAME_FIELDS,
            *OPENSHIFT_ACCOUNT_ID_FIELDS,
        )
        text = {
            "OpenShift_Route_Admission",
            "OpenShift_Registry_Internal_Hostname",
            "OpenShift_Registries_Allowed",
            "OpenShift_Registries_Blocked",
            "OpenShift_Registries_Insecure",
        }
        for name in listed:
            with self.subTest(field=name):
                self.assertNotIn(kinds[name], (KIND_PLAIN, KIND_UNCLASSIFIED))
                self.assertEqual(kinds[name] == KIND_TEXT, name in text)

    def test_each_product_is_switched_on_by_its_own_flag(self) -> None:
        self.assertLessEqual({PRODUCT_OPENSHIFT, PRODUCT_CLUSTER_MANAGER}, set(SERVICENOW_PRODUCTS))
        self.assertIn((PRODUCT_OPENSHIFT, FF_FEATURE_KUBERNETES_OPENSHIFT), PRODUCT_FLAGS)
        self.assertIn(
            (PRODUCT_CLUSTER_MANAGER, FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER), PRODUCT_FLAGS
        )

    def test_the_cluster_manager_s_product_needs_both_flags(self) -> None:
        manager = {FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER: True}
        self.assertEqual(
            FLAG_NEEDS,
            {
                FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER: FF_FEATURE_KUBERNETES_OPENSHIFT,
                FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES: FF_FEATURE_VMWARE_AZURE_MIGRATE,
                FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE: FF_CONNECTOR_LUCIDCHART,
                FF_FEATURE_MERGED_RECORD: FF_FEATURE_CANONICAL_DATA_MODEL,
            },
        )
        # The reading is made only with both on, so readiness wants its fields
        # and its report only then.
        self.assertEqual(products_switched_on(FakeFlags(**manager)), ())
        self.assertEqual(products_switched_on(FakeFlags(**OPENSHIFT_ON)), (PRODUCT_OPENSHIFT,))
        self.assertEqual(
            set(products_switched_on(FakeFlags(**OPENSHIFT_ON, **manager))),
            {PRODUCT_OPENSHIFT, PRODUCT_CLUSTER_MANAGER},
        )
        self.assertFalse(in_effect(FakeFlags(**manager), FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER))
        self.assertTrue(in_effect(FakeFlags(**OPENSHIFT_ON), FF_FEATURE_KUBERNETES_OPENSHIFT))

    def test_the_fields_are_wanted_only_with_the_product(self) -> None:
        def wanted(role: str, *products: str) -> set[str]:
            return {entry.name for entry in requirement_for(role, products).fields} & self.FIELDS

        self.assertEqual(wanted("kubernetes"), set())
        self.assertEqual(wanted("azure"), set())
        self.assertEqual(wanted("kubernetes", PRODUCT_OPENSHIFT), self.KUBERNETES - self.MANAGER)
        self.assertEqual(wanted("azure", PRODUCT_OPENSHIFT), self.AZURE)
        # What Red Hat's record says is wanted with the cluster manager's product alone.
        self.assertEqual(wanted("kubernetes", PRODUCT_CLUSTER_MANAGER), self.MANAGER)
        self.assertEqual(wanted("azure", PRODUCT_CLUSTER_MANAGER), set())
        self.assertEqual(
            wanted("kubernetes", PRODUCT_OPENSHIFT, PRODUCT_CLUSTER_MANAGER), self.KUBERNETES
        )
        for role in ("aws", "gcp", "terraform_cloud"):
            self.assertEqual(wanted(role, PRODUCT_OPENSHIFT, PRODUCT_CLUSTER_MANAGER), set(), role)

    def test_each_field_is_wanted_on_the_component_type_that_carries_it(self) -> None:
        on = {
            entry.name: entry.component_types
            for entry in requirement_for("kubernetes", (PRODUCT_OPENSHIFT,)).fields
        }
        self.assertEqual(on["OpenShift_Version"], ("Kubernetes Cluster",))
        self.assertEqual(on["OpenShift_Project_Requester"], ("Namespace",))
        self.assertEqual(on["OpenShift_Route_Host"], ("Ingress",))
        self.assertEqual(on["OpenShift_Operator_Package"], (OPERATOR_COMPONENT,))
        azure_fields = {
            entry.name: entry.component_types
            for entry in requirement_for("azure", (PRODUCT_OPENSHIFT,)).fields
        }
        self.assertEqual(azure_fields["ARO_Version"], ("Infrastructure CI",))

    def test_the_component_type_is_wanted_only_with_the_product(self) -> None:
        off = requirement_for("kubernetes").component_types
        on = requirement_for("kubernetes", (PRODUCT_OPENSHIFT,)).component_types
        self.assertNotIn(OPERATOR_COMPONENT, off)
        self.assertIn(OPERATOR_COMPONENT, on)
        self.assertEqual(
            DEFAULT_TYPE_REGISTRY["Kubernetes_OpenShiftOperator_1"], OPERATOR_COMPONENT
        )
        self.assertEqual(DEFAULT_TYPE_REGISTRY["Kubernetes_OpenShiftRoute_2"], "Ingress")

    def test_the_reports_viewpoints_and_broadcasts_are_wanted_only_with_the_product(self) -> None:
        self.assertEqual(sorted(OPENSHIFT_REPORT_NAMES), sorted(OPENSHIFT_REPORTS))
        self.assertIn(ROSA_REPORT, OPENSHIFT_REPORT_NAMES)
        own = [name for name in OPENSHIFT_REPORT_NAMES if name != ROSA_REPORT]
        self.assertEqual(OPENSHIFT_REPORT_PRODUCTS[ROSA_REPORT], PRODUCT_CLUSTER_MANAGER)
        for report in OPENSHIFT_REPORT_NAMES:
            self.assertNotIn(report, expected_report_names())
            self.assertNotIn(report, expected_report_names(("kubernetes",)))
        for report in own:
            self.assertIn(report, expected_report_names((PRODUCT_OPENSHIFT,)))
            self.assertNotIn(report, expected_report_names((PRODUCT_CLUSTER_MANAGER,)))
        self.assertIn(ROSA_REPORT, expected_report_names((PRODUCT_CLUSTER_MANAGER,)))
        self.assertNotIn(ROSA_REPORT, expected_report_names((PRODUCT_OPENSHIFT,)))
        off, on = build_blueprint(), build_blueprint(products=(PRODUCT_OPENSHIFT,))
        for section, names in (
            ("reports", own),
            ("viewpoints", [row[0] for row in OPENSHIFT_VIEWPOINTS]),
            ("broadcasts", [row[0] for row in OPENSHIFT_BROADCASTS]),
        ):
            held_off = [entry["name"] for entry in off[section]]
            held_on = [entry["name"] for entry in on[section]]
            for name in names:
                self.assertNotIn(name, held_off, section)
                self.assertIn(name, held_on, section)
            self.assertEqual(len(held_off) + len(names), len(held_on), section)
        manager = build_blueprint(products=(PRODUCT_CLUSTER_MANAGER,))
        self.assertEqual(
            [entry["name"] for entry in manager["reports"]],
            [*(entry["name"] for entry in off["reports"]), ROSA_REPORT],
        )

    def test_the_application_viewpoint_walks_from_an_application_to_its_cluster(self) -> None:
        name = "Application on OpenShift"
        (row,) = [row for row in OPENSHIFT_VIEWPOINTS if row[0] == name]
        _, _, types, references = row
        self.assertEqual(
            types,
            (
                "Business Application",
                "Namespace",
                "Ingress",
                OPERATOR_COMPONENT,
                "Kubernetes Cluster",
                "Infrastructure CI",
            ),
        )
        self.assertEqual(references, ("servicenowDogTagAppLink", "contains", "kubernetesCloudLink"))
        # Each type is one Ardoq is given, and each reference type one the
        # readiness check is told the name of.
        self.assertEqual(set(types) - set(DEFAULT_TYPE_REGISTRY.values()), set())
        for key in references:
            self.assertIn(key, REFERENCE_TYPE_SETTINGS)
        (viewpoint,) = [
            entry
            for entry in build_blueprint(products=(PRODUCT_OPENSHIFT,))["viewpoints"]
            if entry["name"] == name
        ]
        self.assertEqual(viewpoint["componentTypes"], list(types))
        self.assertEqual(viewpoint["referenceTypes"], list(references))
        self.assertNotIn(name, [entry["name"] for entry in build_blueprint()["viewpoints"]])

    def test_a_route_and_an_operator_are_named_technology_products(self) -> None:
        for kind, depth, name in (
            ("OpenShiftRoute", 2, "OpenShift Route"),
            ("OpenShiftOperator", 1, "OpenShift Operator"),
        ):
            node = make_node("n", "n", depth=depth, source="Kubernetes", resource_type=kind)
            product = classify_technology_product(node)
            assert product is not None
            self.assertEqual(product.display_name, name)


if __name__ == "__main__":
    unittest.main()
