"""Invented records of a small estate that runs in several places (ADR 0076).

Four applications the CMDB holds. Payments runs on Azure, in a cluster and on a
CMDB server, and an architecture file deploys a part of it; Orders runs on AWS
and Azure; Ledger sits behind entry points on Azure and Google Cloud; Archive
runs nowhere that is known. The records are the nodes a source hands the run,
with the fields the run stamps on them, built by hand so that each test says
what it adds. Addresses are of the documentation ranges and hosts of
example.com.
"""

from dataclasses import asdict
from typing import Any, Dict, List, Optional, Sequence

from _flow_records import application, snow

from ardoq_sync.models import ResourceNode

PAYMENTS, ORDERS, LEDGER, ARCHIVE = "APM00771", "APM00772", "APM00773", "APM00774"
SUBSCRIPTION = "00000000-0000-0000-0000-00000000aaaa"
ACCOUNT = "000000000000"
PROJECT = "demo-ledger"
COMPARTMENT = "ocid1.compartment.oc1..exampleuniqueid"
PUBLIC_ADDRESS = "203.0.113.42"
GROUP = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-pay"
EXPOSED, CLOSED, UNKNOWN = "Internet exposed", "Not exposed", "Unknown"
RESOURCE, ENTRY_POINT, ADDRESS = "Resource", "Entry point", "Public address"


def azure_id(kind: str, name: str) -> str:
    return f"{GROUP}/providers/{kind}/{name}"


def assessed(state: str, role: str = RESOURCE, **found: Any) -> Dict[str, Any]:
    """What the exposure assessment stamps on a record it read."""
    return {
        "internet_exposure": state,
        "exposure_role": role,
        **{f"exposure_{name}": value for name, value in found.items()},
    }


def cloud(
    source: str, record: str, name: str, kind: str, depth: int = 2, **extra: Any
) -> ResourceNode:
    return ResourceNode(
        id=record,
        name=name,
        depth=depth,
        source=source,
        parent_id=None if depth == 0 else f"{source.lower()}-parent-{depth - 1}",
        resource_type=kind,
        extra_fields=dict(extra),
    )


def azure(name: str, kind: str, **extra: Any) -> ResourceNode:
    return cloud("Azure", f"azure-{name}", name, kind, azure_id=azure_id(kind, name), **extra)


def azure_estate() -> List[ResourceNode]:
    return [
        cloud("Azure", "azure-parent-0", "Subscription", "Subscription", depth=0),
        cloud("Azure", "azure-parent-1", "rg-pay", "ResourceGroup", depth=1),
        azure(
            "pay-web",
            "Microsoft.Compute/virtualMachines",
            dog_tag_apm=PAYMENTS,
            region="westeurope",
            managed_by_code="Managed by code",
            **assessed(
                EXPOSED,
                open_ports="443",
                source_range="0.0.0.0/0",
                path="Internet > pip-pay > pay-web",
                entry_points=["pip-pay"],
            ),
        ),
        azure(
            "pip-pay",
            "Microsoft.Network/publicIPAddresses",
            **assessed(EXPOSED, ADDRESS, public_address=PUBLIC_ADDRESS),
        ),
        azure(
            "pay-db",
            "Microsoft.DBforPostgreSQL/flexibleServers",
            dog_tag_apm=PAYMENTS,
            **assessed(CLOSED),
        ),
        azure(
            "ord-store",
            "Microsoft.Storage/storageAccounts",
            dog_tag_apm=ORDERS,
            **assessed(UNKNOWN),
        ),
        azure("ord-func", "Microsoft.Web/sites", dog_tag_apm=ORDERS),
        azure(
            "edge-apim",
            "Microsoft.ApiManagement/service",
            dog_tag_apm=LEDGER,
            **assessed(EXPOSED, ENTRY_POINT),
        ),
        azure(
            "ledger-gw",
            "Microsoft.Network/applicationGateways",
            dog_tag_apm=LEDGER,
            **assessed(EXPOSED, ENTRY_POINT),
        ),
        azure(
            "ledger-lb",
            "Microsoft.Network/loadBalancers",
            dog_tag_apm=LEDGER,
            **assessed(EXPOSED, ENTRY_POINT, open_ports="80, 443", source_range="0.0.0.0/0"),
        ),
        azure(
            "led-app",
            "Microsoft.Compute/virtualMachines",
            dog_tag_apm=LEDGER,
            **assessed(EXPOSED, entry_points=["ledger-gw"], path="Internet > ledger-gw > led-app"),
        ),
        azure(
            "led-public",
            "Microsoft.Storage/storageAccounts",
            dog_tag_apm=LEDGER,
            **assessed(EXPOSED),
        ),
        azure("aks-pay", "Microsoft.ContainerService/managedClusters"),
        azure("aks-nodes", "Microsoft.Compute/virtualMachineScaleSets"),
    ]


def aws_estate() -> List[ResourceNode]:
    return [
        cloud("AWS", "aws-parent-0", "Account", "Account", depth=0),
        cloud("AWS", "aws-parent-1", "eu-west-1", "Region", depth=1),
        cloud(
            "AWS",
            "aws-ord-api",
            "ord-api",
            "AWS-ECS-Service",
            identifier=f"arn:aws:ecs:eu-west-1:{ACCOUNT}:service/orders/ord-api",
            properties={"Arn": f"arn:aws:ecs:eu-west-1:{ACCOUNT}:service/orders/ord-api"},
            dog_tag_apm=ORDERS,
            runs_as_identity="orders-runner",
            **assessed(CLOSED),
        ),
    ]


def gcp_estate() -> List[ResourceNode]:
    return [
        cloud("GCP", "gcp-parent-0", "Organization", "Organization", depth=0),
        cloud("GCP", "gcp-parent-1", PROJECT, "Project", depth=1),
        cloud(
            "GCP",
            "gcp-led-vm",
            "led-vm",
            "compute.googleapis.com/Instance",
            full_name=(
                f"//compute.googleapis.com/projects/{PROJECT}/zones/europe-west1-b/instances/led-vm"
            ),
            dog_tag_apm=LEDGER,
        ),
    ]


def oci_estate() -> List[ResourceNode]:
    return [
        cloud("OCI", "oci-parent-0", "Tenancy", "Tenancy", depth=0),
        cloud("OCI", "oci-parent-1", "Compartment", "Compartment", depth=1),
        cloud(
            "OCI",
            "oci-ord-vm",
            "ord-vm",
            "Instance",
            oci_id="ocid1.instance.oc1.eu-frankfurt-1.exampleuniqueid",
            compartment_id=COMPARTMENT,
            dog_tag_apm=ORDERS,
        ),
    ]


def workload(
    record: str,
    name: str,
    kind: str,
    parent: str = "k8s-ns",
    depth: int = 2,
    **extra: Any,
) -> ResourceNode:
    return ResourceNode(
        id=record,
        name=name,
        depth=depth,
        source="Kubernetes",
        parent_id=parent if depth else None,
        resource_type=kind,
        extra_fields=dict(extra),
    )


def footing(status: Optional[str], name: Optional[str] = "aks-pay") -> Dict[str, Any]:
    """What a cluster says of the cloud it stands on, with what the run stamped."""
    held: Dict[str, Any] = {
        "cloud_provider": "azure",
        "cloud_node_ids": [
            azure_id("Microsoft.Compute/virtualMachineScaleSets", "aks-nodes").lower()
        ],
    }
    if status is not None:
        held["cloud_link_status"] = status
    if name is not None:
        held["cloud_cluster_name"] = name
    return {"kubernetes_cluster": held}


def cluster_estate(status: Optional[str] = "Linked") -> List[ResourceNode]:
    return [
        workload(
            "k8s-cluster",
            "aks-pay",
            "KubernetesCluster",
            depth=0,
            server="https://aks-pay.kubernetes.example.com",
            **footing(status, "aks-pay" if status else None),
        ),
        workload("k8s-ns", "payments", "KubernetesNamespace", parent="k8s-cluster", depth=1),
        workload(
            "k8s-api", "pay-api", "KubernetesDeployment", namespace="payments", dog_tag_apm=PAYMENTS
        ),
        workload(
            "k8s-ing",
            "pay-ing",
            "KubernetesIngress",
            namespace="payments",
            dog_tag_apm=PAYMENTS,
            hosts=["pay.example.com", "pay.corp"],
        ),
        workload(
            "k8s-ing-in",
            "pay-internal",
            "KubernetesIngress",
            namespace="payments",
            hosts=["pay.svc.cluster.local", "localhost"],
        ),
        workload(
            "k8s-lb",
            "pay-lb",
            "KubernetesService",
            namespace="payments",
            service_type="LoadBalancer",
            load_balancer_address="Not reported",
        ),
        workload(
            "k8s-lb-out",
            "pay-lb-public",
            "KubernetesService",
            namespace="payments",
            service_type="LoadBalancer",
            load_balancer_address="Public",
        ),
        workload(
            "k8s-lb-in",
            "pay-lb-internal",
            "KubernetesService",
            namespace="payments",
            service_type="LoadBalancer",
            load_balancer_address="Internal",
        ),
        workload(
            "k8s-svc",
            "pay-svc",
            "KubernetesService",
            namespace="payments",
            service_type="ClusterIP",
        ),
        workload("k8s-bare", "edge-lab", "KubernetesCluster", depth=0),
    ]


def code_estate() -> List[ResourceNode]:
    def managed(record: str, address: str, status: str, target: str) -> ResourceNode:
        return ResourceNode(
            id=record,
            name=address,
            depth=2,
            source="TerraformCloud",
            parent_id="tf-workspace",
            resource_type="TerraformResource",
            extra_fields={
                "address": address,
                "cloud_provider": "azure",
                # As the state file writes it: the inventory lower-cases the group.
                "cloud_resource_ids": [target],
                "cloud_link_status": status,
            },
        )

    return [
        ResourceNode(id="tf-org", name="org", depth=0, source="TerraformCloud"),
        ResourceNode(
            id="tf-workspace", name="payments", depth=1, source="TerraformCloud", parent_id="tf-org"
        ),
        managed(
            "tf-web",
            "azurerm_linux_virtual_machine.pay_web",
            "Linked",
            azure_id("Microsoft.Compute/virtualMachines", "pay-web").upper(),
        ),
        managed(
            "tf-gone",
            "azurerm_storage_account.gone",
            "Not in inventory",
            azure_id("Microsoft.Storage/storageAccounts", "gone"),
        ),
    ]


def identity(source: str, record: str, name: str, kind: str, **extra: Any) -> ResourceNode:
    return ResourceNode(
        id=record,
        name=name,
        depth=2,
        source=source,
        resource_type=kind,
        extra_fields={"identity_kind": kind, **extra},
    )


def entra_estate() -> List[ResourceNode]:
    # Granted on the registration of the ledger's API: the source lists the grant.
    reader = identity(
        "EntraID",
        "entra-reader",
        "ledger-reader",
        "Service principal",
        access_grants=["entra-ledger-api"],
    )
    reader.connections = ["entra-ledger-api"]
    return [
        identity(
            "EntraID",
            "entra-deployer",
            "payments-deployer",
            "Service principal",
            dog_tag_apm=PAYMENTS,
            identity_privilege="High privilege",
            identity_high_privilege="Owner of a subscription",
        ),
        identity(
            "EntraID",
            "entra-ledger-api",
            "ledger-api",
            "App registration",
            dog_tag_apm=LEDGER,
            identity_privilege="Standard",
        ),
        identity(
            "EntraID",
            "entra-ledger-mi",
            "ledger-identity",
            "Managed identity, user assigned",
            dog_tag_apm=LEDGER,
            identity_privilege="Standard",
        ),
        reader,
    ]


def aws_identities() -> List[ResourceNode]:
    return [
        identity(
            "AwsIam",
            "awsiam-runner",
            "orders-runner",
            "IAM role",
            identity_privilege="Broad read",
            aws_iam_resource_applications=[ORDERS.lower()],
        )
    ]


def gcp_identities() -> List[ResourceNode]:
    return [
        identity(
            "GCPIdentity",
            "gcpidentity-sa",
            "ledger-sa",
            "Service account, user managed",
            identity_privilege="No permissions",
            gcp_identity_runner_names=[
                f"//compute.googleapis.com/projects/{PROJECT}/zones/europe-west1-b/instances/led-vm"
            ],
        )
    ]


def cmdb() -> List[ResourceNode]:
    return [
        application(
            "pay", PAYMENTS, "Payments", cmdb_relationships=[["servicenow-srv", "RUNS_ON"]]
        ),
        application("ord", ORDERS, "Orders"),
        application("led", LEDGER, "Ledger"),
        application("arc", ARCHIVE, "Archive"),
        snow("srv", "cmdb_ci_server", "pay-batch-01"),
    ]


def element(
    record: str, name: str, level: str, parent: Optional[str] = None, **extra: Any
) -> ResourceNode:
    return ResourceNode(
        id=record,
        name=name,
        depth=2 if parent else 1,
        source="ArchitectureAsCode",
        parent_id=parent,
        resource_type="Service" if level == "Container" else level,
        c4_level=level,
        extra_fields=dict(extra),
    )


def deployed(node: ResourceNode, on: Sequence[str]) -> Dict[str, Any]:
    """An element as the run records it, with the nodes it is deployed on."""
    return {**asdict(node), "deployedOn": list(on)}


def design(system_name: str = "Payments Platform") -> List[object]:
    """A system that is the application Payments, a part of it deployed on a
    node, and a part of nothing deployed there too."""
    system = element("aac-pay", system_name, "Context", dog_tag_apm=PAYMENTS)
    return [
        system,
        deployed(element("aac-api", "Payments API", "Container", parent="aac-pay"), ["aac-node"]),
        element("aac-node", "Payments Cluster", "DeploymentNode"),
        # Nothing ties this one to an application.
        deployed(element("aac-lone", "Lone Worker", "Container"), ["aac-node"]),
    ]


def estate() -> Dict[str, List[object]]:
    """The whole estate, by source."""
    return {
        "ServiceNow": [*cmdb()],
        "Azure": [*azure_estate()],
        "AWS": [*aws_estate()],
        "GCP": [*gcp_estate()],
        "OCI": [*oci_estate()],
        "Kubernetes": [*cluster_estate()],
        "TerraformCloud": [*code_estate()],
        "EntraID": [*entra_estate()],
        "AwsIam": [*aws_identities()],
        "GCPIdentity": [*gcp_identities()],
        "ArchitectureAsCode": design(),
    }
