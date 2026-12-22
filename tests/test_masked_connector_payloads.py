"""What the connectors really build, as a masked Ardoq environment is sent it
(ADR 0061).

The classification says of each attribute whether it is sensitive. Whether it
is right is a question about what a connector writes into the attribute, and a
hand-built node with five fields does not ask it: a host's name was sent in a
field listed as plain, and in the description its connector wrote. So each
tree here is built by its connector from the fixture its own tests read, pushed
with the registry a deployment starts with, and what the masked environment
was sent is searched for every host name, address, account number, person and
amount the tree holds anywhere, whichever field it stands in."""

import json
import re
import unittest
from types import SimpleNamespace
from typing import Any, Callable, Dict, Iterable, List, Mapping, Set, Tuple, cast
from unittest.mock import MagicMock, patch

import _seeded_connector_trees as seeded
import test_canonical_vmware_guest_views as vmware_guests
import test_connector_active_placement as placement
import test_connector_aws_iam as aws_iam
import test_connector_entra as entra
import test_connector_gcp_identity as gcp_identity
import test_connector_kubernetes as kubernetes
import test_connector_network_exposure as exposure
import test_connector_oci_identity as oci_identity
import test_connector_servicenow_placement as servicenow
import test_connector_vmware as vmware
import test_kubernetes_openshift as openshift
import test_messaging as messaging
import test_openshift_cluster_manager as cluster_manager
import test_openshift_links as openshift_links
from _testsupport import FakeFlags, FakeResponse, make_node
from test_azure_migrate_vmware import bindings_written, https
from test_masked_client import DEV, MASKING_ON, PROD, ThreeEnvironments

from ardoq_sync import azure_migrate_fields as migrate_fields
from ardoq_sync import source_descriptors
from ardoq_sync.config import Config
from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.azure import AzureConnector
from ardoq_sync.connectors.azure_migrate_dependencies import (
    _targets_text,  # pyright: ignore[reportPrivateUsage]
)
from ardoq_sync.connectors.gcp import GCPConnector
from ardoq_sync.connectors.kubernetes import KubernetesConnector
from ardoq_sync.connectors.kubernetes_clusters import parse_clusters
from ardoq_sync.connectors.vmware import VMwareConnector
from ardoq_sync.default_registries import DEFAULT_ATTRIBUTE_REGISTRY
from ardoq_sync.masking.classification import attribute_values, load_classification
from ardoq_sync.masking.names import is_placeholder, is_public_word
from ardoq_sync.masking.pseudonyms import KIND_COST, KIND_PLAIN, KIND_TEXT, split_values
from ardoq_sync.messaging.stamps import stamp_messaging
from ardoq_sync.models import REGION_KEYS, ResourceNode
from ardoq_sync.openshift_attributes import (
    MANAGED_CLUSTER_TYPE,
    NONE,
    NOT_REPORTED,
    PLATFORM_FIELD,
)
from ardoq_sync.sync.catalog_ops import upsert_operations

_MAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_IPV4 = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])")
_ACCOUNT = re.compile(r"(?<![0-9])[0-9]{12}(?![0-9])")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# A name with a dot in it that ends as a host's does.
_HOST = re.compile(
    r"(?<![A-Za-z0-9@.-])[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*"
    r"\.(?:example\.com|corp|internal|local|lan|example\.net)(?![A-Za-z0-9-])"
)
_SHAPES = (_MAIL, _IPV4, _ACCOUNT, _UUID, _HOST)
# Addresses that name no machine, and the pseudonyms' own.
_NO_MACHINE = re.compile(
    r"^(0\.0\.0\.0(/0)?|127\.0\.0\.1|10\.\d+\.\d+\.\d+(/\d+)?|255\..*|.*@masked\.invalid)$"
)
# A word a fixture uses twice, once as a name that is masked and once as what
# is no name at all: the type of an Oracle Cloud identity domain called
# Default, and the word the Entra ID connector writes for a tenant that is
# Microsoft's own, which also begins the description it gives every
# directory. A name another name of the tree holds is no such word: a
# namespace is named by its cluster, and is sent with the cluster's pseudonym.
_SAME_WORD: Mapping[str, Set[str]] = {
    "Oracle Cloud identity": {"Default"},
    "Entra ID": {"Microsoft"},
}
_WORD_EDGE = r"(?<![A-Za-z0-9]){}(?![A-Za-z0-9])"


# Where a workload runs. A site is a cloud region, a datacenter or a location
# of the CMDB, none of which is sensitive, and the same value stands in the
# plain region of the same record. The fields are masked all the same, because
# one connector writes its server's host name there, and that is looked for by
# its shape like every other host name.
_SITES = frozenset({"hosting_site", "active_sites"})
# The test cases of other modules set up here, to be cleaned up with the test.
_BORROWED: List[Any] = []


def case_of(module: Any, name: str, method: str) -> Any:
    """A test case of another module, set up, to borrow the tree it builds."""
    case = getattr(module, name)(method)
    case.setUp()
    _BORROWED.append(case)
    return case


def vmware_placed() -> List[ResourceNode]:
    connector = VMwareConnector(
        MagicMock(), "https://vcenter.example.com", token="t", flags=placement.flags(True)
    )
    return connector.resource_tree_from(placement.vmware_records())


def vmware_estate() -> List[ResourceNode]:
    return vmware.connector(vmware.http_session()).fetch_resource_tree()


def vmware_azure_migrate() -> List[ResourceNode]:
    """The VMware estate as Azure Migrate discovered it, with its guests, a SQL
    Server instance and database, a web application and the dependencies
    between its servers, as a run with both of their flags on reads it (ADR 0064)."""
    return vmware_guests.with_export()


def ace() -> List[ResourceNode]:
    case = case_of(placement, "AceAndAnsibleTest", "test_ace_reads_the_state_its_listings_gave")
    return list(case.ace_tree(True)[1].values())


def ansible() -> List[ResourceNode]:
    case = case_of(placement, "AceAndAnsibleTest", "test_ace_reads_the_state_its_listings_gave")
    return list(case.ansible_tree(True).values())


def entra_directory() -> List[ResourceNode]:
    return list(entra.tree().values())


def aws_identities() -> List[ResourceNode]:
    return list(aws_iam.tree().values())


def gcp_identities() -> List[ResourceNode]:
    case = case_of(gcp_identity, "IdentityCase", "setUp")
    return list(case.tree(gcp_identity.estate()).values())


def oci_identities() -> List[ResourceNode]:
    return list(oci_identity.tree().values())


def kubernetes_cluster() -> List[ResourceNode]:
    case = case_of(kubernetes, "TestTree", "setUp")
    nodes: List[ResourceNode] = kubernetes.connector(
        case.fake, kubernetes.entry()
    ).fetch_resource_tree()
    return nodes


def servicenow_placed() -> List[ResourceNode]:
    api = servicenow.FakeTableApi(servicenow.placed_rows())
    return list(servicenow.read(api, servicenow.ON).values())


def azure_exposed() -> List[ResourceNode]:
    nodes: List[ResourceNode] = case_of(exposure, "AzureTest", "setUp").fetch(True)[2]
    return nodes


def gcp_exposed() -> List[ResourceNode]:
    nodes: List[ResourceNode] = case_of(exposure, "GcpTest", "setUp").fetch(True)[3]
    return nodes


# The internals of each cloud's messaging services, read as a run with them on
# reads them and stamped as it stamps them (ADR 0062). A namespace, a cluster
# or a pool is a broker's host name and is masked, with every name it stands
# in; a queue, a topic, a stream or a consumer group is no approved kind and
# reads as it is named.
def azure_messaging() -> List[ResourceNode]:
    resources, read, _ = messaging.read_azure(messaging.arm_listings())
    connector = AzureConnector(MagicMock(), messaging.SUBSCRIPTION, flags=messaging.ON)
    nodes = connector.resource_tree_from([*resources, *read.records])
    stamp_messaging(nodes, "Azure", messaging.RULES, read.unread_types)
    return nodes


def aws_messaging() -> List[ResourceNode]:
    connector = AWSConnector(messaging.aws_client(), "us-east-2", flags=messaging.ON)
    nodes = connector.resource_tree_from(connector.fetch_data())
    stamp_messaging(nodes, "AWS", messaging.RULES, *messaging.unread_of(connector))
    return nodes


# Subscriptions that write to BigQuery tables the tree does not hold, in the
# form Pub/Sub documents and in the older one: the target is shown by the
# table's resource path, whose project a masked environment receives as a
# pseudonym (a domain-scoped project is a limit, ADR 0062).
def gcp_tables_elsewhere() -> List[Any]:
    subscription = "pubsub.googleapis.com/Subscription"
    return [
        messaging.gcp_asset(
            f"{messaging.SUBSCRIPTIONS}/{name}",
            subscription,
            {"topic": "projects/proj/topics/orders", "bigqueryConfig": {"table": table}},
        )
        for name, table in (
            ("to-elsewhere", "acme-prod-123.analytics.orders"),
            ("to-legacy", "acme-west-456:analytics.orders"),
        )
    ]


def gcp_messaging() -> List[ResourceNode]:
    client = MagicMock()
    client.search_all_resources.return_value = iter(
        [*messaging.gcp_assets(), *gcp_tables_elsewhere()]
    )
    connector = GCPConnector(client, "proj", flags=messaging.ON)
    nodes = connector.resource_tree_from(connector.fetch_data())
    stamp_messaging(nodes, "GCP", messaging.RULES, connector.read_report().unread_resource_types)
    return nodes


# A notification topic and a subscription to it. Search may name a
# subscription by its endpoint, which is not verified: the subscription's name
# is masked whole, so no path or query of a URL reaches a masked environment.
ENDPOINT_TOKEN = "T0001/B0002/s3cr3tT0ken"


def oci_notifications() -> List[SimpleNamespace]:
    found = (
        ("OnsTopic", "ocid1.onstopic.oc1.x.t1", "alerts"),
        (
            "OnsSubscription",
            "ocid1.onssubscription.oc1.x.s1",
            f"https://hooks.example.net/services/{ENDPOINT_TOKEN}",
        ),
    )
    return [
        SimpleNamespace(
            identifier=identifier,
            resource_type=kind,
            display_name=name,
            availability_domain=None,
            compartment_id=messaging.COMPARTMENT,
            freeform_tags={},
            defined_tags={},
        )
        for kind, identifier, name in found
    ]


def oci_messaging() -> List[ResourceNode]:
    connector, search = messaging.oci_search(messaging.ON, messaging.FakeStreaming())
    search.search_resources.return_value.data.items.extend(oci_notifications())
    with patch("ardoq_sync.connectors.oci.StructuredSearchDetails", MagicMock()):
        nodes = connector.resource_tree_from(connector.fetch_data())
    stamp_messaging(nodes, "OCI", messaging.RULES, connector.read_report().unread_resource_types)
    return nodes


# By tree, names of channels, consumers and schemas a masked environment is
# sent as they are, and the names of brokers, a geo-recovery pairing's partner
# namespace, an account and the projects of tables elsewhere it is not sent.
MESSAGING_NAMES: Mapping[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {
    "Azure messaging": (
        (
            "/eventhubs/orders",
            "/eventhubs/orders/consumergroups/billing",
            "/queues/work",
            "/schemagroups/contracts",
            "/topics/events/subscription/audit",
        ),
        ("ns-hubs", "ns-bus", "ns-west"),
    ),
    "AWS messaging": (
        (
            "work",
            "work-dlq",
            "clicks",
            "to-lake",
            "scorer",
            "settled",
            "events",
            ":events:1",
            "esm-1",
        ),
        ("payments", "111122223333"),
    ),
    "Google Cloud messaging": (
        ("orders", "pull", "orders@1a2b", "to-elsewhere", "to-legacy"),
        ("acme-prod-123", "acme-west-456"),
    ),
    "Oracle Cloud messaging": (
        ("orders", "alerts"),
        ("orders-pool", "DefaultPool", ENDPOINT_TOKEN, "hooks.example.net"),
    ),
}


# An OpenShift cluster with a project, a route and an operator, Red Hat's
# record of it and a cluster its cluster manager lists alone, and an Azure Red
# Hat OpenShift cluster, as a run with their flags on reads them (ADR 0063).
REQUESTER = "jo.smith"
ROUTE_HOST = "shop.apps.prod.example.com"
# The ID of the cluster Red Hat's cluster manager lists alone: of a shape that
# holds no other value of the tree, the account ID least of all.
LISTED_ID = "7c1d55e0a3f84b2a9e6d"
# Its name, which shares no word with another name of the tree.
LISTED_NAME = "ledger-west"
INTERNAL_REGISTRY = "image-registry.openshift-image-registry.svc:5000"
REFUSED = FakeResponse(403, {"kind": "Status", "code": 403})


def no_external_registry() -> Dict[str, Any]:
    """The image configuration of a cluster whose registry has no route of
    its own and that names no registry it allows, blocks or trusts."""
    held = openshift.image_config()
    held["spec"] = {}
    held["status"] = {"internalRegistryHostname": INTERNAL_REGISTRY}
    return held


def openshift_cluster(*served: Tuple[str, Any], name: str = "shop") -> List[ResourceNode]:
    """The cluster, configured as ``name``, with each listing of ``served``
    answered as it says."""
    fake = openshift.OpenShiftCluster()
    fake.serve(
        kubernetes.NAMESPACES,
        kubernetes.items(
            kubernetes.namespace(
                "shop",
                annotations={
                    "openshift.io/display-name": "Online Store",
                    "openshift.io/requester": REQUESTER,
                },
            )
        ),
    )
    fake.serve(kubernetes.SERVICES, kubernetes.items(kubernetes.service("web")))
    fake.serve(
        openshift.SHOP_ROUTES,
        openshift.table(openshift.ROUTE_COLUMNS, openshift.route("web", host=ROUTE_HOST)),
    )
    fake.serve(
        openshift.openshift.SUBSCRIPTIONS,
        kubernetes.items(
            openshift.subscription("gitops", "openshift-gitops-operator", "gitops.v1.14.2")
        ),
    )
    fake.serve(
        openshift.openshift.CLUSTER_SERVICE_VERSIONS,
        openshift.table(
            openshift.CSV_COLUMNS,
            openshift.csv("gitops.v1.14.2", "Red Hat OpenShift GitOps", "1.14.2"),
        ),
    )
    for path, answer in served:
        fake.serve(path, answer)
    red_hat = cluster_manager.RedHat(
        cluster_manager.own_record(), cluster_manager.classic(LISTED_ID, name=LISTED_NAME)
    )
    reader = KubernetesConnector(
        fake.session,
        parse_clusters(kubernetes.listed(kubernetes.entry(name=name))),
        flags=FakeFlags(**cluster_manager.BOTH_ON),
        manager=red_hat.manager(),
    )
    try:
        return reader.fetch_resource_tree()
    finally:
        reader.close()


def configuration_refused() -> List[ResourceNode]:
    """The cluster, refusing the reads of its version, its infrastructure and
    its image configuration."""
    return openshift_cluster(
        *(
            (path, REFUSED)
            for path in (
                openshift.openshift.CLUSTER_VERSIONS,
                openshift.openshift.INFRASTRUCTURES,
                openshift.openshift.IMAGE_CONFIGS,
            )
        )
    )


def registry_unexposed() -> List[ResourceNode]:
    return openshift_cluster(
        (openshift.openshift.IMAGE_CONFIGS, kubernetes.items(no_external_registry()))
    )


def aro_cluster() -> List[ResourceNode]:
    return openshift_links.azure_tree(
        FakeFlags(**openshift_links.BOTH_ON),
        openshift_links.aro_resource(),
        openshift_links.aro_machine(),
    )


# By tree, what a masked environment is sent of an OpenShift cluster as it is,
# and what it is not sent: a version, a channel, an operator, a public
# registry, a machine size, a pool and a region read as they are; a host, an
# address range, an account, a person, the cluster's IDs and the names it was
# created under do not.
OPENSHIFT_VALUES: Mapping[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {
    "OpenShift": (
        (
            "4.17.9",
            "stable-4.17",
            "openshift-gitops-operator",
            "Red Hat OpenShift GitOps",
            "redhat-operators",
            "gitops.v1.14.2",
            "quay.io, registry.redhat.io",
            # The same service address on every cluster.
            INTERNAL_REGISTRY,
            "Online Store",
            "Standard_D4s_v3",
            "worker: 5 machines",
            "eu-west-1",
        ),
        (
            ROUTE_HOST,
            REQUESTER,
            "registry.shop.example.com",
            "registry.test.example.com",
            "default-route-openshift-image-registry.apps.example.com",
            cluster_manager.CLUSTER_ID,
            "shop-x7k2p",
            # What the machine sets' names begin with: the name above.
            "x7k2p",
            "pay-hcp",
            LISTED_NAME,
            cluster_manager.ACCOUNT,
            # Red Hat's IDs of the cluster read and of the one it lists alone.
            "2a3b4c5d6e7f8g9h0i1j",
            LISTED_ID,
        ),
    ),
    "Azure Red Hat OpenShift": (
        ("4.17.27", "Standard_D8s_v3", "worker: 3 Standard_D4s_v3", "Loadbalancer"),
        ("10.128.0.0/14", "172.30.0.0/16", "aro-pay"),
    ),
}


# What the masked environment holds of refused reads of the cluster's
# configuration and of a registry with no route of its own: by tree, each
# field with the word a source writes where it has no value. The cluster's ID
# and its infrastructure's name are fields masked whole.
PLACEHOLDER_FIELDS: Mapping[str, Tuple[Tuple[str, str], ...]] = {
    "OpenShift, configuration refused": tuple(
        (field, NOT_REPORTED)
        for field in (
            "OpenShift_Cluster_ID",
            "OpenShift_Infrastructure_Name",
            "OpenShift_Registry_Internal_Hostname",
            "OpenShift_Registry_External_Hostnames",
            "OpenShift_Registries_Allowed",
            "OpenShift_Registries_Blocked",
        )
    ),
    "OpenShift, registry not exposed": (
        ("OpenShift_Registry_Internal_Hostname", INTERNAL_REGISTRY),
        ("OpenShift_Registry_External_Hostnames", NONE),
        ("OpenShift_Registries_Allowed", NONE),
        ("OpenShift_Registries_Insecure", NONE),
    ),
}
# A cluster's description that holds those words as text does.
DESCRIPTION = "Owner: none recorded. Not reported by the API; Unknown since then."


def described(nodes: List[ResourceNode]) -> List[ResourceNode]:
    for node in nodes:
        if node.resource_type == "KubernetesCluster":
            node.description = DESCRIPTION
    return nodes


# What a masked environment is sent of the VMware estate Azure Migrate
# discovered: an operating system, its support, SQL Server's edition and
# version, a database, a web application and its framework, the ports and the
# processes of a dependency read as they are; a host name, an address, a
# vCenter, a web server, the host a web site is bound to and the servers a
# machine calls do not.
VMWARE_MIGRATE_VALUES: Tuple[Tuple[str, ...], Tuple[str, ...]] = (
    (
        "Windows Server 2019 Standard 10.0.17763",
        "2029-01-09",
        "Standard Edition",
        "15.0.2000.5",
        "Orders",
        "Default Web Site",
        ".NET 4.8",
        ": 1433, 1434",
        "443, 1433, 1434",
        "backup.exe, w3wp.exe",
    ),
    (
        "web-01.corp.example.com",
        "10.0.0.5",
        "203.0.113.7",
        "198.51.100.4",
        "vcenter.example.com",
        "web-01",
        "db-01",
        "MSSQLSERVER",
        "https://shop:443",
    ),
)
# Fields of the same estate sent to a masked environment exactly as written:
# their words are a fixed vocabulary, not names.
VMWARE_MIGRATE_AS_WRITTEN: Tuple[Tuple[str, str], ...] = (
    (migrate_fields.TOOLS_STATUS_FIELD, "OK"),
    (migrate_fields.SQL_HIGH_AVAILABILITY_FIELD, "Disabled"),
)


# What Azure Migrate left unsaid of the estate: a guest whose dependencies
# were not exported, by the source's word for no value, a guest's support
# that Azure Migrate itself calls unknown, and a SQL Server instance whose
# support and high availability it did not report. Each field is sent to a
# masked environment as written.
VMWARE_MIGRATE_UNSAID: Tuple[Tuple[str, str], ...] = (
    (migrate_fields.DEPENDENCY_STATUS_FIELD, migrate_fields.NOT_REPORTED),
    (migrate_fields.OS_SUPPORT_STATUS_FIELD, migrate_fields.SUPPORT_UNKNOWN),
    (migrate_fields.SQL_SUPPORT_STATUS_FIELD, migrate_fields.NOT_REPORTED),
    (migrate_fields.SQL_HIGH_AVAILABILITY_FIELD, migrate_fields.NOT_REPORTED),
)
# Each source attribute of the estate by the Ardoq field it is sent as.
VMWARE_MIGRATE_FIELDS: Mapping[str, str] = {
    **migrate_fields.AZURE_MIGRATE_OWN_FIELDS,
    **migrate_fields.AZURE_MIGRATE_DEPENDENCY_FIELDS,
}


def vmware_unsaid() -> List[ResourceNode]:
    nodes = vmware_azure_migrate()
    for node in nodes:
        if node.resource_type == "VMwareVirtualMachine":
            node.extra_fields[migrate_fields.OS_SUPPORT_STATUS_FIELD] = (
                migrate_fields.SUPPORT_UNKNOWN
            )
        elif node.resource_type == "VMwareSqlServerInstance":
            node.extra_fields[migrate_fields.SQL_SUPPORT_STATUS_FIELD] = migrate_fields.NOT_REPORTED
            node.extra_fields[migrate_fields.SQL_HIGH_AVAILABILITY_FIELD] = (
                migrate_fields.NOT_REPORTED
            )
    return nodes


TREES: Mapping[str, Callable[[], List[ResourceNode]]] = {
    "VMware placement": vmware_placed,
    "VMware estate": vmware_estate,
    "VMware Azure Migrate": vmware_azure_migrate,
    "IBM ACE": ace,
    "Ansible": ansible,
    "Entra ID": entra_directory,
    "AWS IAM": aws_identities,
    "Google Cloud identity": gcp_identities,
    "Oracle Cloud identity": oci_identities,
    "Kubernetes": kubernetes_cluster,
    "ServiceNow placement": servicenow_placed,
    "Azure exposure": azure_exposed,
    "Google Cloud exposure": gcp_exposed,
    "Azure messaging": azure_messaging,
    "AWS messaging": aws_messaging,
    "Google Cloud messaging": gcp_messaging,
    "Oracle Cloud messaging": oci_messaging,
    "OpenShift": openshift_cluster,
    "OpenShift, configuration refused": configuration_refused,
    "OpenShift, registry not exposed": registry_unexposed,
    "Azure Red Hat OpenShift": aro_cluster,
    **seeded.SEEDED,
}
# The trees of each source of the registry (``source_descriptors.SOURCES``). A
# source added there without a tree here fails the test below: nothing a new
# connector builds reaches a masked environment unsearched.
CASES: Mapping[str, Tuple[str, ...]] = {
    "Azure": (
        "Azure resources",
        "Azure exposure",
        "Azure messaging",
        "Azure Red Hat OpenShift",
    ),
    "AWS": ("AWS resources", "AWS messaging"),
    "GCP": ("Google Cloud resources", "Google Cloud exposure", "Google Cloud messaging"),
    "OCI": ("Oracle Cloud resources", "Oracle Cloud messaging"),
    "VMware": ("VMware placement", "VMware estate", "VMware Azure Migrate"),
    "GitHub": ("GitHub",),
    "Collibra": ("Collibra",),
    "IriusRisk": ("IriusRisk",),
    "IriusRiskLibrary": ("IriusRisk library",),
    "Ansible": ("Ansible",),
    "IBM_ACE": ("IBM ACE",),
    "IBM_B2BI": ("IBM B2Bi",),
    "ServiceNow": ("ServiceNow CMDB", "ServiceNow placement"),
    "Lucidchart": ("Lucidchart",),
    "Databricks": ("Databricks",),
    "Kubernetes": (
        "Kubernetes",
        "OpenShift",
        "OpenShift, configuration refused",
        "OpenShift, registry not exposed",
    ),
    "ProductReference": ("Product reference",),
    "ArchitectureScorecard": ("Architecture scorecard",),
    "TerraformCloud": ("Terraform Cloud",),
    "EntraID": ("Entra ID",),
    "AwsIam": ("AWS IAM",),
    "GCPIdentity": ("Google Cloud identity",),
    "OCIIdentity": ("Oracle Cloud identity",),
    "Jira": ("Jira",),
    "ArchitectureAsCode": ("Architecture repository",),
}
# What reaches production of the values each seeded tree holds: a connector
# keeps the fields the registry names and drops the rest, so not every value a
# source reports is pushed anywhere.
CARRIED: Mapping[str, List[str]] = {
    "AWS resources": ["host name", "mail address"],
    "Azure resources": ["host name", "mail address", "subscription"],
    "Google Cloud resources": ["host name"],
    "Oracle Cloud resources": ["host name", "mail address"],
    "GitHub": ["host name", "address", "mail address", "account"],
    "Collibra": ["host name"],
    "IriusRisk": ["host name", "address", "mail address", "account", "tenant"],
    "IriusRisk library": ["host name", "address", "mail address"],
    "IBM B2Bi": ["host name", "address"],
    "ServiceNow CMDB": ["host name", "address", "mail address", "cost"],
    "Lucidchart": ["host name", "address"],
    "Databricks": ["host name", "address", "person", "mail address"],
    "Jira": ["host name", "address", "mail address", "account"],
    "Terraform Cloud": ["host name", "address", "mail address", "account"],
    "Architecture repository": [
        "host name",
        "address",
        "person",
        "mail address",
        "account",
        "cost",
    ],
    "Product reference": ["host name"],
    "Architecture scorecard": ["host name"],
}
# The sources that push a flat catalogue and build no tree, each with the
# items its connector reads.
FLAT: Mapping[str, Callable[[], List[Dict[str, Any]]]] = {"Entrio": seeded.entrio_catalogue}


def texts(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in cast(Mapping[str, Any], value).values():
            yield from texts(item)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in cast(Iterable[Any], value):
            yield from texts(item)


def real_values(nodes: List[ResourceNode]) -> Set[str]:
    """Every host name, address, account number and person a tree holds, by
    its shape, wherever it stands; every name the classification masks; and
    every value of an attribute it calls a name, an address or an identifier.

    Free text is not looked for whole: it keeps its words. A value that is
    also the name of a component the classification keeps, a cloud region for
    one, is not sensitive wherever else it stands, and neither is the name of
    a vendor or a product (the load balancer AKS names ``kubernetes``)."""
    known = load_classification()
    found: Set[str] = set()
    kept: Set[str] = set()
    for node in nodes:
        for text in texts([node.name, node.description, node.extra_fields]):
            for shape in _SHAPES:
                found.update(shape.findall(text))
        name_kind = known.name_kind(node.source, node.resource_type)
        if name_kind == KIND_PLAIN or node.name == node.resource_type:
            # A fixed word, or the heading of a type, which every component
            # of the type shows as its type.
            kept.add(node.name)
        elif name_kind != KIND_TEXT:
            found.add(node.name)
        for attribute, value in attribute_values(node.extra_fields):
            kind = known.attribute_kind(attribute)
            if attribute not in DEFAULT_ATTRIBUTE_REGISTRY or kind in (KIND_PLAIN, KIND_TEXT):
                continue
            if attribute in _SITES:
                continue
            if kind == KIND_COST:
                if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 100:
                    found.add(json.dumps(value))
                continue
            for text in texts(value):
                held = split_values(text) if kind.endswith("_list") else (text,)
                # A source's word for having no value is no value to hide.
                found.update(part for part in held if not is_placeholder(part))
    return {
        value
        for value in found - kept
        if len(value) >= 4 and not _NO_MACHINE.fullmatch(value) and not is_public_word(value)
    }


class TestWhatEachConnectorBuilds(ThreeEnvironments):
    def setUp(self) -> None:
        super().setUp()
        Config.ATTRIBUTE_REGISTRY = dict(DEFAULT_ATTRIBUTE_REGISTRY)
        self.multi_client = self.multi(MASKING_ON)
        self.addCleanup(self.give_back)

    def give_back(self) -> None:
        while _BORROWED:
            _BORROWED.pop().doCleanups()

    def pushed(self, number: int, nodes: List[ResourceNode]) -> Dict[int, str]:
        """What each environment was sent for ``nodes``, in a workspace of their own."""
        workspace = f"ws-{number}"
        before = {priority: len(server.batch_requests) for priority, server in self.servers.items()}
        for server in self.servers.values():
            server.workspaces[workspace] = {"_id": workspace, "name": "w", "componentModel": "m"}
        self.multi_client.push_model_tree(list(nodes), workspace)
        return {
            priority: json.dumps(server.batch_requests[before[priority] :])
            for priority, server in self.servers.items()
        }

    def test_every_source_of_the_registry_has_a_tree_or_a_flat_catalogue_here(self) -> None:
        registered = {source.name: source for source in source_descriptors.SOURCES}
        self.assertEqual(
            sorted(set(CASES) | set(FLAT)),
            sorted(registered),
            "give each new source a tree its connector builds, in TREES and CASES",
        )
        self.assertEqual(sorted(name for names in CASES.values() for name in names), sorted(TREES))
        flat = {
            name
            for name, source in registered.items()
            if source.sync_mode == source_descriptors.SYNC_MODE_NATIVE_DELTA
        }
        self.assertEqual(set(FLAT), flat)
        for source, names in CASES.items():
            built = {node.source for name in names for node in TREES[name]()}
            with self.subTest(source=source):
                self.assertIn(source, built)

    def test_no_seeded_value_is_sent_to_a_masked_environment(self) -> None:
        carried: Dict[str, List[str]] = {}
        for number, (source, build) in enumerate(seeded.SEEDED.items()):
            sent = self.pushed(number, build())
            carried[source] = [kind for kind, value in seeded.SEEDS.items() if value in sent[PROD]]
            for kind, value in seeded.SEEDS.items():
                with self.subTest(source=source, seeded=kind):
                    self.assertNotIn(value, sent[DEV])
        # What each connector carries of what its source reported, so that the
        # search above is known to have had something to find.
        self.assertEqual(carried, CARRIED)
        # And each kind of value was there to find in what some source sends.
        self.assertEqual({kind for kinds in carried.values() for kind in kinds}, set(seeded.SEEDS))

    def test_a_flat_catalogue_sends_a_masked_environment_no_seeded_value(self) -> None:
        for number, (source, read) in enumerate(FLAT.items()):
            workspace = f"flat-{number}"
            for server in self.servers.values():
                server.workspaces[workspace] = {
                    "_id": workspace,
                    "name": "w",
                    "componentModel": "m",
                }
            items = read()
            self.multi_client.push_batch(upsert_operations(items, workspace, source), workspace)
            sent = {p: json.dumps(server.batch_requests) for p, server in self.servers.items()}
            with self.subTest(source=source):
                self.assertGreater(len(items), 1)
                self.assertGreater(len(sent[DEV]), 2)
            for kind, value in seeded.SEEDS.items():
                with self.subTest(source=source, seeded=kind):
                    self.assertNotIn(value, sent[DEV])
        # The same items from a source nobody listed: its names are masked too.
        unlisted = [{"name": seeded.HOST, "type": "Server"}, {"name": seeded.PERSON}]
        for server in self.servers.values():
            server.workspaces["flat-x"] = {"_id": "flat-x", "name": "w", "componentModel": "m"}
        before = len(self.servers[DEV].batch_requests)
        self.multi_client.push_batch(upsert_operations(unlisted, "flat-x", "NewSource"), "flat-x")
        sent_dev = json.dumps(self.servers[DEV].batch_requests[before:])
        self.assertGreater(len(sent_dev), 2)
        for value in (seeded.HOST, seeded.PERSON):
            self.assertNotIn(value, sent_dev)
            self.assertIn(value, json.dumps(self.servers[PROD].batch_requests))

    def test_nothing_a_tree_holds_is_sent_to_a_masked_environment(self) -> None:
        for number, (source, build) in enumerate(TREES.items()):
            nodes = build()
            real = real_values(nodes)
            sent = self.pushed(number, nodes)
            with self.subTest(source=source):
                self.assertGreater(len(nodes), 1)
                self.assertTrue(real, "the fixture holds nothing to look for")
                self.assertGreater(len(sent[DEV]), 2)
            leaked = sorted(
                value
                for value in real - _SAME_WORD.get(source, set())
                if re.search(_WORD_EDGE.format(re.escape(value)), sent[DEV])
            )
            with self.subTest(source=source, sent="DEV"):
                self.assertEqual(leaked, [])
            # The search finds them where they are sent: production holds them.
            with self.subTest(source=source, sent="PROD"):
                self.assertTrue(any(value in sent[PROD] for value in real))

    def test_a_channel_reads_as_named_where_its_broker_does_not(self) -> None:
        for number, (tree, (readable, hidden)) in enumerate(MESSAGING_NAMES.items()):
            sent = self.pushed(200 + number, TREES[tree]())
            names = [
                str(entry["body"]["name"])
                for request in json.loads(sent[DEV])
                for entry in request.get("components", {}).get("upsert", [])
            ]
            for name in readable:
                with self.subTest(tree=tree, readable=name):
                    self.assertTrue(any(held.endswith(name) for held in names), names)
            for name in hidden:
                with self.subTest(tree=tree, hidden=name):
                    self.assertNotIn(name, sent[DEV])
                    self.assertIn(name, sent[PROD])

    def test_a_topic_s_subscription_reads_as_named_with_its_masked_namespace(self) -> None:
        # Its listing is written ``subscription``: what follows
        # ``subscriptions/`` reads as an Azure subscription and is masked.
        sent = self.pushed(210, azure_messaging())
        pseudonym = self.pseudonyms[DEV].name("ns-bus")
        self.assertIn(f'"{pseudonym}/topics/events/subscription/audit"', sent[DEV])
        self.assertIn('"ns-bus/topics/events/subscription/audit"', sent[PROD])

    def test_a_channel_s_name_loses_the_ids_it_holds_and_keeps_their_shape(self) -> None:
        # An SNS subscription is named by its ARN and an event source mapping
        # by its UUID: each ID a name holds is replaced by a keyed one of the
        # same shape, and the words around it are kept.
        account, uuid = "444455556666", "0f1e2d3c-aaaa-4bbb-8ccc-111111111111"
        mapping = "a1b2c3d4-1111-4222-8333-444455556666"
        subscription = f"arn:aws:sns:us-east-2:{account}:events:{uuid}"
        nodes = [
            make_node("root", "Payments Account", source="AWS", resource_type="AWSAccount"),
            make_node(
                "e1",
                mapping,
                depth=1,
                source="AWS",
                parent_id="root",
                resource_type="AWS-Lambda-EventSourceMapping",
            ),
            make_node(
                "s1",
                subscription,
                depth=1,
                source="AWS",
                parent_id="root",
                resource_type="AWS-SNS-Subscription",
            ),
        ]
        names = {
            str(entry["body"]["name"])
            for request in json.loads(self.pushed(220, nodes)[DEV])
            for entry in request.get("components", {}).get("upsert", [])
        }
        hexadecimal = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
        held = sorted(name for name in names if not name.startswith("masked-"))
        self.assertEqual(len(held), 2, names)
        arn, other = sorted(held, key=lambda name: not name.startswith("arn:"))
        self.assertRegex(arn, f"^arn:aws:sns:us-east-2:[0-9]{{12}}:events:{hexadecimal}$")
        self.assertRegex(other, f"^{hexadecimal}$")
        for real in (account, uuid, mapping):
            self.assertNotIn(real, json.dumps(sorted(names)))
        # The same on every run: the pseudonyms are keyed.
        again = {
            str(entry["body"]["name"])
            for request in json.loads(self.pushed(221, nodes)[DEV])
            for entry in request.get("components", {}).get("upsert", [])
        }
        self.assertEqual(again, names)

    def test_an_openshift_cluster_is_sent_its_versions_and_not_its_hosts(self) -> None:
        for number, (tree, (readable, hidden)) in enumerate(OPENSHIFT_VALUES.items()):
            sent = self.pushed(220 + number, TREES[tree]())
            for value in readable:
                with self.subTest(tree=tree, readable=value):
                    self.assertIn(value, sent[DEV])
            for value in hidden:
                with self.subTest(tree=tree, hidden=value):
                    self.assertNotIn(value, sent[DEV])
                    self.assertIn(value, sent[PROD])

    def test_a_word_for_no_value_is_sent_as_it_is_and_names_nothing(self) -> None:
        # A refused read, or a registry with no route of its own, leaves a
        # source's word for having no value in the fields of the registry's
        # host names. A masked environment is sent the word, and the word is
        # no name of the tree: text that holds it reads as written, on this
        # push, on a later one and in another workspace of the source.
        for number, (tree, held) in enumerate(PLACEHOLDER_FIELDS.items()):
            first = self.pushed(240 + number, described(TREES[tree]()))[DEV]
            later = self.pushed(240 + number, described(TREES[tree]()))[DEV]
            elsewhere = self.pushed(250 + number, described(openshift_cluster()))[DEV]
            for field, word in held:
                with self.subTest(tree=tree, field=field):
                    self.assertIn(f'"{field}": "{word}"', first)
            for push, sent in (("first", first), ("later", later), ("elsewhere", elsewhere)):
                with self.subTest(tree=tree, push=push):
                    self.assertIn(DESCRIPTION, sent)

    def test_a_cluster_red_hat_lists_alone_is_masked_by_its_type(self) -> None:
        # Its name is the one Red Hat holds, which a leaf of its field holds
        # too. Without that leaf the type alone masks it.
        nodes = openshift_cluster()
        listed = next(node for node in nodes if node.resource_type == MANAGED_CLUSTER_TYPE)
        held = listed.extra_fields[PLATFORM_FIELD]
        listed.extra_fields[PLATFORM_FIELD] = {
            leaf: value
            for leaf, value in held.items()
            if leaf not in ("rosa_cluster_name", "rosa_cluster_manager_id")
        }
        sent = self.pushed(260, nodes)
        self.assertEqual(listed.name, f"{LISTED_NAME} (ROSA)")
        self.assertNotIn(LISTED_NAME, sent[DEV])
        self.assertIn(f"{LISTED_NAME} (ROSA)", sent[PROD])

    def test_a_cluster_named_as_a_word_for_no_value_does_not_mask_the_word(self) -> None:
        # Red Hat may name a cluster "unknown", and a component may be named
        # the word alone. The component's name is masked as a name; the word
        # reads as written, in text and in the field that holds the name,
        # which masking cannot tell from no value.
        for number, name in enumerate(("unknown (ROSA)", "unknown", "None", "Not reported")):
            nodes = described(openshift_cluster())
            listed = next(node for node in nodes if node.resource_type == MANAGED_CLUSTER_TYPE)
            listed.name = name
            listed.extra_fields[PLATFORM_FIELD]["rosa_cluster_name"] = "unknown"
            sent = self.pushed(270 + number, nodes)
            with self.subTest(name=name):
                self.assertIn(DESCRIPTION, sent[DEV])
                self.assertIn('"ROSA_Cluster_Name": "unknown"', sent[DEV])
                self.assertNotIn(f'"name": "{name}"', sent[DEV])
                self.assertIn(f'"name": "{self.pseudonyms[DEV].name(name)}"', sent[DEV])
                self.assertIn(f'"name": "{name}"', sent[PROD])
        # A cluster configured as the word: the names that hold its name hold
        # its pseudonym, as its component does, and its text keeps the word.
        sent = self.pushed(280, described(openshift_cluster(name="unknown")))
        masked = self.pseudonyms[DEV].name("unknown")
        self.assertIn(DESCRIPTION, sent[DEV])
        self.assertRegex(sent[DEV], f'"name": "{masked}/[^"]+/web [(]Route[)]"')
        self.assertNotIn("unknown/", sent[DEV])
        self.assertIn('"name": "unknown/shop/web (Route)"', sent[PROD])

    def test_a_discovered_server_is_sent_its_guest_and_not_its_hosts(self) -> None:
        readable, hidden = VMWARE_MIGRATE_VALUES
        sent = self.pushed(230, vmware_azure_migrate())
        for value in readable:
            with self.subTest(readable=value):
                self.assertIn(value, sent[DEV])
        for value in hidden:
            with self.subTest(hidden=value):
                self.assertNotIn(value, sent[DEV])
                self.assertIn(value, sent[PROD])
        known = load_classification()
        for attribute, value in VMWARE_MIGRATE_AS_WRITTEN:
            with self.subTest(as_written=attribute):
                self.assertEqual(known.attribute_kind(attribute), KIND_PLAIN)
                self.assertIn(f'"{VMWARE_MIGRATE_FIELDS[attribute]}": "{value}"', sent[DEV])

    def test_a_web_site_keeps_how_it_is_reached_and_loses_the_host_it_answers_for(self) -> None:
        # A host name is a value masking hides, the host of one label free text
        # keeps among them; the scheme, the port and a site that answers on
        # every host name stay readable.
        nodes = vmware_azure_migrate()
        site = next(node for node in nodes if node.resource_type == "VMwareWebApplication")
        site.extra_fields[migrate_fields.WEB_BINDINGS_FIELD] = (
            "https://shop:443, http://203.0.113.9:80, http://*:8080, https://[2001:db8::7]:443"
        )
        sent = self.pushed(233, nodes)
        masker = self.pseudonyms[DEV]
        self.assertEqual(
            load_classification().attribute_kind(migrate_fields.WEB_BINDINGS_FIELD), "url_list"
        )
        shown = ", ".join(
            (
                f"https://{masker.name('shop')}:443",
                f"http://{masker.address('203.0.113.9')}:80",
                "http://*:8080",
                f"https://[{masker.address('2001:db8::7')}]:443",
            )
        )
        self.assertIn(f'"VMware_Web_Bindings": "{shown}"', sent[DEV])
        self.assertIn(
            f'"VMware_Web_Bindings": "{site.extra_fields[migrate_fields.WEB_BINDINGS_FIELD]}"',
            sent[PROD],
        )
        for host in ("shop:", "203.0.113.9", "2001:db8::7"):
            with self.subTest(host=host):
                self.assertNotIn(host, sent[DEV])

    def sent_bindings(self, run: int, written: str) -> Dict[int, str]:
        """What each environment is sent of a web site whose bindings the
        VMware source wrote as ``written``."""
        nodes = vmware_azure_migrate()
        site = next(node for node in nodes if node.resource_type == "VMwareWebApplication")
        site.extra_fields[migrate_fields.WEB_BINDINGS_FIELD] = written
        return self.pushed(run, nodes)

    def test_a_site_with_more_bindings_than_it_lists_sends_none_of_their_hosts(self) -> None:
        # The count of the bindings left out follows the last one listed: read
        # as a part of it, that binding was no URL, and free text keeps a host
        # of one label.
        hosts = [f"shop{number:02d}" for number in range(1, 12)]
        written = bindings_written(*(https(host) for host in hosts))
        self.assertTrue(written.endswith("https://shop10:443 ... and 1 more"), written)
        sent = self.sent_bindings(235, written)
        masker = self.pseudonyms[DEV]
        shown = ", ".join(f"https://{masker.name(host)}:443" for host in hosts[:10])
        self.assertIn(f'"VMware_Web_Bindings": "{shown} ... and 1 more"', sent[DEV])
        self.assertIn(f'"VMware_Web_Bindings": "{written}"', sent[PROD])
        for host in hosts:
            with self.subTest(host=host):
                self.assertNotIn(host, sent[DEV])

    def test_a_site_whose_bindings_fill_their_text_sends_no_part_of_a_host(self) -> None:
        hosts = [f"storefront-{number:02d}-" + "segment-" * 14 + "x" for number in range(1, 7)]
        written = bindings_written(*(https(host) for host in hosts))
        self.assertTrue(written.endswith(f"https://{hosts[2]}:443 ... and 3 more"), written)
        sent = self.sent_bindings(236, written)
        masker = self.pseudonyms[DEV]
        shown = ", ".join(f"https://{masker.name(host)}:443" for host in hosts[:3])
        self.assertIn(f'"VMware_Web_Bindings": "{shown} ... and 3 more"', sent[DEV])
        for fragment in ("storefront", "segment-"):
            with self.subTest(fragment=fragment):
                self.assertNotIn(fragment, sent[DEV])

    def test_a_machine_that_calls_more_than_its_text_can_hold_sends_no_part_of_a_name(self) -> None:
        # The text of the machines one calls is bounded. Cut inside a name, it
        # would send its first letters: masking replaces a name only whole.
        nodes = vmware_azure_migrate()
        caller = next(node for node in nodes if node.name == "web-01")
        called = [f"payments-api-server-prod-{number:04d}" for number in range(1, 26)]
        for name in called:
            nodes.append(
                make_node(
                    f"vm-{name}",
                    name,
                    depth=caller.depth,
                    source=caller.source,
                    parent_id=caller.parent_id,
                    resource_type=caller.resource_type,
                )
            )
        targets = _targets_text([f"{name}: 443, 8443, 9443" for name in called])
        caller.extra_fields[migrate_fields.DEPENDENCY_TARGETS_FIELD] = targets
        sent = self.pushed(234, nodes)
        self.assertIn("payments-api-server-prod-0001", sent[PROD])
        for fragment in ("payments-api", "server-prod", "prod-00"):
            with self.subTest(fragment=fragment):
                self.assertNotIn(fragment, sent[DEV])
        # Each machine left out is counted, the ten over the bound among them.
        self.assertRegex(
            targets,
            r"; payments-api-server-prod-[0-9]{4}: 443, 8443, 9443"
            r" [.][.][.] and (1[5-9]|2[0-4]) more$",
        )

    def test_what_azure_migrate_left_unsaid_is_sent_as_it_is_written(self) -> None:
        # Each field is plain: a reclassified one would be sent another way.
        known = load_classification()
        sent = self.pushed(232, vmware_unsaid())
        for attribute, word in VMWARE_MIGRATE_UNSAID:
            field = VMWARE_MIGRATE_FIELDS[attribute]
            with self.subTest(field=field):
                self.assertEqual(known.attribute_kind(attribute), KIND_PLAIN)
                self.assertTrue(is_placeholder(word), word)
                self.assertIn(f'"{field}": "{word}"', sent[DEV])
                self.assertIn(f'"{field}": "{word}"', sent[PROD])

    def test_no_plain_column_of_a_masked_view_holds_what_a_tree_holds(self) -> None:
        # A masked reader is served a view's plain columns as they are, from
        # its table of masked rows: SQL replaces nothing inside them. So a
        # field a view shows under its own name must not be plain where a
        # connector writes a name, an address or an identifier into it.
        known = load_classification()
        for source, build in TREES.items():
            nodes = build()
            real = real_values(nodes) - _SAME_WORD.get(source, set())
            held: Set[str] = set()
            for node in nodes:
                row: Dict[str, Any] = {
                    **node.extra_fields,
                    "name": node.name,
                    "item_id": node.id,
                    "component_id": node.id,
                    "region": next(
                        (node.extra_fields[key] for key in REGION_KEYS if key in node.extra_fields),
                        None,
                    ),
                }
                for column, value in row.items():
                    if known.column_kind(column) != KIND_PLAIN:
                        continue
                    for text in texts(value):
                        held.update(
                            f"{column}: {found}"
                            for found in real
                            if re.search(_WORD_EDGE.format(re.escape(found)), text)
                        )
            with self.subTest(source=source):
                self.assertEqual(sorted(held), [])

    def test_no_address_of_any_shape_is_sent_but_a_pseudonym(self) -> None:
        for number, (source, build) in enumerate(TREES.items()):
            sent = self.pushed(number, build())[DEV]
            shaped = sorted(
                {
                    value
                    for shape in (_MAIL, _IPV4, _HOST)
                    for value in shape.findall(sent)
                    if not _NO_MACHINE.fullmatch(value)
                }
            )
            with self.subTest(source=source):
                self.assertEqual(shaped, [])


if __name__ == "__main__":
    unittest.main()
