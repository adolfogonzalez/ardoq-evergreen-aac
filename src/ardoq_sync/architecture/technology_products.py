"""The technology products discovered inventory holds instances of.

A technology product is a kind of thing a vendor sells or a platform runs, such
as an Amazon S3 bucket or a VMware virtual machine; the inventory holds its
instances. Each discovered node is classified as an instance of one product, or
as none when it is context: an account, a region, a datacenter or a cluster
(depth 0 or 1 of a cloud tree), a person, a threat or a declared architecture
element. Products named in ``NAMED_PRODUCTS`` keep a fixed ID and display name;
any other resource type of a source whose deeper tiers are all inventory becomes
``product-<source>-<type>``. The sync stamps each classified node with its
product for Ardoq, and ``product_diagrams`` draws the products.
"""

import hashlib
import re
from dataclasses import asdict, dataclass, is_dataclass
from typing import Any, Dict, Iterable, Mapping, Optional, Tuple

from ardoq_sync.architecture.ai_products import ai_product
from ardoq_sync.architecture.diagrams import label_text
from ardoq_sync.source_descriptors import SERVICENOW_SOURCE
from ardoq_sync.utils.json_types import is_mapping

MAX_SLUG_LENGTH = 80
_SLUG_DIGEST_LENGTH = 8

SHAPE_CONTAINER = "Container"
SHAPE_DATABASE = "ContainerDb"
SHAPE_QUEUE = "ContainerQueue"
SHAPE_COMPONENT = "Component"
SHAPE_SYSTEM = "System"
SHAPE_DEPLOYMENT_NODE = "Deployment_Node"
# The C4 level each shape draws at.
SHAPE_LEVELS: Mapping[str, str] = {
    SHAPE_CONTAINER: "Container",
    SHAPE_DATABASE: "Container",
    SHAPE_QUEUE: "Container",
    SHAPE_COMPONENT: "Component",
    SHAPE_SYSTEM: "Context",
    SHAPE_DEPLOYMENT_NODE: "DeploymentNode",
}


VENDORS: Mapping[str, str] = {
    "AWS": "Amazon Web Services",
    "Azure": "Microsoft Azure",
    "GCP": "Google Cloud",
    "OCI": "Oracle Cloud Infrastructure",
    "VMware": "VMware",
    "Ansible": "Red Hat Ansible",
    "Kubernetes": "Kubernetes",
    "IBM_ACE": "IBM",
    "IBM_B2BI": "IBM",
    "GitHub": "GitHub",
    "Collibra": "Collibra",
    "IriusRisk": "IriusRisk",
}
# Declared design, knowledge-base threats, alert-driven catalogue entries and drawn
# diagrams are not discovered products.
NON_PRODUCT_SOURCES = frozenset(
    {"ArchitectureAsCode", "IriusRiskLibrary", "Entrio", "Lucidchart", "Jira", "ProductReference"}
)
# Sources whose every resource below depth 1 is an instance of some product.
OPEN_SOURCES = frozenset(
    {"AWS", "Azure", "GCP", "OCI", "VMware", "Kubernetes", "Ansible", "IBM_ACE", "IBM_B2BI"}
)
# Resource types that are places, owners or findings, never products.
CONTEXT_TYPES = frozenset(
    {
        "subscription",
        "region",
        "awsaccount",
        "aws-cloudformation-stack",
        "gcpproject",
        "gcplocation",
        "ocitenancy",
        "availabilitydomain",
        "compartment",
        "vmwaredatacenter",
        "vmwarestandalonegroup",
        "kubernetescluster",
        "kubernetesnamespace",
        "awxinventory",
        "awxgroup",
        "githuborganization",
        "githubuser",
        "iriusriskproject",
        "collibracommunity",
        "collibradomain",
        "b2bitradingpartner",
        # ServiceNow's instance, its groups, and the applications, capabilities,
        # information and services it records are context, not products (ADR 0022).
        "servicenowinstance",
        "servicenowgroup",
        "businessapplication",
        "businessserviceoffering",
        "technicalserviceoffering",
        "cmdb_ci_business_capability",
        "cmdb_ci_information_object",
        "cmdb_ci_sdlc_component",
        "cmdb_ci_service_business",
        "cmdb_ci_service_technical",
        "cmdb_ci_service_discovered",
        "cmdb_ci_service_auto",
    }
)
# A ServiceNow Technology Product names its product itself: its TRMPnnnnn key,
# name, vendor and TBM tower.
SERVICENOW_PRODUCT_TYPE = "technologyproduct"

_AZURE_FUNCTIONS_KIND = "functionapp"

_SLUG_UNSAFE = re.compile(r"[^a-z0-9]+")

# Where a record says it runs, in its fields or, for a raw record, at its top level.
_REGION_FIELDS = (
    "region",
    "location",
    "datacenter_name",
    "datacenter",
    "availability_domain",
    "availabilityDomain",
)

_TYPE_FIELDS = ("resource_type", "type", "TypeName", "assetType")


@dataclass(frozen=True)
class TechnologyProduct:
    """A kind of technology, and how C4 draws it."""

    product_id: str
    display_name: str
    vendor: str
    source_system: str
    category: str
    c4_level: str
    c4_shape: str


@dataclass(frozen=True)
class _Named:
    product_id: str
    display_name: str
    category: str
    shape: str
    # Also a product at depth 0 or 1, where the tier is itself the product.
    shallow: bool = False


def _named(source: str, entries: Iterable[Tuple[str, _Named]]) -> Dict[Tuple[str, str], _Named]:
    return {(source, resource_type): named for resource_type, named in entries}


# (source, lower-cased resource type) -> product. Types are the connectors' own:
# AWS CloudFormation types with "::" as "-", Azure ARM types, GCP Cloud Asset types,
# OCI Resource Search types and the other connectors' resource_type constants.
NAMED_PRODUCTS: Mapping[Tuple[str, str], _Named] = {
    **_named(
        "AWS",
        (
            (
                "aws-ec2-instance",
                _Named(
                    "product-aws-ec2-instance", "Amazon EC2 Instance", "Compute", SHAPE_CONTAINER
                ),
            ),
            (
                "aws-s3-bucket",
                _Named("product-aws-s3-bucket", "Amazon S3 Bucket", "Storage", SHAPE_DATABASE),
            ),
            (
                "aws-rds-dbinstance",
                _Named(
                    "product-aws-rds-db-instance",
                    "Amazon RDS DB Instance",
                    "Database",
                    SHAPE_DATABASE,
                ),
            ),
            (
                "aws-lambda-function",
                _Named(
                    "product-aws-lambda-function",
                    "AWS Lambda Function",
                    "Serverless",
                    SHAPE_CONTAINER,
                ),
            ),
            (
                "aws-ecs-cluster",
                _Named("product-aws-ecs-cluster", "Amazon ECS Cluster", "Compute", SHAPE_CONTAINER),
            ),
            (
                "aws-ecs-service",
                _Named("product-aws-ecs-service", "Amazon ECS Service", "Compute", SHAPE_CONTAINER),
            ),
            (
                "aws-elasticloadbalancingv2-loadbalancer",
                _Named(
                    "product-aws-elastic-load-balancer",
                    "Elastic Load Balancing Load Balancer",
                    "Networking",
                    SHAPE_CONTAINER,
                ),
            ),
            (
                "aws-dynamodb-table",
                _Named(
                    "product-aws-dynamodb-table",
                    "Amazon DynamoDB Table",
                    "Database",
                    SHAPE_DATABASE,
                ),
            ),
            (
                "aws-sqs-queue",
                _Named("product-aws-sqs-queue", "Amazon SQS Queue", "Messaging", SHAPE_QUEUE),
            ),
            (
                "aws-ecr-repository",
                _Named(
                    "product-aws-ecr-repository",
                    "Amazon ECR Repository",
                    "Storage",
                    SHAPE_CONTAINER,
                ),
            ),
        ),
    ),
    **_named(
        "Azure",
        (
            (
                "microsoft.web/sites",
                _Named(
                    "product-azure-app-service", "Azure App Service", "Compute", SHAPE_CONTAINER
                ),
            ),
            (
                "microsoft.compute/virtualmachines",
                _Named(
                    "product-azure-virtual-machine",
                    "Azure Virtual Machine",
                    "Compute",
                    SHAPE_CONTAINER,
                ),
            ),
            (
                "microsoft.storage/storageaccounts",
                _Named(
                    "product-azure-storage-account",
                    "Azure Storage Account",
                    "Storage",
                    SHAPE_DATABASE,
                ),
            ),
            (
                "microsoft.sql/servers",
                _Named("product-azure-sql-server", "Azure SQL Server", "Database", SHAPE_DATABASE),
            ),
            (
                "microsoft.sql/servers/databases",
                _Named(
                    "product-azure-sql-database", "Azure SQL Database", "Database", SHAPE_DATABASE
                ),
            ),
            (
                "microsoft.documentdb/databaseaccounts",
                _Named("product-azure-cosmos-db", "Azure Cosmos DB", "Database", SHAPE_DATABASE),
            ),
            (
                "microsoft.servicebus/namespaces",
                _Named("product-azure-service-bus", "Azure Service Bus", "Messaging", SHAPE_QUEUE),
            ),
            (
                "microsoft.eventhub/namespaces",
                _Named("product-azure-event-hubs", "Azure Event Hubs", "Messaging", SHAPE_QUEUE),
            ),
            (
                "microsoft.containerservice/managedclusters",
                _Named(
                    "product-azure-kubernetes-service",
                    "Azure Kubernetes Service",
                    "Container platform",
                    SHAPE_DEPLOYMENT_NODE,
                ),
            ),
            (
                "microsoft.keyvault/vaults",
                _Named("product-azure-key-vault", "Azure Key Vault", "Security", SHAPE_CONTAINER),
            ),
            (
                "microsoft.network/virtualnetworks",
                _Named(
                    "product-azure-virtual-network",
                    "Azure Virtual Network",
                    "Networking",
                    SHAPE_DEPLOYMENT_NODE,
                ),
            ),
            (
                "microsoft.network/loadbalancers",
                _Named(
                    "product-azure-load-balancer",
                    "Azure Load Balancer",
                    "Networking",
                    SHAPE_CONTAINER,
                ),
            ),
            (
                "microsoft.containerinstance/containergroups",
                _Named(
                    "product-azure-container-instances",
                    "Azure Container Instances",
                    "Compute",
                    SHAPE_CONTAINER,
                ),
            ),
            (
                "microsoft.containerregistry/registries",
                _Named(
                    "product-azure-container-registry",
                    "Azure Container Registry",
                    "Storage",
                    SHAPE_CONTAINER,
                ),
            ),
        ),
    ),
    **_named(
        "GCP",
        (
            (
                "compute.googleapis.com/instance",
                _Named(
                    "product-gcp-compute-engine-instance",
                    "Compute Engine Instance",
                    "Compute",
                    SHAPE_CONTAINER,
                ),
            ),
            (
                "compute.googleapis.com/disk",
                _Named("product-gcp-persistent-disk", "Persistent Disk", "Storage", SHAPE_DATABASE),
            ),
            (
                "storage.googleapis.com/bucket",
                _Named(
                    "product-gcp-cloud-storage-bucket",
                    "Cloud Storage Bucket",
                    "Storage",
                    SHAPE_DATABASE,
                ),
            ),
            (
                "sqladmin.googleapis.com/instance",
                _Named(
                    "product-gcp-cloud-sql-instance",
                    "Cloud SQL Instance",
                    "Database",
                    SHAPE_DATABASE,
                ),
            ),
            (
                "pubsub.googleapis.com/topic",
                _Named("product-gcp-pubsub-topic", "Pub/Sub Topic", "Messaging", SHAPE_QUEUE),
            ),
            (
                "run.googleapis.com/service",
                _Named(
                    "product-gcp-cloud-run-service",
                    "Cloud Run Service",
                    "Serverless",
                    SHAPE_CONTAINER,
                ),
            ),
            (
                "cloudfunctions.googleapis.com/cloudfunction",
                _Named(
                    "product-gcp-cloud-functions", "Cloud Functions", "Serverless", SHAPE_CONTAINER
                ),
            ),
            (
                "container.googleapis.com/cluster",
                _Named(
                    "product-gcp-gke-cluster",
                    "Google Kubernetes Engine Cluster",
                    "Container platform",
                    SHAPE_DEPLOYMENT_NODE,
                ),
            ),
            (
                "compute.googleapis.com/forwardingrule",
                _Named(
                    "product-gcp-cloud-load-balancing",
                    "Cloud Load Balancing Forwarding Rule",
                    "Networking",
                    SHAPE_CONTAINER,
                ),
            ),
            (
                "firestore.googleapis.com/database",
                _Named(
                    "product-gcp-firestore-database",
                    "Firestore Database",
                    "Database",
                    SHAPE_DATABASE,
                ),
            ),
            (
                "artifactregistry.googleapis.com/repository",
                _Named(
                    "product-gcp-artifact-registry-repository",
                    "Artifact Registry Repository",
                    "Storage",
                    SHAPE_CONTAINER,
                ),
            ),
        ),
    ),
    **_named(
        "OCI",
        (
            (
                "instance",
                _Named(
                    "product-oci-compute-instance",
                    "OCI Compute Instance",
                    "Compute",
                    SHAPE_CONTAINER,
                ),
            ),
            (
                "bucket",
                _Named(
                    "product-oci-object-storage-bucket",
                    "OCI Object Storage Bucket",
                    "Storage",
                    SHAPE_DATABASE,
                ),
            ),
            (
                "autonomousdatabase",
                _Named(
                    "product-oci-autonomous-database",
                    "OCI Autonomous Database",
                    "Database",
                    SHAPE_DATABASE,
                ),
            ),
            (
                "vcn",
                _Named(
                    "product-oci-virtual-cloud-network",
                    "OCI Virtual Cloud Network",
                    "Networking",
                    SHAPE_DEPLOYMENT_NODE,
                ),
            ),
            (
                "containerinstance",
                _Named(
                    "product-oci-container-instance",
                    "OCI Container Instance",
                    "Compute",
                    SHAPE_CONTAINER,
                ),
            ),
            (
                "loadbalancer",
                _Named(
                    "product-oci-load-balancer", "OCI Load Balancer", "Networking", SHAPE_CONTAINER
                ),
            ),
            (
                "nosqltable",
                _Named("product-oci-nosql-table", "OCI NoSQL Table", "Database", SHAPE_DATABASE),
            ),
            (
                "queue",
                _Named("product-oci-queue", "OCI Queue", "Messaging", SHAPE_QUEUE),
            ),
            (
                "containerrepo",
                _Named(
                    "product-oci-container-repository",
                    "OCI Container Repository",
                    "Storage",
                    SHAPE_CONTAINER,
                ),
            ),
        ),
    ),
    **_named(
        "VMware",
        (
            (
                "vmwarevirtualmachine",
                _Named(
                    "product-vmware-virtual-machine",
                    "VMware Virtual Machine",
                    "Compute",
                    SHAPE_CONTAINER,
                ),
            ),
            (
                # A cluster holds hosts and is itself what an owner configures (ADR 0039).
                "vmwarecluster",
                _Named(
                    "product-vmware-cluster",
                    "VMware vSphere Cluster",
                    "Compute",
                    SHAPE_DEPLOYMENT_NODE,
                    shallow=True,
                ),
            ),
            (
                "vmwareesxihost",
                _Named(
                    "product-vmware-esxi-host", "VMware ESXi Host", "Compute", SHAPE_DEPLOYMENT_NODE
                ),
            ),
            (
                "vmwaredatastore",
                _Named("product-vmware-datastore", "VMware Datastore", "Storage", SHAPE_DATABASE),
            ),
            (
                "vmwarenetwork",
                _Named(
                    "product-vmware-network", "VMware Network", "Networking", SHAPE_DEPLOYMENT_NODE
                ),
            ),
        ),
    ),
    # The same kinds on every flavour of Kubernetes (ADR 0036).
    **_named(
        "Kubernetes",
        (
            (
                f"kubernetes{kind.lower()}",
                _Named(f"product-kubernetes-{kind.lower()}", f"Kubernetes {kind}", category, shape),
            )
            for kind, category, shape in (
                ("Deployment", "Compute", SHAPE_CONTAINER),
                ("StatefulSet", "Compute", SHAPE_CONTAINER),
                ("DaemonSet", "Compute", SHAPE_CONTAINER),
                ("CronJob", "Compute", SHAPE_COMPONENT),
                ("Service", "Networking", SHAPE_COMPONENT),
                ("Ingress", "Networking", SHAPE_COMPONENT),
            )
        ),
    ),
    # What OpenShift adds to a cluster (ADR 0063).
    **_named(
        "Kubernetes",
        (
            (
                "openshiftroute",
                _Named("product-openshift-route", "OpenShift Route", "Networking", SHAPE_COMPONENT),
            ),
            (
                "openshiftoperator",
                _Named(
                    "product-openshift-operator",
                    "OpenShift Operator",
                    "Container platform",
                    SHAPE_COMPONENT,
                    # An installed operator hangs from the cluster itself.
                    shallow=True,
                ),
            ),
        ),
    ),
    **_named(
        "Ansible",
        (
            (
                "awxhost",
                _Named(
                    "product-ansible-managed-host",
                    "Ansible-managed Host",
                    "Compute",
                    SHAPE_DEPLOYMENT_NODE,
                ),
            ),
            (
                "awxjobtemplate",
                _Named(
                    "product-ansible-job-template",
                    "Ansible AWX Job Template",
                    "Automation",
                    SHAPE_COMPONENT,
                ),
            ),
        ),
    ),
    **_named(
        "IBM_ACE",
        (
            (
                "integrationserver",
                _Named(
                    "product-ibm-ace-integration-server",
                    "IBM ACE Integration Server",
                    "Integration",
                    SHAPE_DEPLOYMENT_NODE,
                    shallow=True,
                ),
            ),
            (
                "aceapplication",
                _Named(
                    "product-ibm-ace-application",
                    "IBM ACE Application",
                    "Integration",
                    SHAPE_CONTAINER,
                    shallow=True,
                ),
            ),
            (
                "acemessageflow",
                _Named(
                    "product-ibm-ace-message-flow",
                    "IBM ACE Message Flow",
                    "Integration",
                    SHAPE_COMPONENT,
                ),
            ),
            (
                "acemessagenode",
                _Named(
                    "product-ibm-ace-message-node",
                    "IBM ACE Message Node",
                    "Integration",
                    SHAPE_COMPONENT,
                ),
            ),
        ),
    ),
    **_named(
        "IBM_B2BI",
        (
            (
                "b2biadapter",
                _Named(
                    "product-ibm-b2bi-adapter",
                    "IBM B2Bi Adapter",
                    "Integration",
                    SHAPE_CONTAINER,
                    shallow=True,
                ),
            ),
            (
                "b2bibusinessprocess",
                _Named(
                    "product-ibm-b2bi-business-process",
                    "IBM B2Bi Business Process",
                    "Integration",
                    SHAPE_COMPONENT,
                    shallow=True,
                ),
            ),
            (
                "b2bidatamap",
                _Named(
                    "product-ibm-b2bi-data-map", "IBM B2Bi Data Map", "Integration", SHAPE_COMPONENT
                ),
            ),
        ),
    ),
    **_named(
        "GitHub",
        (
            (
                "githubrepository",
                _Named(
                    "product-github-repository",
                    "GitHub Repository",
                    "Source control",
                    SHAPE_COMPONENT,
                    shallow=True,
                ),
            ),
            (
                "programminglanguage",
                _Named(
                    "product-github-programming-language",
                    "Programming Language",
                    "Software",
                    SHAPE_COMPONENT,
                ),
            ),
            (
                "softwarelibrary",
                _Named(
                    "product-github-software-library",
                    "Software Library",
                    "Software",
                    SHAPE_COMPONENT,
                ),
            ),
        ),
    ),
    **_named(
        "Collibra",
        (
            (
                "collibrasystem",
                _Named(
                    "product-collibra-system",
                    "Collibra-catalogued System",
                    "Data",
                    SHAPE_SYSTEM,
                    shallow=True,
                ),
            ),
            (
                "collibradataset",
                _Named(
                    "product-collibra-dataset",
                    "Collibra-catalogued Dataset",
                    "Data",
                    SHAPE_DATABASE,
                    shallow=True,
                ),
            ),
        ),
    ),
    **_named(
        "IriusRisk",
        (
            (
                "iriusriskcomponent",
                _Named(
                    "product-iriusrisk-component",
                    "IriusRisk Threat-model Component",
                    "Security",
                    SHAPE_COMPONENT,
                    shallow=True,
                ),
            ),
        ),
    ),
}
AZURE_FUNCTIONS = _Named(
    "product-azure-functions", "Azure Functions", "Serverless", SHAPE_CONTAINER
)
# Keyword -> category and shape for a type no entry names; the first match wins.
_FALLBACK_KINDS: Tuple[Tuple[Tuple[str, ...], str, str], ...] = (
    (
        ("queue", "topic", "servicebus", "eventhub", "pubsub", "kafka", "stream"),
        "Messaging",
        SHAPE_QUEUE,
    ),
    (("database", "sql", "db", "cosmos", "redis", "cache"), "Database", SHAPE_DATABASE),
    (("bucket", "storage", "disk", "volume", "blob", "datastore"), "Storage", SHAPE_DATABASE),
    (("function", "lambda"), "Serverless", SHAPE_CONTAINER),
    (
        ("network", "vnet", "vpc", "vcn", "subnet", "loadbalancer", "gateway"),
        "Networking",
        SHAPE_DEPLOYMENT_NODE,
    ),
    (("cluster", "kubernetes"), "Container platform", SHAPE_DEPLOYMENT_NODE),
)


def slug(value: str) -> str:
    """Lower-case letters and digits joined by single hyphens, as product IDs use. A
    longer one is cut and given a digest, so two long types never share a slug."""
    full = _SLUG_UNSAFE.sub("-", value.lower()).strip("-")
    if len(full) <= MAX_SLUG_LENGTH:
        return full
    digest = hashlib.sha256(full.encode("utf-8")).hexdigest()[:_SLUG_DIGEST_LENGTH]
    return f"{full[: MAX_SLUG_LENGTH - _SLUG_DIGEST_LENGTH - 1].rstrip('-')}-{digest}"


def as_mapping(record_or_node: Any) -> Mapping[str, Any]:
    if is_dataclass(record_or_node) and not isinstance(record_or_node, type):
        return asdict(record_or_node)
    if is_mapping(record_or_node):
        return record_or_node
    return {}


def _fallback(source: str, resource_type: str) -> _Named:
    lowered = resource_type.lower()
    category, shape = "Other", SHAPE_CONTAINER
    for keywords, kind_category, kind_shape in _FALLBACK_KINDS:
        if any(keyword in lowered for keyword in keywords):
            category, shape = kind_category, kind_shape
            break
    product_id = slug(f"product-{source}-{resource_type}")
    return _Named(product_id, f"{source} {resource_type}", category, shape)


def record_depth(record: Mapping[str, Any]) -> int:
    depth = record.get("depth")
    # A raw record of a source that writes no tree is a resource.
    return depth if isinstance(depth, int) and not isinstance(depth, bool) else 2


def record_type(record: Mapping[str, Any]) -> str:
    """The record's type: a tree node's ``resource_type``, or the type field of a raw
    record (``type``, AWS ``TypeName``, GCP ``assetType``)."""
    for name in _TYPE_FIELDS:
        value = record.get(name)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _type_key(resource_type: str) -> str:
    """The type as NAMED_PRODUCTS keys it: lower case, CloudFormation's "::" as "-"."""
    return resource_type.lower().replace("::", "-")


def record_extra(record: Mapping[str, Any]) -> Mapping[str, Any]:
    extra: object = record.get("extra_fields")
    return extra if is_mapping(extra) else {}


def record_field(record: Mapping[str, Any], name: str) -> object:
    """A field from the record's ``extra_fields``, else from its top level, where a raw
    record keeps it."""
    value: object = record_extra(record).get(name)
    return value if value is not None else record.get(name)


def classify_technology_product(
    record_or_node: Any, source: Optional[str] = None
) -> Optional[TechnologyProduct]:
    """The product a tree node or raw record is an instance of, or None when it is
    context (an account, region, datacenter or cluster), a person, a finding or a
    declared architecture element. ``source`` defaults to the record's own."""
    record = as_mapping(record_or_node)
    source_system = str(source or record.get("source") or "")
    resource_type = record_type(record)
    lowered = _type_key(resource_type)
    if not source_system or not resource_type or source_system in NON_PRODUCT_SOURCES:
        return None
    if lowered in CONTEXT_TYPES:
        return None
    if source_system == SERVICENOW_SOURCE:
        return _servicenow_product(record) if lowered == SERVICENOW_PRODUCT_TYPE else None
    named = NAMED_PRODUCTS.get((source_system, lowered))
    ai = ai_product(source_system, lowered, record_field(record, "kind"))
    if ai is not None:
        named = _Named(*ai)
    shallow = record_depth(record) < 2
    if named is not None and shallow and not named.shallow:
        # AWS groups resources by type at depth 1; the group is not an instance.
        return None
    if named is None:
        if shallow or source_system not in OPEN_SOURCES:
            return None
        named = _fallback(source_system, resource_type)
    if named.product_id == "product-azure-app-service":
        kind = record_field(record, "kind")
        if isinstance(kind, str) and _AZURE_FUNCTIONS_KIND in kind.lower():
            named = AZURE_FUNCTIONS
    return TechnologyProduct(
        product_id=named.product_id,
        display_name=named.display_name,
        vendor=VENDORS.get(source_system, source_system),
        source_system=source_system,
        category=named.category,
        c4_level=SHAPE_LEVELS[named.shape],
        c4_shape=named.shape,
    )


def _servicenow_product(record: Mapping[str, Any]) -> Optional[TechnologyProduct]:
    """A ServiceNow Technology Product as the product it records, or None without a
    product ID or name."""
    product_id, name = (
        record_field(record, "technology_product_id"),
        record_field(record, "technology_product"),
    )
    if not isinstance(product_id, str) or not product_id or not isinstance(name, str) or not name:
        return None
    vendor = record_field(record, "technology_vendor")
    category = record_field(record, "technology_category")
    return TechnologyProduct(
        product_id=product_id,
        display_name=name,
        vendor=vendor if isinstance(vendor, str) and vendor else SERVICENOW_SOURCE,
        source_system=SERVICENOW_SOURCE,
        category=category if isinstance(category, str) and category else "Technology Product",
        c4_level=SHAPE_LEVELS[SHAPE_CONTAINER],
        c4_shape=SHAPE_CONTAINER,
    )


# extra_fields a classified node is stamped with, for ATTRIBUTE_REGISTRY to publish.
TECHNOLOGY_FIELDS = (
    "technology_product",
    "technology_product_id",
    "technology_category",
    "technology_vendor",
)


def technology_fields(product: TechnologyProduct) -> Dict[str, str]:
    """The product as the extra_fields TECHNOLOGY_FIELDS names."""
    return {
        "technology_product": product.display_name,
        "technology_product_id": product.product_id,
        "technology_category": product.category,
        "technology_vendor": product.vendor,
    }


def enrich_resource_nodes(nodes: Iterable[Any]) -> int:
    """Stamps each node that is an instance of a technology product with its product,
    product ID, category and vendor, leaving any of those fields a node already has.
    Returns how many nodes were classified."""
    classified = 0
    for node in nodes:
        # Only what classification reads, so a large tree is not copied node by node.
        product = classify_technology_product(
            {
                "source": node.source,
                "depth": node.depth,
                "resource_type": node.resource_type,
                "extra_fields": node.extra_fields,
            }
        )
        if product is None:
            continue
        classified += 1
        for name, value in technology_fields(product).items():
            node.extra_fields.setdefault(name, value)
    return classified


def declared_region(record: Mapping[str, Any]) -> Optional[str]:
    """The region, location or datacenter a record names in its fields, or None."""
    for name in _REGION_FIELDS:
        value = record_field(record, name)
        if isinstance(value, str) and value.strip():
            return label_text(value)
    return None
