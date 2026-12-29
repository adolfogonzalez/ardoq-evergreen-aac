"""What has been shown of each source and each major feature, and how (ADR 0081).

One row says which test modules hold a source or a feature on stand-ins, which
dated run held it on a real SQL warehouse, which dated read took it from the
real system, and what is still to be shown. The tables of ``docs/evidence.md``
are written from these rows by ``python -m ardoq_sync.doc_tables``.

A ``Record`` is a pointer and no claim of its own: ``quote`` is copied word for
word from the entry of that date in ``docs/testing.md``. The tests fail for a
quote the log does not hold, for a source or a feature flag no row covers, and
for a row whose test modules never name its flag. A row with no record says so;
where a record is unclear, the row takes the weaker word.

Nothing here is read when the platform runs.
"""

from dataclasses import dataclass
from typing import Tuple

from ardoq_sync.utils import flag_keys as flags

# What the push of a source's tree leaves open: nothing in this repository shows
# a whole source written to an Ardoq tenant.
SOURCE_PUSH = "Its components, fields and references as a tenant stores them"
FEATURE_FIELDS = "Its fields, types and reports in a tenant"
FEATURE_LINKS = "Its references as a tenant stores them"
NOT_SENT = "Nothing: it adds nothing to what Ardoq is sent"


@dataclass(frozen=True)
class Record:
    """A dated entry of the test log, named by words copied from it.
    ``held_no_record`` marks a live read a service answered with nothing in it."""

    date: str
    quote: str
    held_no_record: bool = False


@dataclass(frozen=True)
class Evidence:
    """What is shown of one source or one feature.

    ``name`` is the source's name in ``ardoq_sync.source_descriptors`` or the
    title of the feature, ``tests`` the modules under ``tests/`` that hold it on
    stand-ins, ``flags`` the feature flags the row answers for, ``unproven`` what no
    record shows yet, and ``tenant`` what only an Ardoq tenant can show.
    """

    name: str
    tests: Tuple[str, ...]
    unproven: str
    tenant: str
    warehouse: Tuple[Record, ...] = ()
    live: Tuple[Record, ...] = ()
    flags: Tuple[str, ...] = ()
    adr: str = ""


@dataclass(frozen=True)
class TenantCheck:
    """A check that did run against an Ardoq tenant: what it showed, and the
    document that records it in the words of ``quote``. ``subjects`` are words of
    its subject: a sentence that gives its date and names none of them speaks of
    something else, and that date does not prove it."""

    date: str
    shown: str
    page: str
    quote: str
    subjects: Tuple[str, ...]


# The canonical job over what six sources read on one day.
_SIX_SOURCES = Record(
    "2026-12-15",
    "over what the Azure, AWS, GCP, OCI, GitHub and ServiceNow sources read that day",
)

SOURCE_EVIDENCE: Tuple[Evidence, ...] = (
    Evidence(
        "Azure",
        ("test_connectors_common.py", "test_connectors_cloud.py"),
        "A subscription of production size",
        SOURCE_PUSH,
        warehouse=(_SIX_SOURCES,),
        live=(
            Record("2026-12-15", "The Azure source, over a key vault, an API Management instance"),
        ),
    ),
    Evidence(
        "AWS",
        ("test_connectors_common.py", "test_connectors_cloud.py"),
        "More than one region or account",
        SOURCE_PUSH,
        warehouse=(_SIX_SOURCES,),
        live=(Record("2026-12-15", "The AWS source, over an EC2 instance, an RDS instance"),),
    ),
    Evidence(
        "GCP",
        ("test_connectors_common.py", "test_connectors_cloud.py"),
        "A project of production size",
        SOURCE_PUSH,
        warehouse=(_SIX_SOURCES,),
        live=(Record("2026-12-15", "The GCP source, over a Compute Engine instance, a bucket"),),
    ),
    Evidence(
        "OCI",
        ("test_connectors_common.py", "test_connectors_cloud.py"),
        "More than one region",
        SOURCE_PUSH,
        warehouse=(_SIX_SOURCES,),
        live=(Record("2026-12-15", "The OCI source, over a compute instance and an Autonomous"),),
    ),
    Evidence(
        "VMware",
        ("test_connectors_common.py", "test_connector_vmware.py"),
        "Any read of a real vCenter",
        SOURCE_PUSH,
    ),
    Evidence(
        "GitHub",
        ("test_connectors_common.py", "test_connector_github.py"),
        "An organisation of production size",
        SOURCE_PUSH,
        warehouse=(_SIX_SOURCES,),
        live=(Record("2026-12-15", "The GitHub source, over two private repositories"),),
    ),
    Evidence(
        "Entrio",
        ("test_connector_entrio.py", "test_entrio_client.py"),
        "Any read of a real Entrio account: the client is written from its documentation",
        SOURCE_PUSH,
    ),
    Evidence(
        "Collibra",
        ("test_connectors_http_misc.py", "test_collibra_relations.py"),
        "Any read of a real Collibra: the log records none",
        SOURCE_PUSH,
        adr="ADR 0073",
    ),
    Evidence(
        "IriusRisk",
        ("test_connectors_common.py", "test_connectors_data.py"),
        "Any read of a real IriusRisk",
        SOURCE_PUSH,
    ),
    Evidence(
        "Ansible",
        ("test_connectors_common.py", "test_connectors_http_misc.py"),
        "Ansible Automation Platform: the read was of AWX",
        SOURCE_PUSH,
        live=(Record("2026-12-18", "AWX 24.6.1, installed by its operator"),),
    ),
    Evidence(
        "IBM_ACE",
        ("test_connectors_common.py", "test_connectors_http_misc.py"),
        "An integration node outside the developer edition",
        SOURCE_PUSH,
        live=(Record("2026-12-18", "IBM App Connect Enterprise for Developers 12.0.4.0"),),
    ),
    Evidence(
        "IBM_B2BI",
        ("test_connectors_common.py", "test_connectors_data.py"),
        "Any read of a real Sterling B2B Integrator",
        SOURCE_PUSH,
    ),
    Evidence(
        "ServiceNow",
        ("test_connectors_common.py", "test_connector_servicenow.py"),
        "An instance that is not a developer instance",
        SOURCE_PUSH,
        warehouse=(_SIX_SOURCES,),
        live=(
            Record("2026-12-15", "The ServiceNow source's core read"),
            Record("2026-12-27", "The shipped ServiceNow source with every feature on"),
        ),
        adr="ADR 0022",
    ),
    Evidence(
        "Lucidchart",
        ("test_connectors_common.py", "test_connector_lucidchart.py"),
        "A real architecture an architect drew, and an account of many documents",
        SOURCE_PUSH,
        live=(Record("2026-12-27", "Lucid answers custom data as `key` and"),),
        adr="ADR 0026",
    ),
    Evidence(
        "Databricks",
        ("test_connector_databricks.py",),
        "A workspace of production size",
        SOURCE_PUSH,
        live=(
            Record(
                "2026-12-16",
                "The Databricks source through `DatabricksConnector.fetch_resource_tree`",
            ),
        ),
        adr="ADR 0035",
    ),
    Evidence(
        "Kubernetes",
        ("test_connector_kubernetes.py",),
        "A cluster on Oracle Cloud, and any cluster of production size",
        SOURCE_PUSH,
        live=(
            Record("2026-12-17", "A one-node AKS cluster (Kubernetes 1.36, eastus) holding"),
            Record("2026-12-18", "A zonal GKE cluster (Kubernetes 1.36, us-central1-a)"),
            Record("2026-12-18", "An EKS cluster (Kubernetes 1.37, us-east-2)"),
        ),
        adr="ADR 0036",
    ),
    Evidence(
        "ProductReference",
        ("test_product_reference.py",),
        "Products of ServiceNow hardware models, and capabilities beyond the four read",
        SOURCE_PUSH,
        live=(
            Record(
                "2026-12-17", "their trees classified and handed to `ProductReferenceConnector`"
            ),
        ),
        adr="ADR 0037",
    ),
    Evidence(
        "ArchitectureScorecard",
        ("test_architecture_scorecard.py",),
        "The rules that read VMware, Kubernetes, repository, rotation, cost, "
        "management-by-code and Terraform fields",
        SOURCE_PUSH,
        live=(Record("2026-12-18", "Three scorecards, each named after its ServiceNow"),),
        adr="ADR 0050",
    ),
    Evidence(
        "TerraformCloud",
        ("test_declared_sources.py",),
        "A listing of more than one page, and Terraform Enterprise",
        SOURCE_PUSH,
        live=(Record("2026-12-18", "The reader of declared sources with `terraform_cloud.json`"),),
        adr="ADR 0041",
    ),
    Evidence(
        "EntraID",
        ("test_connector_entra.py",),
        "A tenant with a premium licence and Conditional Access policies",
        SOURCE_PUSH,
        live=(
            Record("2026-12-19", "The source built by its own factory, `EntraIdConnector.create`"),
        ),
        adr="ADR 0047",
    ),
    Evidence(
        "AwsIam",
        ("test_connector_aws_iam.py", "test_aws_iam_links.py"),
        "More than one account",
        SOURCE_PUSH,
        live=(
            Record("2026-12-19", "`AwsIamConnector.fetch_resource_tree` twice through the shipped"),
        ),
        adr="ADR 0054",
    ),
    Evidence(
        "GCPIdentity",
        ("test_connector_gcp_identity.py", "test_gcp_identity_links.py"),
        "A project under a folder or an organisation",
        SOURCE_PUSH,
        live=(Record("2026-12-19", "The shipped Google Cloud identity source through"),),
        adr="ADR 0055",
    ),
    Evidence(
        "OCIIdentity",
        ("test_connector_oci_identity.py", "test_oci_identity_links.py"),
        "A tenancy with compartments",
        SOURCE_PUSH,
        live=(Record("2026-12-19", "The Oracle Cloud identity source's `fetch_resource_tree`"),),
        adr="ADR 0056",
    ),
    Evidence(
        "Jira",
        ("test_connector_jira.py",),
        "A site of production size",
        SOURCE_PUSH,
        live=(
            Record(
                "2026-12-16",
                "The Jira source through `JiraConnector.create` and `fetch_resource_tree`",
            ),
        ),
        adr="ADR 0034",
    ),
    Evidence(
        "ArchitectureAsCode",
        ("test_connector_architecture_as_code.py", "test_architecture_manifest_v2.py"),
        "A repository other than the examples",
        SOURCE_PUSH,
        adr="ADR 0017",
    ),
)

FEATURE_EVIDENCE: Tuple[Evidence, ...] = (
    Evidence(
        "Settings from API Management and Key Vault, and the flag service",
        ("test_config.py", "test_feature_flags.py", "test_key_vault_references.py"),
        "Other API Management tiers and a vault behind its firewall",
        NOT_SENT,
        live=(
            Record("2026-12-15", "The bootstrap's named-value template deployed"),
            Record("2026-12-15", "The flag client, with the SDK key read from the vault"),
        ),
        adr="ADR 0027",
    ),
    Evidence(
        "The platform provisioned by Terraform",
        ("test_infra_terraform.py",),
        "The parts added to the module since: each names its own state in the test guide",
        NOT_SENT,
        live=(Record("2026-12-17", "`infra/terraform` applied whole; the sync job run as its"),),
        adr="ADR 0010",
    ),
    Evidence(
        "The read model in Unity Catalog and the read API over it",
        ("test_read_model.py", "test_unity_catalog.py", "test_api_unity_catalog_data.py"),
        "An estate of production size",
        NOT_SENT,
        warehouse=(
            Record(
                "2026-12-20",
                "The API's Unity Catalog data source and the MCP server's tools read what was",
            ),
        ),
        flags=(flags.FF_FEATURE_UNITY_CATALOG_PUBLISH,),
        adr="ADR 0008",
    ),
    Evidence(
        "The API behind its gateway, with its jobs in Redis",
        ("test_api_gateway.py", "test_api_redis_jobs.py", "test_api_operations.py"),
        "A request that passes the gateway and reaches the API",
        "The outcome of an operation that writes to a tenant",
        live=(
            Record("2026-12-17", "Requests through the gateway with no token, a malformed token"),
            Record("2026-12-17", "A job was created, queued, claimed and completed through"),
        ),
        adr="ADR 0011",
    ),
    Evidence(
        "The API served from a Lakebase copy",
        ("test_api_lakebase.py", "test_api_serving_store.py", "test_infra_lakebase.py"),
        "The API's own deployment by Terraform",
        NOT_SENT,
        live=(
            Record("2026-12-20", "seventeen snapshot synced tables of the test catalogue's views"),
            Record("2026-12-28", "first on the SQL warehouse and then on the Lakebase copy"),
        ),
        adr="ADR 0057",
    ),
    Evidence(
        "The read-only MCP server",
        ("test_mcp_server.py", "test_mcp_http.py"),
        "The server deployed behind the gateway",
        NOT_SENT,
        warehouse=(
            Record(
                "2026-12-20",
                "The API's Unity Catalog data source and the MCP server's tools read what was",
            ),
        ),
        adr="ADR 0028",
    ),
    Evidence(
        "The canonical model and its Gold views",
        ("test_canonical_orchestrator.py", "test_canonical_resolution_scenarios.py"),
        "An estate of production size, and records staged after a tenant took them",
        "The staging that follows an accepted push",
        warehouse=(
            _SIX_SOURCES,
            Record("2026-12-17", "The canonical job, started by hand as its service principal"),
        ),
        live=(Record("2026-12-28", "the bootstrap's key, the sync, the canonical job"),),
        flags=(flags.FF_FEATURE_CANONICAL_DATA_MODEL,),
        adr="ADR 0015",
    ),
    Evidence(
        "Masked data in DEV and QA",
        ("test_masked_client.py", "test_masking_agreement.py", "test_masking_views.py"),
        "A masked Ardoq environment",
        "Masked names and fields, and a rename of a masked component",
        warehouse=(
            Record("2026-12-22", "with the masked views of ADR 0061: the masking"),
            Record("2026-12-28", "A masked deployment run whole"),
        ),
        flags=(
            flags.FF_FEATURE_ENVIRONMENT_MASKING,
            flags.FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_DEV,
            flags.FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_QA,
        ),
        adr="ADR 0061",
    ),
    Evidence(
        "Deleting orphans and emptying fields no source supplies",
        ("test_manager.py", "test_aligner.py", "test_aligner_switches.py", "test_field_model.py"),
        "Only a tenant can show the rest",
        "Every deletion; that a null empties a field was shown in November 2026",
        flags=(
            flags.FF_FEATURE_MODEL_ALIGNER,
            flags.FF_FEATURE_ALIGNER_ORPHAN_DELETION,
            flags.FF_FEATURE_CLEAR_UNSOURCED_FIELDS,
        ),
        adr="ADR 0024",
    ),
    Evidence(
        "Backup, restore and migration",
        ("test_backup.py", "test_restore_phases.py", "test_migration.py"),
        "Only a tenant can show the rest",
        "Every restore: the create and update shapes of its batches are assumptions",
        adr="ADR 0014",
    ),
    Evidence(
        "Links from the architecture repository",
        ("test_repository_links.py", "test_runtime_resources.py", "test_link_reconciler.py"),
        "A repository other than the examples",
        FEATURE_LINKS,
        flags=(
            flags.FF_FEATURE_ARCHITECTURE_REPOSITORY_LINKS,
            flags.FF_FEATURE_ARCHITECTURE_THREAT_MODEL_LINKS,
            flags.FF_FEATURE_ARCHITECTURE_RUNTIME_LINKS,
            flags.FF_FEATURE_THREAT_ENGINE_LINKS,
        ),
        adr="ADR 0017",
    ),
    Evidence(
        "Reference architectures and conformance to them",
        ("test_patterns.py", "test_pattern_conformance.py", "test_pattern_sync.py"),
        "A pattern library other than the examples",
        "Its components, its references and its reports",
        adr="ADR 0012",
    ),
    Evidence(
        "Links by dog-tag and from a configuration item to its cloud resource",
        ("test_servicenow_links.py",),
        "The links planned over live trees: the read showed the dog-tags and the "
        "identifiers only, and no entry of the log shows a link planned from them",
        FEATURE_LINKS,
        live=(Record("2026-12-15", "dog-tags from `u_dog_tag` and from key values"),),
        flags=(
            flags.FF_FEATURE_SERVICENOW_RUNTIME_LINKS,
            flags.FF_FEATURE_DOG_TAG_LINKS,
        ),
        adr="ADR 0022",
    ),
    Evidence(
        "The CMDB as the system of record",
        ("test_cmdb_first.py",),
        "An instance that is not a developer instance",
        FEATURE_FIELDS,
        live=(
            Record(
                "2026-12-18",
                "the shipped ServiceNow connector with `feature.cmdb_first.enabled` off and on",
            ),
        ),
        flags=(flags.FF_FEATURE_CMDB_FIRST,),
        adr="ADR 0045",
    ),
    Evidence(
        "ServiceNow hardware assets, software assets and vulnerabilities",
        (
            "test_connector_servicenow_ham.py",
            "test_connector_servicenow_sam.py",
            "test_connector_servicenow_vr.py",
        ),
        "Hardware Asset Management itself, which a developer instance cannot install",
        FEATURE_FIELDS,
        live=(
            Record(
                "2026-12-16",
                "with the hardware asset, software asset and vulnerability flags on",
            ),
        ),
        flags=(
            flags.FF_FEATURE_SERVICENOW_HAM,
            flags.FF_FEATURE_SERVICENOW_SAM,
            flags.FF_FEATURE_SERVICENOW_VR,
        ),
        adr="ADR 0032",
    ),
    Evidence(
        "ServiceNow AI Control Tower",
        ("test_connector_servicenow_ai.py",),
        "Its own governance fields, which a developer instance does not have",
        FEATURE_FIELDS,
        live=(Record("2026-12-16", "The ServiceNow source with the AI Control Tower flag on"),),
        flags=(flags.FF_FEATURE_SERVICENOW_AI_CONTROL_TOWER,),
        adr="ADR 0030",
    ),
    Evidence(
        "ServiceNow business architecture",
        ("test_connector_servicenow_business.py",),
        "Value streams in ServiceNow's own tables: the read was of tables made for it",
        FEATURE_FIELDS,
        live=(
            Record(
                "2026-12-18",
                "with `feature.servicenow_business_architecture.enabled` off and then on",
            ),
        ),
        flags=(flags.FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE,),
        adr="ADR 0046",
    ),
    Evidence(
        "AWS AI services in the inventory",
        ("test_connectors_cloud.py",),
        "An agent or a knowledge base: the account could create neither",
        FEATURE_FIELDS,
        live=(Record("2026-12-15", "two buckets, a function and a Bedrock guardrail"),),
        flags=(flags.FF_FEATURE_AWS_AI_DISCOVERY,),
    ),
    Evidence(
        "GitHub Dependabot alerts",
        ("test_connector_github.py",),
        "An organisation of production size",
        FEATURE_FIELDS,
        live=(Record("2026-12-15", "with dog-tag topics, with and without the Dependabot flag"),),
        flags=(flags.FF_FEATURE_GITHUB_DEPENDABOT_ALERTS,),
    ),
    Evidence(
        "The libraries of GitHub repositories, with their versions",
        (
            "test_github_dependencies.py",
            "test_canonical_repository_libraries.py",
            "test_dependency_report_run.py",
        ),
        "A token that is refused, and an organisation of hundreds of repositories",
        NOT_SENT,
        warehouse=(Record("2026-12-27", "with the libraries of an application's repositories"),),
        live=(Record("2026-12-27", "the reader of dependency reports as shipped (ADR 0082)"),),
        flags=(flags.FF_FEATURE_GITHUB_DEPENDENCY_REPORTS,),
        adr="ADR 0082",
    ),
    Evidence(
        "Threat intelligence from Google and Microsoft Sentinel",
        ("test_intel_enricher.py", "test_intel_gti.py", "test_intel_sentinel.py"),
        "Any answer of either service: the log records none",
        FEATURE_FIELDS,
        flags=(
            flags.FF_FEATURE_THREAT_INTEL_GTI,
            flags.FF_FEATURE_THREAT_INTEL_SENTINEL,
        ),
        adr="ADR 0003",
    ),
    Evidence(
        "Links from Terraform state",
        ("test_terraform_state.py", "test_terraform_links.py"),
        "Resources of any provider but AWS, Azure and Google Cloud",
        FEATURE_LINKS,
        live=(
            Record(
                "2026-12-18",
                "The declared source with `feature.terraform_state_links.enabled` on",
            ),
        ),
        flags=(flags.FF_FEATURE_TERRAFORM_STATE_LINKS,),
        adr="ADR 0042",
    ),
    Evidence(
        "Terraform workspace health",
        ("test_terraform_governance.py",),
        "`Drifted` and `In sync`, which need health assessments",
        FEATURE_FIELDS,
        live=(
            Record(
                "2026-12-18",
                "The declared source with `feature.terraform_governance.enabled` on",
            ),
        ),
        flags=(flags.FF_FEATURE_TERRAFORM_GOVERNANCE,),
        adr="ADR 0043",
    ),
    Evidence(
        "Google Cloud Resource Manager tags",
        ("test_connector_gcp_tags.py",),
        "Tags inherited from a folder or an organisation",
        SOURCE_PUSH,
        live=(
            Record(
                "2026-12-17",
                "with `feature.gcp_resource_manager_tags.enabled` off and then on",
            ),
        ),
        flags=(flags.FF_FEATURE_GCP_RESOURCE_MANAGER_TAGS,),
        adr="ADR 0038",
    ),
    Evidence(
        "Data stores, their residency and lineage",
        ("test_data_architecture.py",),
        "Stores of an estate that is in use",
        FEATURE_FIELDS,
        live=(
            Record("2026-12-18", "The Databricks source and the data store stamps with"),
            Record("2026-12-19", "The shipped AWS, Azure, Google Cloud and OCI sources through"),
        ),
        flags=(flags.FF_FEATURE_DATA_ARCHITECTURE,),
        adr="ADR 0051",
    ),
    Evidence(
        "Cloud security findings",
        ("test_security_findings.py", "test_canonical_security_findings_views.py"),
        "A finding of any cloud: Azure answered and held no record, AWS refused, Google "
        "Cloud's service was not activated and Oracle's Cloud Guard was disabled",
        FEATURE_FIELDS,
        warehouse=(Record("2026-12-19", "On the warehouse `vw_security_findings_current` and"),),
        live=(Record("2026-12-18", "The four reads of ADR 0048", held_no_record=True),),
        flags=(flags.FF_FEATURE_CLOUD_SECURITY_FINDINGS,),
        adr="ADR 0048",
    ),
    Evidence(
        "Network exposure",
        ("test_connector_network_exposure.py", "test_network_exposure.py"),
        "An exposed AWS instance or load balancer, and an exposed Oracle Cloud instance",
        FEATURE_FIELDS,
        live=(
            Record(
                "2026-12-18",
                "The four cloud connectors with `feature.network_exposure.enabled` off and then",
            ),
        ),
        flags=(flags.FF_FEATURE_NETWORK_EXPOSURE,),
        adr="ADR 0049",
    ),
    Evidence(
        "One network model for every cloud",
        ("test_cloud_network.py", "test_connector_cloud_network.py"),
        "Virtual WAN, firewalls, interconnects and VPN gateways",
        FEATURE_FIELDS,
        warehouse=(Record("2026-12-21", "the network model of ADR 0060 stamps them"),),
        live=(
            Record("2026-12-20", "each given two networks, two subnets, a route table or route"),
        ),
        flags=(flags.FF_FEATURE_CLOUD_NETWORK_MODEL,),
        adr="ADR 0060",
    ),
    Evidence(
        "Messaging and streaming services",
        ("test_messaging.py", "test_canonical_messaging_views.py"),
        "Google Cloud's Managed Service for Apache Kafka",
        FEATURE_FIELDS,
        warehouse=(Record("2026-12-21", "a region's messaging tree as ADR 0062 stamps it"),),
        live=(
            Record("2026-12-20", "Azure source and the messaging stamp with `feature.messaging"),
            Record("2026-12-20", "two SQS queues, one the dead-letter queue of the other"),
            Record("2026-12-20", "The shipped GCP source and the messaging stamp"),
            Record("2026-12-20", "The shipped OCI source and the messaging stamp"),
            Record("2026-12-28", "a Kinesis stream of one shard and its consumer"),
            Record("2026-12-28", "an Amazon MSK provisioned cluster of two brokers"),
        ),
        flags=(flags.FF_FEATURE_MESSAGING_INTERNALS,),
        adr="ADR 0062",
    ),
    Evidence(
        "Kubernetes clusters linked to cloud resources",
        ("test_kubernetes_links.py",),
        "Leaving out what GKE lists of a cluster's contents, and Oracle Cloud",
        FEATURE_LINKS,
        live=(
            Record("2026-12-18", "the cluster's node listing as recorded earlier that day"),
            Record("2026-12-18", "A GKE cluster made for this read"),
            Record("2026-12-18", "A third EKS cluster made for this read"),
        ),
        flags=(
            flags.FF_FEATURE_KUBERNETES_CLOUD_LINKS,
            flags.FF_FEATURE_GKE_CLUSTER_CONTENTS_EXCLUDED,
        ),
        adr="ADR 0052",
    ),
    Evidence(
        "OpenShift platforms",
        ("test_kubernetes_openshift.py", "test_openshift_cluster_manager.py"),
        "A classic cluster on AWS, one with a hosted control plane on Azure, "
        "and one of several machines on an organisation's own servers",
        FEATURE_FIELDS,
        warehouse=(
            Record("2026-12-22", "so with the views of the OpenShift platforms and of Azure"),
        ),
        live=(
            Record("2026-12-27", "An Azure Red Hat OpenShift 4.20 cluster made for this read"),
            Record("2026-12-27", "a service account of an organisation with no cluster"),
            Record("2026-12-28", "A Red Hat OpenShift Service on AWS 4.22 cluster"),
            Record("2026-12-28", "A self-run OpenShift 5.0.3 cluster on one machine"),
        ),
        flags=(
            flags.FF_FEATURE_KUBERNETES_OPENSHIFT,
            flags.FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER,
        ),
        adr="ADR 0063",
    ),
    Evidence(
        "VMware platform properties",
        ("test_vmware_properties.py",),
        "Any read of a real vCenter",
        FEATURE_FIELDS,
        flags=(flags.FF_FEATURE_VMWARE_PLATFORM_PROPERTIES,),
        adr="ADR 0053",
    ),
    Evidence(
        "VMware as Azure Migrate discovered it",
        ("test_azure_migrate_vmware.py", "test_azure_migrate_dependencies.py"),
        "A site with an appliance, and the shipped read: the service answered, held no record",
        FEATURE_FIELDS,
        warehouse=(Record("2026-12-21", "a VMware estate as Azure Migrate discovered it"),),
        live=(
            Record(
                "2026-12-20",
                "`GET` requests to `Microsoft.OffAzure` at `2023-06-06`",
                held_no_record=True,
            ),
        ),
        flags=(
            flags.FF_FEATURE_VMWARE_AZURE_MIGRATE,
            flags.FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES,
        ),
        adr="ADR 0064",
    ),
    Evidence(
        "Lucidchart designs in a workspace of their own",
        ("test_lucid_design_workspace.py", "test_lucid_design_kit.py"),
        "A run of the sync over designs of a real Lucid account, with the flag on",
        FEATURE_FIELDS,
        warehouse=(Record("2026-12-22", "the Lucidchart design workspace of ADR 0065 was merged"),),
        flags=(flags.FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE,),
        adr="ADR 0065",
    ),
    Evidence(
        "When an identity was last used",
        ("test_connector_entra.py", "test_connector_gcp_identity.py"),
        "A date from Entra ID, which gives sign-ins only with a premium licence: its "
        "report held no record",
        FEATURE_FIELDS,
        live=(
            Record(
                "2026-12-19",
                "The beta sign-in report answered 200 with no rows",
                held_no_record=True,
            ),
            Record(
                "2026-12-19",
                "Read once more with Policy Analyzer enabled and the role",
                held_no_record=True,
            ),
            Record("2026-12-28", "nine days after Policy Analyzer was enabled there"),
        ),
        flags=(
            flags.FF_FEATURE_ENTRA_SIGN_IN_ACTIVITY,
            flags.FF_FEATURE_GCP_IDENTITY_ACTIVITY,
        ),
        adr="ADR 0047",
    ),
    Evidence(
        "Identities shown without their names",
        ("test_identity_rename.py", "test_identity_name_cuts.py"),
        "The names of Entra ID and Google Cloud hidden on a live read",
        "The rename in place of a component when the flag changes",
        live=(
            Record("2026-12-19", "Read again with `feature.identity_hide_names.enabled` on"),
            Record("2026-12-20", "twice with `feature.identity_hide_names.enabled` off and twice"),
        ),
        flags=(flags.FF_FEATURE_IDENTITY_HIDE_NAMES,),
        adr="ADR 0054",
    ),
    Evidence(
        "Site and host rotation attestation",
        ("test_rotation_posture.py", "test_canonical_site_rotation.py"),
        "A soak that runs its full minimum",
        FEATURE_FIELDS,
        warehouse=(
            Record("2026-12-20", "moved from one region to another with signed evidence and"),
        ),
        live=(Record("2026-12-17", "the ledger recorded a `REGION_FAILOVER` each way"),),
        flags=(flags.FF_FEATURE_SITE_ROTATION_ATTESTATION,),
        adr="ADR 0033",
    ),
    Evidence(
        "Names cleansed and corrected through Entrio",
        ("test_run_wiring.py", "test_entrio_enrichment.py", "test_servicenow_names.py"),
        "Any answer of Entrio, and a correction written to a real ServiceNow",
        FEATURE_FIELDS,
        warehouse=(Record("2026-12-20", "each of the four name views of ADR 0059 held the rows"),),
        flags=(
            flags.FF_FEATURE_CLEANSING,
            flags.FF_FEATURE_ENTRIO_NAME_NORMALISATION,
            flags.FF_FEATURE_ENTRIO_VENDOR_PROFILE,
            flags.FF_FEATURE_SERVICENOW_NAME_WRITE_BACK,
        ),
        adr="ADR 0059",
    ),
    Evidence(
        "Data flows between applications",
        (
            "test_connector_servicenow_flows.py",
            "test_data_flow_rules.py",
            "test_canonical_data_flow_views.py",
        ),
        "A flow read from a live CMDB",
        NOT_SENT,
        warehouse=(Record("2026-12-26", "with the views of data flows (ADR 0074)"),),
        flags=(flags.FF_FEATURE_SERVICENOW_FLOW_RELATIONSHIPS,),
        adr="ADR 0074",
    ),
    Evidence(
        "The sensitivity of a system rolled up from its tables",
        ("test_collibra_relations.py", "test_canonical_survivorship.py"),
        "A sensitivity a real Collibra states: the rows of the run were written by hand",
        FEATURE_FIELDS,
        warehouse=(
            Record(
                "2026-12-26",
                "with the survivorship of a sensitivity rolled up from a system's tables",
            ),
        ),
        adr="ADR 0073",
    ),
    Evidence(
        "Connections observed in logs already collected",
        (
            "test_cloud_connection_sources.py",
            "test_cloud_flow_log_sources.py",
            "test_canonical_observed_connections.py",
        ),
        "The Azure telemetry again, since rows of one call in two writings are added up: what "
        "was read is deleted",
        NOT_SENT,
        warehouse=(Record("2026-12-27", "with the data flow views as they show a connection"),),
        live=(
            Record("2026-12-27", "The two Azure classes of `tests/test_live_connections.py`"),
            Record("2026-12-28", "The Google Cloud class of `tests/test_live_connections.py`"),
            Record("2026-12-28", "The Oracle Cloud class of `tests/test_live_connections.py`"),
            Record("2026-12-28", "The AWS class of `tests/test_live_connections.py`"),
        ),
        flags=(flags.FF_FEATURE_CLOUD_OBSERVED_CONNECTIONS,),
        adr="ADR 0080",
    ),
    Evidence(
        "Calls of Kubernetes workloads from Datadog, a public beta",
        (
            "test_datadog_organisations.py",
            "test_datadog_connections.py",
            "test_datadog_run.py",
        ),
        "Everything: no Datadog organisation was read. Again once Datadog ends the beta",
        NOT_SENT,
        flags=(flags.FF_FEATURE_DATADOG_OBSERVED_CONNECTIONS,),
        adr="ADR 0089",
    ),
    Evidence(
        "How an application is built",
        ("test_application_build_rules.py", "test_canonical_application_build_views.py"),
        "The versions of an estate in use",
        NOT_SENT,
        warehouse=(
            Record("2026-12-26", "with the views of how an application is built (ADR 0075)"),
        ),
        live=(Record("2026-12-28", "One test application on real sources, read into Databricks"),),
        adr="ADR 0075",
    ),
    Evidence(
        "Where an application runs and what is exposed",
        ("test_hosting_exposure_rules.py", "test_canonical_hosting_exposure_views.py"),
        "The addresses and hosts of an estate in use",
        NOT_SENT,
        warehouse=(
            Record("2026-12-26", "with the views of where an application runs and what is"),
        ),
        live=(Record("2026-12-28", "One test application on real sources, read into Databricks"),),
        adr="ADR 0076",
    ),
    Evidence(
        "What a failure reaches, and what the data answers of a review",
        ("test_impact_coverage_rules.py", "test_canonical_impact_coverage_views.py"),
        "Two attempts of one run at once, and the walk over an estate in use",
        NOT_SENT,
        warehouse=(
            Record("2026-12-27", "with the views of what a failure reaches and what the data"),
            Record("2026-12-28", "one statement of the walk of what a failure reaches cancelled"),
        ),
        adr="ADR 0077",
    ),
    Evidence(
        "One review pack for an application",
        ("test_review_pack.py", "test_api_review_pack.py", "test_mcp_review_pack.py"),
        "One over an estate in use",
        NOT_SENT,
        warehouse=(Record("2026-12-27", "with the views the review pack reads (ADR 0078)"),),
        live=(
            Record("2026-12-28", "One test application on real sources, read into Databricks"),
            Record("2026-12-28", "the source list and a whole review pack from each store"),
            Record("2026-12-28", "multiplied to 7,933 records of 180 applications"),
        ),
        adr="ADR 0078",
    ),
    Evidence(
        "Policy and drift findings tied to an application",
        ("test_architecture_findings.py", "test_canonical_architecture_findings_views.py"),
        "Findings of a design other than the examples",
        NOT_SENT,
        warehouse=(Record("2026-12-27", "with the three views of policy and drift findings"),),
        live=(Record("2026-12-28", "compared with an estate by the drift command itself"),),
        adr="ADR 0079",
    ),
    Evidence(
        "The architecture decisions that govern an application",
        ("test_servicenow_decisions.py", "test_canonical_architecture_decisions.py"),
        "How an instance in use marks a decision, and the address of its Enterprise "
        "Architecture Workspace",
        "The component type, its fields and the reference to what a decision governs",
        warehouse=(Record("2026-12-27", "with the view of architecture decisions and the area"),),
        live=(Record("2026-12-28", "holding five sample documents made for this read"),),
        flags=(flags.FF_FEATURE_SERVICENOW_ARCHITECTURE_DECISIONS,),
        adr="ADR 0084",
    ),
    Evidence(
        "The scorecards and the product capabilities in the review",
        (
            "test_canonical_scorecards.py",
            "test_cloud_capabilities.py",
            "test_masked_scorecards.py",
        ),
        "The capabilities of Google Cloud, Oracle Cloud and the databases of AWS and Azure read "
        "from the clouds, the grant on Oracle buckets, and the views on a warehouse",
        "The field `Product_Capabilities` filled for the two clouds",
        adr="ADR 0090",
    ),
    Evidence(
        "One component for the records several sources hold of one thing",
        ("test_merged_records_run.py", "test_merged_records.py", "test_fold_plan.py"),
        "The matches of an estate that is in use",
        "That a component keeps its links, views and reports while its duplicates go",
        warehouse=(Record("2026-12-28", "with what the engine reads of the curated data to fold"),),
        flags=(flags.FF_FEATURE_MERGED_RECORD,),
        adr="ADR 0086",
    ),
    Evidence(
        "Data quality in six dimensions",
        ("test_data_quality.py", "test_dq_exceptions.py"),
        "The scores of an estate that is in use",
        "The scores as fields of a tenant",
        warehouse=(
            Record("2026-12-17", "a data-quality score of 88.0 and a signed evidence record"),
        ),
        adr="ADR 0020",
    ),
    Evidence(
        "Genie spaces over the governed views",
        ("test_genie_ontology.py", "test_uc_semantics.py"),
        "The spaces of the other personas",
        "The space of the review board, asked its sample questions",
        live=(Record("2026-12-28", "Its twenty sample questions asked six times"),),
        adr="ADR 0019",
    ),
    Evidence(
        "The readiness of a tenant for the Ardoq use cases",
        ("test_ardoq_readiness.py", "test_ardoq_blueprint.py", "test_api_ardoq_readiness.py"),
        "Only a tenant can show the rest",
        "The whole check: what it reads of a tenant, and how a report answers",
        flags=(flags.FF_FEATURE_ARDOQ_READINESS_AUDIT,),
        adr="ADR 0031",
    ),
    Evidence(
        "A deployment that publishes to no Ardoq environment",
        ("test_publish_target.py", "test_publish_target_deployment.py"),
        "Its move to a tenant",
        "The first full push when such a deployment moves to a tenant",
        live=(Record("2026-12-28", "workspace that publishes to no Ardoq environment"),),
        adr="ADR 0072",
    ),
    Evidence(
        "Logs forwarded to Cribl",
        ("test_cribl.py",),
        "Any request to a real Cribl",
        NOT_SENT,
        adr="ADR 0006",
    ),
)

# Every check against an Ardoq tenant whose result this repository records. Both
# were made in November 2026, and no document may call more than these proven.
TENANT_CHECKS: Tuple[TenantCheck, ...] = (
    TenantCheck(
        "2026-11-01",
        "The shape of a batch of upserts, with a reference type given by its number",
        "docs/architecture_as_code.md",
        "in a sandbox workspace (2026-11-01), with a numeric reference type",
        ("batch", "upsert", "numeric reference type"),
    ),
    TenantCheck(
        "2026-11-22",
        "The writable fields a workspace context lists for each type, an upsert that "
        "changes only the custom fields it names, and a null that empties a field",
        "docs/adr/0024-ardoq-custom-fields-checked-against-the-workspace-model.md",
        "and all three passed: the workspace context",
        ("workspace context", "custom field", "customFields", "null"),
    ),
)
