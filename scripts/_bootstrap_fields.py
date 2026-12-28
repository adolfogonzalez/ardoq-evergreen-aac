"""The parameter sections and the environment, Azure, Ardoq and registry fields
for scripts/bootstrap_platform.py. Standard library only, like the script.
"""

# One script split by responsibility: underscore names are private to the
# bootstrap package, not to each file.
# pyright: reportPrivateUsage=false

import re
from dataclasses import dataclass
from typing import Any, List, Optional, Tuple

from _bootstrap_validators import (
    _AKS_NAME,
    _APIM_NAME,
    _ENVIRONMENT,
    _LOCATION,
    _ORG_LABEL,
    _RESOURCE_GROUP,
    _SAFE_ID,
    _WORKSPACE_ID,
    ENVIRONMENT_PRIORITIES,
    Check,
    ParameterError,
    guid,
    https_url,
    id_list,
    key_vault_secret,
    match_registry,
    numeric_reference_type,
    pattern,
    publish_target,
    reference_type,
    registry,
    survivorship_registry,
    tags,
)

# --- Parameter schema -------------------------------------------------------

KeyPath = Tuple[str, ...]


@dataclass(frozen=True)
class Section:
    """A group of parameters; an optional section is configured only when present."""

    key: str
    title: str
    path: KeyPath
    optional: bool = False


@dataclass(frozen=True)
class Field:
    section: str
    path: KeyPath
    prompt: str
    check: Check
    required: bool = True
    default: Any = None
    kind: str = "text"  # text, int, bool, list, secret, registry, tags
    named_value: Optional[str] = None
    tfvar: Optional[str] = None


def secret_field(
    section: str, path: KeyPath, prompt: str, named_value: str, required: bool = True
) -> Field:
    return Field(
        section,
        path,
        f"{prompt}: Key Vault secret identifier",
        key_vault_secret,
        required,
        kind="secret",
        named_value=named_value,
    )


SECTIONS: Tuple[Section, ...] = (
    Section("environment", "Environment", ()),
    Section("azure", "Azure and API Management", ("azure",)),
    Section("production", "Ardoq PROD (priority 4)", ("ardoq", "environments", "production")),
    Section("uat", "Ardoq UAT (priority 3)", ("ardoq", "environments", "uat"), True),
    Section("qa", "Ardoq QA (priority 2)", ("ardoq", "environments", "qa"), True),
    Section(
        "development", "Ardoq DEV (priority 1)", ("ardoq", "environments", "development"), True
    ),
    Section("workspaces", "Ardoq workspaces and component types", ("ardoq",)),
    *(
        Section(
            f"{name}Workspaces",
            f"Ardoq {label} workspace IDs that differ (priority {priority})",
            ("ardoq", "environments", name, "workspaces"),
            True,
        )
        for name, label, priority in (
            ("production", "PROD", 4),
            ("uat", "UAT", 3),
            ("qa", "QA", 2),
            ("development", "DEV", 1),
        )
    ),
    Section("referenceTypes", "Ardoq reference types", ("ardoq", "referenceTypes")),
    Section(
        "readiness",
        "Ardoq use-case readiness: names to look for",
        ("ardoq", "readiness"),
        True,
    ),
    Section("registries", "Ardoq registries", ("registries",), True),
    Section("databricks", "Databricks and Unity Catalog", ("databricks",)),
    Section("network", "Network for Redis", ("network",)),
    Section("kubernetes", "AKS and ingress", ("kubernetes",)),
    Section("api", "Control-plane API", ("api",)),
    Section("featureFlags", "Feature flags", ("featureFlags",)),
    Section("entrio", "Entrio source", ("sources", "entrio")),
    Section("github", "GitHub source", ("sources", "github"), True),
    Section("collibra", "Collibra source", ("sources", "collibra"), True),
    Section("ace", "IBM ACE source", ("sources", "ace"), True),
    Section("b2bi", "IBM B2Bi source", ("sources", "b2bi"), True),
    Section("ansible", "Ansible AWX source", ("sources", "ansible"), True),
    Section("aws", "AWS source", ("sources", "aws"), True),
    Section("gcp", "GCP source", ("sources", "gcp"), True),
    Section(
        "cloud_connections",
        "Observed connections of cloud workloads",
        ("sources", "cloudConnections"),
        True,
    ),
    Section("oci", "OCI source", ("sources", "oci"), True),
    Section("vmware", "VMware vSphere source", ("sources", "vmware"), True),
    Section("servicenow", "ServiceNow CMDB source", ("sources", "servicenow"), True),
    Section("iriusrisk", "IriusRisk source", ("sources", "iriusrisk"), True),
    Section("lucidchart", "Lucidchart source", ("sources", "lucidchart"), True),
    Section("jira", "Jira source", ("sources", "jira"), True),
    Section("terraform_cloud", "HCP Terraform source", ("sources", "terraformCloud"), True),
    Section("entra_id", "Microsoft Entra ID source", ("sources", "entraId"), True),
    Section("databricks_source", "Databricks source", ("sources", "databricks"), True),
    Section("kubernetes_source", "Kubernetes source", ("sources", "kubernetes"), True),
    Section("product_reference", "Product reference", ("sources", "productReference"), True),
    Section("architecture", "Architecture-as-code source", ("sources", "architectureAsCode"), True),
    Section("gti", "Google Threat Intelligence", ("threatIntel", "gti"), True),
    Section("sentinel", "Microsoft Sentinel", ("threatIntel", "sentinel"), True),
    Section(
        "threatIntelLimits", "Threat intelligence lookup limits", ("threatIntel", "limits"), True
    ),
    Section("cribl", "Cribl log forwarding", ("observability", "cribl"), True),
    Section("governance", "Governance and circuit breakers", ("governance",)),
    Section("scaffold", "Scaffolding", ("scaffold",), True),
)
_SECTIONS_BY_KEY = {section.key: section for section in SECTIONS}


def _environment_fields(name: str, required: bool) -> List[Field]:
    priority = ENVIRONMENT_PRIORITIES[name]
    base = ("ardoq", "environments", name)
    label = _SECTIONS_BY_KEY[name].title.split(" (")[0]
    return [
        Field(
            name,
            (*base, "baseUrl"),
            f"{label} base URL (https://<tenant>.ardoq.com)",
            https_url,
            required,
            named_value=f"ARDOQ_BASE_URL_{priority}",
        ),
        Field(
            name,
            (*base, "orgLabel"),
            f"{label} organisation label (X-org header)",
            pattern(_ORG_LABEL, "an Ardoq organisation label"),
            False,
            named_value=f"ARDOQ_ORG_LABEL_{priority}",
        ),
        Field(
            name,
            (*base, "apiToken"),
            f"{label} API token: Key Vault secret identifier",
            key_vault_secret,
            required,
            kind="secret",
            named_value=f"ARDOQ_API_TOKEN_{priority}",
        ),
    ]


# Each workspace: its parameter key, named value and label. default is required; a
# source without its own workspace uses it (ardoq_sync.config.WORKSPACE_ID_SETTINGS).
WORKSPACES: Tuple[Tuple[str, str, str], ...] = (
    ("default", "ARDOQ_WORKSPACE_ID", "Default"),
    ("architecture", "ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID", "Architecture"),
    ("azure", "AZURE_ARDOQ_WORKSPACE_ID", "Azure inventory"),
    ("aws", "AWS_ARDOQ_WORKSPACE_ID", "AWS inventory"),
    ("gcp", "GCP_ARDOQ_WORKSPACE_ID", "GCP inventory"),
    ("oci", "OCI_ARDOQ_WORKSPACE_ID", "OCI inventory"),
    ("vmware", "VMWARE_ARDOQ_WORKSPACE_ID", "VMware inventory"),
    ("github", "GITHUB_ARDOQ_WORKSPACE_ID", "GitHub"),
    ("collibra", "COLLIBRA_ARDOQ_WORKSPACE_ID", "Collibra"),
    ("ace", "ACE_ARDOQ_WORKSPACE_ID", "IBM ACE"),
    ("b2bi", "B2BI_ARDOQ_WORKSPACE_ID", "IBM B2Bi"),
    ("ansible", "ANSIBLE_ARDOQ_WORKSPACE_ID", "Ansible"),
    ("iriusrisk", "IRIUSRISK_ARDOQ_WORKSPACE_ID", "IriusRisk"),
    ("servicenow", "SERVICENOW_ARDOQ_WORKSPACE_ID", "ServiceNow"),
    ("lucidchart", "LUCIDCHART_ARDOQ_WORKSPACE_ID", "Lucidchart"),
    ("jira", "JIRA_ARDOQ_WORKSPACE_ID", "Jira"),
    ("databricks", "DATABRICKS_ARDOQ_WORKSPACE_ID", "Databricks"),
    ("kubernetes", "KUBERNETES_ARDOQ_WORKSPACE_ID", "Kubernetes"),
    ("terraform_cloud", "TERRAFORM_CLOUD_ARDOQ_WORKSPACE_ID", "HCP Terraform"),
    ("identity", "IDENTITY_ARDOQ_WORKSPACE_ID", "Identity"),
    ("product_reference", "PRODUCT_REFERENCE_ARDOQ_WORKSPACE_ID", "Product reference"),
    (
        "architecture_scorecard",
        "ARCHITECTURE_SCORECARD_ARDOQ_WORKSPACE_ID",
        "Architecture scorecards",
    ),
)


def _workspace(key: str, named_value: str, label: str) -> Field:
    return Field(
        "workspaces",
        ("ardoq", "workspaces", key),
        f"{label} workspace ID",
        pattern(_WORKSPACE_ID, "1-128 letters, digits, '-' or '_'"),
        False,
        named_value=named_value,
    )


def _environment_workspace_fields(name: str) -> List[Field]:
    """An environment's own ID for each workspace, where it differs from
    ardoq.workspaces: <named value>_<priority>, read by ardoq_sync.config."""
    priority = ENVIRONMENT_PRIORITIES[name]
    label = _SECTIONS_BY_KEY[name].title.split(" (")[0]
    return [
        Field(
            f"{name}Workspaces",
            ("ardoq", "environments", name, "workspaces", key),
            f"{workspace_label} workspace ID in {label} (blank: as in ardoq.workspaces)",
            pattern(_WORKSPACE_ID, "1-128 letters, digits, '-' or '_'"),
            False,
            named_value=f"{named_value}_{priority}",
        )
        for key, named_value, workspace_label in WORKSPACES
    ]


_SOURCES = ("sources",)
# A workspace or report name as Ardoq shows it: printable, at most 255
# characters, and no comma, since the report names are deployed comma-separated.
_DISPLAY_NAME = re.compile(r"^[^,\x00-\x1f\x7f]{1,255}$")
_DISPLAY_NAME_TEXT = "a name of at most 255 characters"
MAX_EXPECTED_REPORTS = 100
# The products a deployment may switch on. The parameter that lists them is
# named ``servicenowProducts`` for the first of them; most are not ServiceNow's.
# They are the ServiceNow products of ADR 0032, the rotation attestation of ADR
# 0034, the CMDB as the system of record of ADR 0045, the business architecture
# of ADR 0046, the Entra ID source of ADR 0047, the cloud security findings of
# ADR 0048, the network exposure of ADR 0049, the architecture scorecards of
# ADR 0050, the data store stamps of ADR 0051, the Kubernetes cloud footing of
# ADR 0052, vCenter's platform properties of ADR 0053, the AWS IAM, Google
# Cloud and Oracle Cloud identity sources of ADRs 0054 to 0056, the name
# normalisation of ADR 0059, the cloud network model of ADR 0060, the
# messaging internals of ADR 0062, what OpenShift adds to a cluster (ADR
# 0065), Azure Migrate's discovery of a VMware estate, and the dependencies
# between its servers, of ADR 0064, the architects' designs of ADR 0065, the
# architecture decisions of ADR 0084 and the merged record of ADR 0086, as
# ardoq_sync.default_registries names them.
_SERVICENOW_PRODUCT = re.compile(
    r"^(ham|sam|vr|rotation|cmdb|business|identity|findings|exposure|scorecard|data|kubernetes"
    r"|vmware|aws_identity|gcp_identity|oci_identity|names|network|messaging|openshift"
    r"|openshift_cluster_manager|migrate|migrate_dependencies|design|decisions|merged_record)$"
)
MAX_SERVICENOW_PRODUCTS = 26
_PRODUCTS_TEXT = (
    "ham, sam, vr, rotation, cmdb, business, identity, findings, exposure, scorecard, "
    "data, kubernetes, vmware, aws_identity, gcp_identity, oci_identity, names, "
    "network, messaging, openshift, openshift_cluster_manager, migrate, "
    "migrate_dependencies, design, decisions or merged_record"
)
# Red Hat's cluster manager is read only where OpenShift is (ADR 0063): the
# engine reads it, and wants its fields, only with both flags on.
_PRODUCT_NEEDS = {
    "openshift_cluster_manager": "openshift",
    "migrate_dependencies": "migrate",
}


def readiness_products(value: Any, where: str) -> List[str]:
    """The products whose flags are on. One that does nothing without another
    is refused alone: the blueprint would ask Ardoq for fields the engine never
    writes."""
    products: List[str] = id_list(_SERVICENOW_PRODUCT, _PRODUCTS_TEXT, MAX_SERVICENOW_PRODUCTS)(
        value, where
    )
    for product, needed in _PRODUCT_NEEDS.items():
        if product in products and needed not in products:
            raise ParameterError(
                f"{where} names {product} without {needed}; {product} is read only "
                f"with {needed} on, so name both or neither."
            )
    return products


_WORKSPACE_ID_TEXT = "1-128 letters, digits, '-' or '_'"
# Where the deployment publishes its model (ADR 0072). Left out, it is Ardoq.
PUBLISH_TARGET_PATH: KeyPath = ("ardoq", "publishTarget")
# What only a deployment that publishes to Ardoq must give: with no target the
# engine names its records' workspaces itself and creates no component.
REQUIRED_TO_PUBLISH: Tuple[KeyPath, ...] = (
    ("ardoq", "workspaces", "default"),
    ("ardoq", "componentTypeId"),
)

# The environment, Azure and Ardoq fields and the registries, in wizard order.
PLATFORM_FIELDS: Tuple[Field, ...] = (
    Field(
        "environment",
        ("environment",),
        "Environment name (2-10 lowercase, e.g. dev)",
        pattern(_ENVIRONMENT, "2-10 lowercase letters or digits, starting with a letter"),
        default="dev",
        tfvar="environment",
    ),
    Field(
        "environment",
        PUBLISH_TARGET_PATH,
        "Publishing target (ardoq, or none for a deployment with no Ardoq environment)",
        publish_target,
        False,
        # Written even where the file leaves it out: a named value an earlier
        # run set to none would otherwise stay none.
        default="ardoq",
        named_value="PUBLISH_TARGET",
        tfvar="publish_target",
    ),
    Field(
        "environment",
        ("tags",),
        "Azure tags (key=value, comma-separated)",
        tags,
        False,
        kind="tags",
        tfvar="tags",
    ),
    Field("azure", ("azure", "tenantId"), "Entra ID tenant ID", guid, tfvar="tenant_id"),
    # A named value as well: the Azure source reads only this subscription. Without
    # it the source would read every subscription the sync's identity can see.
    Field(
        "azure",
        ("azure", "subscriptionId"),
        "Azure subscription ID",
        guid,
        named_value="AZURE_SUBSCRIPTION_ID",
        tfvar="subscription_id",
    ),
    Field(
        "azure",
        ("azure", "location"),
        "Azure region",
        pattern(_LOCATION, "an Azure region"),
        default="westeurope",
        tfvar="location",
    ),
    Field(
        "azure",
        ("azure", "resourceGroupName"),
        "Resource group for Redis and the identity",
        pattern(_RESOURCE_GROUP, "an Azure resource group name"),
        tfvar="resource_group_name",
    ),
    Field(
        "azure",
        ("azure", "apimServiceName"),
        "API Management instance name",
        pattern(_APIM_NAME, "an API Management service name"),
        tfvar="apim_name",
    ),
    Field(
        "azure",
        ("azure", "apimResourceGroupName"),
        "API Management resource group",
        pattern(_RESOURCE_GROUP, "an Azure resource group name"),
        tfvar="apim_resource_group_name",
    ),
    Field(
        "azure",
        ("azure", "aksClusterName"),
        "AKS cluster name",
        pattern(_AKS_NAME, "an AKS cluster name"),
        tfvar="aks_cluster_name",
    ),
    Field(
        "azure",
        ("azure", "aksResourceGroupName"),
        "AKS resource group",
        pattern(_RESOURCE_GROUP, "an Azure resource group name"),
        tfvar="aks_resource_group_name",
    ),
    Field(
        "azure",
        ("azure", "keyVaultIdentityClientId"),
        "Client ID of APIM's user-assigned identity for Key Vault (blank: system-assigned)",
        guid,
        False,
    ),
    *_environment_fields("production", True),
    *_environment_fields("uat", True),
    *_environment_fields("qa", True),
    *_environment_fields("development", True),
    Field(
        "workspaces",
        ("ardoq", "workspaces", "default"),
        "Default workspace ID",
        pattern(_WORKSPACE_ID, _WORKSPACE_ID_TEXT),
        named_value="ARDOQ_WORKSPACE_ID",
    ),
    *(_workspace(key, named_value, label) for key, named_value, label in WORKSPACES[1:]),
    *(field for name in ENVIRONMENT_PRIORITIES for field in _environment_workspace_fields(name)),
    Field(
        "workspaces",
        ("ardoq", "componentTypeId"),
        "General component type ID",
        pattern(_SAFE_ID, "an Ardoq identifier"),
        named_value="ARDOQ_COMPONENT_TYPE_ID",
    ),
    Field(
        "workspaces",
        ("ardoq", "fallbackComponentTypeId"),
        "Fallback component type ID (blank: the general type)",
        pattern(_SAFE_ID, "an Ardoq identifier"),
        False,
        named_value="ARDOQ_FALLBACK_COMPONENT_TYPE_ID",
    ),
    Field(
        "referenceTypes",
        ("ardoq", "referenceTypes", "contains"),
        "Containment reference type",
        reference_type,
        default="Contains",
        kind="reftype",
        named_value="ARDOQ_REFERENCE_TYPE_CONTAINS",
    ),
    Field(
        "referenceTypes",
        ("ardoq", "referenceTypes", "connects"),
        "Connection reference type",
        reference_type,
        default="Connects",
        kind="reftype",
        named_value="ARDOQ_REFERENCE_TYPE_CONNECTS",
    ),
    Field(
        "referenceTypes",
        ("ardoq", "referenceTypes", "conformsTo"),
        "Pattern conformance reference type",
        reference_type,
        False,
        default="ConformsTo",
        kind="reftype",
        named_value="ARDOQ_REFERENCE_TYPE_CONFORMS_TO",
    ),
    Field(
        "referenceTypes",
        ("ardoq", "referenceTypes", "affects"),
        "Threat 'affects' reference type (blank: connection type)",
        reference_type,
        False,
        kind="reftype",
        named_value="THREAT_INTEL_REFERENCE_TYPE_AFFECTS",
    ),
    Field(
        "referenceTypes",
        ("ardoq", "referenceTypes", "targets"),
        "Threat 'targets' reference type (blank: connection type)",
        reference_type,
        False,
        kind="reftype",
        named_value="THREAT_INTEL_REFERENCE_TYPE_TARGETS",
    ),
    Field(
        "referenceTypes",
        ("ardoq", "referenceTypes", "uses"),
        "Threat 'uses' reference type (blank: connection type)",
        reference_type,
        False,
        kind="reftype",
        named_value="THREAT_INTEL_REFERENCE_TYPE_USES",
    ),
    Field(
        "referenceTypes",
        ("ardoq", "referenceTypes", "calmUses"),
        "CALM default relationship reference type (blank: Uses)",
        reference_type,
        False,
        kind="reftype",
        named_value="CALM_REFERENCE_TYPE_USES",
    ),
    Field(
        "referenceTypes",
        ("ardoq", "referenceTypes", "calmFlowsTo"),
        "CALM flow transition reference type (blank: Flows To)",
        reference_type,
        False,
        kind="reftype",
        named_value="CALM_REFERENCE_TYPE_FLOWS_TO",
    ),
    # The references of the cloud network model (ADR 0060): each defaults to
    # its own name, as ardoq_sync.architecture.cloud_network_catalogue holds it.
    *(
        Field(
            "referenceTypes",
            ("ardoq", "referenceTypes", key),
            f"Cloud network '{name}' reference type (blank: {name})",
            reference_type,
            False,
            kind="reftype",
            named_value=named_value,
        )
        for key, name, named_value in (
            ("networkLocationLink", "Located In", "CLOUD_NETWORK_REFERENCE_TYPE_LOCATED_IN"),
            ("networkPeeringLink", "Peers With", "CLOUD_NETWORK_REFERENCE_TYPE_PEERS_WITH"),
            ("networkAttachmentLink", "Attached To", "CLOUD_NETWORK_REFERENCE_TYPE_ATTACHED_TO"),
            ("networkRouteLink", "Routes Through", "CLOUD_NETWORK_REFERENCE_TYPE_ROUTES_THROUGH"),
            ("networkRuleLink", "Governed By", "CLOUD_NETWORK_REFERENCE_TYPE_GOVERNED_BY"),
        )
    ),
    # A VMware server's calls to another, as Azure Migrate exports them
    # (ADR 0064): its own type, which the sync removes when no export lists it.
    Field(
        "referenceTypes",
        ("ardoq", "referenceTypes", "vmwareDependencyLink"),
        "VMware server dependency reference type (blank: Depends On)",
        reference_type,
        False,
        kind="reftype",
        named_value="VMWARE_DEPENDENCY_REFERENCE_TYPE",
    ),
    # What a ServiceNow architecture decision governs (ADR 0084): its own type,
    # which the sync removes when the instance no longer states the relation.
    Field(
        "referenceTypes",
        ("ardoq", "referenceTypes", "servicenowDecisionLink"),
        "ServiceNow decision reference type (blank: Governs)",
        reference_type,
        False,
        kind="reftype",
        named_value="SERVICENOW_DECISION_REFERENCE_TYPE",
    ),
    Field(
        "referenceTypes",
        ("ardoq", "referenceTypes", "repositoryLink"),
        "Numeric reference type used only for element-to-repository links",
        numeric_reference_type,
        False,
        kind="int",
        named_value="ARCHITECTURE_REPOSITORY_REFERENCE_TYPE",
    ),
    Field(
        "referenceTypes",
        ("ardoq", "referenceTypes", "threatLink"),
        "Numeric reference type used only for element-to-threat-model links",
        numeric_reference_type,
        False,
        kind="int",
        named_value="ARCHITECTURE_THREAT_MODEL_REFERENCE_TYPE",
    ),
    Field(
        "referenceTypes",
        ("ardoq", "referenceTypes", "architectureRuntimeLink"),
        "Numeric reference type used only for node-to-runtime-resource links",
        numeric_reference_type,
        False,
        kind="int",
        named_value="ARCHITECTURE_RUNTIME_REFERENCE_TYPE",
    ),
    Field(
        "referenceTypes",
        ("ardoq", "referenceTypes", "threatEngineLink"),
        "Numeric reference type used only for threat-to-resource links",
        numeric_reference_type,
        False,
        kind="int",
        named_value="THREAT_ENGINE_REFERENCE_TYPE",
    ),
    *(
        Field(
            "referenceTypes",
            ("ardoq", "referenceTypes", key),
            f"Numeric reference type used only for {what} links",
            numeric_reference_type,
            False,
            kind="int",
            named_value=named_value,
        )
        for key, what, named_value in (
            (
                "servicenowDiscoveryRuntimeLink",
                "ServiceNow Discovery CI-to-component",
                "SERVICENOW_DISCOVERY_RUNTIME_REFERENCE_TYPE",
            ),
            (
                "servicenowDogTagAppLink",
                "Business Application dog-tag",
                "SERVICENOW_DOG_TAG_APP_REFERENCE_TYPE",
            ),
            (
                "servicenowDogTagTechProductLink",
                "Technology Product dog-tag",
                "SERVICENOW_DOG_TAG_TECH_PRODUCT_REFERENCE_TYPE",
            ),
            (
                "terraformManagedLink",
                "HCP Terraform managed-resource-to-cloud-resource",
                "TERRAFORM_CLOUD_MANAGED_REFERENCE_TYPE",
            ),
            (
                "kubernetesCloudLink",
                "Kubernetes cluster-to-cloud-resource",
                "KUBERNETES_CLOUD_REFERENCE_TYPE",
            ),
            (
                "awsIamResourceLink",
                "AWS IAM role-to-resource",
                "AWS_IAM_RESOURCE_REFERENCE_TYPE",
            ),
            (
                "gcpIdentityResourceLink",
                "Google Cloud service-account-to-resource",
                "GCP_IDENTITY_RESOURCE_REFERENCE_TYPE",
            ),
            (
                "ociIdentityResourceLink",
                "Oracle Cloud dynamic-group-to-resource",
                "OCI_IDENTITY_RESOURCE_REFERENCE_TYPE",
            ),
            (
                "designRunningLink",
                "Design-element-to-running",
                "LUCIDCHART_DESIGN_REFERENCE_TYPE",
            ),
        )
    ),
    # What discovery and the readiness audit look for, where a tenant's names
    # differ from the blueprint's (ADR 0031). The report names are also the
    # engine's, so its readiness check expects the same reports.
    *(
        Field(
            "readiness",
            ("ardoq", "readiness", "workspaceNames", key),
            f"Name of the {label} workspace discovery looks for (blank: the blueprint's)",
            pattern(_DISPLAY_NAME, _DISPLAY_NAME_TEXT),
            False,
        )
        for key, _, label in WORKSPACES
    ),
    Field(
        "readiness",
        ("ardoq", "readiness", "expectedReports"),
        "Report names the readiness audit expects (comma-separated; blank: the blueprint's)",
        id_list(_DISPLAY_NAME, _DISPLAY_NAME_TEXT + " without a comma", MAX_EXPECTED_REPORTS),
        False,
        kind="list",
        named_value="ARDOQ_EXPECTED_REPORTS",
    ),
    # The engine reads each product's own flag; the parameter file says which are
    # on, so the export and the audit want what the engine's check wants.
    Field(
        "readiness",
        ("ardoq", "readiness", "servicenowProducts"),
        "Products whose flags are on: ham, sam, vr, rotation, cmdb, business, identity, findings, "
        "exposure, scorecard, data, kubernetes, vmware, aws_identity, gcp_identity, "
        "oci_identity, names, network, messaging, openshift, openshift_cluster_manager, migrate, "
        "migrate_dependencies, design, decisions, merged_record (comma-separated; blank: none)",
        readiness_products,
        False,
        kind="list",
    ),
    Field(
        "registries",
        ("registries", "typeRegistry"),
        "TYPE_REGISTRY JSON file",
        registry,
        False,
        kind="registry",
        named_value="TYPE_REGISTRY",
    ),
    Field(
        "registries",
        ("registries", "attributeRegistry"),
        "ATTRIBUTE_REGISTRY JSON file",
        registry,
        False,
        kind="registry",
        named_value="ATTRIBUTE_REGISTRY",
    ),
    Field(
        "registries",
        ("registries", "threatRegistry"),
        "THREAT_REGISTRY JSON file",
        registry,
        False,
        kind="registry",
        named_value="THREAT_REGISTRY",
    ),
    # Also Terraform's: the canonical job reads them from its environment (ADR 0015).
    Field(
        "registries",
        ("registries", "canonicalSurvivorshipRegistry"),
        "CANONICAL_SURVIVORSHIP_REGISTRY JSON file",
        survivorship_registry,
        False,
        kind="registry",
        named_value="CANONICAL_SURVIVORSHIP_REGISTRY",
        tfvar="canonical_survivorship_registry",
    ),
    Field(
        "registries",
        ("registries", "canonicalMatchRegistry"),
        "CANONICAL_MATCH_REGISTRY JSON file",
        match_registry,
        False,
        kind="registry",
        named_value="CANONICAL_MATCH_REGISTRY",
        tfvar="canonical_match_registry",
    ),
)
