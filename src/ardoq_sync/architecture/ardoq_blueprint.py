"""What each Ardoq workspace needs for the use cases (ADR 0031).

The requirements are derived from the default registries, so the blueprint names
exactly the component types and fields the sync sends when no registry entry is
published. ``build_blueprint`` gives them as one document, ``render_guide`` as
the steps an administrator follows. Whether a tenant has them is judged in the
module beside this one.

Nothing here makes a request. The module imports the standard library, the
use-case catalogue, the scorecard names and the default registries only.
"""

import json
from dataclasses import dataclass
from typing import (
    Any,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

import ardoq_sync.architecture.scorecard_fields as scorecard_fields
import ardoq_sync.security_findings.catalog as _security_findings
from ardoq_sync.architecture.ardoq_business_architecture import (
    FIELD_TYPES as BUSINESS_FIELD_TYPES,
)
from ardoq_sync.architecture.ardoq_use_cases import (
    AUDIENCE_FIELD,
    BROADCASTS,
    DASHBOARDS,
    IDENTITY_SOURCES,
    REPORTS,
    SERVICENOW_PRODUCTS,
    SURVEYS,
    VIEWPOINTS,
    UseCase,
    expected_report_names,
    use_cases_for,
    wanted,
)
from ardoq_sync.architecture.cloud_network_catalogue import (
    NETWORK_ATTRIBUTES,
    NETWORK_FIELD_TYPES,
    NETWORK_PRODUCT,
    NETWORK_REFERENCE_NAMES,
    NETWORK_REFERENCE_TYPES,
    NETWORK_ROLES,
    NETWORK_SOURCES,
)
from ardoq_sync.architecture.network_exposure_catalogue import (
    NETWORK_EXPOSURE_ATTRIBUTES,
    NETWORK_EXPOSURE_FIELD_TYPES,
    NETWORK_EXPOSURE_SOURCES,
)
from ardoq_sync.architecture_decisions import (
    GOVERNS_REFERENCE_KEY,
    GOVERNS_REFERENCE_NAME,
    PRODUCT_DECISIONS,
)
from ardoq_sync.aws_iam_attributes import (
    AWS_IAM_ATTRIBUTE_FIELDS,
    AWS_IAM_ATTRIBUTES,
    AWS_IAM_FIELD_TYPES,
    AWS_IAM_SOURCE_NAME,
    AWS_RUNS_AS_FIELDS,
    PRODUCT_AWS_IDENTITY,
)
from ardoq_sync.aws_iam_attributes import RESOURCE_LINK_KEY as AWS_IAM_LINK_KEY
from ardoq_sync.aws_iam_attributes import RESOURCE_LINK_NAME as AWS_IAM_LINK_NAME
from ardoq_sync.azure_migrate_fields import (
    AZURE_MIGRATE_DEPENDENCY_ATTRIBUTES,
    AZURE_MIGRATE_DEPENDENCY_FIELD_TYPES,
    AZURE_MIGRATE_FIELD_TYPES,
    AZURE_MIGRATE_OWN_ATTRIBUTES,
    DEPENDENCY_REFERENCE_KEY,
    DEPENDENCY_REFERENCE_NAME,
    PRODUCT_AZURE_MIGRATE_DEPENDENCIES,
)
from ardoq_sync.cmdb_first.attributes import (
    CMDB_COVERAGE_ATTRIBUTES,
    CMDB_FIELD_TYPES,
    CMDB_FIRST_ATTRIBUTES,
    CMDB_ITEM_ATTRIBUTES,
    CMDB_READ_ATTRIBUTES,
    CMDB_RESOURCE_ATTRIBUTES,
)
from ardoq_sync.data_architecture.model import DATA_ATTRIBUTE_SOURCES, DATA_FIELD_TYPES
from ardoq_sync.default_registries import (
    CLOUD_TAGGED_SOURCES,
    DEFAULT_ATTRIBUTE_REGISTRY,
    DEFAULT_TYPE_REGISTRY,
    DOG_TAGGED_TYPES,
    MANAGED_BY_CODE_ATTRIBUTES,
    PLACEMENT_ATTRIBUTES,
    PRODUCT_ATTRIBUTES,
    PRODUCT_CAPABILITY_ATTRIBUTES,
    PRODUCT_DATA,
    PRODUCT_REFERENCE_ATTRIBUTES,
    PRODUCT_SOURCE_ATTRIBUTES,
    PRODUCT_TYPE_KEYS,
    PRODUCT_TYPE_NAMES,
    ROTATION_POSTURE,
    TERRAFORM_ATTRIBUTES,
    TERRAFORM_GOVERNANCE_ATTRIBUTES,
)
from ardoq_sync.entra_attributes import ENTRA_ATTRIBUTES, ENTRA_FIELD_TYPES
from ardoq_sync.entrio_attributes import ENTRIO_FIELD_TYPES
from ardoq_sync.feature_manifest import GATED_CARRIERS, PRODUCT_SOURCES
from ardoq_sync.gcp_identity_attributes import (
    GCP_IDENTITY_ATTRIBUTE_FIELDS,
    GCP_IDENTITY_FIELD_TYPES,
    GCP_IDENTITY_NODE_ATTRIBUTES,
    GCP_RESOURCE_IDENTITY_FIELDS,
    PRODUCT_GCP_IDENTITY,
)
from ardoq_sync.gcp_identity_attributes import RESOURCE_LINK_KEY as GCP_RESOURCE_LINK_KEY
from ardoq_sync.gcp_identity_attributes import RESOURCE_LINK_NAME as GCP_RESOURCE_LINK_NAME
from ardoq_sync.gcp_identity_attributes import SOURCE as GCP_IDENTITY_SOURCE
from ardoq_sync.kubernetes_attributes import (
    KUBERNETES_CLUSTER_ATTRIBUTES,
    KUBERNETES_FIELD_COMPONENT_TYPES,
    KUBERNETES_FIELD_TYPES,
)
from ardoq_sync.lucid_design_attributes import (
    DESIGN_ATTRIBUTES,
    DESIGN_FIELD_TYPES,
    PRODUCT_DESIGN,
)
from ardoq_sync.lucid_design_attributes import RESOURCE_LINK_KEY as DESIGN_LINK_KEY
from ardoq_sync.lucid_design_attributes import RESOURCE_LINK_NAME as DESIGN_LINK_NAME
from ardoq_sync.lucid_design_attributes import SOURCE as DESIGN_SOURCE
from ardoq_sync.lucid_design_attributes import WORKSPACE_ROLE as DESIGN_WORKSPACE_ROLE
from ardoq_sync.merged_attributes import MERGED_RECORD_ATTRIBUTES
from ardoq_sync.messaging.model import (
    MESSAGING_ATTRIBUTE_SOURCES,
    MESSAGING_ATTRIBUTES,
    MESSAGING_FIELD_TYPES,
)
from ardoq_sync.oci_identity_attributes import (
    OCI_IDENTITY_ATTRIBUTES,
    OCI_IDENTITY_FIELD_TYPES,
    OCI_IDENTITY_OWN_ATTRIBUTES,
    PRODUCT_OCI_IDENTITY,
    RESOURCE_LINK_KEY,
    RESOURCE_LINK_NAME,
)
from ardoq_sync.oci_identity_attributes import SOURCE as OCI_IDENTITY_SOURCE
from ardoq_sync.openshift_attributes import (
    OPENSHIFT_AZURE_ATTRIBUTES,
    OPENSHIFT_FIELD_COMPONENT_TYPES,
    OPENSHIFT_FIELD_TYPES,
    OPENSHIFT_KUBERNETES_ATTRIBUTES,
)
from ardoq_sync.source_descriptors import (
    DEFAULT_WORKSPACE_ROLES as DESCRIBED_DEFAULT_WORKSPACE_ROLES,
)
from ardoq_sync.source_descriptors import THREAT_INTEL_SOURCE, WORKSPACES, Workspace, sources_of
from ardoq_sync.utils.numbers import ascii_int
from ardoq_sync.vmware_property_fields import (
    VMWARE_PROPERTY_ATTRIBUTES,
    VMWARE_PROPERTY_FIELD_TYPES,
)

BLUEPRINT_VERSION = 1
# Each Ardoq environment by priority: the name the parameter file, the bootstrap
# audit and the readiness evidence give it, and the label of the API's environment
# list. One table, so a readiness check can be asked for by either.
ENVIRONMENT_NAMES: Mapping[int, str] = {4: "production", 3: "uat", 2: "qa", 1: "development"}
ENVIRONMENT_LABELS: Mapping[int, str] = {4: "PROD", 3: "UAT", 2: "QA", 1: "DEV"}
_EXTRA_LABEL_PREFIX = "ENV-"


def environment_name(priority: int) -> str:
    """The name of the environment of ``priority``; past the four named ones,
    ``env-<priority>``, as its label is ``ENV-<priority>``."""
    return ENVIRONMENT_NAMES.get(priority, f"env-{priority}")


def environment_label(priority: int) -> str:
    """The API's label of the environment of ``priority``."""
    return ENVIRONMENT_LABELS.get(priority, f"{_EXTRA_LABEL_PREFIX}{priority}")


def environment_named(value: str) -> str:
    """The environment name a filter means: a label of the API's environment list
    (PROD, UAT, QA, DEV, ENV-<n>) stands for its environment's name; anything else
    is taken as a name."""
    for priority, label in ENVIRONMENT_LABELS.items():
        if value == label:
            return environment_name(priority)
    number = value.removeprefix(_EXTRA_LABEL_PREFIX)
    extra = ascii_int(number) if number != value else None
    return value if extra is None else environment_name(extra)


@dataclass(frozen=True)
class WorkspaceRole:
    role: str
    setting: str
    expected_name: str
    sources: Tuple[str, ...]


# Threat intelligence is added to every tree whose components name technologies
# or vulnerabilities, so its types and links land in the architecture, GitHub and
# ServiceNow workspaces alike. The roles come from the source descriptors (ADR 0040).
_INTEL_SOURCE = THREAT_INTEL_SOURCE


def _role(workspace: Workspace) -> WorkspaceRole:
    sources = sources_of(workspace.role)
    if workspace.threat_intel:
        sources = (*sources, _INTEL_SOURCE)
    return WorkspaceRole(workspace.role, workspace.setting, workspace.ardoq_name, sources)


ROLES: Tuple[WorkspaceRole, ...] = tuple(_role(w) for w in WORKSPACES)
ROLE_NAMES: Tuple[str, ...] = tuple(role.role for role in ROLES)
# The roles whose sources push to the default workspace when their own setting is
# empty; any other role without a setting has no workspace.
DEFAULT_WORKSPACE_ROLES: Tuple[str, ...] = DESCRIBED_DEFAULT_WORKSPACE_ROLES


def workspace_of(role: str, workspace_ids: Mapping[str, Optional[str]]) -> Optional[str]:
    """The workspace ID ``role`` uses, given each role's configured ID."""
    own = workspace_ids.get(role)
    if own or role not in DEFAULT_WORKSPACE_ROLES:
        return own or None
    return workspace_ids.get("default") or None


ALL_SOURCES: Tuple[str, ...] = tuple(
    dict.fromkeys(source for role in ROLES for source in role.sources)
)

_EVERY_ROLE = "*"


@dataclass(frozen=True)
class ReferenceType:
    """A reference type setting: ``numeric`` when it must be a dedicated type's ID,
    and the name the blueprint recommends and discovery looks for."""

    key: str
    numeric: bool
    roles: Tuple[str, ...]
    expected_name: str

    def used_in(self, role: str) -> bool:
        return _EVERY_ROLE in self.roles or role in self.roles


_ARCH = ("architecture",)
_INTEL_ROLES = tuple(role.role for role in ROLES if _INTEL_SOURCE in role.sources)
# The reference types only the threat intelligence enrichment sends.
_INTEL_REFERENCE_KEYS = ("affects", "targets", "uses")
REFERENCE_TYPES: Tuple[ReferenceType, ...] = (
    ReferenceType("contains", False, (_EVERY_ROLE,), "Contains"),
    ReferenceType("connects", False, (_EVERY_ROLE,), "Connects"),
    ReferenceType("conformsTo", False, _ARCH, "ConformsTo"),
    ReferenceType("affects", False, _INTEL_ROLES, "Affects"),
    ReferenceType("targets", False, _INTEL_ROLES, "Targets"),
    ReferenceType("uses", False, _INTEL_ROLES, "Uses"),
    ReferenceType("calmUses", False, _ARCH, "Uses"),
    ReferenceType("calmFlowsTo", False, _ARCH, "Flows To"),
    ReferenceType("repositoryLink", True, _ARCH, "Repository Link"),
    ReferenceType("threatLink", True, _ARCH, "Threat Model Link"),
    ReferenceType("architectureRuntimeLink", True, _ARCH, "Runtime Link"),
    ReferenceType("threatEngineLink", True, ("iriusrisk",), "Threat Engine Link"),
    ReferenceType("servicenowDiscoveryRuntimeLink", True, ("servicenow",), "Discovered As"),
    ReferenceType("servicenowDogTagAppLink", True, ("servicenow",), "Dog-Tag Application"),
    ReferenceType(
        "servicenowDogTagTechProductLink", True, ("servicenow",), "Dog-Tag Technology Product"
    ),
    ReferenceType("terraformManagedLink", True, ("terraform_cloud",), "Managed By Code"),
    ReferenceType("kubernetesCloudLink", True, ("kubernetes",), "Runs On"),
    ReferenceType(AWS_IAM_LINK_KEY, True, ("identity",), AWS_IAM_LINK_NAME),
    ReferenceType(GCP_RESOURCE_LINK_KEY, True, ("identity",), GCP_RESOURCE_LINK_NAME),
    ReferenceType(RESOURCE_LINK_KEY, True, ("identity",), RESOURCE_LINK_NAME),
    ReferenceType(DESIGN_LINK_KEY, True, (DESIGN_WORKSPACE_ROLE,), DESIGN_LINK_NAME),
    # The network model's own, sent by name and found by it (ADR 0060).
    *(ReferenceType(key, False, NETWORK_ROLES, name) for key, name, _ in NETWORK_REFERENCE_TYPES),
    # A VMware server's calls to another, as Azure Migrate exports them (ADR 0064).
    ReferenceType(DEPENDENCY_REFERENCE_KEY, False, ("vmware",), DEPENDENCY_REFERENCE_NAME),
    # What a ServiceNow architecture decision governs (ADR 0084).
    ReferenceType(GOVERNS_REFERENCE_KEY, False, ("servicenow",), GOVERNS_REFERENCE_NAME),
)
# What the sync uses for a reference type no setting names: the threat links fall
# back to the connection type, and the CALM links to their own default names.
_FALLBACK_KEYS: Mapping[str, str] = {
    "affects": "connects",
    "targets": "connects",
    "uses": "connects",
}
_DEFAULT_NAMES: Mapping[str, str] = {
    "contains": "Contains",
    "connects": "Connects",
    "calmUses": "Uses",
    "calmFlowsTo": "Flows To",
    **NETWORK_REFERENCE_NAMES,
    DEPENDENCY_REFERENCE_KEY: DEPENDENCY_REFERENCE_NAME,
    GOVERNS_REFERENCE_KEY: GOVERNS_REFERENCE_NAME,
}


def effective_reference_types(configured: Mapping[str, object]) -> Dict[str, object]:
    """Each reference type key the sync will use, with the number or name it will
    use: as configured, else its fallback, as the engine's settings resolve them.
    A key with neither is left out, and is then not configured."""
    resolved: Dict[str, object] = {
        key: value
        for key, value in configured.items()
        if value is not None and value != "" and key in REFERENCE_TYPE_KEYS
    }
    for key, name in _DEFAULT_NAMES.items():
        resolved.setdefault(key, name)
    for key, fallback in _FALLBACK_KEYS.items():
        resolved.setdefault(key, resolved[fallback])
    return resolved


REFERENCE_TYPE_KEYS: Tuple[str, ...] = tuple(entry.key for entry in REFERENCE_TYPES)

_SERVICENOW = ("ServiceNow",)
_PRODUCT_REFERENCE = ("ProductReference",)
_ARCHITECTURE = ("ArchitectureAsCode",)
# The sources whose resources ServiceNow's configuration items name (ADR 0022).
_DISCOVERED = (*CLOUD_TAGGED_SOURCES, "VMware", "Ansible")
# The sources whose nodes the technology product catalogue classifies after a
# read, so each carries its product, product ID, category and vendor.
_PRODUCT_CLASSIFIED = (
    "AWS",
    "Ansible",
    "Azure",
    "Collibra",
    "GCP",
    "GitHub",
    "IBM_ACE",
    "IBM_B2BI",
    "IriusRisk",
    "Kubernetes",
    "OCI",
    "VMware",
)
# The sources whose nodes carry a free-form tag or label map. The mapper flattens
# the map, so a tag named for a registry key supplies that key's field.
TAG_MAPPED_SOURCES: Tuple[str, ...] = (
    "Azure",
    "AWS",
    "GCP",
    "OCI",
    "VMware",
    "Ansible",
    "Databricks",
    "Kubernetes",
)
# The portfolio and cost keys a resource conventionally carries as a tag or label.
# On a tag-mapped source's components the sync owns their fields, so a tag that is
# removed empties its field; a tag named for any other key is written while it is
# there and left alone when it goes, as a field of that name may be kept by hand.
TAG_CARRIED_KEYS: Tuple[str, ...] = (
    "business_unit",
    "department",
    "environment",
    "application_criticality",
    "data_sensitivity",
    "cost_center",
    "tbm_cost_pool",
    "tbm_tower",
    "tbm_sub_tower",
    "tbm_service_category",
)
# The sources whose nodes may carry a dog-tag, and those that judge one.
_TAGGED = (*CLOUD_TAGGED_SOURCES, *DOG_TAGGED_TYPES)
_TAG_JUDGED = (*CLOUD_TAGGED_SOURCES, *(s for s, types in DOG_TAGGED_TYPES.items() if types))

# Which sources' nodes carry each attribute. An attribute listed in more than one
# group is carried by the sources of all of them.
_ATTRIBUTE_SOURCES: Tuple[Tuple[Tuple[str, ...], Tuple[str, ...]], ...] = (
    (
        _SERVICENOW,
        (
            "sys_id",
            "service_now_id",
            "csdm_class",
            "csdm_domain",
            "csdm_lifecycle_stage",
            "csdm_lifecycle_status",
            "architecture_type",
            "business_unit",
            "department",
            "environment",
            "operational_status",
            "last_discovered",
            "discovery_source",
            "vendor",
            "version",
            "edition",
            "cpe",
            "end_of_life_date",
            "end_of_support_date",
            "tbm_cost_pool",
            "tbm_tower",
            "tbm_sub_tower",
            "cost_center",
            "tbm_service_category",
            "tbm_actual_cost",
            "tbm_budget_cost",
            "tbm_currency",
            "tbm_fiscal_period",
            "ai_asset_kind",
        ),
    ),
    (
        _ARCHITECTURE,
        (
            "calm_unique_id",
            "pattern_id",
            "pattern_role",
            "pattern_conformance",
            "pattern_resiliency_score",
            "pattern_rto_minutes",
            "pattern_version",
            "pattern_category",
            "cardinality",
            "allowed_c4_levels",
            "allowed_technologies",
            "nfr_tier",
            "nfr_rto_minutes",
            "nfr_rpo_minutes",
            "nfr_multi_zone",
            "policy_violation_count",
            "policy_violations",
            "technology_status",
            "technology_cpe",
            "technology_replacement",
            "technology_owner",
            "technology_catalog_status",
            "runtime_resource_name",
            "runtime_region",
            "Risk Category",
            "Likelihood",
            "Impact",
            "Risk Owner",
            "Review Cadence",
            "Control References",
            "Exception Reason",
            "Exception Expires",
            "Exception Approved By",
            "ai_system_id",
            "ai_guardrails_required",
            "ai_human_in_the_loop",
            "declared_aigf_controls",
            "drift_status",
            "drift_summary",
        ),
    ),
    (
        ("ThreatIntel",),
        (
            "Exploitation State",
            "Risk Rating",
            "Predicted Risk Rating",
            "Exploit Availability",
            "TLP",
            "Intel Sources",
        ),
    ),
    (("IriusRisk",), ("state", "risk", "priority")),
    (("GitHub",), ("dependabot_open_alerts", "dependabot_highest_severity")),
    (("IBM_ACE", "IBM_B2BI"), ("protocol_type",)),
    (("ServiceNow", "Lucidchart"), ("application_criticality",)),
    (("ServiceNow", "Collibra", "Lucidchart"), ("data_sensitivity",)),
    (("ServiceNow", "Azure", "GCP", "AWS", "OCI"), ("location",)),
    (("ArchitectureAsCode", "Lucidchart"), ("c4_level",)),
    ((*_ARCHITECTURE, *_SERVICENOW), ("technologies",)),
    (
        (*_ARCHITECTURE, *_SERVICENOW, *_PRODUCT_CLASSIFIED),
        (
            "technology_product",
            "technology_product_id",
            "technology_category",
            "technology_vendor",
        ),
    ),
    (TAG_MAPPED_SOURCES, TAG_CARRIED_KEYS),
    # The product reference: a product with what the inventory shows of it, a
    # capability with how many instances use it, and on an instance of a cloud
    # that reads them, the capabilities it uses (ADR 0037).
    (
        _PRODUCT_REFERENCE,
        (
            "technology_product",
            "technology_product_id",
            "technology_category",
            "technology_vendor",
            "model_number",
            "c4_level",
            *PRODUCT_REFERENCE_ATTRIBUTES,
            *PRODUCT_CAPABILITY_ATTRIBUTES,
        ),
    ),
    (("AWS", "Azure", "GCP", "OCI", "VMware"), ("product_capabilities",)),
    # HCP Terraform's workspaces and managed resources, and on a resource of a
    # provider whose resources Terraform's state names, the code that manages it
    # (ADR 0042).
    (("TerraformCloud",), (*TERRAFORM_ATTRIBUTES, *TERRAFORM_GOVERNANCE_ATTRIBUTES)),
    (("AWS", "Azure", "GCP", "OCI"), MANAGED_BY_CODE_ATTRIBUTES),
    # What each data store says of its data, and each lakehouse schema of its
    # lineage (ADR 0051).
    *DATA_ATTRIBUTE_SOURCES,
    # What vCenter's other API says of a virtual machine, host, cluster and
    # datastore, and whether code manages a virtual machine (ADR 0053).
    (("VMware",), VMWARE_PROPERTY_ATTRIBUTES),
    # What Azure Migrate's discovery says of a virtual machine and of the SQL
    # Server and web applications on it (ADR 0064).
    (("VMware",), AZURE_MIGRATE_OWN_ATTRIBUTES),
    # And of whom each virtual machine calls and who calls it.
    (("VMware",), AZURE_MIGRATE_DEPENDENCY_ATTRIBUTES),
    # With the CMDB first (ADR 0045): a configuration item and the resource
    # discovered for it each say whether the other holds them.
    ((*_SERVICENOW, *_DISCOVERED), CMDB_COVERAGE_ATTRIBUTES),
    (_SERVICENOW, (*CMDB_ITEM_ATTRIBUTES, *CMDB_READ_ATTRIBUTES)),
    (_DISCOVERED, CMDB_RESOURCE_ATTRIBUTES),
    # What a component that stands for the records of several sources says of
    # them (ADR 0086).
    ((*_DISCOVERED, *_SERVICENOW), MERGED_RECORD_ATTRIBUTES),
    # What Entra ID says of an application's identity (ADR 0047).
    (("EntraID",), ENTRA_ATTRIBUTES),
    # What AWS IAM says of a role and a user, and on a resource of the AWS
    # inventory the identity it runs as (ADR 0054).
    ((AWS_IAM_SOURCE_NAME,), tuple(AWS_IAM_ATTRIBUTE_FIELDS)),
    (("AWS",), tuple(AWS_RUNS_AS_FIELDS)),
    # What Google Cloud IAM says of a service account, the shared fields among
    # them, and the account each resource of the inventory runs as (ADR 0055).
    ((GCP_IDENTITY_SOURCE,), GCP_IDENTITY_NODE_ATTRIBUTES),
    (("GCP",), tuple(GCP_RESOURCE_IDENTITY_FIELDS)),
    # What Oracle Cloud says of a tenancy's identities, in part in the same fields (ADR 0056).
    ((OCI_IDENTITY_SOURCE,), OCI_IDENTITY_ATTRIBUTES),
    # What a shape of an architect's design says, and how it compares with what runs (ADR 0065).
    ((DESIGN_SOURCE,), DESIGN_ATTRIBUTES),
    # What each cloud's findings service says of a resource, and its findings (ADR 0048).
    (_security_findings.SOURCES, _security_findings.ATTRIBUTES),
    # Whether the internet reaches a cloud resource, and through what (ADR 0049).
    (NETWORK_EXPOSURE_SOURCES, NETWORK_EXPOSURE_ATTRIBUTES),
    # Where a cloud resource sits in its network, and what the network is (ADR 0060).
    (NETWORK_SOURCES, NETWORK_ATTRIBUTES),
    # A cluster's flavour, versions, pools and cloud footing (ADR 0052).
    (("Kubernetes",), KUBERNETES_CLUSTER_ATTRIBUTES),
    # What a cloud's messaging resources are, feed and take from (ADR 0062).
    *MESSAGING_ATTRIBUTE_SOURCES,
    # What OpenShift adds to a cluster, and what Azure holds of one it runs (ADR 0063).
    (("Kubernetes",), OPENSHIFT_KUBERNETES_ATTRIBUTES),
    (("Azure",), OPENSHIFT_AZURE_ATTRIBUTES),
    (
        (*_ARCHITECTURE, *_SERVICENOW),
        (
            "runtime_provider",
            "runtime_resource_id",
            "ai_risk_tier",
            "ai_approval_status",
            "ai_model_family",
            "ai_hosting_type",
        ),
    ),
    (_TAGGED, ("dog_tag_apm", "dog_tag_trmp")),
    (_TAG_JUDGED, ("dog_tag_status",)),
    (
        ("ServiceNow", "ArchitectureAsCode", "Azure", "AWS", "GCP", "OCI"),
        ("ai_governance_posture",),
    ),
    (ALL_SOURCES, ("data_quality_score", "data_quality_status", "missing_required_fields")),
    # Hardware and Software Asset Management and Vulnerability Response (ADR 0032).
    # Each is required only with the product that needs it switched on.
    # Network exposure is gated like a product and written by the clouds alone.
    (
        _SERVICENOW,
        tuple(
            name
            for name, owners in PRODUCT_ATTRIBUTES.items()
            # The data store stamps name their own sources above (ADR 0051).
            if name
            not in (
                "serial_number",
                "fqdn",
                *CMDB_FIRST_ATTRIBUTES,
                *ENTRA_ATTRIBUTES,
                *AWS_IAM_ATTRIBUTES,
                *GCP_IDENTITY_ATTRIBUTE_FIELDS,
                *OCI_IDENTITY_OWN_ATTRIBUTES,
                *NETWORK_EXPOSURE_ATTRIBUTES,
                *NETWORK_ATTRIBUTES,
                *KUBERNETES_CLUSTER_ATTRIBUTES,
                *VMWARE_PROPERTY_ATTRIBUTES,
                *MESSAGING_ATTRIBUTES,
                *OPENSHIFT_KUBERNETES_ATTRIBUTES,
                *OPENSHIFT_AZURE_ATTRIBUTES,
                *AZURE_MIGRATE_OWN_ATTRIBUTES,
                *AZURE_MIGRATE_DEPENDENCY_ATTRIBUTES,
                *MERGED_RECORD_ATTRIBUTES,
            )
            and owners != (PRODUCT_DATA,)
        ),
    ),
    (("ServiceNow", "Ansible"), ("serial_number", "fqdn")),
    # Placement is read by every source that reports a state, and the ledger's
    # summary is stamped on declared software systems too (ADR 0033).
    (
        (*CLOUD_TAGGED_SOURCES, "VMware", "Kubernetes", "IBM_ACE", "Ansible", *_ARCHITECTURE),
        PLACEMENT_ATTRIBUTES,
    ),
    (_ARCHITECTURE, ROTATION_POSTURE),
    # An application's scorecard and the rules it fails (ADR 0050).
    ((scorecard_fields.SOURCE_NAME,), scorecard_fields.ALL_ATTRIBUTES),
)

_DERIVED_FIELD_SOURCES: Mapping[str, Tuple[str, ...]] = {
    AUDIENCE_FIELD: ALL_SOURCES,
    "Inherent_Risk_Score": _ARCHITECTURE,
    "Residual_Risk_Score": _ARCHITECTURE,
}

FIELD_TYPES: Tuple[str, ...] = ("Text", "Number", "Date", "List", "Checkbox", "Email")
# The Ardoq field type to create a field with; a field not listed is Text.
# The fields only some of a source's component types carry (ADR 0052, ADR 0063).
_FIELD_COMPONENT_TYPES: Mapping[str, Tuple[str, ...]] = {
    **KUBERNETES_FIELD_COMPONENT_TYPES,
    **OPENSHIFT_FIELD_COMPONENT_TYPES,
}
_FIELD_TYPE: Mapping[str, str] = {
    AUDIENCE_FIELD: "Email",
    "Inherent_Risk_Score": "Number",
    "Residual_Risk_Score": "Number",
    "Resiliency_Score": "Number",
    "RTO_Minutes": "Number",
    "NFR_RTO_Minutes": "Number",
    "NFR_RPO_Minutes": "Number",
    "Policy_Violation_Count": "Number",
    "TBM_Actual_Cost": "Number",
    "TBM_Budget_Cost": "Number",
    "Dependabot_Open_Alerts": "Number",
    "Data_Quality_Score": "Number",
    "End_Of_Life_Date": "Date",
    "End_Of_Support_Date": "Date",
    "Last_Discovered": "Date",
    "Exception_Expires": "Date",
    "NFR_Multi_Zone": "Checkbox",
    "Terraform_State_Read": "Checkbox",
    "Terraform_Drift_Status": "List",
    "Terraform_Module_Status": "List",
    "Terraform_Resources_Drifted": "Number",
    "Terraform_Checks_Failed": "Number",
    "Terraform_Workspaces_Behind": "Number",
    "Terraform_Last_Applied": "Date",
    "Managed_By_Code": "List",
    **DATA_FIELD_TYPES,
    **CMDB_FIELD_TYPES,
    **VMWARE_PROPERTY_FIELD_TYPES,
    **AZURE_MIGRATE_FIELD_TYPES,
    **AZURE_MIGRATE_DEPENDENCY_FIELD_TYPES,
    "Cloud_Link_Status": "List",
    **KUBERNETES_FIELD_TYPES,
    **OPENSHIFT_FIELD_TYPES,
    **ENTRA_FIELD_TYPES,
    **AWS_IAM_FIELD_TYPES,
    **GCP_IDENTITY_FIELD_TYPES,
    **OCI_IDENTITY_FIELD_TYPES,
    **ENTRIO_FIELD_TYPES,
    **MESSAGING_FIELD_TYPES,
    **DESIGN_FIELD_TYPES,
    "AI_Guardrails_Required": "Checkbox",
    "AI_Human_In_The_Loop": "Checkbox",
    "Drift_Status": "List",
    "Dog_Tag_Status": "List",
    "AI_Governance_Posture": "List",
    "AI_Risk_Tier": "List",
    "AI_Approval_Status": "List",
    "CSDM_Lifecycle_Stage": "List",
    "CSDM_Lifecycle_Status": "List",
    "Data_Quality_Status": "List",
    "Technology_Status": "List",
    "Resiliency_Compliance_Status": "List",
    "Application_Criticality": "List",
    "Data_Sensitivity": "List",
    "NFR_Tier": "List",
    "Warranty_Expiration_Date": "Date",
    "Lease_End_Date": "Date",
    "End_Of_Extended_Support_Date": "Date",
    "Purchase_Date": "Date",
    "Installed_Software_Count": "Number",
    "Purchased_Rights": "Number",
    "Unlicensed_Installs": "Number",
    "License_Cost": "Number",
    "True_Up_Cost": "Number",
    "Reclamation_Savings": "Number",
    "Subscription_Count": "Number",
    "VR_Open_VIT_Count": "Number",
    "VR_Critical_VIT_Count": "Number",
    "VR_High_VIT_Count": "Number",
    "VR_Max_Risk_Score": "Number",
    "VR_Overdue_SLA_Count": "Number",
    "VR_Deferred_VIT_Count": "Number",
    "VR_Expired_Deferral_Count": "Number",
    "VR_Open_Task_Count": "Number",
    "Shadow_AI_Candidate": "Checkbox",
    "Asset_Lifecycle_State": "List",
    "Active_State": "List",
    "Rotation_Compliance_Status": "List",
    "Days_Since_Last_Rotation": "Number",
    "License_Compliance_Status": "List",
    "Lifecycle_Posture": "List",
    "VR_Remediation_Status": "List",
    "VR_Exposure_Posture": "List",
    **scorecard_fields.FIELD_TYPES,
    **BUSINESS_FIELD_TYPES,
    **_security_findings.FIELD_TYPES,
    **NETWORK_EXPOSURE_FIELD_TYPES,
    **NETWORK_FIELD_TYPES,
}


def _gated_names(products: Sequence[str]) -> Tuple[FrozenSet[str], FrozenSet[str]]:
    """The component types and fields no product of ``products`` needs."""
    # A type two products share is needed while either is on.
    needed = {
        name
        for product, names in PRODUCT_TYPE_NAMES.items()
        if product in products
        for name in names
    }
    types = frozenset(
        name
        for product, names in PRODUCT_TYPE_NAMES.items()
        if product not in products
        for name in names
        if name not in needed
    )
    fields = frozenset(
        DEFAULT_ATTRIBUTE_REGISTRY[attribute]
        for attribute, owners in PRODUCT_ATTRIBUTES.items()
        if not any(owner in products for owner in owners)
    ) | frozenset(
        DEFAULT_ATTRIBUTE_REGISTRY[attribute]
        for product, attributes in PRODUCT_SOURCE_ATTRIBUTES.items()
        if product not in products
        for attribute in attributes
    )
    return types, fields


def _identity_fields_off(products: Sequence[str]) -> FrozenSet[str]:
    """The fields only the identity sources give, of those no source of
    ``products`` gives. The identity sources share one use case and its reports
    (ADR 0055), so each lists only what a source that is on writes."""
    return frozenset(
        DEFAULT_ATTRIBUTE_REGISTRY[attribute]
        for attribute, owners in PRODUCT_ATTRIBUTES.items()
        if all(owner in IDENTITY_SOURCES for owner in owners)
        and not any(owner in products for owner in owners)
    )


def field_sources() -> Dict[str, Tuple[str, ...]]:
    """Each field the sync writes, with the sources whose nodes carry it."""
    by_field: Dict[str, List[str]] = {}
    for sources, attributes in _ATTRIBUTE_SOURCES:
        for attribute in attributes:
            field = DEFAULT_ATTRIBUTE_REGISTRY[attribute]
            merged = by_field.setdefault(field, [])
            merged.extend(source for source in sources if source not in merged)
    for field, sources in _DERIVED_FIELD_SOURCES.items():
        by_field[field] = list(sources)
    return {field: tuple(sources) for field, sources in by_field.items()}


def _carried(products: Sequence[str]) -> Dict[str, Tuple[str, ...]]:
    """``field_sources`` without a source that writes a field only while a
    product that is not in ``products`` is on."""
    idle = {
        (source, DEFAULT_ATTRIBUTE_REGISTRY[attribute])
        for _, product, source, attributes in GATED_CARRIERS
        if product not in products
        for attribute in attributes
    }
    return {
        field: tuple(source for source in sources if (source, field) not in idle)
        for field, sources in field_sources().items()
    }


def source_component_types(source: str, products: Sequence[str] = ()) -> Tuple[str, ...]:
    """The default component type names of one source's nodes, without those only
    a ServiceNow product that is not in ``products`` adds."""
    return _source_types(source, _gated_names(products)[0], _gated_keys(products))


def _gated_keys(products: Sequence[str]) -> FrozenSet[str]:
    """The registry keys only a product of those not in ``products`` brings."""
    return frozenset(
        key
        for product, keys in PRODUCT_TYPE_KEYS.items()
        if product not in products
        for key in keys
    )


def _source_types(
    source: str, gated: FrozenSet[str], gated_keys: FrozenSet[str]
) -> Tuple[str, ...]:
    """The default component type names of one source's nodes but ``gated`` and
    those of the registry keys ``gated_keys``."""
    prefix = f"{source}_"
    return tuple(
        sorted(
            {
                name
                for key, name in DEFAULT_TYPE_REGISTRY.items()
                if key.startswith(prefix) and name not in gated and key not in gated_keys
            }
        )
    )


@dataclass(frozen=True)
class FieldRequirement:
    name: str
    type: str
    component_types: Tuple[str, ...]


@dataclass(frozen=True)
class WorkspaceRequirement:
    role: str
    setting: str
    expected_name: str
    sources: Tuple[str, ...]
    component_types: Tuple[str, ...]
    fields: Tuple[FieldRequirement, ...]
    survey_fields: Tuple[str, ...]
    reference_types: Tuple[ReferenceType, ...]
    # The ServiceNow products that were on when the requirement was made: the
    # judgement names only the use cases they let in.
    products: Tuple[str, ...] = ()


def products_on(products: Sequence[str]) -> Tuple[str, ...]:
    """The known ServiceNow products of ``products``, once each, in their order."""
    return tuple(product for product in SERVICENOW_PRODUCTS if product in products)


# A source, and a reference type, that a workspace is asked for only while the
# product that brings it is on: with the product off the workspace's
# requirement is what it was without the source (ADR 0054, ADR 0055, ADR 0056).
PRODUCT_REFERENCE_TYPES: Mapping[str, str] = {
    AWS_IAM_LINK_KEY: PRODUCT_AWS_IDENTITY,
    GCP_RESOURCE_LINK_KEY: PRODUCT_GCP_IDENTITY,
    RESOURCE_LINK_KEY: PRODUCT_OCI_IDENTITY,
    DESIGN_LINK_KEY: PRODUCT_DESIGN,
    **dict.fromkeys(NETWORK_REFERENCE_NAMES, NETWORK_PRODUCT),
    DEPENDENCY_REFERENCE_KEY: PRODUCT_AZURE_MIGRATE_DEPENDENCIES,
    GOVERNS_REFERENCE_KEY: PRODUCT_DECISIONS,
}
# A product a use case names only while it is on, for the same reason.
_QUIET_PRODUCTS = frozenset({PRODUCT_AWS_IDENTITY, PRODUCT_GCP_IDENTITY, PRODUCT_OCI_IDENTITY})


def _brought(names: Mapping[str, str], name: str, products: Sequence[str]) -> bool:
    """Whether ``name`` belongs to no product, or to one that is on."""
    return name not in names or names[name] in products


def _role_requirement(
    role: WorkspaceRole,
    by_field: Mapping[str, Tuple[str, ...]],
    threat_intel: bool,
    products: Sequence[str],
    gated: Tuple[FrozenSet[str], FrozenSet[str]],
) -> WorkspaceRequirement:
    """What ``role`` needs, with ``gated`` the types and fields of the products
    that are off (``_gated_names``), worked out once for every role."""
    sources = tuple(
        source
        for source in role.sources
        if (threat_intel or source != _INTEL_SOURCE) and _brought(PRODUCT_SOURCES, source, products)
    )
    # Each source's types once, not once for every field it carries.
    gated_keys = _gated_keys(products)
    source_types = {source: _source_types(source, gated[0], gated_keys) for source in sources}
    types: Set[str] = set()
    for held in source_types.values():
        types.update(held)
    gated_fields = gated[1]
    fields: List[FieldRequirement] = []
    for name in sorted(by_field):
        carried_by = [source for source in by_field[name] if source in sources]
        # A role whose every type is a product's that is off holds no component,
        # so no field is required of it.
        if not carried_by or name in gated_fields or not types:
            continue
        on_types: Set[str] = set()
        for source in carried_by:
            on_types.update(source_types[source])
        # A field only some of a source's types carry is needed on those alone.
        if name in _FIELD_COMPONENT_TYPES:
            on_types.intersection_update(_FIELD_COMPONENT_TYPES[name])
        if not on_types:
            # Every type that would carry it belongs to a product that is off.
            continue
        fields.append(
            FieldRequirement(name, _FIELD_TYPE.get(name, "Text"), tuple(sorted(on_types)))
        )
    surveyed = tuple(sorted(survey.field for survey in SURVEYS if survey.workspace == role.role))
    return WorkspaceRequirement(
        role.role,
        role.setting,
        role.expected_name,
        sources,
        tuple(sorted(types)),
        tuple(fields),
        surveyed,
        tuple(
            entry
            for entry in REFERENCE_TYPES
            if entry.used_in(role.role)
            and (threat_intel or entry.key not in _INTEL_REFERENCE_KEYS)
            and _brought(PRODUCT_REFERENCE_TYPES, entry.key, products)
        ),
        products_on(products),
    )


def workspace_requirements(
    threat_intel: bool = True, products: Sequence[str] = ()
) -> Tuple[WorkspaceRequirement, ...]:
    """What each workspace role needs, in the roles' order. With no
    threat intelligence provider configured (``threat_intel`` false), no role needs
    what only the threat intelligence enrichment sends: its component types, its
    fields and the Affects, Targets and Uses reference types. ``products`` names
    the ServiceNow products that are switched on (ADR 0032): the types and fields
    only another product's records carry are not needed."""
    by_field = _carried(products)
    gated = _gated_names(products)
    return tuple(_role_requirement(role, by_field, threat_intel, products, gated) for role in ROLES)


def requirement_for(role: str, products: Sequence[str] = ()) -> WorkspaceRequirement:
    for requirement in workspace_requirements(products=products):
        if requirement.role == role:
            return requirement
    raise KeyError(role)


def build_blueprint(
    workspace_names: Optional[Mapping[str, str]] = None,
    expected_reports: Optional[Sequence[str]] = None,
    products: Sequence[str] = (),
) -> Dict[str, Any]:
    """The blueprint as one JSON-ready document. ``workspace_names`` replaces a
    role's expected workspace name and ``expected_reports`` the report names; with
    neither, two builds are equal. ``products`` names the ServiceNow products
    that are switched on: only their types, fields and use cases are included."""
    names = dict(workspace_names or {})
    workspaces: Dict[str, Any] = {}
    for requirement in workspace_requirements(products=products):
        workspaces[requirement.role] = {
            "setting": requirement.setting,
            "expectedName": names.get(requirement.role, requirement.expected_name),
            "sources": list(requirement.sources),
            "componentTypes": list(requirement.component_types),
            "fields": [
                {
                    "name": field.name,
                    "type": field.type,
                    "componentTypes": list(field.component_types),
                }
                for field in requirement.fields
            ],
            "surveyFields": list(requirement.survey_fields),
            "referenceTypes": [
                {"key": entry.key, "numeric": entry.numeric, "expectedName": entry.expected_name}
                for entry in requirement.reference_types
            ],
        }
    reports = _report_entries(expected_reports, products)
    # A broadcast, a viewpoint or a widget of a product that is off names a field
    # no workspace is asked to hold.
    gated_fields = _gated_names(products)[1]
    identity_off = _identity_fields_off(products)
    kept = {name_key(report["name"]): report["name"] for report in reports}
    use_cases: List[Dict[str, Any]] = []
    for use_case in use_cases_for(products):
        entry = use_case_entry(use_case)
        if "products" in entry:
            # A quiet product is named only while it is on; every other product
            # is named whether on or off, as the catalogue lists it.
            entry["products"] = [
                name
                for name in use_case.products
                if name in products or name not in _QUIET_PRODUCTS
            ]
        # A use case names only the reports the blueprint expects, as listed.
        entry["reports"] = [
            kept[name_key(name)] for name in use_case.reports if name_key(name) in kept
        ]
        # And, of the identity sources' fields, only those one that is on gives.
        entry["fields"] = [name for name in use_case.fields if name not in identity_off]
        use_cases.append(entry)
    # What is listed below the workspaces may name only what they hold: a use
    # case that is included and a field of the widget's own workspace. A product
    # that is off then leaves no trace, whichever list it added to.
    included = {entry["id"] for entry in use_cases}
    held = {
        role: {field["name"] for field in workspace["fields"]} | set(workspace["surveyFields"])
        for role, workspace in workspaces.items()
    }
    return {
        "version": BLUEPRINT_VERSION,
        "useCases": use_cases,
        "workspaces": workspaces,
        "surveys": [
            {
                "field": survey.field,
                "question": survey.question,
                "answerType": survey.answer_type,
                "workspace": survey.workspace,
                "useCase": survey.use_case,
                "audienceField": AUDIENCE_FIELD,
            }
            for survey in SURVEYS
        ],
        "broadcasts": [
            {
                "name": broadcast.name,
                "useCase": broadcast.use_case,
                "workspace": broadcast.workspace,
                "filter": {
                    "field": broadcast.field,
                    "operator": broadcast.operator,
                    "value": broadcast.value,
                },
                "audienceField": AUDIENCE_FIELD,
                "cadence": broadcast.cadence,
            }
            for broadcast in BROADCASTS
            if broadcast.use_case in included
            and broadcast.field not in gated_fields
            and wanted(broadcast.products, products)
        ],
        "viewpoints": [
            {
                "name": viewpoint.name,
                "useCase": viewpoint.use_case,
                "componentTypes": list(viewpoint.types_with(products)),
                "referenceTypes": list(viewpoint.reference_types),
            }
            for viewpoint in VIEWPOINTS
            if wanted(viewpoint.products, products) and viewpoint.use_case in included
        ],
        "dashboards": [
            {
                "name": dashboard.name,
                "audience": dashboard.audience,
                "useCases": [name for name in dashboard.use_cases if name in included],
                "widgets": [
                    {"workspace": widget.workspace, "field": widget.field, "chart": widget.chart}
                    for widget in dashboard.widgets
                    if widget.field not in gated_fields
                    and widget.field in held.get(widget.workspace, ())
                ],
            }
            for dashboard in DASHBOARDS
        ],
        "reports": reports,
    }


def render_blueprint(blueprint: Mapping[str, Any]) -> str:
    """The blueprint's text: sorted keys, two-space indent, one trailing newline."""
    return json.dumps(blueprint, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def _guide_workspace(role: str, workspace: Mapping[str, Any]) -> List[str]:
    lines = [
        f"### {role}",
        "",
        f"Workspace named `{workspace['expectedName']}`; its ID goes in `{workspace['setting']}`. "
        f"Sources: {', '.join(workspace['sources'])}.",
        "",
        "Component types: " + ", ".join(f"`{name}`" for name in workspace["componentTypes"]) + ".",
        "",
        "| Field | Type | On component types |",
        "| --- | --- | --- |",
    ]
    lines.extend(
        f"| `{field['name']}` | {field['type']} | {', '.join(field['componentTypes'])} |"
        for field in workspace["fields"]
    )
    if workspace["surveyFields"]:
        lines += [
            "",
            "Survey answer fields, which the sync never writes: "
            + ", ".join(f"`{name}`" for name in workspace["surveyFields"])
            + ".",
        ]
    references = [
        f"`{entry['key']}` named {entry['expectedName']}"
        + (" (a dedicated type, set by its number)" if entry["numeric"] else "")
        for entry in workspace["referenceTypes"]
    ]
    lines += ["", "Reference types: " + ", ".join(references) + ".", ""]
    return lines


def render_guide(blueprint: Mapping[str, Any]) -> str:
    """The blueprint as the steps an Ardoq administrator follows."""
    lines: List[str] = [
        "# Ardoq use-case setup guide",
        "",
        "Generated from the sync's default registries. Create what is listed in each "
        "Ardoq organisation, then run the readiness audit. A name that differs in your "
        "tenant is not an error: publish a registry entry for it.",
        "",
        "## Use cases",
        "",
    ]
    for use_case in blueprint["useCases"]:
        lines += [
            f"### {use_case['id']}: {use_case['name']}",
            "",
            f"- Ardoq solution: {use_case['solution']}",
            f"- For: {', '.join(use_case['audiences'])}",
            f"- Workspaces: {', '.join(use_case['workspaces'])}",
            "- Fields: " + ", ".join(f"`{name}`" for name in use_case["fields"]),
            f"- Reports: {', '.join(use_case['reports'])}",
        ]
        if use_case.get("products"):
            lines.append(
                "- Needs one of the ServiceNow products: " + ", ".join(use_case["products"])
            )
        lines.append("")
    lines += ["## Workspaces", ""]
    for role in ROLE_NAMES:
        lines.extend(_guide_workspace(role, blueprint["workspaces"][role]))
    lines += [
        "## Surveys",
        "",
        "| Field | Question | Answer | Workspace | Sent to |",
        "| --- | --- | --- | --- | --- |",
    ]
    lines.extend(
        f"| `{survey['field']}` | {survey['question']} | {survey['answerType']} | "
        f"{survey['workspace']} | `{survey['audienceField']}` |"
        for survey in blueprint["surveys"]
    )
    lines += [
        "",
        "## Broadcasts",
        "",
        "| Name | Use case | Workspace | Filter | Sent to | Cadence |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for broadcast in blueprint["broadcasts"]:
        rule = broadcast["filter"]
        condition = f"`{rule['field']}` {rule['operator']} {rule['value']}".strip()
        lines.append(
            f"| {broadcast['name']} | {broadcast['useCase']} | {broadcast['workspace']} | "
            f"{condition} | `{broadcast['audienceField']}` | {broadcast['cadence']} |"
        )
    lines += [
        "",
        "## Viewpoints",
        "",
        "| Name | Use case | Component types | Reference types |",
        "| --- | --- | --- | --- |",
    ]
    lines.extend(
        f"| {viewpoint['name']} | {viewpoint['useCase']} | "
        f"{' > '.join(viewpoint['componentTypes'])} | {', '.join(viewpoint['referenceTypes'])} |"
        for viewpoint in blueprint["viewpoints"]
    )
    lines += ["", "## Dashboards", ""]
    for dashboard in blueprint["dashboards"]:
        lines += [
            f"### {dashboard['name']}",
            "",
            f"For {dashboard['audience']}; use cases {', '.join(dashboard['useCases'])}.",
            "",
        ]
        lines.extend(
            f"- `{widget['field']}` of the {widget['workspace']} workspace as a {widget['chart']}"
            for widget in dashboard["widgets"]
        )
        lines.append("")
    lines += ["## Reports", "", "| Name | Workspace | Columns |", "| --- | --- | --- |"]
    lines.extend(
        f"| {report['name']} | {report['workspace']} | "
        f"{', '.join(f'`{column}`' for column in report['columns'])}{_scope_text(report)} |"
        for report in blueprint["reports"]
    )
    return "\n".join(lines) + "\n"


def _scope_text(report: Mapping[str, Any]) -> str:
    """The components a report is limited to, as the setup guide says it."""
    scope = report.get("scope")
    if not scope:
        return ""
    field, operator, value = scope
    if not value:
        return f"; only where `{field}` {operator}"
    return f"; only where `{field}` {operator} `{value}`"


def name_key(name: str) -> str:
    """A workspace or report name as the audit compares it: without regard to
    case or the spaces around it."""
    return name.strip().casefold()


def _report_entries(
    expected_reports: Optional[Sequence[str]], products: Sequence[str] = ()
) -> List[Dict[str, Any]]:
    """The blueprint's reports wanted with ``products`` on, or the operator's list
    of names: a listed name the blueprint has keeps its workspace and columns; any
    other is the operator's own, with neither."""
    by_key = {name_key(report.name): report for report in REPORTS}
    entries: List[Dict[str, Any]] = []
    names = expected_report_names(products) if expected_reports is None else expected_reports
    # A report the identity sources share lists only the columns one that is on gives.
    identity_off = _identity_fields_off(products)
    for name in names:
        report = by_key.get(name_key(name))
        entry: Dict[str, Any] = {
            "name": name,
            "workspace": report.workspace if report else "",
            "columns": [c for c in report.columns if c not in identity_off] if report else [],
        }
        if report and report.scope:
            # Which components the report lists, where it is not all of them.
            entry["scope"] = list(report.scope)
        entries.append(entry)
    return entries


def use_case_entry(use_case: UseCase) -> Dict[str, Any]:
    """One use case as the blueprint and the read-only surfaces describe it; one
    that needs a ServiceNow product also names the products, one of which must be
    on."""
    entry: Dict[str, Any] = {
        "id": use_case.id,
        "name": use_case.name,
        "solution": use_case.solution,
        "audiences": list(use_case.audiences),
        "workspaces": list(use_case.workspaces),
        "fields": list(use_case.fields),
        "reports": list(use_case.reports),
    }
    if use_case.products:
        entry["products"] = list(use_case.products)
    return entry
