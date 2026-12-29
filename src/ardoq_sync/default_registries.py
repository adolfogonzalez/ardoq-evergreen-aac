"""The built-in type and attribute registries (ADR 0031), and which ServiceNow
product owns each asset and exposure entry (ADR 0032).

``DEFAULT_TYPE_REGISTRY`` gives a component type name to every node type with a
closed vocabulary that a connector or enricher emits, and a depth default to each
source whose resource types are open. ``DEFAULT_ATTRIBUTE_REGISTRY`` gives a field
name to every attribute the sources carry. A published registry entry wins over
either, so a published registry holds only what differs.

Every value is a name, never a workspace's ID. The mapper resolves a type name
against the live model and falls back when the model lacks it; it sends a default
field only where the workspace context lists it as writable on the component's
type (ADR 0024). This module imports the CSDM names only, so the use-case
blueprint can be built from it on either side of the trust boundary.
"""

from typing import Callable, Dict, FrozenSet, Mapping, Tuple

import ardoq_sync.security_findings.catalog as _security_findings
from ardoq_sync.architecture.cloud_network_catalogue import (
    NETWORK_ATTRIBUTES,
    NETWORK_COMPONENT_TYPES,
    NETWORK_FIELDS,
    NETWORK_KIND,
    NETWORK_PRODUCT,
    NETWORK_TYPES,
    network_type_key,
)
from ardoq_sync.architecture.network_exposure_catalogue import (
    EXPOSURE_PRODUCT,
    INTERNET_COMPONENT_TYPE,
    NETWORK_EXPOSURE_ATTRIBUTES,
    NETWORK_EXPOSURE_FIELDS,
    NETWORK_EXPOSURE_TYPES,
)
from ardoq_sync.architecture.scorecard_fields import ATTRIBUTE_REGISTRY as SCORECARD_ATTRIBUTES
from ardoq_sync.architecture.scorecard_fields import SOURCE_NAME as SCORECARD_SOURCE
from ardoq_sync.architecture.scorecard_fields import TYPE_REGISTRY as SCORECARD_TYPES
from ardoq_sync.architecture_decisions import (
    DECISION_ATTRIBUTE_FIELDS,
    PRODUCT_DECISIONS,
    STANDING_FIELDS,
    STANDING_UNREAD_FIELD,
)
from ardoq_sync.aws_iam_attributes import (
    AWS_IAM_ATTRIBUTE_FIELDS,
    AWS_IAM_TYPE_NAMES,
    AWS_RUNS_AS_FIELDS,
    PRODUCT_AWS_IDENTITY,
)
from ardoq_sync.azure_migrate_fields import (
    AZURE_MIGRATE_DEPENDENCY_FIELDS,
    AZURE_MIGRATE_OWN_FIELDS,
    AZURE_MIGRATE_TYPE_NAMES,
    AZURE_MIGRATE_TYPE_REGISTRY,
    PRODUCT_AZURE_MIGRATE,
    PRODUCT_AZURE_MIGRATE_DEPENDENCIES,
    SHARED_PLATFORM_FIELDS,
)
from ardoq_sync.cmdb_first.attributes import (
    CMDB_FIRST_FIELDS,
    CMDB_STAMPED_ATTRIBUTES,
    PRODUCT_CMDB,
)
from ardoq_sync.csdm import (
    AI_PRODUCT_MODEL_TYPE,
    ARCHITECTURE_DECISION,
    BUSINESS_APPLICATION_TYPE,
    HARDWARE_ASSET,
    HARDWARE_PRODUCT_MODEL,
    SAAS_SUBSCRIPTION,
    SERVICENOW_RESOURCE_TYPES,
    SOFTWARE_ENTITLEMENT,
    TECHNOLOGY_PRODUCT_TYPE,
    VALUE_STREAM,
    VALUE_STREAM_STAGE,
    servicenow_csdm_class,
)
from ardoq_sync.data_architecture.model import DATA_ARCHITECTURE_REGISTRY, DATA_PRODUCT
from ardoq_sync.declared_sources.definition import packaged_definitions
from ardoq_sync.entra_attributes import (
    ENTRA_ATTRIBUTE_FIELDS,
    ENTRA_TYPE_NAMES,
)
from ardoq_sync.entrio_attributes import (
    ENTRIO_ATTRIBUTE_FIELDS,
    NAME_TYPE_NAMES,
    NAME_TYPES,
    PRODUCT_NAMES,
)
from ardoq_sync.gcp_identity_attributes import (
    ACCOUNT_TYPE as GCP_ACCOUNT_TYPE,
)
from ardoq_sync.gcp_identity_attributes import (
    GCP_IDENTITY_ATTRIBUTE_FIELDS,
    GCP_IDENTITY_NODE_ATTRIBUTES,
    GCP_IDENTITY_TYPE_NAMES,
    GCP_IDENTITY_TYPES,
    PRODUCT_GCP_IDENTITY,
)
from ardoq_sync.gcp_identity_attributes import (
    SOURCE as GCP_IDENTITY_SOURCE,
)
from ardoq_sync.identity_attributes import PRODUCT_IDENTITY, SHARED_IDENTITY_FIELDS
from ardoq_sync.kubernetes_attributes import (
    KUBERNETES_ATTRIBUTE_FIELDS,
    PRODUCT_KUBERNETES,
    STRUCTURED_PATH_PREFIX,
)
from ardoq_sync.lucid_design_attributes import (
    DESIGN_ATTRIBUTE_FIELDS,
    DESIGN_LEVEL_TYPE_KEYS,
    DESIGN_TYPE_NAMES,
    DESIGN_TYPES,
    PRODUCT_DESIGN,
)
from ardoq_sync.merged_attributes import MERGED_FIELDS, PRODUCT_MERGED
from ardoq_sync.messaging.model import (
    MESSAGING_COMPONENT_TYPES,
    MESSAGING_PRODUCT,
    MESSAGING_REGISTRY,
    MESSAGING_TYPES,
)
from ardoq_sync.oci_identity_attributes import (
    OCI_IDENTITY_ATTRIBUTE_FIELDS,
    OCI_IDENTITY_TYPE_NAMES,
    OCI_IDENTITY_TYPES,
    PRODUCT_OCI_IDENTITY,
)
from ardoq_sync.openshift_attributes import (
    OPENSHIFT_ATTRIBUTE_FIELDS,
    OPENSHIFT_PRODUCT_FIELDS,
    OPENSHIFT_TYPE_NAMES,
    OPENSHIFT_TYPE_REGISTRY,
    PLATFORM_FIELD,
    PLATFORM_PATH_PREFIX,
    PRODUCT_CLUSTER_MANAGER,
    PRODUCT_OPENSHIFT,
    RECORD_KEPT_ATTRIBUTES,
    RECORD_UNREAD_FIELD,
)
from ardoq_sync.source_descriptors import TRAIT_CLOUD, sources_with
from ardoq_sync.vmware_property_fields import PRODUCT_VMWARE_PLATFORM, VMWARE_PROPERTY_FIELDS

INFRASTRUCTURE_CI = "Infrastructure CI"
AI_SERVICE = "AI Service"
DIAGRAM_ELEMENT = "Diagram Element"

# The six C4 levels, as a node's c4_level carries them. A manifest's own element
# type has no key of its own: it takes its level's.
C4_LEVEL_TYPES: Tuple[str, ...] = (
    "Context",
    "Container",
    "Component",
    "Code",
    "DeploymentNode",
    "InfrastructureNode",
)

_ARCHITECTURE: Dict[str, str] = {
    "ArchitectureAsCode_Software System_0": "Software System",
    "ArchitectureAsCode_Person_0": "Person",
    **{f"ArchitectureAsCode_{level}": level for level in C4_LEVEL_TYPES},
    "ArchitectureAsCode_Reference Pattern_0": "Reference Pattern",
    "ArchitectureAsCode_Pattern Building Block_1": "Pattern Building Block",
    "ArchitectureAsCode_Risk Register_0": "Risk Register",
    "ArchitectureAsCode_Risk_1": "Risk",
    "ArchitectureAsCode_Technology Catalogue_0": "Technology Catalogue",
    "ArchitectureAsCode_Technology Standard_1": "Technology Standard",
}

_THREAT_INTEL: Dict[str, str] = {
    "ThreatIntel_Threat Intelligence_0": "Threat Intelligence",
    **{
        f"ThreatIntel_{name}_1": name
        for name in (
            "Vulnerability",
            "Threat Actor",
            "Intrusion Set",
            "Campaign",
            "Malware",
            "Attack Technique",
        )
    },
}

# A cloud's hierarchy tiers by name, its resources by depth: a resource type is an
# open vocabulary. Azure Resource Graph reports types in lower case; the AWS
# connector writes a Cloud Control type with "-" for "::"; GCP asset types are as
# Cloud Asset Inventory reports them.
_CLOUDS: Dict[str, str] = {
    "Azure_Subscription_0": "Subscription",
    "Azure_Region_1": "Region",
    "Azure_2": INFRASTRUCTURE_CI,
    "Azure_microsoft.compute/virtualmachines_2": INFRASTRUCTURE_CI,
    "Azure_microsoft.machinelearningservices/workspaces_2": AI_SERVICE,
    "Azure_microsoft.search/searchservices_2": AI_SERVICE,
    "AWS_AWSAccount_0": "Account",
    "AWS_AWS-CloudFormation-Stack_1": "Stack",
    "AWS_1": "Resource Group",
    "AWS_2": INFRASTRUCTURE_CI,
    "AWS_AWS-EC2-Instance_2": INFRASTRUCTURE_CI,
    "AWS_AWS-Bedrock-Agent_2": "AI Agent",
    "AWS_AWS-Bedrock-Guardrail_2": "AI Guardrail",
    "AWS_AWS-Bedrock-KnowledgeBase_2": "AI Knowledge Base",
    "AWS_AWS-SageMaker-Endpoint_2": AI_SERVICE,
    "GCP_GCPProject_0": "Project",
    "GCP_GCPLocation_1": "Region",
    "GCP_2": INFRASTRUCTURE_CI,
    "GCP_aiplatform.googleapis.com/Endpoint_2": AI_SERVICE,
    "GCP_aiplatform.googleapis.com/Model_2": AI_SERVICE,
    "GCP_aiplatform.googleapis.com/ReasoningEngine_2": AI_SERVICE,
    "OCI_OCITenancy_0": "Tenancy",
    "OCI_AvailabilityDomain_1": "Availability Domain",
    "OCI_2": INFRASTRUCTURE_CI,
    "OCI_GenAiAgent_2": "AI Agent",
    "OCI_GenAiAgentKnowledgeBase_2": "AI Knowledge Base",
    "OCI_GenerativeAiEndpoint_2": AI_SERVICE,
    "OCI_GenerativeAiModel_2": AI_SERVICE,
    "OCI_DataScienceModelDeployment_2": AI_SERVICE,
    "OCI_DataScienceModel_2": AI_SERVICE,
    # A vSphere inventory nests to no fixed depth, so its types are keyed alone.
    "VMware_VMwareDatacenter": "Datacenter",
    "VMware_VMwareCluster": "Cluster",
    "VMware_VMwareStandaloneGroup": "Cluster",
    "VMware_VMwareESXiHost": "Host",
    "VMware_VMwareVirtualMachine": INFRASTRUCTURE_CI,
    "VMware_VMwareVirtualMachine_2": INFRASTRUCTURE_CI,
    "VMware_VMwareDatastore": "Datastore",
    "VMware_VMwareNetwork": "Network",
    # What Azure Migrate finds on a virtual machine (ADR 0064).
    **AZURE_MIGRATE_TYPE_REGISTRY,
}

_ENGINEERING_AND_DATA: Dict[str, str] = {
    "Entrio_Application_0": "Business Application",
    "GitHub_GitHubOrganization_0": "Organization",
    "GitHub_GitHubRepository_1": "SDLC Component",
    "GitHub_GitHubUser_2": "Person",
    "GitHub_ProgrammingLanguage_3": "Technology",
    "GitHub_SoftwareLibrary_3": "Software Library",
    "Collibra_CollibraSystem_0": "Data Store",
    "Collibra_CollibraDataset_1": "Data Object",
    "Collibra_CollibraCommunity_0": "Data Community",
    "Collibra_CollibraDomain": "Data Domain",
}

_INTEGRATION_AND_AUTOMATION: Dict[str, str] = {
    "IBM_ACE_IntegrationServer_0": "Technical Service Offering",
    "IBM_ACE_ACEApplication_1": "Integration Application",
    "IBM_ACE_ACEMessageFlow_2": "Integration Flow",
    "IBM_ACE_ACEMessageNode_3": "Integration Node",
    "IBM_B2BI_B2BiAdapter": "Integration Adapter",
    "IBM_B2BI_B2BiBusinessProcess": "Integration Process",
    "IBM_B2BI_B2BiTradingPartner": "Trading Partner",
    "IBM_B2BI_B2BiDataMap": "Data Map",
    "Ansible_AWXInventory_0": "Automation Inventory",
    "Ansible_AWXGroup_1": "Automation Group",
    "Ansible_AWXHost_2": INFRASTRUCTURE_CI,
    "Ansible_AWXJobTemplate_2": "Automation Job",
}

_THREAT_MODELS: Dict[str, str] = {
    "IriusRisk_IriusRiskProject_0": "Threat Model",
    "IriusRisk_IriusRiskComponent_1": "Threat Model Component",
    "IriusRisk_IriusRiskThreat_2": "Threat",
    "IriusRisk_IriusRiskCountermeasure_2": "Countermeasure",
    "IriusRiskLibrary_Threat_0": "Manage Technical",
    "IriusRiskLibrary_Countermeasure_0": "Operate",
    "IriusRiskLibrary_Weakness_0": "Manage Technical",
}

_SERVICENOW: Dict[str, str] = {
    "ServiceNow_ServiceNowInstance_0": "CMDB Instance",
    "ServiceNow_ServiceNowGroup_1": "CMDB Group",
    # The CSDM 5.0 classes, as ServiceNow records carry them (ADR 0022); a CI
    # class the model does not classify takes the depth default.
    **{
        f"ServiceNow_{resource_type}_2": str(servicenow_csdm_class(resource_type))
        for resource_type in SERVICENOW_RESOURCE_TYPES
    },
    "ServiceNow_2": INFRASTRUCTURE_CI,
    # The vendor of an application or a product, by its normalised name, and a
    # software title as discovery found it (ADR 0059).
    **NAME_TYPES,
}

# Documents and pages at their depth; shapes and groups, which nest to any depth,
# by type alone. That key is tried last, so an operator's Lucidchart_<C4 level> or
# Lucidchart_<depth> key gives shapes types of their own (ADR 0026).
_LUCIDCHART: Dict[str, str] = {
    "Lucidchart_LucidchartDocument_0": "Diagram",
    "Lucidchart_LucidchartPage_1": "Diagram Page",
    "Lucidchart_LucidchartShape": DIAGRAM_ELEMENT,
    "Lucidchart_LucidchartGroup": DIAGRAM_ELEMENT,
}

# A site, its projects and their epics, each at its own depth (ADR 0034).
_JIRA: Dict[str, str] = {
    "Jira_JiraSite_0": "Delivery Tool",
    "Jira_JiraProject_1": "Project",
    "Jira_JiraEpic_2": "Initiative",
}

# A workspace, its catalogs and resource groups, then what each holds (ADR 0035).
_DATABRICKS: Dict[str, str] = {
    "Databricks_DatabricksWorkspace_0": "Data Platform",
    "Databricks_DatabricksCatalog_1": "Data Catalog",
    "Databricks_DatabricksResourceGroup_1": "Resource Group",
    "Databricks_DatabricksSchema_2": "Data Schema",
    "Databricks_DatabricksServingEndpoint_2": AI_SERVICE,
    "Databricks_DatabricksJob_2": "Data Pipeline",
    "Databricks_DatabricksPipeline_2": "Data Pipeline",
    "Databricks_2": INFRASTRUCTURE_CI,
}

# A cluster, its namespaces, then the workloads each runs and how they are reached
# (ADR 0036).
_KUBERNETES: Dict[str, str] = {
    "Kubernetes_KubernetesCluster_0": "Kubernetes Cluster",
    "Kubernetes_KubernetesNamespace_1": "Namespace",
    **{
        f"Kubernetes_Kubernetes{kind}_2": "Workload"
        for kind in ("Deployment", "StatefulSet", "DaemonSet", "CronJob")
    },
    "Kubernetes_KubernetesService_2": "Service Endpoint",
    "Kubernetes_KubernetesIngress_2": "Ingress",
    # What OpenShift adds: a route, and an installed operator (ADR 0063).
    **OPENSHIFT_TYPE_REGISTRY,
}

# Microsoft Entra ID: the tenant, each app registration with its service principal,
# and beside them the enterprise applications of other organisations, the managed
# identities, the APIs permissions are held on and the Conditional Access
# policies (ADR 0047).
_ENTRA: Dict[str, str] = {
    "EntraID_EntraTenant_0": "Identity Tenant",
    "EntraID_EntraApplication_1": "App Registration",
    "EntraID_EntraServicePrincipal_1": "Service Principal",
    "EntraID_EntraServicePrincipal_2": "Service Principal",
    "EntraID_EntraManagedIdentity_1": "Managed Identity",
    "EntraID_EntraApi_1": "Protected API",
    "EntraID_EntraConditionalAccessPolicy_1": "Conditional Access Policy",
}

# AWS IAM: the account, its roles and its users, the root user among them, in
# the workspace Entra ID's identities are in (ADR 0054).
_AWS_IAM: Dict[str, str] = {
    "AwsIam_AwsIamAccount_0": AWS_IAM_TYPE_NAMES[0],
    "AwsIam_AwsIamRole_1": AWS_IAM_TYPE_NAMES[1],
    "AwsIam_AwsIamUser_1": AWS_IAM_TYPE_NAMES[2],
}

# Keys are tried as the mapper builds them: <source>_<type>_<depth>, then for a C4
# element <source>_<level>_<depth> and <source>_<level>, then <source>_<depth>,
# then <source>_<type>. A key no node produces maps nothing.
# Each vendor, its technology products and the capabilities of those the reference
# library describes (ADR 0037).
_PRODUCT_REFERENCE: Dict[str, str] = {
    "ProductReference_ProductVendor_0": "Vendor",
    "ProductReference_ReferenceProduct_1": "Reference Product",
    "ProductReference_ProductCapability_2": "Product Capability",
}

# The types of every declared source, as its mapping file names them (ADR 0041).
_DECLARED: Dict[str, str] = {
    key: ardoq_type
    for definition in packaged_definitions()
    for key, ardoq_type in definition.type_registry().items()
}

DEFAULT_TYPE_REGISTRY: Dict[str, str] = {
    **_ENGINEERING_AND_DATA,
    **_ARCHITECTURE,
    **_THREAT_INTEL,
    **_CLOUDS,
    **_INTEGRATION_AND_AUTOMATION,
    **_THREAT_MODELS,
    **_SERVICENOW,
    **_LUCIDCHART,
    # A shape of an architect's C4 design, and the differences from what runs (ADR 0065).
    **DESIGN_TYPES,
    **_JIRA,
    **_DATABRICKS,
    **_KUBERNETES,
    **_ENTRA,
    **_AWS_IAM,
    # Google Cloud IAM: a project, its service accounts and their keys (ADR 0055).
    **GCP_IDENTITY_TYPES,
    # The identities and policies of an Oracle Cloud tenancy (ADR 0056).
    **OCI_IDENTITY_TYPES,
    **_PRODUCT_REFERENCE,
    **_DECLARED,
    # A cloud's open security finding, under its resource (ADR 0048).
    **_security_findings.TYPE_REGISTRY,
    **NETWORK_EXPOSURE_TYPES,
    # What the network model says a cloud resource is (ADR 0060).
    **NETWORK_TYPES,
    **SCORECARD_TYPES,
    # A cloud's messaging resources, while their flag is on (ADR 0062); the
    # sync withholds these while it is off (ardoq_sync.sync.gated_defaults).
    **MESSAGING_TYPES,
}

# The IriusRisk knowledge base was mapped under the project source before it had a
# source of its own. A registry that still uses those keys keeps working.
RENAMED_TYPE_KEYS: Dict[str, str] = {
    "IriusRisk_Threat_0": "IriusRiskLibrary_Threat_0",
    "IriusRisk_Countermeasure_0": "IriusRiskLibrary_Countermeasure_0",
    "IriusRisk_Weakness_0": "IriusRiskLibrary_Weakness_0",
}

# The posture attributes the sync works out for a component in a run.
DRIFT_STATUS = "drift_status"
DRIFT_SUMMARY = "drift_summary"
DOG_TAG_STATUS = "dog_tag_status"
AI_GOVERNANCE_POSTURE = "ai_governance_posture"
POSTURE_ATTRIBUTES: Tuple[str, ...] = (
    DRIFT_STATUS,
    DRIFT_SUMMARY,
    DOG_TAG_STATUS,
    AI_GOVERNANCE_POSTURE,
)
# Where a resource is active and hosted (ADR 0033).
ACTIVE_STATE = "active_state"
HOSTING_SITE = "hosting_site"
HOSTING_UNIT = "hosting_unit"
# What the rotation ledger says of an application; stamped by the rotation posture step.
ROTATION_POSTURE: Tuple[str, ...] = (
    "active_sites",
    "active_hosts",
    "last_rotation_at",
    "rotation_compliance_status",
    "days_since_last_rotation",
)
# What a node's support dates and its open vulnerable items come to (ADR 0032).
LIFECYCLE_POSTURE = "lifecycle_posture"
VR_EXPOSURE_POSTURE = "vr_exposure_posture"

# The sources that read a dog-tag, which the blueprint and the posture step both
# read (ADR 0031). A cloud source tags each of its resources, which are judged by
# their depth below the grouping tiers, so it names no types. Any other source
# names the node types whose Dog_Tag_Status the sync works out: those tagged with
# the application or technology product they belong to. A source that names none
# sends the tag a record carries, but no type of it is expected to have one.
CLOUD_TAGGED_SOURCES: Tuple[str, ...] = sources_with(TRAIT_CLOUD)
DOG_TAGGED_TYPES: Mapping[str, FrozenSet[str]] = {
    "VMware": frozenset({"VMwareVirtualMachine"}),
    "GitHub": frozenset({"GitHubRepository"}),
    "ServiceNow": frozenset(
        {BUSINESS_APPLICATION_TYPE, TECHNOLOGY_PRODUCT_TYPE, AI_PRODUCT_MODEL_TYPE}
    ),
    "IBM_ACE": frozenset({"IntegrationServer", "ACEApplication"}),
    "Ansible": frozenset({"AWXHost"}),
    "ArchitectureAsCode": frozenset({"Technology Standard"}),
    "Collibra": frozenset({"CollibraSystem"}),
    "Lucidchart": frozenset(),
    # A product carries the keys of its instances; none is judged for one.
    "ProductReference": frozenset(),
    # A scorecard carries the key of the application it scores.
    SCORECARD_SOURCE: frozenset(),
    "Jira": frozenset(),
    "TerraformCloud": frozenset({"TerraformWorkspace"}),
    # An app registration names its application; its service principal takes the tag.
    "EntraID": frozenset({"EntraApplication"}),
    # A role or a user carries its application's key. None is judged for one:
    # AWS's own roles are not the account's to manage, and Identity_Ownership says which
    # identities name nobody.
    "AwsIam": frozenset(),
    # A service account names its application; its keys take the tag.
    GCP_IDENTITY_SOURCE: frozenset({GCP_ACCOUNT_TYPE}),
    # A dynamic group is what a workload signs in as, so it names its application.
    "OCIIdentity": frozenset({"OciDynamicGroup"}),
    "Databricks": frozenset(),
    "Kubernetes": frozenset(
        {
            "KubernetesDeployment",
            "KubernetesStatefulSet",
            "KubernetesDaemonSet",
            "KubernetesCronJob",
        }
    ),
}


# A node's extra field listing the posture fields its tree's posture step could
# not work out this run; the mapper keeps their values in Ardoq rather than empty
# them, and never publishes the list itself. Only the posture step sets it: a
# manifest may not, and the step drops any a node arrives with.
UNSETTLED_POSTURE_FIELDS = "posture_unsettled"

# What an architecture element's AI governance declaration adds as registry sources.
AI_GUARDRAILS_REQUIRED = "ai_guardrails_required"
AI_HUMAN_IN_THE_LOOP = "ai_human_in_the_loop"
DECLARED_AIGF_CONTROLS = "declared_aigf_controls"
# Every attribute a posture step stamps: the only ones an unsettled mark may hold.
POSTURE_STEP_ATTRIBUTES: Tuple[str, ...] = (
    *POSTURE_ATTRIBUTES,
    AI_GUARDRAILS_REQUIRED,
    AI_HUMAN_IN_THE_LOOP,
    DECLARED_AIGF_CONTROLS,
    LIFECYCLE_POSTURE,
    VR_EXPOSURE_POSTURE,
    *ROTATION_POSTURE,
    *CMDB_STAMPED_ATTRIBUTES,
)

_IDENTITY: Dict[str, str] = {
    "sys_id": "ServiceNow_SysID",
    "service_now_id": "ServiceNow_SysID",
    "dog_tag_apm": "Dog_Tag_APM",
    "dog_tag_trmp": "Dog_Tag_TRMP",
    "csdm_class": "CSDM_Class",
    "csdm_domain": "CSDM_Domain",
    "csdm_lifecycle_stage": "CSDM_Lifecycle_Stage",
    "csdm_lifecycle_status": "CSDM_Lifecycle_Status",
    "calm_unique_id": "CALM_Unique_ID",
}

_PORTFOLIO: Dict[str, str] = {
    "architecture_type": "Architecture_Type",
    "business_unit": "Business_Unit",
    "department": "Department",
    "application_criticality": "Application_Criticality",
    "data_sensitivity": "Data_Sensitivity",
    "environment": "Environment",
    "location": "Location",
    "operational_status": "Operational_Status",
    "last_discovered": "Last_Discovered",
    "discovery_source": "Discovery_Source",
    "vendor": "Vendor",
    "version": "Version",
    "edition": "Edition",
    "cpe": "CPE",
    "end_of_life_date": "End_Of_Life_Date",
    "end_of_support_date": "End_Of_Support_Date",
}

_COST: Dict[str, str] = {
    "tbm_cost_pool": "TBM_Cost_Pool",
    "tbm_tower": "TBM_Tower",
    "tbm_sub_tower": "TBM_Sub_Tower",
    "cost_center": "Cost_Center",
    "tbm_service_category": "TBM_Service_Category",
    "tbm_actual_cost": "TBM_Actual_Cost",
    "tbm_budget_cost": "TBM_Budget_Cost",
    "tbm_currency": "TBM_Currency",
    "tbm_fiscal_period": "TBM_Fiscal_Period",
}

_ARCHITECTURE_ATTRIBUTES: Dict[str, str] = {
    "c4_level": "C4_Level",
    "technologies": "Technologies",
    "pattern_id": "Reference_Pattern_ID",
    "pattern_role": "Pattern_Role",
    "pattern_conformance": "Resiliency_Compliance_Status",
    "pattern_resiliency_score": "Resiliency_Score",
    "pattern_rto_minutes": "RTO_Minutes",
    "pattern_version": "Pattern_Version",
    "pattern_category": "Pattern_Category",
    "cardinality": "Pattern_Cardinality",
    "allowed_c4_levels": "Allowed_C4_Levels",
    "allowed_technologies": "Allowed_Technologies",
    "nfr_tier": "NFR_Tier",
    "nfr_rto_minutes": "NFR_RTO_Minutes",
    "nfr_rpo_minutes": "NFR_RPO_Minutes",
    "nfr_multi_zone": "NFR_Multi_Zone",
    "policy_violation_count": "Policy_Violation_Count",
    "policy_violations": "Policy_Violations",
    "technology_status": "Technology_Status",
    "technology_cpe": "Technology_CPE",
    "technology_replacement": "Technology_Replacement",
    "technology_owner": "Technology_Owner",
    "technology_catalog_status": "Technology_Catalog_Status",
    "technology_product": "Technology_Product",
    "technology_product_id": "Technology_Product_ID",
    "technology_category": "Technology_Category",
    "technology_vendor": "Technology_Vendor",
    "runtime_provider": "Runtime_Provider",
    "runtime_resource_id": "Runtime_Resource_ID",
    "runtime_resource_name": "Runtime_Resource_Name",
    "runtime_region": "Runtime_Region",
}

# The risk register and the threat intelligence enricher name their fields as
# labels, with spaces.
_RISK_AND_THREAT: Dict[str, str] = {
    "Risk Category": "Risk_Category",
    "Likelihood": "Risk_Likelihood",
    "Impact": "Risk_Impact",
    "Risk Owner": "Risk_Owner",
    "Review Cadence": "Risk_Review_Cadence",
    "Control References": "Control_References",
    "Exception Reason": "Exception_Reason",
    "Exception Expires": "Exception_Expires",
    "Exception Approved By": "Exception_Approved_By",
    "Exploitation State": "Exploitation_State",
    "Risk Rating": "Risk_Rating",
    "Predicted Risk Rating": "Predicted_Risk_Rating",
    "Exploit Availability": "Exploit_Availability",
    "TLP": "TLP",
    "Intel Sources": "Intel_Sources",
    "state": "Threat_State",
    "risk": "Threat_Risk",
    "priority": "Threat_Priority",
}

_ENGINEERING_ATTRIBUTES: Dict[str, str] = {
    "dependabot_open_alerts": "Dependabot_Open_Alerts",
    "dependabot_highest_severity": "Dependabot_Highest_Severity",
    "protocol_type": "Integration_Protocol",
    "data_quality_score": "Data_Quality_Score",
    "data_quality_status": "Data_Quality_Status",
    "missing_required_fields": "Missing_Required_Fields",
}

# AI Control Tower and the AI governance declaration (ADR 0030), and the posture
# the sync works out (ADR 0031).
_AI_AND_POSTURE: Dict[str, str] = {
    "ai_risk_tier": "AI_Risk_Tier",
    "ai_approval_status": "AI_Approval_Status",
    "ai_model_family": "AI_Model_Family",
    "ai_hosting_type": "AI_Hosting_Type",
    "ai_system_id": "AI_System_ID",
    "ai_asset_kind": "AI_Asset_Kind",
    AI_GUARDRAILS_REQUIRED: "AI_Guardrails_Required",
    AI_HUMAN_IN_THE_LOOP: "AI_Human_In_The_Loop",
    DECLARED_AIGF_CONTROLS: "Declared_AIGF_Controls",
    DRIFT_STATUS: "Drift_Status",
    DRIFT_SUMMARY: "Drift_Summary",
    DOG_TAG_STATUS: "Dog_Tag_Status",
    AI_GOVERNANCE_POSTURE: "AI_Governance_Posture",
}

# ServiceNow Hardware Asset Management, Software Asset Management and Vulnerability
# Response (ADR 0032). A serial number, FQDN and address are read from any
# configuration item; the rest only with a product's flag on.
PRODUCT_HAM = "ham"
PRODUCT_SAM = "sam"
PRODUCT_VR = "vr"
# Placement and rotation attestation (ADR 0033) is switched on like a product and
# gates its fields the same way, though every source feeds it, not ServiceNow alone.
PRODUCT_ROTATION = "rotation"
# The CMDB as the system of record (ADR 0045) is switched on like a product too:
# with it off the sync neither needs nor owns its fields.
# So is the business architecture read (ADR 0046).
PRODUCT_BUSINESS = "business"
# Microsoft Entra ID (ADR 0047) is switched on like a product too, by its
# source's flag, and AWS IAM (ADR 0054) and Google Cloud IAM (ADR 0055) each as a
# product of its own by its own: a tenant that reads one cloud's identities is
# asked for nothing of another's.
# The reading of each cloud's security findings (ADR 0048) is switched on like a
# product too.
PRODUCT_FINDINGS = _security_findings.PRODUCT
# Network exposure (ADR 0049) is switched on like a product too: every cloud feeds it.
PRODUCT_EXPOSURE = EXPOSURE_PRODUCT
# The architecture scorecards (ADR 0050) are switched on like a product too.
PRODUCT_SCORECARD = "scorecard"
# And so are the data store stamps (ADR 0051).
PRODUCT_DATA = DATA_PRODUCT
# A cluster's flavour and cloud footing (ADR 0052) is switched on like a product
# too.
# So are vCenter's platform properties (ADR 0053).
# And so is Oracle Cloud identity (ADR 0056), by its source's flag.
# And the name normalisation and vendor profile (ADR 0059).
# And the network model of the four clouds (ADR 0060).
PRODUCT_NETWORK = NETWORK_PRODUCT
# And the internals of cloud messaging (ADR 0062).
PRODUCT_MESSAGING = MESSAGING_PRODUCT

_HAM_ATTRIBUTES: Dict[str, str] = {
    "serial_number": "Serial_Number",
    "fqdn": "FQDN",
    "ip_address": "IP_Address",
    "asset_tag": "Asset_Tag",
    "asset_lifecycle_state": "Asset_Lifecycle_State",
    "warranty_expiration_date": "Warranty_Expiration_Date",
    "lease_end_date": "Lease_End_Date",
    "model_number": "Model_Number",
}
_ASSET_LIFECYCLE_ATTRIBUTES: Dict[str, str] = {
    "end_of_extended_support_date": "End_Of_Extended_Support_Date",
    LIFECYCLE_POSTURE: "Lifecycle_Posture",
}
_SAM_ATTRIBUTES: Dict[str, str] = {
    "installed_software_count": "Installed_Software_Count",
    "eol_software": "EOL_Software",
    "entitlement_id": "Entitlement_ID",
    "license_number": "License_Number",
    "license_metric": "License_Metric",
    "license_cost": "License_Cost",
    "purchase_date": "Purchase_Date",
    "purchased_rights": "Purchased_Rights",
    "license_compliance_status": "License_Compliance_Status",
    "unlicensed_installs": "Unlicensed_Installs",
    "true_up_cost": "True_Up_Cost",
    "reclamation_savings": "Reclamation_Savings",
    "subscription_count": "Subscription_Count",
    "shadow_ai_candidate": "Shadow_AI_Candidate",
}
_VR_ATTRIBUTES: Dict[str, str] = {
    "vr_open_vit_count": "VR_Open_VIT_Count",
    "vr_critical_vit_count": "VR_Critical_VIT_Count",
    "vr_high_vit_count": "VR_High_VIT_Count",
    "vr_max_risk_score": "VR_Max_Risk_Score",
    "vr_overdue_sla_count": "VR_Overdue_SLA_Count",
    "vr_deferred_vit_count": "VR_Deferred_VIT_Count",
    "vr_expired_deferral_count": "VR_Expired_Deferral_Count",
    "vr_open_task_count": "VR_Open_Task_Count",
    "vr_remediation_status": "VR_Remediation_Status",
    "vr_scanner_sources": "VR_Scanner_Sources",
    VR_EXPOSURE_POSTURE: "VR_Exposure_Posture",
}
# Where a resource is active, as its connector read it, and what the rotation
# ledger says of an application, as the rotation posture step stamps it (ADR 0033).
PLACEMENT_ATTRIBUTES: Tuple[str, ...] = (ACTIVE_STATE, HOSTING_SITE, HOSTING_UNIT)
_ROTATION_ATTRIBUTES: Dict[str, str] = {
    ACTIVE_STATE: "Active_State",
    HOSTING_SITE: "Hosting_Site",
    HOSTING_UNIT: "Hosting_Unit",
    **{name: "_".join(part.capitalize() for part in name.split("_")) for name in ROTATION_POSTURE},
}
# What ServiceNow says of a business capability, a value stream and a stage of
# one (ADR 0046), as the business architecture read stamps them.
_BUSINESS_ARCHITECTURE_ATTRIBUTES: Dict[str, str] = {
    "business_capability_id": "Business_Capability_ID",
    "capability_level": "Capability_Level",
    "capability_parent": "Capability_Parent",
    "capability_delivery_model": "Capability_Delivery_Model",
    "capability_executing_entities": "Capability_Executing_Entities",
    "capability_application_count": "Capability_Application_Count",
    "capability_stage_count": "Capability_Stage_Count",
    "capability_value_streams": "Capability_Value_Streams",
    "value_stream_id": "Value_Stream_ID",
    "value_stream_trigger": "Value_Stream_Trigger",
    "value_stream_value_delivered": "Value_Stream_Value_Delivered",
    "value_stream_client_segment": "Value_Stream_Client_Segment",
    "value_stream_type": "Value_Stream_Type",
    "value_stream_stage_count": "Value_Stream_Stage_Count",
    "value_stream_stage_id": "Value_Stream_Stage_ID",
    "value_stream_name": "Value_Stream",
    "stage_sequence": "Stage_Sequence",
    "stage_execution_type": "Stage_Execution_Type",
    "stage_participating_entities": "Stage_Participating_Entities",
    "stage_capability_count": "Stage_Capability_Count",
    "business_description": "Business_Description",
}
BUSINESS_ARCHITECTURE_ATTRIBUTES: Tuple[str, ...] = tuple(_BUSINESS_ARCHITECTURE_ATTRIBUTES)
# Where an architecture decision stands and where to open it (ADR 0084).
DECISION_ATTRIBUTES: Tuple[str, ...] = tuple(DECISION_ATTRIBUTE_FIELDS)
# The products that need each attribute's field; one of them on is enough.
PRODUCT_ATTRIBUTES: Mapping[str, Tuple[str, ...]] = {
    **{name: (PRODUCT_HAM,) for name in _HAM_ATTRIBUTES},
    **{name: (PRODUCT_HAM, PRODUCT_SAM) for name in _ASSET_LIFECYCLE_ATTRIBUTES},
    **{name: (PRODUCT_SAM,) for name in _SAM_ATTRIBUTES},
    **{name: (PRODUCT_VR,) for name in _VR_ATTRIBUTES},
    **{name: (PRODUCT_ROTATION,) for name in _ROTATION_ATTRIBUTES},
    **{name: (PRODUCT_DATA,) for name in DATA_ARCHITECTURE_REGISTRY},
    **{name: (PRODUCT_CMDB,) for name in CMDB_FIRST_FIELDS},
    **{name: (PRODUCT_BUSINESS,) for name in _BUSINESS_ARCHITECTURE_ATTRIBUTES},
    **{name: (PRODUCT_DECISIONS,) for name in DECISION_ATTRIBUTE_FIELDS},
    **{name: (PRODUCT_MERGED,) for name in MERGED_FIELDS},
    **{name: (PRODUCT_IDENTITY,) for name in ENTRA_ATTRIBUTE_FIELDS},
    **{name: (PRODUCT_AWS_IDENTITY,) for name in (*AWS_IAM_ATTRIBUTE_FIELDS, *AWS_RUNS_AS_FIELDS)},
    **{name: (PRODUCT_GCP_IDENTITY,) for name in GCP_IDENTITY_ATTRIBUTE_FIELDS},
    # What identity sources say alike: a field is needed while a source that
    # writes it is on, and by no source that never writes it.
    **{
        name: tuple(
            product
            for product, written in (
                (PRODUCT_IDENTITY, ENTRA_ATTRIBUTE_FIELDS),
                (PRODUCT_AWS_IDENTITY, AWS_IAM_ATTRIBUTE_FIELDS),
                (PRODUCT_GCP_IDENTITY, GCP_IDENTITY_NODE_ATTRIBUTES),
                (PRODUCT_OCI_IDENTITY, SHARED_IDENTITY_FIELDS),
            )
            if name in written
        )
        for name in SHARED_IDENTITY_FIELDS
    },
    **{name: (PRODUCT_FINDINGS,) for name in _security_findings.ATTRIBUTES},
    **{name: (PRODUCT_EXPOSURE,) for name in NETWORK_EXPOSURE_ATTRIBUTES},
    **{name: (PRODUCT_KUBERNETES,) for name in KUBERNETES_ATTRIBUTE_FIELDS},
    **{name: (PRODUCT_VMWARE_PLATFORM,) for name in VMWARE_PROPERTY_FIELDS},
    **{name: (PRODUCT_NAMES,) for name in ENTRIO_ATTRIBUTE_FIELDS},
    **{name: (PRODUCT_OCI_IDENTITY,) for name in OCI_IDENTITY_ATTRIBUTE_FIELDS},
    **{name: (PRODUCT_NETWORK,) for name in NETWORK_ATTRIBUTES},
    **{name: (PRODUCT_MESSAGING,) for name in MESSAGING_REGISTRY},
    **{
        name: (OPENSHIFT_PRODUCT_FIELDS[field],)
        for name, field in OPENSHIFT_ATTRIBUTE_FIELDS.items()
    },
    **{name: (PRODUCT_AZURE_MIGRATE,) for name in AZURE_MIGRATE_OWN_FIELDS},
    **{name: (PRODUCT_AZURE_MIGRATE_DEPENDENCIES,) for name in AZURE_MIGRATE_DEPENDENCY_FIELDS},
    # The three fields either VMware reading may write (ADR 0064).
    **{name: (PRODUCT_VMWARE_PLATFORM, PRODUCT_AZURE_MIGRATE) for name in SHARED_PLATFORM_FIELDS},
    **{name: (PRODUCT_DESIGN,) for name in DESIGN_ATTRIBUTE_FIELDS},
}
# The component types only a product's records take.
PRODUCT_TYPE_NAMES: Mapping[str, Tuple[str, ...]] = {
    PRODUCT_HAM: (HARDWARE_PRODUCT_MODEL, HARDWARE_ASSET),
    PRODUCT_SAM: (SOFTWARE_ENTITLEMENT, SAAS_SUBSCRIPTION),
    PRODUCT_VR: (),
    PRODUCT_ROTATION: (),
    PRODUCT_DATA: (),
    PRODUCT_CMDB: (),
    PRODUCT_BUSINESS: (VALUE_STREAM, VALUE_STREAM_STAGE),
    PRODUCT_DECISIONS: (ARCHITECTURE_DECISION,),
    PRODUCT_MERGED: (),
    PRODUCT_IDENTITY: ENTRA_TYPE_NAMES,
    PRODUCT_FINDINGS: (_security_findings.FINDING_COMPONENT_TYPE,),
    PRODUCT_EXPOSURE: (INTERNET_COMPONENT_TYPE,),
    PRODUCT_SCORECARD: tuple(dict.fromkeys(SCORECARD_TYPES.values())),
    PRODUCT_KUBERNETES: (),
    PRODUCT_VMWARE_PLATFORM: (),
    # The account is an identity tenant, the type an Entra tenant takes.
    PRODUCT_AWS_IDENTITY: AWS_IAM_TYPE_NAMES,
    PRODUCT_GCP_IDENTITY: GCP_IDENTITY_TYPE_NAMES,
    PRODUCT_OCI_IDENTITY: OCI_IDENTITY_TYPE_NAMES,
    PRODUCT_NAMES: NAME_TYPE_NAMES,
    PRODUCT_NETWORK: NETWORK_COMPONENT_TYPES,
    PRODUCT_MESSAGING: MESSAGING_COMPONENT_TYPES,
    PRODUCT_OPENSHIFT: OPENSHIFT_TYPE_NAMES,
    PRODUCT_CLUSTER_MANAGER: (),
    PRODUCT_AZURE_MIGRATE: AZURE_MIGRATE_TYPE_NAMES,
    PRODUCT_AZURE_MIGRATE_DEPENDENCIES: (),
    PRODUCT_DESIGN: DESIGN_TYPE_NAMES,
}
# Registry keys a product alone brings, whose component type names other
# sources also use: gated by key, so those sources keep the names.
PRODUCT_TYPE_KEYS: Mapping[str, FrozenSet[str]] = {
    PRODUCT_DESIGN: DESIGN_LEVEL_TYPE_KEYS,
}
# The attributes only one source carries, where that source is switched on as a
# product: with it off, no workspace needs their fields.
PRODUCT_SOURCE_ATTRIBUTES: Mapping[str, Tuple[str, ...]] = {
    PRODUCT_SCORECARD: tuple(SCORECARD_ATTRIBUTES),
}
# What the product reference says of a product and of a capability, and the
# capabilities an instance uses (ADR 0037).
PRODUCT_REFERENCE_ATTRIBUTES: Tuple[str, ...] = (
    "reference_level",
    "instance_count",
    "sample_instances",
    "instance_regions",
    "application_count",
    "reference_documents",
    "capabilities_observed_instances",
)
PRODUCT_CAPABILITY_ATTRIBUTES: Tuple[str, ...] = (
    "capability_in_use",
    "instances_in_use",
    "instances_observed",
    "source_property",
)
_PRODUCT_REFERENCE_ATTRIBUTES: Dict[str, str] = {
    "reference_level": "Reference_Level",
    "instance_count": "Instance_Count",
    "sample_instances": "Sample_Instances",
    "instance_regions": "Instance_Regions",
    "application_count": "Application_Count",
    "reference_documents": "Reference_Documents",
    "capabilities_observed_instances": "Capabilities_Observed_Instances",
    "capability_in_use": "Capability_In_Use",
    "instances_in_use": "Instances_In_Use",
    "instances_observed": "Instances_Observed",
    "source_property": "Source_Property",
    "product_capabilities": "Product_Capabilities",
}
# What HCP Terraform says of a workspace and of a resource it manages, and what
# a provider's resource says of the code that manages it (ADR 0042).
TERRAFORM_ATTRIBUTES: Tuple[str, ...] = (
    "terraform_version",
    "execution_mode",
    "state_read",
    "provider_type",
    "cloud_provider",
    "cloud_link_status",
    "cloud_resource_name",
)
# What HCP Terraform says of how a workspace is run and of a registry module's
# versions (ADR 0043).
TERRAFORM_GOVERNANCE_ATTRIBUTES: Tuple[str, ...] = (
    "terraform_drift_status",
    "terraform_resources_drifted",
    "terraform_checks_failed",
    "terraform_last_run_status",
    "terraform_last_applied",
    "terraform_modules",
    "terraform_providers",
    "terraform_module_status",
    "terraform_triggered_by",
    "terraform_state_read_by",
    "terraform_latest_version",
    "terraform_versions_in_use",
    "terraform_workspaces_behind",
)
# What only the link from a managed resource to its provider resource writes.
TERRAFORM_LINK_ATTRIBUTES: Tuple[str, ...] = ("cloud_link_status", "cloud_resource_name")
MANAGED_BY_CODE_ATTRIBUTES: Tuple[str, ...] = (
    "managed_by_code",
    "terraform_workspace",
    "terraform_address",
)
_TERRAFORM_ATTRIBUTES: Dict[str, str] = {
    "terraform_version": "Terraform_Version",
    "execution_mode": "Terraform_Execution_Mode",
    "state_read": "Terraform_State_Read",
    "provider_type": "Terraform_Resource_Type",
    "cloud_provider": "Cloud_Provider",
    "cloud_link_status": "Cloud_Link_Status",
    "cloud_resource_name": "Cloud_Resource_Name",
    "managed_by_code": "Managed_By_Code",
    "terraform_workspace": "Terraform_Workspace",
    "terraform_address": "Terraform_Address",
    "terraform_drift_status": "Terraform_Drift_Status",
    "terraform_resources_drifted": "Terraform_Resources_Drifted",
    "terraform_checks_failed": "Terraform_Checks_Failed",
    "terraform_last_run_status": "Terraform_Last_Run_Status",
    "terraform_last_applied": "Terraform_Last_Applied",
    "terraform_modules": "Terraform_Modules",
    "terraform_providers": "Terraform_Providers",
    "terraform_module_status": "Terraform_Module_Status",
    "terraform_triggered_by": "Terraform_Triggered_By",
    "terraform_state_read_by": "Terraform_State_Read_By",
    "terraform_latest_version": "Terraform_Latest_Version",
    "terraform_versions_in_use": "Terraform_Versions_In_Use",
    "terraform_workspaces_behind": "Terraform_Workspaces_Behind",
}
# Merged under a published ATTRIBUTE_REGISTRY, whose entries win. A default
# entry's field is published only where the workspace model has it (ADR 0024).
DEFAULT_ATTRIBUTE_REGISTRY: Dict[str, str] = {
    **_IDENTITY,
    **_PORTFOLIO,
    **_COST,
    **_ARCHITECTURE_ATTRIBUTES,
    **_RISK_AND_THREAT,
    **_ENGINEERING_ATTRIBUTES,
    **_AI_AND_POSTURE,
    **_HAM_ATTRIBUTES,
    **_ASSET_LIFECYCLE_ATTRIBUTES,
    **_SAM_ATTRIBUTES,
    **_VR_ATTRIBUTES,
    **_ROTATION_ATTRIBUTES,
    **_BUSINESS_ARCHITECTURE_ATTRIBUTES,
    **DECISION_ATTRIBUTE_FIELDS,
    **MERGED_FIELDS,
    **_PRODUCT_REFERENCE_ATTRIBUTES,
    **_TERRAFORM_ATTRIBUTES,
    **DATA_ARCHITECTURE_REGISTRY,
    **CMDB_FIRST_FIELDS,
    **ENTRA_ATTRIBUTE_FIELDS,
    **AWS_IAM_ATTRIBUTE_FIELDS,
    **AWS_RUNS_AS_FIELDS,
    **GCP_IDENTITY_ATTRIBUTE_FIELDS,
    **OCI_IDENTITY_ATTRIBUTE_FIELDS,
    **DESIGN_ATTRIBUTE_FIELDS,
    **_security_findings.ATTRIBUTE_REGISTRY,
    **NETWORK_EXPOSURE_FIELDS,
    **NETWORK_FIELDS,
    **SCORECARD_ATTRIBUTES,
    **KUBERNETES_ATTRIBUTE_FIELDS,
    **OPENSHIFT_ATTRIBUTE_FIELDS,
    **VMWARE_PROPERTY_FIELDS,
    **ENTRIO_ATTRIBUTE_FIELDS,
    **MESSAGING_REGISTRY,
    **AZURE_MIGRATE_OWN_FIELDS,
    **AZURE_MIGRATE_DEPENDENCY_FIELDS,
}

# Source attributes that mean one thing under two names, so may share a field.
ATTRIBUTE_SYNONYMS: Tuple[Tuple[str, ...], ...] = (("sys_id", "service_now_id"),)

# What the mapper is told of single fields, so that it names none of them.
#
# The paths of the structured fields: each is one field of a node that holds
# every attribute of its feature, addressed by its path in it. A tag or a label
# named as such a path is not taken for it.
STRUCTURED_PATH_PREFIXES: Tuple[str, ...] = (STRUCTURED_PATH_PREFIX, PLATFORM_PATH_PREFIX)
# The structured fields addressed by their path alone: none of their leaves is
# taken for another attribute of the same name.
PATH_ONLY_FIELDS: FrozenSet[str] = frozenset({PLATFORM_FIELD})
# A mark a source leaves on a node for a record it could not read, with the
# attributes that record fills: they keep in Ardoq what the last reading said.
# The mark is no field of the component and is never pushed.
KEPT_WHILE_UNREAD: Mapping[str, Tuple[str, ...]] = {
    RECORD_UNREAD_FIELD: RECORD_KEPT_ATTRIBUTES,
    STANDING_UNREAD_FIELD: STANDING_FIELDS,
}
# On a component that stands for the records of several sources (ADR 0086): the
# Ardoq fields it was given of them, now or before, and, when a part of them is
# not known this run, the attributes whose value is not. Neither is a field.
MERGED_GIVEN = "_merged_given"
MERGED_UNREAD = "_merged_unread"
# A field in which a model says what kind of thing a node is, with the type
# registry key of a source's node of that kind. That key comes before what the
# source calls the node, so one type holds every source's nodes of the kind
# (ADR 0060).
KIND_TYPE_KEYS: Tuple[Tuple[str, Callable[[str, str], str]], ...] = (
    (NETWORK_KIND, network_type_key),
)
