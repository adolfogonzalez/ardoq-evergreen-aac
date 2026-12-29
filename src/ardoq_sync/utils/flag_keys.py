"""The key of every feature flag, and nothing else.

A flag's key is the name the flag service knows it by. The keys are here, in a
module that imports nothing, so that a module which only names a flag (a
source's description, a row of the feature manifest, a catalogue of fields)
does not load the flag client and its libraries with it. The client that reads
the flags is ``ardoq_sync.utils.feature_flags``.

A flag is off unless the flag service says otherwise. The few that are on
unless it says otherwise are ``ON_UNLESS_SET`` at the foot of this module, and
each says so again where it is read.
"""

FF_CONNECTOR_ENTRIO = "connector.entrio.enabled"
FF_CONNECTOR_AZURE = "connector.azure.enabled"
FF_CONNECTOR_AWS = "connector.aws.enabled"
FF_CONNECTOR_GCP = "connector.gcp.enabled"
FF_CONNECTOR_OCI = "connector.oci.enabled"
FF_CONNECTOR_VMWARE = "connector.vmware.enabled"
FF_CONNECTOR_ANSIBLE = "connector.ansible.enabled"
FF_CONNECTOR_GITHUB = "connector.github.enabled"
FF_CONNECTOR_COLLIBRA = "connector.collibra.enabled"
FF_CONNECTOR_IBM_ACE = "connector.ibm_ace.enabled"
FF_CONNECTOR_B2BI = "connector.b2bi.enabled"
FF_CONNECTOR_IRIUSRISK = "connector.iriusrisk.enabled"
FF_CONNECTOR_ARCHITECTURE_AS_CODE = "connector.architecture_as_code.enabled"
FF_CONNECTOR_SERVICENOW = "connector.servicenow.enabled"
FF_CONNECTOR_LUCIDCHART = "connector.lucidchart.enabled"
FF_CONNECTOR_JIRA = "connector.jira.enabled"
FF_CONNECTOR_TERRAFORM_CLOUD = "connector.terraform_cloud.enabled"
FF_CONNECTOR_ENTRA_ID = "connector.entra_id.enabled"
FF_CONNECTOR_AWS_IAM = "connector.aws_iam.enabled"
FF_CONNECTOR_GCP_IDENTITY = "connector.gcp_identity.enabled"
FF_CONNECTOR_OCI_IDENTITY = "connector.oci_identity.enabled"
FF_CONNECTOR_DATABRICKS = "connector.databricks.enabled"
FF_CONNECTOR_KUBERNETES = "connector.kubernetes.enabled"
FF_CONNECTOR_PRODUCT_REFERENCE = "connector.product_reference.enabled"
FF_CONNECTOR_ARCHITECTURE_SCORECARD = "connector.architecture_scorecard.enabled"
FF_FEATURE_CLEANSING = "feature.entrio_cleansing.enabled"
FF_FEATURE_MODEL_ALIGNER = "feature.model_aligner.enabled"
FF_FEATURE_THREAT_INTEL_GTI = "feature.threat_intel_gti.enabled"
FF_FEATURE_THREAT_INTEL_SENTINEL = "feature.threat_intel_sentinel.enabled"
FF_FEATURE_UNITY_CATALOG_PUBLISH = "feature.unity_catalog_publish.enabled"
FF_FEATURE_GITHUB_DEPENDABOT_ALERTS = "feature.github_dependabot_alerts.enabled"
# The libraries of every repository, from the report GitHub makes of its
# dependency graph, for the curated data alone (ADR 0082). Off by default.
FF_FEATURE_GITHUB_DEPENDENCY_REPORTS = "feature.github_dependency_reports.enabled"
FF_FEATURE_ARCHITECTURE_REPOSITORY_LINKS = "feature.architecture_repository_links.enabled"
FF_FEATURE_ARCHITECTURE_THREAT_MODEL_LINKS = "feature.architecture_threat_model_links.enabled"
FF_FEATURE_ARCHITECTURE_RUNTIME_LINKS = "feature.architecture_runtime_links.enabled"
FF_FEATURE_THREAT_ENGINE_LINKS = "feature.threat_engine_links.enabled"
# Links from ServiceNow to the components its CIs, applications and products name (ADR 0022).
FF_FEATURE_SERVICENOW_RUNTIME_LINKS = "feature.servicenow_runtime_links.enabled"
FF_FEATURE_DOG_TAG_LINKS = "feature.dog_tag_links.enabled"
# Reads the IDs of managed resources from HCP Terraform state, and links each to the
# cloud resource it is (ADR 0042).
FF_FEATURE_TERRAFORM_STATE_LINKS = "feature.terraform_state_links.enabled"
# Reads each HCP Terraform workspace's drift, last run, module and provider versions
# and the workspaces it depends on (ADR 0043).
FF_FEATURE_TERRAFORM_GOVERNANCE = "feature.terraform_governance.enabled"
# Says on each data store how sensitive its data is, who owns it and where it is
# held, and reads Unity Catalog table lineage between lakehouse schemas (ADR 0051).
FF_FEATURE_DATA_ARCHITECTURE = "feature.data_architecture.enabled"
# The CMDB is the system of record: each configuration item and the resource
# discovered for it say whether the other holds them, and what they say
# differently (ADR 0045).
FF_FEATURE_CMDB_FIRST = "feature.cmdb_first.enabled"
# Reads when each Entra ID application last signed in, from a report Microsoft
# Graph offers as a preview only (ADR 0047).
FF_FEATURE_ENTRA_SIGN_IN_ACTIVITY = "feature.entra_sign_in_activity.enabled"
# Reads when each Google Cloud service account and key last authenticated, from
# Policy Analyzer's activity report, which a project offers only once its API is
# switched on (ADR 0055).
FF_FEATURE_GCP_IDENTITY_ACTIVITY = "feature.gcp_identity_activity.enabled"
# Reads each cloud's own open security posture findings and says them on the
# resources they name (ADR 0048).
FF_FEATURE_CLOUD_SECURITY_FINDINGS = "feature.cloud_security_findings.enabled"
# Says of each cloud resource whether the internet can reach it, and through what
# (ADR 0049).
FF_FEATURE_NETWORK_EXPOSURE = "feature.network_exposure.enabled"
# Reads each cloud's networks, subnets, routes, peerings, gateways, rule sets,
# private endpoints and DNS zones into one model, and says where each resource
# sits in it (ADR 0060).
FF_FEATURE_CLOUD_NETWORK_MODEL = "feature.cloud_network_model.enabled"
# Reads the Lucidchart documents as the architects' C4 designs, into an Ardoq
# workspace of their own, and compares them with what runs (ADR 0065).
FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE = "feature.lucidchart_design_workspace.enabled"
# Reads the machines each Kubernetes cluster runs on from its node listing, and
# links the cluster to them and to the managed cluster a cloud source lists (ADR 0052).
FF_FEATURE_KUBERNETES_CLOUD_LINKS = "feature.kubernetes_cloud_links.enabled"
# Every identity source names a person's component by a label that names nobody.
FF_FEATURE_IDENTITY_HIDE_NAMES = "feature.identity_hide_names.enabled"
# Leaves what runs inside each GKE cluster (the asset types of a ``k8s.io`` API
# group) out of the Google Cloud inventory, for an estate whose Kubernetes source
# reads those clusters (ADR 0052). Off, the inventory holds them as before.
FF_FEATURE_GKE_CLUSTER_CONTENTS_EXCLUDED = "feature.gke_cluster_contents_excluded.enabled"
# Sends pseudonyms for sensitive values to every Ardoq environment but UAT and
# production (ADR 0061). The two switches below send real values to DEV or QA
# while one is on; each change of state is audited.
FF_FEATURE_ENVIRONMENT_MASKING = "feature.environment_masking.enabled"
FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_DEV = "feature.environment_masking_unmask_dev.enabled"
FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_QA = "feature.environment_masking_unmask_qa.enabled"
# Reads what an OpenShift cluster adds to Kubernetes (its version and updates,
# operators, machine sets, routes and installed operators) from a cluster the
# Kubernetes source reads, and what Azure holds of an Azure Red Hat OpenShift
# cluster (ADR 0063).
FF_FEATURE_KUBERNETES_OPENSHIFT = "feature.kubernetes_openshift.enabled"
# Reads the Red Hat OpenShift Service on AWS clusters of an organisation from
# Red Hat's cluster manager, as a Red Hat service account, onto the clusters of
# the Kubernetes source. Read only with the flag above also on (ADR 0063).
FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER = "feature.openshift_cluster_manager.enabled"
# Reads secure boot, virtual TPM, encryption, maintenance mode, host version and
# vSAN from vCenter's Virtual Infrastructure JSON API (ADR 0053).
FF_FEATURE_VMWARE_PLATFORM_PROPERTIES = "feature.vmware_platform_properties.enabled"
# Reads what is inside each cloud's messaging and streaming services: namespaces,
# streams, topics, queues, consumers and schemas, and what feeds and takes from
# them. Metadata of the control plane only (ADR 0062).
FF_FEATURE_MESSAGING_INTERNALS = "feature.messaging_internals.enabled"
# Reads the VMware estate from Azure Migrate's discovery, alone or beside
# vCenter: guests, software, SQL Server and web applications (ADR 0064).
FF_FEATURE_VMWARE_AZURE_MIGRATE = "feature.vmware_azure_migrate.enabled"
# With it, also asks Azure Migrate to export the dependencies between servers:
# the one action on a source, beyond reading, the engine's Azure identity holds.
FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES = "feature.vmware_azure_migrate_dependencies.enabled"
# AI Control Tower tables and Bedrock types are read only when asked for: a table or
# type the tenant lacks fails its whole source (ADR 0030).
FF_FEATURE_SERVICENOW_AI_CONTROL_TOWER = "feature.servicenow_ai_control_tower.enabled"
FF_FEATURE_AWS_AI_DISCOVERY = "feature.aws_ai_discovery.enabled"
# ServiceNow Hardware Asset Management, Software Asset Management and Vulnerability
# Response are licensed separately, so each is read only with its own flag on (ADR 0032).
FF_FEATURE_SERVICENOW_HAM = "feature.servicenow_ham.enabled"
FF_FEATURE_SERVICENOW_SAM = "feature.servicenow_sam.enabled"
FF_FEATURE_SERVICENOW_VR = "feature.servicenow_vr.enabled"
# Business capabilities with their hierarchy and delivery model, value streams and
# their stages (ADR 0046). Off, no request differs; a table the instance lacks is
# reported and not read.
FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE = "feature.servicenow_business_architecture.enabled"
# The CMDB relationship types that say data moves between two items or that one
# connects to another (ADR 0074). Off, no request differs; on, the types are added
# to the one relationship read and never become a reference in Ardoq.
FF_FEATURE_SERVICENOW_FLOW_RELATIONSHIPS = "feature.servicenow_flow_relationships.enabled"
# Reads the architecture decisions of ServiceNow Enterprise Architecture and what
# each governs (ADR 0084). Off, no request is made and no record differs.
FF_FEATURE_SERVICENOW_ARCHITECTURE_DECISIONS = "feature.servicenow_architecture_decisions.enabled"
# Reads which cloud workloads and applications call which others from the logs
# the organisation already collects: Application Insights and traffic analytics
# in Log Analytics, and VPC flow logs in CloudWatch Logs (ADR 0080). Off, no
# request differs; on, no logging is turned on and nothing goes to Ardoq.
FF_FEATURE_CLOUD_OBSERVED_CONNECTIONS = "feature.cloud_observed_connections.enabled"
# Asks Datadog APM which service called which and states it on the workloads of
# the Kubernetes source that name those services (ADR 0089). Off, Datadog is not
# asked and no record differs; on, nothing goes to Ardoq.
FF_FEATURE_DATADOG_OBSERVED_CONNECTIONS = "feature.datadog_observed_connections.enabled"
# Where each workload is active, and the placement and rotation ledgers built from it
# (ADR 0033). Off, no connector reads a state and no tree changes.
FF_FEATURE_SITE_ROTATION_ATTESTATION = "feature.site_rotation_attestation.enabled"
# Stamps the names Entrio and the override file give for each ServiceNow vendor,
# product and application, and how an application was sourced (ADR 0059). Off,
# no ServiceNow request differs, nothing is exported and Entrio is not asked.
FF_FEATURE_ENTRIO_NAME_NORMALISATION = "feature.entrio_name_normalisation.enabled"
# Reads each matched vendor's profile and events from Entrio and publishes
# vendors beside the applications and products they supply (ADR 0059).
FF_FEATURE_ENTRIO_VENDOR_PROFILE = "feature.entrio_vendor_profile.enabled"
# Plans, and with SERVICENOW_WRITE_BACK_MODE=apply sends, the corrected names to
# an import set staging table of ServiceNow (ADR 0059). Off, nothing is written.
FF_FEATURE_SERVICENOW_NAME_WRITE_BACK = "feature.servicenow_name_write_back.enabled"
# The Resource Manager tags of each GCP resource, inherited ones included, and a
# dog-tag read from them where a resource states none itself (ADR 0038).
FF_FEATURE_GCP_RESOURCE_MANAGER_TAGS = "feature.gcp_resource_manager_tags.enabled"
FF_FEATURE_ALIGNER_ORPHAN_DELETION = "feature.aligner_orphan_deletion.enabled"
# Empties the fields the sync owns that a source no longer supplies (ADR 0024).
FF_FEATURE_CLEAR_UNSOURCED_FIELDS = "feature.clear_unsourced_fields.enabled"
FF_FEATURE_CANONICAL_DATA_MODEL = "feature.canonical_data_model.enabled"
# One Ardoq component for the records several sources hold of one thing, with the
# values of the merged record (ADR 0086). Needs the canonical data model. Turned
# off again, the next run gives each record its own component back.
FF_FEATURE_MERGED_RECORD = "feature.merged_record.enabled"
# Checks every Ardoq environment against the use-case blueprint after a sync's
# pushes and signs the result (ADR 0031). Off by default: it adds read requests.
FF_FEATURE_ARDOQ_READINESS_AUDIT = "feature.ardoq_readiness_audit.enabled"

# On while the flag service does not hold the flag (ADR 0044): each stays only
# while turning it off still protects something. Every other flag is off. The
# default a read site passes is held to this set by the flags' own test, and
# the flag table of the configuration guide is written from it.
ON_UNLESS_SET = frozenset(
    {
        FF_CONNECTOR_AZURE,
        FF_CONNECTOR_ENTRIO,
        FF_FEATURE_CLEANSING,
        FF_FEATURE_MODEL_ALIGNER,
        FF_FEATURE_ALIGNER_ORPHAN_DELETION,
        FF_FEATURE_CLEAR_UNSOURCED_FIELDS,
    }
)
