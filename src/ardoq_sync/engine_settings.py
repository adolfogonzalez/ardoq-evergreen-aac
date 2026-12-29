"""The sync engine's settings as one immutable value (ADR 0027).

``EngineSettings.from_sources`` reads every setting once, validates it and returns
a frozen value: its mappings are read-only views and its lists are tuples, so a
value cannot change after it is built, and two of them can drive two runs in one
process without either seeing the other's. ``repr`` leaves out every credential.

The sync's entry point builds one per run and passes it to what it constructs.
``Config`` (``config.py``) is a facade over one such value for code that is not
handed its settings.
"""

import logging
import os
from dataclasses import dataclass, field, fields
from types import MappingProxyType
from typing import Any, ClassVar, Dict, FrozenSet, List, Mapping, Optional, Set, Tuple, TypeGuard

from ardoq_sync.architecture.cloud_network_catalogue import (
    NETWORK_REFERENCE_SETTINGS,
    REFERENCE_ATTACHED_TO,
    REFERENCE_GOVERNED_BY,
    REFERENCE_LOCATED_IN,
    REFERENCE_PEERS_WITH,
    REFERENCE_ROUTES_THROUGH,
)
from ardoq_sync.architecture_decisions import (
    GOVERNS_REFERENCE_NAME,
    GOVERNS_REFERENCE_SETTING,
)
from ardoq_sync.azure_migrate_fields import (
    DEPENDENCY_REFERENCE_NAME,
    DEPENDENCY_REFERENCE_SETTING,
)
from ardoq_sync.canonical.layout import EXECUTION_SYNC, CanonicalSchemas
from ardoq_sync.collibra_relation_rules import (
    DEFAULT_RELATION_RULES,
    RelationRule,
    parse_relation_rules,
)
from ardoq_sync.data_flows.log_names import Dataset, OciLog
from ardoq_sync.data_flows.observed import DEFAULT_WINDOW_HOURS
from ardoq_sync.entrio.settings import EntrioEnrichmentSettings, entrio_enrichment_settings
from ardoq_sync.intel.gti import DEFAULT_REQUEST_BUDGET as DEFAULT_GTI_REQUEST_BUDGET
from ardoq_sync.intel.sentinel import DEFAULT_LOOKBACK_DAYS as DEFAULT_SENTINEL_LOOKBACK_DAYS
from ardoq_sync.intel.sentinel import MAX_LOOKBACK_DAYS as MAX_SENTINEL_LOOKBACK_DAYS
from ardoq_sync.masking.policy import masking_key
from ardoq_sync.masking.public_domains import PUBLIC_DOMAINS_SETTING, public_domains
from ardoq_sync.masking.views import ViewMasking, view_masking_from
from ardoq_sync.models import (
    DEFAULT_REF_TYPE_CONNECTS,
    DEFAULT_REF_TYPE_CONTAINS,
    DEFAULT_REF_TYPE_FLOWS_TO,
    DEFAULT_REF_TYPE_USES,
)
from ardoq_sync.publish_target import (
    PUBLISH_TARGET_SETTING,
    TARGET_ARDOQ,
    TARGET_NONE,
    parse_publish_target,
    unpublished_workspace,
)
from ardoq_sync.registries import RegistryManager
from ardoq_sync.setting_parsers import (
    CRIBL_LOG_LEVELS,
    DEFAULT_ARDOQ_ENVIRONMENT_ID,
    DEFAULT_LUCIDCHART_BASE_URL,
    DEFAULT_STALE_DISCOVERY_DAYS,
    DEFAULT_THREAT_INTEL_MAX_CVES,
    DEFAULT_THREAT_INTEL_MAX_TECHNOLOGIES,
    DEFAULT_WORKSPACE_SOURCES,
    MAX_ARDOQ_ENVIRONMENTS,
    MAX_GTI_REQUEST_BUDGET,
    MAX_THREAT_INTEL_MAX_CVES,
    MAX_THREAT_INTEL_MAX_TECHNOLOGIES,
    STATE_FILENAME,
    WORKSPACE_ID_PATTERN,
    WORKSPACE_ID_SETTINGS,
    WORKSPACE_SETTING_SOURCES,
    FlowLogGroup,
    ReferenceType,
    RotationBounds,
    ServiceNowTables,
    canonical_layout,
    load_workspace_routes,
    parse_attribute_type_ids,
    parse_aws_regions,
    parse_bounded_int,
    parse_flow_log_groups,
    parse_gcp_flow_logs,
    parse_link_reference_type,
    parse_oci_flow_logs,
    parse_reference_ids,
    parse_reference_type,
    parse_report_names,
    parse_window_hours,
    parse_workspace_ids,
    servicenow_tables,
    signing_key,
)
from ardoq_sync.settings_sources import SecretsManager, SettingsSource
from ardoq_sync.store.sql_warehouse import validate_workspace_url
from ardoq_sync.utils.cribl import bulk_endpoint
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.security import sanitize_for_log, validate_url

# Optional base URLs, each validated when it is set.
_OPTIONAL_BASE_URLS: Tuple[str, ...] = (
    "COLLIBRA_BASE_URL",
    "ACE_BASE_URL",
    "ANSIBLE_AWX_URL",
    "VMWARE_VCENTER_URL",
    "SERVICENOW_INSTANCE_URL",
    "IRIUSRISK_BASE_URL",
    "JIRA_BASE_URL",
    "TERRAFORM_CLOUD_BASE_URL",
    "ENTRA_GRAPH_BASE_URL",
)
# Optional settings taken as they are read.
_OPTIONAL_TEXT: Tuple[str, ...] = (
    "AZURE_ARDOQ_WORKSPACE_ID",
    "AWS_ARDOQ_WORKSPACE_ID",
    "GCP_ARDOQ_WORKSPACE_ID",
    "OCI_ARDOQ_WORKSPACE_ID",
    "GITHUB_ARDOQ_WORKSPACE_ID",
    "GITHUB_API_TOKEN",
    "GITHUB_ORG_NAME",
    "ARCHITECTURE_AS_CODE_MANIFEST_PATH",
    "REFERENCE_PATTERNS_PATH",
    "ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID",
    "COLLIBRA_API_KEY",
    "COLLIBRA_ARDOQ_WORKSPACE_ID",
    "ACE_API_USER",
    "ACE_API_PASSWORD",
    "ACE_ARDOQ_WORKSPACE_ID",
    "B2BI_DB_CONNECTION_STRING",
    "B2BI_ARDOQ_WORKSPACE_ID",
    "ANSIBLE_AWX_TOKEN",
    "ANSIBLE_ARDOQ_WORKSPACE_ID",
    "VMWARE_API_USER",
    "AZURE_MIGRATE_SUBSCRIPTION_ID",
    "AZURE_MIGRATE_RESOURCE_GROUP",
    "VMWARE_API_PASSWORD",
    "VMWARE_API_TOKEN",
    "VMWARE_ARDOQ_WORKSPACE_ID",
    "SERVICENOW_CLIENT_ID",
    "SERVICENOW_CLIENT_SECRET",
    "SERVICENOW_API_TOKEN",
    "SERVICENOW_API_USER",
    "SERVICENOW_API_PASSWORD",
    "SERVICENOW_ARDOQ_WORKSPACE_ID",
    "LUCIDCHART_API_KEY",
    "LUCIDCHART_ARDOQ_WORKSPACE_ID",
    "JIRA_USER_EMAIL",
    "JIRA_API_TOKEN",
    "DATABRICKS_CLIENT_ID",
    "DATABRICKS_CLIENT_SECRET",
    "JIRA_ARDOQ_WORKSPACE_ID",
    "TERRAFORM_CLOUD_API_TOKEN",
    "TERRAFORM_CLOUD_ARDOQ_WORKSPACE_ID",
    "DATABRICKS_SOURCE_HOST",
    "DATABRICKS_SOURCE_CLIENT_ID",
    "DATABRICKS_SOURCE_CLIENT_SECRET",
    "DATABRICKS_ARDOQ_WORKSPACE_ID",
    "KUBERNETES_CLUSTERS",
    "KUBERNETES_ARDOQ_WORKSPACE_ID",
    "DATADOG_ORGANISATIONS",
    "RED_HAT_CLUSTER_MANAGER_CLIENT_ID",
    "RED_HAT_CLUSTER_MANAGER_CLIENT_SECRET",
    "IDENTITY_ARDOQ_WORKSPACE_ID",
    "PRODUCT_REFERENCE_PATH",
    "PRODUCT_REFERENCE_ARDOQ_WORKSPACE_ID",
    "ARCHITECTURE_SCORECARD_ARDOQ_WORKSPACE_ID",
    "IRIUSRISK_API_TOKEN",
    "IRIUSRISK_ARDOQ_WORKSPACE_ID",
    "GTI_API_KEY",
    "GTI_THREAT_PROFILE_ID",
    "SENTINEL_LOG_ANALYTICS_WORKSPACE_ID",
    "DATABRICKS_SQL_WAREHOUSE_ID",
    "UNITY_CATALOG_CATALOG",
    "UNITY_CATALOG_SCHEMA",
)
_LINK_REFERENCE_TYPES: Tuple[str, ...] = (
    "ARCHITECTURE_REPOSITORY_REFERENCE_TYPE",
    "ARCHITECTURE_THREAT_MODEL_REFERENCE_TYPE",
    "ARCHITECTURE_RUNTIME_REFERENCE_TYPE",
    "THREAT_ENGINE_REFERENCE_TYPE",
    "SERVICENOW_DISCOVERY_RUNTIME_REFERENCE_TYPE",
    "SERVICENOW_DOG_TAG_APP_REFERENCE_TYPE",
    "SERVICENOW_DOG_TAG_TECH_PRODUCT_REFERENCE_TYPE",
    "TERRAFORM_CLOUD_MANAGED_REFERENCE_TYPE",
    "KUBERNETES_CLOUD_REFERENCE_TYPE",
    "AWS_IAM_RESOURCE_REFERENCE_TYPE",
    "GCP_IDENTITY_RESOURCE_REFERENCE_TYPE",
    "OCI_IDENTITY_RESOURCE_REFERENCE_TYPE",
    "LUCIDCHART_DESIGN_REFERENCE_TYPE",
)
_THREAT_INTEL_REFERENCE_TYPES: Tuple[str, ...] = (
    "THREAT_INTEL_REFERENCE_TYPE_AFFECTS",
    "THREAT_INTEL_REFERENCE_TYPE_TARGETS",
    "THREAT_INTEL_REFERENCE_TYPE_USES",
)


def _no_entries() -> Mapping[Any, Any]:
    return MappingProxyType({})


def _is_frozen(value: object) -> bool:
    return isinstance(value, (MappingProxyType, tuple, frozenset, str, bytes))


def _is_mutable(value: object) -> bool:
    return isinstance(value, (dict, list, set))


def _is_mapping(value: object) -> TypeGuard[Mapping[Any, Any]]:
    return isinstance(value, Mapping)


def _is_list(value: object) -> TypeGuard[List[Any]]:
    return isinstance(value, list)


def _is_set(value: object) -> TypeGuard[Set[Any]]:
    return isinstance(value, set)


def _is_plain_tuple(value: object) -> TypeGuard[Tuple[Any, ...]]:
    """A tuple that is not a named tuple, which is a value of its own."""
    named = hasattr(value, "_fields")
    return isinstance(value, tuple) and not named


def frozen(value: object) -> Any:
    """``value`` with every mapping in it a read-only view and every list a tuple.
    What is already frozen is returned as it is, so freezing twice costs nothing."""
    if _is_frozen(value):
        return value
    if _is_mapping(value):
        return MappingProxyType({key: frozen(item) for key, item in value.items()})
    if _is_list(value):
        return tuple(frozen(item) for item in value)
    if _is_set(value):
        return frozenset(value)
    return value


def thawed(value: object) -> Any:
    """A copy of a frozen ``value`` as plain dictionaries and lists, for a caller
    that serialises it or hands it to code that builds on its own copy."""
    if _is_mapping(value):
        return {key: thawed(item) for key, item in value.items()}
    if _is_plain_tuple(value):
        return [thawed(item) for item in value]
    return value


@dataclass(frozen=True)
class EngineSettings:
    """Every setting of one sync run. Built by ``from_sources``; never changed."""

    _log: ClassVar[logging.Logger] = logging.getLogger(f"{__name__}.EngineSettings")

    entrio_api_key: str = field(default="", repr=False)
    entrio_base_url: str = ""

    # Where the model is published: Ardoq, or nowhere (ADR 0072). With no
    # target no Ardoq address or token is read and no environment exists.
    publish_target: str = TARGET_ARDOQ
    ardoq_base_url: str = ""
    ardoq_api_token: str = field(default="", repr=False)
    ardoq_org_label: Optional[str] = None
    # Operations per batch request, and the pause between requests, in milliseconds.
    ardoq_batch_size: int = 500
    ardoq_batch_delay_ms: int = 200
    # Priority -> that environment's URL, token and organisation label.
    ardoq_environments: Mapping[int, Mapping[str, Optional[str]]] = field(
        default_factory=_no_entries, repr=False
    )
    # The key the deployment's masked Ardoq environments are sent pseudonyms
    # with (ADR 0061). Kept out of repr with the tokens.
    ardoq_masking_key: Optional[str] = field(default=None, repr=False)
    # The public domains, beyond those built in, whose hosts masking keeps as
    # they are written; the published views read the same setting.
    ardoq_masking_public_domains: Tuple[str, ...] = ()
    # Why the setting of those domains was left out, where it was: a run with
    # environment masking on refuses it (``masking.policy``), one with the
    # feature off goes on without it. The message never repeats the value.
    ardoq_masking_public_domains_fault: Optional[str] = None
    # Priority -> configured workspace ID -> that environment's own ID, where it differs.
    ardoq_workspace_routes: Mapping[int, Mapping[str, str]] = field(default_factory=_no_entries)
    ardoq_workspace_id: str = ""
    ardoq_component_type_id: str = ""
    ardoq_reference_type_contains: ReferenceType = DEFAULT_REF_TYPE_CONTAINS
    ardoq_reference_type_connects: ReferenceType = DEFAULT_REF_TYPE_CONNECTS
    # Optional: without it, ConformsTo references are skipped with a warning.
    ardoq_reference_type_conforms_to: Optional[ReferenceType] = None
    calm_reference_type_uses: ReferenceType = DEFAULT_REF_TYPE_USES
    calm_reference_type_flows_to: ReferenceType = DEFAULT_REF_TYPE_FLOWS_TO
    # The references of the cloud network model (ADR 0060): each a numeric ID
    # or a label, the type's default name unless set.
    cloud_network_reference_type_located_in: ReferenceType = REFERENCE_LOCATED_IN
    cloud_network_reference_type_peers_with: ReferenceType = REFERENCE_PEERS_WITH
    cloud_network_reference_type_attached_to: ReferenceType = REFERENCE_ATTACHED_TO
    cloud_network_reference_type_routes_through: ReferenceType = REFERENCE_ROUTES_THROUGH
    cloud_network_reference_type_governed_by: ReferenceType = REFERENCE_GOVERNED_BY
    # The reference from a VMware server to each server it calls, as Azure
    # Migrate's dependency analysis records them (ADR 0064): a numeric ID or a
    # label, Depends On unless set. None in the settings the Ardoq clients take
    # while the dependencies' flag is off: no type is then the source's own.
    vmware_dependency_reference_type: Optional[ReferenceType] = DEPENDENCY_REFERENCE_NAME
    # The reference from a ServiceNow architecture decision to what it governs
    # (ADR 0084), as the one above: Governs unless set, and None while the
    # decisions' flag is off.
    servicenow_decision_reference_type: Optional[ReferenceType] = GOVERNS_REFERENCE_NAME

    dbfs_base_path: str = ""
    state_file: str = ""

    azure_ardoq_workspace_id: Optional[str] = None
    aws_ardoq_workspace_id: Optional[str] = None
    aws_additional_regions: Tuple[str, ...] = ()
    # Where the connections of cloud workloads are read from (ADR 0080, ADR
    # 0089): the Log Analytics workspaces that hold application telemetry and
    # those that hold traffic analytics, the log groups that hold VPC flow logs
    # of AWS, the BigQuery datasets linked to the log buckets that hold those of
    # Google Cloud, and the logs that hold VCN flow logs. A kind with none is
    # not read.
    azure_telemetry_workspace_ids: Tuple[str, ...] = ()
    azure_traffic_workspace_ids: Tuple[str, ...] = ()
    aws_flow_log_groups: Tuple[FlowLogGroup, ...] = ()
    gcp_flow_log_datasets: Tuple[Dataset, ...] = ()
    oci_flow_logs: Tuple[OciLog, ...] = ()
    cloud_connections_window_hours: int = DEFAULT_WINDOW_HOURS
    gcp_ardoq_workspace_id: Optional[str] = None
    oci_ardoq_workspace_id: Optional[str] = None
    github_ardoq_workspace_id: Optional[str] = None

    github_api_token: Optional[str] = field(default=None, repr=False)
    github_org_name: Optional[str] = None

    architecture_as_code_manifest_path: Optional[str] = None
    reference_patterns_path: Optional[str] = None
    architecture_as_code_ardoq_workspace_id: Optional[str] = None

    collibra_base_url: Optional[str] = None
    collibra_api_key: Optional[str] = field(default=None, repr=False)
    collibra_ardoq_workspace_id: Optional[str] = None
    # Attribute types holding an asset's data sensitivity; empty means none is read.
    collibra_sensitivity_attribute_type_ids: Tuple[str, ...] = ()
    collibra_dog_tag_attribute_type_ids: Tuple[str, ...] = ()
    # Which relation types are read and what each means (ADR 0073); empty reads none.
    collibra_relation_types: Tuple[RelationRule, ...] = DEFAULT_RELATION_RULES

    ace_base_url: Optional[str] = None
    ace_api_user: Optional[str] = None
    ace_api_password: Optional[str] = field(default=None, repr=False)
    ace_ardoq_workspace_id: Optional[str] = None

    b2bi_db_connection_string: Optional[str] = field(default=None, repr=False)
    b2bi_ardoq_workspace_id: Optional[str] = None

    ansible_awx_url: Optional[str] = None
    ansible_awx_token: Optional[str] = field(default=None, repr=False)
    ansible_ardoq_workspace_id: Optional[str] = None

    vmware_vcenter_url: Optional[str] = None
    vmware_api_user: Optional[str] = None
    vmware_api_password: Optional[str] = field(default=None, repr=False)
    vmware_api_token: Optional[str] = field(default=None, repr=False)
    vmware_ardoq_workspace_id: Optional[str] = None
    # The subscription, and optionally the one resource group, whose Azure
    # Migrate projects hold the VMware estate's discovery (ADR 0064). Read as
    # the process's own Azure identity; no credential is configured for it.
    azure_migrate_subscription_id: Optional[str] = None
    azure_migrate_resource_group: Optional[str] = None

    # One of OAuth client credentials, a bearer token, or a user and password.
    servicenow_instance_url: Optional[str] = None
    servicenow_client_id: Optional[str] = None
    servicenow_client_secret: Optional[str] = field(default=None, repr=False)
    servicenow_api_token: Optional[str] = field(default=None, repr=False)
    servicenow_api_user: Optional[str] = None
    servicenow_api_password: Optional[str] = field(default=None, repr=False)
    servicenow_ardoq_workspace_id: Optional[str] = None
    servicenow_tables: ServiceNowTables = ServiceNowTables()
    # How names are exchanged with Entrio and written back to ServiceNow (ADR 0059).
    entrio_enrichment: EntrioEnrichmentSettings = EntrioEnrichmentSettings()

    # A static Lucid API key with the DocumentReadonly grant (ADR 0026).
    lucidchart_api_key: Optional[str] = field(default=None, repr=False)
    lucidchart_base_url: str = DEFAULT_LUCIDCHART_BASE_URL
    lucidchart_ardoq_workspace_id: Optional[str] = None

    # A Jira Cloud site, with the address and API token of an account that may
    # browse its projects (ADR 0034).
    jira_base_url: Optional[str] = None
    jira_user_email: Optional[str] = None
    jira_api_token: Optional[str] = field(default=None, repr=False)
    jira_ardoq_workspace_id: Optional[str] = None

    # HCP Terraform, or a Terraform Enterprise host, with a token that may read
    # the organisations to show; the source is declared in a mapping file (ADR 0041).
    terraform_cloud_base_url: Optional[str] = None
    terraform_cloud_api_token: Optional[str] = field(default=None, repr=False)
    terraform_cloud_ardoq_workspace_id: Optional[str] = None

    # A Databricks workspace read as a source, on any cloud, and the service
    # principal that reads it; without one an Azure workspace is read as the
    # process's own identity (ADR 0035). Not the workspace the sync itself runs in.
    databricks_source_host: Optional[str] = None
    databricks_source_client_id: Optional[str] = None
    databricks_source_client_secret: Optional[str] = field(default=None, repr=False)
    databricks_ardoq_workspace_id: Optional[str] = None

    # The Kubernetes clusters read as a source: a JSON array naming each cluster,
    # its API server, a read-only service account's token and the certificate
    # authority of the server's certificate (ADR 0036).
    kubernetes_clusters: Optional[str] = field(default=None, repr=False)
    kubernetes_ardoq_workspace_id: Optional[str] = None
    # The Datadog organisations asked which service called which: a JSON array
    # naming each, its site, a token that reads traces alone and the clusters
    # that report to it (ADR 0089).
    datadog_organisations: Optional[str] = field(default=None, repr=False)
    # The Red Hat service account that reads Red Hat's cluster manager for the
    # organisation's clusters of its service on AWS (ADR 0063).
    red_hat_cluster_manager_client_id: Optional[str] = field(default=None, repr=False)
    red_hat_cluster_manager_client_secret: Optional[str] = field(default=None, repr=False)

    # Microsoft Entra ID read as a source through Microsoft Graph, as the
    # process's own Azure identity (ADR 0047). The base URL is set only for a
    # national cloud; without it the global service is read.
    entra_graph_base_url: Optional[str] = None
    identity_ardoq_workspace_id: Optional[str] = None

    # The product reference: the folder of its capability library, without which
    # every product is drawn at level 1, and its workspace (ADR 0037).
    product_reference_path: Optional[str] = None
    product_reference_ardoq_workspace_id: Optional[str] = None

    # The workspace of the application scorecards (ADR 0050).
    architecture_scorecard_ardoq_workspace_id: Optional[str] = None

    hmac_salt_key: Optional[str] = field(default=None, repr=False)
    # Signs the canonical model's evidence when the sync runs its tasks; the canonical
    # job takes its own from its secret scope. Never the sync's HMAC_SALT_KEY.
    canonical_evidence_signing_key: Optional[str] = field(default=None, repr=False)

    iriusrisk_base_url: Optional[str] = None
    iriusrisk_api_token: Optional[str] = field(default=None, repr=False)
    iriusrisk_ardoq_workspace_id: Optional[str] = None
    # Project referenceIds whose threat models are synced as a tree; empty means none.
    iriusrisk_projects: Tuple[str, ...] = ()

    gti_api_key: Optional[str] = field(default=None, repr=False)
    gti_threat_profile_id: Optional[str] = None
    gti_request_budget: int = DEFAULT_GTI_REQUEST_BUDGET
    # What one enrichment looks up, at most; the rest is reported as partial (ADR 0032).
    threat_intel_max_technologies: int = DEFAULT_THREAT_INTEL_MAX_TECHNOLOGIES
    threat_intel_max_cves: int = DEFAULT_THREAT_INTEL_MAX_CVES
    sentinel_log_analytics_workspace_id: Optional[str] = None
    sentinel_lookback_days: int = DEFAULT_SENTINEL_LOOKBACK_DAYS
    threat_intel_reference_type_affects: ReferenceType = DEFAULT_REF_TYPE_CONNECTS
    threat_intel_reference_type_targets: ReferenceType = DEFAULT_REF_TYPE_CONNECTS
    threat_intel_reference_type_uses: ReferenceType = DEFAULT_REF_TYPE_CONNECTS
    # Numeric only, with no fallback: reconciliation deletes links of this type, so it
    # must be a type used for nothing else.
    architecture_repository_reference_type: Optional[int] = None
    architecture_threat_model_reference_type: Optional[int] = None
    # Runtime-bound architecture nodes to the discovered resources they are.
    architecture_runtime_reference_type: Optional[int] = None
    # Threat-engine matches, from the IriusRisk knowledge-base threat to the resource.
    threat_engine_reference_type: Optional[int] = None
    # From ServiceNow: Discovery CIs to the components they are, and Business
    # Applications and Technology Products to what carries their dog-tag.
    servicenow_discovery_runtime_reference_type: Optional[int] = None
    servicenow_dog_tag_app_reference_type: Optional[int] = None
    servicenow_dog_tag_tech_product_reference_type: Optional[int] = None
    # From HCP Terraform: a managed resource to the cloud resource it is (ADR 0042).
    terraform_cloud_managed_reference_type: Optional[int] = None
    # From Kubernetes: a cluster to the cloud resources it runs on (ADR 0052).
    kubernetes_cloud_reference_type: Optional[int] = None
    # From AWS IAM: a role to the resources that run as it (ADR 0054).
    aws_iam_resource_reference_type: Optional[int] = None
    # From Google Cloud identity: a service account to the resources that run as it (ADR 0055).
    gcp_identity_resource_reference_type: Optional[int] = None
    # From Oracle Cloud identity: a dynamic group to the resources it admits (ADR 0056).
    oci_identity_resource_reference_type: Optional[int] = None
    # From a design element to the application, product or resource it designs (ADR 0065).
    lucidchart_design_reference_type: Optional[int] = None
    # The report names the Ardoq readiness check expects; empty means the blueprint's.
    ardoq_expected_reports: Tuple[str, ...] = ()

    databricks_host: Optional[str] = None
    # A workspace service principal's OAuth client, for a workspace outside Azure;
    # unset, an Azure workspace takes the process's own identity (ADR 0035).
    databricks_client_id: Optional[str] = None
    databricks_client_secret: Optional[str] = field(default=None, repr=False)
    databricks_sql_warehouse_id: Optional[str] = None
    unity_catalog_catalog: Optional[str] = None
    unity_catalog_schema: Optional[str] = None

    canonical_schemas: CanonicalSchemas = CanonicalSchemas()
    canonical_execution: str = EXECUTION_SYNC
    canonical_stage_path: Optional[str] = None
    databricks_dlt_pipeline_id: Optional[str] = None
    canonical_stale_discovery_days: int = DEFAULT_STALE_DISCOVERY_DAYS
    canonical_rotation: RotationBounds = RotationBounds()
    # The masking of the published views, where a secret is named for it (ADR 0061).
    read_model_masking: Optional[ViewMasking] = None
    canonical_survivorship_registry: Mapping[str, Tuple[str, ...]] = field(
        default_factory=_no_entries
    )
    canonical_match_registry: Mapping[str, Mapping[str, Any]] = field(default_factory=_no_entries)

    cribl_ingest_url: Optional[str] = None
    cribl_auth_token: Optional[str] = field(default=None, repr=False)
    cribl_log_level: int = logging.INFO

    type_registry: Mapping[str, Any] = field(default_factory=_no_entries)
    attribute_registry: Mapping[str, str] = field(default_factory=_no_entries)
    # ATTRIBUTE_REGISTRY keys that are built-in defaults the published registry does
    # not restate; their fields are published only where a workspace model has them.
    attribute_registry_defaults: FrozenSet[str] = frozenset()
    # (source, ATTRIBUTE_REGISTRY key) of a default a source writes only with a
    # flag that is off this run: the sync does not own its field on that source.
    attribute_carriers_withheld: FrozenSet[Tuple[str, str]] = frozenset()
    threat_registry: Mapping[str, str] = field(default_factory=_no_entries)
    ardoq_fallback_component_type_id: str = ""

    # Where a setting read on demand comes from: the cloud SDK credentials, which
    # are read only by a connector that is switched on. Not part of the value.
    secrets: Optional[SecretsManager] = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        for spec in fields(self):
            value: object = getattr(self, spec.name)
            if _is_mutable(value):
                object.__setattr__(self, spec.name, frozen(value))

    @classmethod
    def from_sources(
        cls,
        secrets_manager: Optional[SecretsManager] = None,
        registry_manager: Optional[RegistryManager] = None,
    ) -> "EngineSettings":
        """Reads and validates every setting from ``secrets_manager`` (APIM by
        default) and the registries. A secret that cannot be read, or a setting
        that is refused, raises before any value exists, so no caller ever holds
        settings that are half new and half old."""
        s = secrets_manager or SecretsManager()
        registry = registry_manager or RegistryManager(s)
        values: Dict[str, Any] = {
            "secrets": s,
            "type_registry": registry.type_registry,
            "attribute_registry": registry.attribute_registry,
            "attribute_registry_defaults": registry.attribute_defaults,
            "threat_registry": registry.threat_registry,
            "canonical_survivorship_registry": registry.canonical_survivorship_registry,
            "canonical_match_registry": registry.canonical_match_registry,
        }
        values.update(_core_settings(s))
        values.update(_source_settings(s))
        for key in WORKSPACE_ID_SETTINGS:
            # Workspace IDs are path segments of Ardoq requests, as their overrides are.
            value = values[key.lower()]
            if value and not WORKSPACE_ID_PATTERN.fullmatch(value):
                raise ConfigurationError(f"{key} must be 1-128 letters, digits, '-' or '_'.")
            if not value and values["publish_target"] == TARGET_NONE:
                # A source that needs a workspace only to push is still read:
                # its setting reads as a name that is the address of nothing.
                values[key.lower()] = unpublished_workspace(key)
        values["ardoq_workspace_routes"] = load_workspace_routes(
            s,
            {key: values[key.lower()] for key in WORKSPACE_ID_SETTINGS},
            values["ardoq_environments"],
        )
        values["ardoq_masking_key"] = masking_key(s)
        (
            values["ardoq_masking_public_domains"],
            values["ardoq_masking_public_domains_fault"],
        ) = _masking_public_domains(s)
        values.update(_threat_intel_settings(s, values["ardoq_reference_type_connects"]))
        values.update(_canonical_settings(s, values["unity_catalog_schema"]))
        values.update(_log_forwarding_settings(s))
        _refuse_shared_reference_types(values)
        cls._log.info("Engine settings loaded - all secrets read from APIM.")
        return cls(**values)

    @property
    def publishes_to_ardoq(self) -> bool:
        """Whether this deployment publishes its model to Ardoq, which it does
        unless its publishing target is none (ADR 0072)."""
        return self.publish_target != TARGET_NONE

    @classmethod
    def load_log_forwarding(cls, source: Optional[SettingsSource] = None) -> "EngineSettings":
        """Only the Cribl settings, for a process that does not run a full sync:
        from APIM, or from ``source`` (such as the canonical job's environment)."""
        return cls(**_log_forwarding_settings(source or SecretsManager()))

    def get(self, key: str, default: Optional[str] = None, required: bool = False) -> Optional[str]:
        """A setting read on demand from the source these settings were built from."""
        if self.secrets is None:
            raise ConfigurationError(
                "Settings must be loaded from a source before one is read on demand."
            )
        return self.secrets.get_secret(key, default, required)

    def describe_provider(self) -> Dict[str, str]:
        """Non-sensitive summary of the secret provider, for diagnostics."""
        if self.secrets is None:
            return {"provider": "none", "apim_service": "N/A", "resource_group": "N/A"}
        return {
            "provider": type(self.secrets).__name__,
            "apim_service": self.secrets.service_name or "N/A",
            "resource_group": self.secrets.resource_group or "N/A",
        }

    def workspace_routes(self, priority: int) -> Dict[str, str]:
        """The configured workspace IDs environment ``priority`` knows by other IDs."""
        return dict(self.ardoq_workspace_routes.get(priority, {}))

    def sources_in_workspace(self, workspace_id: str, priority: Optional[int] = None) -> Set[str]:
        """The sources configured to push to ``workspace_id``, as environment
        ``priority`` knows it (its own ID for a configured one, when it has one)."""
        routes = self.workspace_routes(priority) if priority is not None else {}
        found: Set[str] = set()
        for setting, sources in WORKSPACE_SETTING_SOURCES.items():
            for source in sources:
                configured = getattr(self, setting.lower(), None)
                if not configured and source in DEFAULT_WORKSPACE_SOURCES:
                    configured = self.ardoq_workspace_id
                if configured and workspace_id in (configured, routes.get(configured)):
                    found.add(source)
        return found

    def workspace_known_as(self, workspace_id: str, priority: Optional[int] = None) -> Set[str]:
        """Every ID ``workspace_id`` goes by: itself, and each configured ID
        that environment ``priority`` knows by it. What the sync state keeps
        by workspace, it keeps by the configured one."""
        routes = self.workspace_routes(priority) if priority is not None else {}
        return {workspace_id, *(at for at, known in routes.items() if known == workspace_id)}


SETTING_NAMES: FrozenSet[str] = frozenset(
    spec.name.upper() for spec in fields(EngineSettings) if spec.name != "secrets"
)


def _optional_url(s: SettingsSource, key: str) -> Optional[str]:
    value = s.get_secret(key)
    return validate_url(value, key, allow_query=False) if value else value


def _ardoq_environments(
    s: SettingsSource, base_url: str, token: str, org_label: Optional[str]
) -> Dict[int, Dict[str, Optional[str]]]:
    """The priority-keyed Ardoq environment map (ARDOQ_BASE_URL_1..N)."""
    environments: Dict[int, Dict[str, Optional[str]]] = {}
    for i in range(1, MAX_ARDOQ_ENVIRONMENTS + 1):
        url_key = f"ARDOQ_BASE_URL_{i}"
        url = s.get_secret(url_key)
        if not url:
            continue
        url = validate_url(url, url_key, allow_query=False)
        environment_token = s.get_secret(f"ARDOQ_API_TOKEN_{i}") or token
        if not environment_token:
            raise ConfigurationError(f"Missing API token for {url_key}")
        environments[i] = {
            "url": url.rstrip("/"),
            "token": environment_token,
            "org_label": s.get_secret(f"ARDOQ_ORG_LABEL_{i}") or org_label,
        }
    if not environments:
        if not (base_url and token):
            raise ConfigurationError("No Ardoq Environment URLs found.")
        environments[DEFAULT_ARDOQ_ENVIRONMENT_ID] = {
            "url": base_url.rstrip("/"),
            "token": token,
            "org_label": org_label,
        }
    return environments


def _masking_public_domains(s: SettingsSource) -> Tuple[Tuple[str, ...], Optional[str]]:
    """The public domains masking keeps, and why the setting was left out
    where it was. Whether a value masking cannot use matters is decided with
    the feature's flag, which is read when the clients are built: with the
    feature off the value is reported and left out, so the load goes on; with
    it on the run is refused (``masking.policy.environment_masking``)."""
    try:
        return public_domains(s.get_secret(PUBLIC_DOMAINS_SETTING)), None
    except ConfigurationError as error:
        logging.getLogger(__name__).warning(
            "Left out, and refused where environment masking is on: %s",
            sanitize_for_log(error),
        )
        return (), str(error)


def _ardoq_settings(s: SecretsManager) -> Dict[str, Any]:
    """The Ardoq environments, the default workspace and the component type of
    a deployment that publishes to Ardoq: each is needed to start."""
    values: Dict[str, Any] = {}
    base_url = s.get_secret("ARDOQ_BASE_URL") or ""
    if base_url:
        base_url = validate_url(base_url, "ARDOQ_BASE_URL", allow_query=False)
    token = s.get_secret("ARDOQ_API_TOKEN") or ""
    org_label = s.get_secret("ARDOQ_ORG_LABEL")
    values.update(
        ardoq_base_url=base_url,
        ardoq_api_token=token,
        ardoq_org_label=org_label,
        ardoq_batch_size=parse_bounded_int(
            s.get_secret("ARDOQ_BATCH_SIZE"), 500, "ARDOQ_BATCH_SIZE", 10, 5000
        ),
        ardoq_batch_delay_ms=parse_bounded_int(
            s.get_secret("ARDOQ_BATCH_DELAY_MS"), 200, "ARDOQ_BATCH_DELAY_MS", 0, 10_000
        ),
        ardoq_environments=_ardoq_environments(s, base_url, token, org_label),
    )
    values["ardoq_workspace_id"] = s.require_secret("ARDOQ_WORKSPACE_ID")
    component_type = s.require_secret("ARDOQ_COMPONENT_TYPE_ID")
    values["ardoq_component_type_id"] = component_type
    values["ardoq_fallback_component_type_id"] = (
        s.get_secret("ARDOQ_FALLBACK_COMPONENT_TYPE_ID", default=component_type) or component_type
    )
    return values


def _unpublished_settings(s: SecretsManager) -> Dict[str, Any]:
    """The same settings for a deployment that publishes nowhere (ADR 0072).
    No Ardoq address, token or organisation label is read, so the process
    holds none and no environment exists. The default workspace and the
    component type may be absent; the batch settings are still held to their
    bounds, so a value that would be refused later is refused now."""
    component_type = s.get_secret("ARDOQ_COMPONENT_TYPE_ID") or ""
    return {
        "ardoq_environments": {},
        "ardoq_batch_size": parse_bounded_int(
            s.get_secret("ARDOQ_BATCH_SIZE"), 500, "ARDOQ_BATCH_SIZE", 10, 5000
        ),
        "ardoq_batch_delay_ms": parse_bounded_int(
            s.get_secret("ARDOQ_BATCH_DELAY_MS"), 200, "ARDOQ_BATCH_DELAY_MS", 0, 10_000
        ),
        "ardoq_workspace_id": s.get_secret("ARDOQ_WORKSPACE_ID") or "",
        "ardoq_component_type_id": component_type,
        "ardoq_fallback_component_type_id": (
            s.get_secret("ARDOQ_FALLBACK_COMPONENT_TYPE_ID", default=component_type)
            or component_type
        ),
    }


def _core_settings(s: SecretsManager) -> Dict[str, Any]:
    """Entrio, Ardoq and the storage path: what every run needs."""
    values: Dict[str, Any] = {
        "entrio_api_key": s.require_secret("ENTRIO_API_KEY"),
        "entrio_base_url": validate_url(
            s.require_secret("ENTRIO_BASE_URL"), "ENTRIO_BASE_URL", allow_query=False
        ),
    }
    # Read first: it decides what the rest of the start needs (ADR 0072).
    target = parse_publish_target(s.get_secret(PUBLISH_TARGET_SETTING))
    values["publish_target"] = target
    if target == TARGET_NONE:
        values.update(_unpublished_settings(s))
    else:
        values.update(_ardoq_settings(s))
    values["ardoq_reference_type_contains"] = parse_reference_type(
        s.get_secret("ARDOQ_REFERENCE_TYPE_CONTAINS"),
        DEFAULT_REF_TYPE_CONTAINS,
        "ARDOQ_REFERENCE_TYPE_CONTAINS",
    )
    values["ardoq_reference_type_connects"] = parse_reference_type(
        s.get_secret("ARDOQ_REFERENCE_TYPE_CONNECTS"),
        DEFAULT_REF_TYPE_CONNECTS,
        "ARDOQ_REFERENCE_TYPE_CONNECTS",
    )
    conforms_to = s.get_secret("ARDOQ_REFERENCE_TYPE_CONFORMS_TO")
    values["ardoq_reference_type_conforms_to"] = (
        parse_reference_type(
            conforms_to, DEFAULT_REF_TYPE_CONNECTS, "ARDOQ_REFERENCE_TYPE_CONFORMS_TO"
        )
        if conforms_to and conforms_to.strip()
        else None
    )
    values["calm_reference_type_uses"] = parse_reference_type(
        s.get_secret("CALM_REFERENCE_TYPE_USES"),
        DEFAULT_REF_TYPE_USES,
        "CALM_REFERENCE_TYPE_USES",
    )
    values["calm_reference_type_flows_to"] = parse_reference_type(
        s.get_secret("CALM_REFERENCE_TYPE_FLOWS_TO"),
        DEFAULT_REF_TYPE_FLOWS_TO,
        "CALM_REFERENCE_TYPE_FLOWS_TO",
    )
    for name, setting in (
        *NETWORK_REFERENCE_SETTINGS.items(),
        (DEPENDENCY_REFERENCE_NAME, DEPENDENCY_REFERENCE_SETTING),
        (GOVERNS_REFERENCE_NAME, GOVERNS_REFERENCE_SETTING),
    ):
        values[setting] = parse_reference_type(s.get_secret(setting.upper()), name, setting.upper())
    dbfs_base_path = s.require_secret("DBFS_BASE_PATH")
    values["dbfs_base_path"] = dbfs_base_path
    values["state_file"] = os.path.join(dbfs_base_path, STATE_FILENAME)
    return values


def _refuse_shared_reference_types(values: Mapping[str, Any]) -> None:
    """A reference of the network model is removed when the tree stops stating
    it (ADR 0060), so each of its types must be its own: not the type of the
    references every tree is built from (parents, connections, conformance),
    not that of any other relationship or link the sync writes, and not that
    of another reference of the model, whose listing may have been refused
    when its own was not. The type of a VMware server's dependencies and that
    of what a decision governs are the sync's own only with their flags on, and
    are checked then (``sync/gated_defaults.py``)."""
    network = set(NETWORK_REFERENCE_SETTINGS.values())
    others = {
        name: held
        for name, held in values.items()
        if "reference_type" in name
        and held is not None
        and name not in (DEPENDENCY_REFERENCE_SETTING, GOVERNS_REFERENCE_SETTING)
    }
    for setting in sorted(network):
        for other in sorted(others):
            if other != setting and str(values.get(setting)) == str(others[other]):
                raise ConfigurationError(
                    f"{setting.upper()} must not be the reference type of {other.upper()}: "
                    "the network model removes its own references when a tree no longer "
                    "states them, and would take the others for them."
                )


def _source_settings(s: SecretsManager) -> Dict[str, Any]:
    """The optional sources, Unity Catalog and the signing keys."""
    values: Dict[str, Any] = {key.lower(): s.get_secret(key) for key in _OPTIONAL_TEXT}
    for key in _OPTIONAL_BASE_URLS:
        values[key.lower()] = _optional_url(s, key)
    for key in ("COLLIBRA_SENSITIVITY_ATTRIBUTE_TYPE_IDS", "COLLIBRA_DOG_TAG_ATTRIBUTE_TYPE_IDS"):
        values[key.lower()] = parse_attribute_type_ids(s.get_secret(key), key)
    values["collibra_relation_types"] = parse_relation_rules(
        s.get_secret("COLLIBRA_RELATION_TYPES"), "COLLIBRA_RELATION_TYPES"
    )
    values["servicenow_tables"] = servicenow_tables(s)
    values["entrio_enrichment"] = entrio_enrichment_settings(s)
    values["aws_additional_regions"] = parse_aws_regions(
        s.get_secret("AWS_ADDITIONAL_REGIONS"), "AWS_ADDITIONAL_REGIONS"
    )
    for key in ("AZURE_TELEMETRY_WORKSPACE_IDS", "AZURE_TRAFFIC_WORKSPACE_IDS"):
        values[key.lower()] = parse_workspace_ids(s.get_secret(key), key)
    values["aws_flow_log_groups"] = parse_flow_log_groups(
        s.get_secret("AWS_FLOW_LOG_GROUPS"), "AWS_FLOW_LOG_GROUPS"
    )
    values["gcp_flow_log_datasets"] = parse_gcp_flow_logs(
        s.get_secret("GCP_FLOW_LOG_DATASETS"), "GCP_FLOW_LOG_DATASETS"
    )
    values["oci_flow_logs"] = parse_oci_flow_logs(s.get_secret("OCI_FLOW_LOGS"), "OCI_FLOW_LOGS")
    values["cloud_connections_window_hours"] = parse_window_hours(
        s.get_secret("CLOUD_CONNECTIONS_WINDOW_HOURS"), "CLOUD_CONNECTIONS_WINDOW_HOURS"
    )
    values["lucidchart_base_url"] = validate_url(
        s.get_secret("LUCIDCHART_BASE_URL") or DEFAULT_LUCIDCHART_BASE_URL,
        "LUCIDCHART_BASE_URL",
        allow_query=False,
    )
    values["hmac_salt_key"] = signing_key(s.get_secret("HMAC_SALT_KEY"), "HMAC_SALT_KEY")
    values["canonical_evidence_signing_key"] = signing_key(
        s.get_secret("CANONICAL_EVIDENCE_SIGNING_KEY"), "CANONICAL_EVIDENCE_SIGNING_KEY"
    )
    values["iriusrisk_projects"] = parse_reference_ids(
        s.get_secret("IRIUSRISK_PROJECTS"), "IRIUSRISK_PROJECTS"
    )
    values["ardoq_expected_reports"] = parse_report_names(
        s.get_secret("ARDOQ_EXPECTED_REPORTS"), "ARDOQ_EXPECTED_REPORTS"
    )
    host = s.get_secret("DATABRICKS_HOST")
    values["databricks_host"] = validate_workspace_url(host) if host else None
    return values


def _threat_intel_settings(s: SettingsSource, connects: ReferenceType) -> Dict[str, Any]:
    """Optional GTI and Sentinel settings and the link reference types; each
    provider is also gated by a feature flag."""
    values: Dict[str, Any] = {
        "gti_request_budget": parse_bounded_int(
            s.get_secret("GTI_REQUEST_BUDGET"),
            DEFAULT_GTI_REQUEST_BUDGET,
            "GTI_REQUEST_BUDGET",
            1,
            MAX_GTI_REQUEST_BUDGET,
        ),
        "threat_intel_max_technologies": parse_bounded_int(
            s.get_secret("THREAT_INTEL_MAX_TECHNOLOGIES"),
            DEFAULT_THREAT_INTEL_MAX_TECHNOLOGIES,
            "THREAT_INTEL_MAX_TECHNOLOGIES",
            1,
            MAX_THREAT_INTEL_MAX_TECHNOLOGIES,
        ),
        "threat_intel_max_cves": parse_bounded_int(
            s.get_secret("THREAT_INTEL_MAX_CVES"),
            DEFAULT_THREAT_INTEL_MAX_CVES,
            "THREAT_INTEL_MAX_CVES",
            1,
            MAX_THREAT_INTEL_MAX_CVES,
        ),
        "sentinel_lookback_days": parse_bounded_int(
            s.get_secret("SENTINEL_LOOKBACK_DAYS"),
            DEFAULT_SENTINEL_LOOKBACK_DAYS,
            "SENTINEL_LOOKBACK_DAYS",
            1,
            MAX_SENTINEL_LOOKBACK_DAYS,
        ),
    }
    for key in _THREAT_INTEL_REFERENCE_TYPES:
        values[key.lower()] = parse_reference_type(s.get_secret(key), connects, key)
    for key in _LINK_REFERENCE_TYPES:
        values[key.lower()] = parse_link_reference_type(s.get_secret(key), key)
    return values


def _canonical_settings(s: SettingsSource, unity_catalog_schema: Optional[str]) -> Dict[str, Any]:
    """Optional canonical data model settings (``canonical_layout``); also gated by
    a feature flag."""
    layout = canonical_layout(s, unity_catalog_schema)
    stage_path: Optional[str] = (s.get_secret("CANONICAL_STAGE_PATH") or "").strip() or None
    if stage_path is not None and (
        not stage_path.startswith("/") or stage_path.endswith("/") or ".." in stage_path.split("/")
    ):
        raise ConfigurationError(
            "CANONICAL_STAGE_PATH must be an absolute POSIX path without '..' or a trailing slash."
        )
    return {
        "canonical_schemas": layout.schemas,
        "canonical_execution": layout.execution,
        "databricks_dlt_pipeline_id": layout.pipeline_id,
        "canonical_stale_discovery_days": layout.stale_discovery_days,
        "canonical_rotation": layout.rotation,
        "canonical_stage_path": stage_path,
        "read_model_masking": view_masking_from(s),
    }


def _log_forwarding_settings(s: SettingsSource) -> Dict[str, Any]:
    """Optional Cribl settings; forwarding is on only when both URL and token are set."""
    ingest_url = s.get_secret("CRIBL_INGEST_URL")
    if ingest_url:
        bulk_endpoint(ingest_url)
    level_name = (s.get_secret("CRIBL_LOG_LEVEL") or "INFO").strip().upper()
    if level_name not in CRIBL_LOG_LEVELS:
        raise ConfigurationError(f"CRIBL_LOG_LEVEL must be one of {', '.join(CRIBL_LOG_LEVELS)}.")
    return {
        "cribl_ingest_url": ingest_url,
        "cribl_auth_token": s.get_secret("CRIBL_AUTH_TOKEN"),
        "cribl_log_level": CRIBL_LOG_LEVELS[level_name],
    }
