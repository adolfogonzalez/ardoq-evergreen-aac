"""The ServiceNow source fields for scripts/bootstrap_platform.py: the instance,
its credentials and every table the connector reads, the AI Control Tower's
(ADR 0030) and the Hardware Asset Management, Software Asset Management and
Vulnerability Response tables (ADR 0032). Then what placement and rotation
attestation adds (ADR 0033): the AWS regions read beside the primary one and the
four limits of the ledgers. Last, the credentials the AWS, GCP and OCI sources
read, and the logs the connections of cloud workloads are read from (ADR 0080,
ADR 0087). Standard library only, like the script.
"""

# One script split by responsibility: underscore names are private to the
# bootstrap package, not to each file.
# pyright: reportPrivateUsage=false

import re
from typing import Tuple

from _bootstrap_fields import _SOURCES, Field, secret_field
from _bootstrap_validators import (
    _CURRENCY_CODE,
    _GUID,
    _SAFE_ID,
    _SERVICENOW_AI_KEYWORD,
    _SERVICENOW_DECISION_MARKER,
    _SERVICENOW_DECISION_PATH,
    _SERVICENOW_RELATIONSHIP_NAME,
    _SERVICENOW_TABLE,
    _USER_NAME,
    AWS_REGION_NAME,
    CONNECTION_WINDOW_HOURS,
    DEFAULT_CONNECTION_WINDOW_HOURS,
    FLOW_LOG_DATASET,
    FLOW_LOG_GROUP,
    MAX_AWS_ADDITIONAL_REGIONS,
    MAX_CONNECTION_WORKSPACES,
    MAX_FLOW_LOG_GROUPS,
    MAX_NAMED_LOGS,
    MAX_SERVICENOW_AI_KEYWORDS,
    MAX_SERVICENOW_AI_TABLES,
    OCI_FLOW_LOG,
    ROTATION_BOUNDS,
    https_url,
    id_list,
    integer,
    pattern,
    servicenow_ba_columns,
    whole_days,
)

_WRITE_BACK_MODE = re.compile(r"dry_run|apply")
# As the engine reads them; "none", or ["none"], reads none of a table or layer.
_TABLE = pattern(_SERVICENOW_TABLE, "a ServiceNow table name")
_TABLES = id_list(_SERVICENOW_TABLE, "a ServiceNow table name", MAX_SERVICENOW_AI_TABLES)
# (parameter key, what it names, what a blank reads, named value)
_Choice = Tuple[str, str, str, str]


def _one_table(key: str, what: str, default: str, named_value: str) -> Field:
    return Field(
        "servicenow",
        (*_SOURCES, "servicenow", key),
        f"{what} table (blank: {default})",
        _TABLE,
        False,
        named_value=named_value,
    )


def _table_list(key: str, what: str, default: str, named_value: str) -> Field:
    return Field(
        "servicenow",
        (*_SOURCES, "servicenow", key),
        f"{what} (comma-separated tables, blank: {default})",
        _TABLES,
        False,
        kind="list",
        named_value=named_value,
    )


_CMDB_TABLES: Tuple[_Choice, ...] = (
    (
        "businessAppTable",
        "Business Application",
        "cmdb_ci_business_app",
        "SERVICENOW_BUSINESS_APP_TABLE",
    ),
    ("techProductTable", "Technology Product", "sn_tech_product", "SERVICENOW_TECH_PRODUCT_TABLE"),
    ("keyValueTable", "CI key-value tag", "cmdb_key_value", "SERVICENOW_KEY_VALUE_TABLE"),
    ("relationshipTable", "CI relationship", "cmdb_rel_ci", "SERVICENOW_RELATIONSHIP_TABLE"),
    (
        "tbmCostTable",
        "Apptio or Cloudability TBM cost",
        "none read",
        "SERVICENOW_TBM_COST_TABLE",
    ),
)
# AI Control Tower (ADR 0030): read only with its feature flag on.
_AI_CONTROL_TOWER_TABLES: Tuple[_Choice, ...] = (
    (
        "aiProductModelTables",
        "AI Control Tower AI product model tables",
        "the defaults",
        "SERVICENOW_AI_PRODUCT_MODEL_TABLES",
    ),
    (
        "aiDigitalAssetTables",
        "AI Control Tower AI digital asset tables",
        "the defaults",
        "SERVICENOW_AI_DIGITAL_ASSET_TABLES",
    ),
    (
        "aiCiClasses",
        "AI Control Tower runtime AI CI classes",
        "the defaults",
        "SERVICENOW_AI_CI_CLASSES",
    ),
)
# Hardware Asset Management, Software Asset Management and Vulnerability Response
# (ADR 0032): each read only with its feature flag on. A table the product
# documentation did not confirm has no default.
_ASSET_AND_VULNERABILITY_TABLES: Tuple[_Choice, ...] = (
    ("hamAssetTables", "HAM hardware asset", "alm_hardware", "SERVICENOW_HAM_ASSET_TABLES"),
    (
        "hamModelTables",
        "HAM hardware model",
        "cmdb_hardware_product_model",
        "SERVICENOW_HAM_MODEL_TABLES",
    ),
    (
        "hamLifecycleTables",
        "HAM hardware model life cycle",
        "cmdb_hardware_model_lifecycle",
        "SERVICENOW_HAM_LIFECYCLE_TABLES",
    ),
    ("hamContractTables", "HAM contract", "ast_contract", "SERVICENOW_HAM_CONTRACT_TABLES"),
    (
        "hamCiClasses",
        "HAM hardware CI classes",
        "the server, rack and chassis classes",
        "SERVICENOW_HAM_CI_CLASSES",
    ),
    (
        "samModelTables",
        "SAM software model",
        "cmdb_software_product_model",
        "SERVICENOW_SAM_MODEL_TABLES",
    ),
    (
        "samLifecycleTables",
        "SAM software model life cycle",
        "sam_sw_product_lifecycle",
        "SERVICENOW_SAM_LIFECYCLE_TABLES",
    ),
    ("samEntitlementTables", "SAM entitlement", "alm_license", "SERVICENOW_SAM_ENTITLEMENT_TABLES"),
    (
        "samResultTables",
        "SAM compliance result",
        "samp_product_result",
        "SERVICENOW_SAM_RESULT_TABLES",
    ),
    (
        "samSaasTables",
        "SAM SaaS subscription",
        "samp_sw_subscription",
        "SERVICENOW_SAM_SAAS_TABLES",
    ),
    ("vrVitTables", "VR vulnerable item", "sn_vul_vulnerable_item", "SERVICENOW_VR_VIT_TABLES"),
    ("vrTaskTables", "VR remediation task", "none read", "SERVICENOW_VR_TASK_TABLES"),
    (
        "vrAppVitTables",
        "VR application vulnerable item",
        "none read",
        "SERVICENOW_VR_APP_VIT_TABLES",
    ),
    ("vrExceptionTables", "VR deferral request", "none read", "SERVICENOW_VR_EXCEPTION_TABLES"),
)
_ASSET_AND_VULNERABILITY_TABLE: Tuple[_Choice, ...] = (
    (
        "hamContractAssetTable",
        "HAM contract to asset link",
        "none read",
        "SERVICENOW_HAM_CONTRACT_ASSET_TABLE",
    ),
    (
        "samInstallTable",
        "SAM software install",
        "cmdb_sam_sw_install",
        "SERVICENOW_SAM_INSTALL_TABLE",
    ),
    (
        "samReclamationTable",
        "SAM reclamation candidate",
        "samp_sw_reclamation_candidate",
        "SERVICENOW_SAM_RECLAMATION_TABLE",
    ),
)

# Read only with feature.servicenow_business_architecture.enabled on (ADR 0046).
# The value stream tables and the delivery columns are an instance's own.
_BUSINESS_ARCHITECTURE_TABLE: Tuple[_Choice, ...] = (
    (
        "baCapabilityTable",
        "Business capability",
        "cmdb_ci_business_capability",
        "SERVICENOW_BA_CAPABILITY_TABLE",
    ),
    (
        "baValueStreamTable",
        "Value stream",
        "u_cmdb_ci_value_stream",
        "SERVICENOW_BA_VALUE_STREAM_TABLE",
    ),
    (
        "baStageTable",
        "Value stream stage",
        "u_cmdb_ci_value_stream_stage",
        "SERVICENOW_BA_STAGE_TABLE",
    ),
)

SERVICENOW_FIELDS: Tuple[Field, ...] = (
    Field(
        "servicenow",
        (*_SOURCES, "servicenow", "instanceUrl"),
        "ServiceNow instance URL (https://<instance>.service-now.com)",
        https_url,
        named_value="SERVICENOW_INSTANCE_URL",
    ),
    # OAuth client credentials, a token, or a user and password: none is required
    # here on its own (_bootstrap_schema checks one is given).
    Field(
        "servicenow",
        (*_SOURCES, "servicenow", "clientId"),
        "ServiceNow OAuth client ID (blank: token or basic auth)",
        pattern(_SAFE_ID, "an OAuth client ID"),
        False,
        named_value="SERVICENOW_CLIENT_ID",
    ),
    secret_field(
        "servicenow",
        (*_SOURCES, "servicenow", "clientSecret"),
        "ServiceNow OAuth client secret",
        "SERVICENOW_CLIENT_SECRET",
        required=False,
    ),
    secret_field(
        "servicenow",
        (*_SOURCES, "servicenow", "apiToken"),
        "ServiceNow API token",
        "SERVICENOW_API_TOKEN",
        required=False,
    ),
    Field(
        "servicenow",
        (*_SOURCES, "servicenow", "apiUser"),
        "ServiceNow API user",
        pattern(_USER_NAME, "a user name"),
        False,
        named_value="SERVICENOW_API_USER",
    ),
    secret_field(
        "servicenow",
        (*_SOURCES, "servicenow", "apiPassword"),
        "ServiceNow API password",
        "SERVICENOW_API_PASSWORD",
        required=False,
    ),
    *(_one_table(*choice) for choice in _CMDB_TABLES),
    Field(
        "servicenow",
        (*_SOURCES, "servicenow", "ciClasses"),
        "CSDM service and CI classes to read (comma-separated tables, blank: the defaults)",
        id_list(_SERVICENOW_TABLE, "a ServiceNow table name", 50),
        False,
        kind="list",
        named_value="SERVICENOW_CI_CLASSES",
    ),
    *(_table_list(*choice) for choice in _AI_CONTROL_TOWER_TABLES),
    _one_table(
        "aiAssetCiTable",
        "AI digital asset to CI link",
        "none read",
        "SERVICENOW_AI_ASSET_CI_TABLE",
    ),
    *(_table_list(*choice) for choice in _ASSET_AND_VULNERABILITY_TABLES),
    *(_one_table(*choice) for choice in _ASSET_AND_VULNERABILITY_TABLE),
    Field(
        "servicenow",
        (*_SOURCES, "servicenow", "samAiProductKeywords"),
        "Words that mark a SaaS subscription as an AI product (comma-separated, blank: none)",
        id_list(_SERVICENOW_AI_KEYWORD, "a word of 2 to 40 characters", MAX_SERVICENOW_AI_KEYWORDS),
        False,
        kind="list",
        named_value="SERVICENOW_SAM_AI_PRODUCT_KEYWORDS",
    ),
    Field(
        "servicenow",
        (*_SOURCES, "servicenow", "assetCostCurrency"),
        "Currency of an asset or licence cost whose row names none (blank: none)",
        pattern(_CURRENCY_CODE, "a three-letter currency code"),
        False,
        named_value="SERVICENOW_ASSET_COST_CURRENCY",
    ),
    *(_one_table(*choice) for choice in _BUSINESS_ARCHITECTURE_TABLE),
    Field(
        "servicenow",
        (*_SOURCES, "servicenow", "baColumns"),
        "Business architecture columns to rename (field=column, comma-separated; blank: "
        "the defaults)",
        servicenow_ba_columns,
        False,
        kind="list",
        named_value="SERVICENOW_BA_COLUMNS",
    ),
    Field(
        "servicenow",
        (*_SOURCES, "servicenow", "baEnablesRelationship"),
        "Relationship type from a stage to a capability (blank: Enabled by::Enables)",
        pattern(_SERVICENOW_RELATIONSHIP_NAME, "a relationship type name"),
        False,
        named_value="SERVICENOW_BA_ENABLES_RELATIONSHIP",
    ),
    # Read only with its feature flag on, and nothing without a marker (ADR 0084).
    Field(
        "servicenow",
        (*_SOURCES, "servicenow", "decisionMarker"),
        "What marks an artifact as an architecture decision (artifact:<column>=<value> or "
        "version:<column>=<value>; blank: none is read)",
        pattern(_SERVICENOW_DECISION_MARKER, "artifact:<column>=<value> or version:..."),
        False,
        named_value="SERVICENOW_DECISION_MARKER",
    ),
    Field(
        "servicenow",
        (*_SOURCES, "servicenow", "decisionPath"),
        "Path on the instance that opens a decision, with {sys_id} once (blank: its form)",
        pattern(_SERVICENOW_DECISION_PATH, "a path that holds {sys_id} once"),
        False,
        named_value="SERVICENOW_DECISION_PATH",
    ),
    # Corrected names go back through an import set the instance owns (ADR 0059).
    Field(
        "servicenow",
        (*_SOURCES, "servicenow", "writeBackMode"),
        "What the name write-back does (dry_run or apply; blank: dry_run)",
        pattern(_WRITE_BACK_MODE, "dry_run or apply"),
        False,
        named_value="SERVICENOW_WRITE_BACK_MODE",
    ),
    _one_table(
        "writeBackStagingTable",
        "Import set staging",
        "none, so nothing is written",
        "SERVICENOW_WRITE_BACK_STAGING_TABLE",
    ),
)

# The engine and the canonical job read each limit under the same name, so each is
# a named value and a Terraform variable.
ROTATION_FIELDS: Tuple[Field, ...] = (
    Field(
        "aws",
        (*_SOURCES, "aws", "additionalRegions"),
        "AWS regions read beside the primary one (comma-separated, blank: none)",
        id_list(AWS_REGION_NAME, "an AWS region name", MAX_AWS_ADDITIONAL_REGIONS),
        False,
        kind="list",
        named_value="AWS_ADDITIONAL_REGIONS",
    ),
    *(
        Field(
            "databricks",
            ("databricks", "canonical", "rotation", key),
            prompt,
            integer(low, high),
            False,
            kind="int",
            named_value=named_value,
            tfvar=tfvar,
        )
        for key, named_value, tfvar, low, high, prompt in ROTATION_BOUNDS
    ),
)

_AWS_REGION = pattern(AWS_REGION_NAME, "an AWS region name")
_OCI_TENANCY = re.compile(r"^ocid1\.tenancy\.[a-z0-9]+\.[a-z0-9-]*\.[a-z0-9.]{1,128}$")
_OCI_USER = re.compile(r"^ocid1\.user\.[a-z0-9]+\.[a-z0-9-]*\.[a-z0-9.]{1,128}$")
_OCI_FINGERPRINT = re.compile(r"^(?:[0-9a-f]{2}:){15}[0-9a-f]{2}$")
_OCI_REGION = re.compile(r"^[a-z]{2,3}-[a-z]+-[0-9]{1,2}$")

# What each cloud source reads beside its workspace: without them its connector
# builds no client, and the source reads nothing. Azure needs none: the sync's own
# identity reads Resource Graph.
CLOUD_FIELDS: Tuple[Field, ...] = (
    secret_field(
        "aws", (*_SOURCES, "aws", "accessKeyId"), "AWS access key ID", "AWS_ACCESS_KEY_ID"
    ),
    secret_field(
        "aws",
        (*_SOURCES, "aws", "secretAccessKey"),
        "AWS secret access key",
        "AWS_SECRET_ACCESS_KEY",
    ),
    Field(
        "aws",
        (*_SOURCES, "aws", "region"),
        "AWS primary region (blank: us-east-1)",
        _AWS_REGION,
        False,
        named_value="AWS_REGION",
    ),
    secret_field(
        "gcp",
        (*_SOURCES, "gcp", "serviceAccountJson"),
        "GCP service account key (JSON)",
        "GCP_SERVICE_ACCOUNT_JSON",
    ),
    Field(
        "oci",
        (*_SOURCES, "oci", "tenancy"),
        "OCI tenancy OCID",
        pattern(_OCI_TENANCY, "a tenancy OCID"),
        named_value="OCI_CONFIG_TENANCY",
    ),
    Field(
        "oci",
        (*_SOURCES, "oci", "user"),
        "OCI user OCID",
        pattern(_OCI_USER, "a user OCID"),
        named_value="OCI_CONFIG_USER",
    ),
    Field(
        "oci",
        (*_SOURCES, "oci", "fingerprint"),
        "OCI API key fingerprint",
        pattern(_OCI_FINGERPRINT, "sixteen hex pairs joined by ':'"),
        named_value="OCI_CONFIG_FINGERPRINT",
    ),
    Field(
        "oci",
        (*_SOURCES, "oci", "region"),
        "OCI region",
        pattern(_OCI_REGION, "an OCI region name"),
        named_value="OCI_CONFIG_REGION",
    ),
    secret_field(
        "oci", (*_SOURCES, "oci", "keyContent"), "OCI API private key", "OCI_CONFIG_KEY_CONTENT"
    ),
)

_WORKSPACES = id_list(_GUID, "a workspace GUID", MAX_CONNECTION_WORKSPACES)

# The logs the organisation already collects that say which cloud workload
# called which (ADR 0080, ADR 0087). Each kind left out is not read.
CONNECTION_FIELDS: Tuple[Field, ...] = (
    Field(
        "cloud_connections",
        (*_SOURCES, "cloudConnections", "azureTelemetryWorkspaceIds"),
        "Log Analytics workspaces of Application Insights (comma-separated GUIDs, blank: none)",
        _WORKSPACES,
        False,
        kind="list",
        named_value="AZURE_TELEMETRY_WORKSPACE_IDS",
    ),
    Field(
        "cloud_connections",
        (*_SOURCES, "cloudConnections", "azureTrafficWorkspaceIds"),
        "Log Analytics workspaces of traffic analytics (comma-separated GUIDs, blank: none)",
        _WORKSPACES,
        False,
        kind="list",
        named_value="AZURE_TRAFFIC_WORKSPACE_IDS",
    ),
    Field(
        "aws",
        (*_SOURCES, "aws", "flowLogGroups"),
        "CloudWatch log groups of VPC flow logs (name or region:name, blank: none)",
        id_list(FLOW_LOG_GROUP, "a log group name", MAX_FLOW_LOG_GROUPS),
        False,
        kind="list",
        named_value="AWS_FLOW_LOG_GROUPS",
    ),
    Field(
        "gcp",
        (*_SOURCES, "gcp", "flowLogDatasets"),
        "BigQuery datasets linked to log buckets of VPC Flow Logs (project.dataset, blank: none)",
        id_list(FLOW_LOG_DATASET, "a project.dataset name", MAX_NAMED_LOGS),
        False,
        kind="list",
        named_value="GCP_FLOW_LOG_DATASETS",
    ),
    Field(
        "oci",
        (*_SOURCES, "oci", "flowLogs"),
        "Logs of VCN flow logs (compartment/log group/log, an OCID each, blank: none)",
        id_list(OCI_FLOW_LOG, "a compartment/log group/log name", MAX_NAMED_LOGS),
        False,
        kind="list",
        named_value="OCI_FLOW_LOGS",
    ),
    Field(
        "cloud_connections",
        (*_SOURCES, "cloudConnections", "windowHours"),
        "Hours of the logs each run reads, in whole days",
        whole_days(*CONNECTION_WINDOW_HOURS),
        False,
        default=DEFAULT_CONNECTION_WINDOW_HOURS,
        kind="int",
        named_value="CLOUD_CONNECTIONS_WINDOW_HOURS",
    ),
)
