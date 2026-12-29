# Ardoq Sync Module: Configuration Management Guide

This document defines the configuration architecture for the `ardoq_sync` platform. The system uses a **Registry-Based, APIM-First** configuration strategy, where all sensitive keys and business logic mappings are managed in Azure API Management (APIM).

---

## 1. Configuration Architecture
The module does **not** use local `.env` files or hardcoded dictionaries. Configuration is tiered into two categories:
1.  **Secrets:** Flat key-value pairs (API Keys, Tokens, Base URLs).
2.  **Registries:** Structured JSON objects (type/attribute mappings and threat logic).

`scripts/bootstrap_platform.py` (with its sibling `scripts/_bootstrap_*.py`
modules) generates an ARM template of every named value
below from one parameter file, with each secret as a Key Vault reference rather
than a value; see Runbook 00 and `scripts/platform_parameters.example.json`.

The read-only MCP server (ADR 0028) reads none of these named values: it never
reads API Management. It takes the API's `ARDOQ_API_DATABRICKS_HOST`,
`ARDOQ_API_SQL_WAREHOUSE_ID`, `ARDOQ_API_UNITY_CATALOG_SCHEMA` and
`ARDOQ_API_CANONICAL_GOLD_SCHEMA` from its environment, with
`ARDOQ_MCP_ARCHITECTURE_PATH` and `ARDOQ_MCP_ALLOW_EXPOSURES` for the local
process and `ARDOQ_API_EXPOSE_MCP` for the route on the API (Runbook 26). It
follows `ARDOQ_API_SERVING_STORE` and the `ARDOQ_API_LAKEBASE_*` settings as the
API does (ADR 0057).

A run reads every setting once. `Config.load()` calls
`EngineSettings.from_sources`, which validates them all and returns one immutable
value, or raises before any value exists; the entry point passes that value to
everything the run builds (ADR 0027). A setting that is refused therefore stops
the run before it starts, and a reload in `--continuous` mode replaces the whole
value between two syncs, never part of it.

---

## 2. Mandatory APIM Named Values (Secrets)
These keys must be present in the Azure APIM 'Named Values' section.

| Key | Description | Required |
| :--- | :--- | :--- |
| `ENTRIO_API_KEY` | API Key for Entrio Catalog. | Yes |
| `ENTRIO_BASE_URL` | Base URL for Entrio API. Entrio's API reference documents `https://api.entrio.io`. | Yes |
| `ENTRIO_PORTFOLIO_TRANSPORT` | How the portfolio of vendor, product and application names reaches Entrio (ADR 0059): `none` (the default) writes nothing; `file` writes a CSV file and its manifest under `entrio_portfolio/` of the engine store, which an operator uploads to Entrio. `api` is refused at start-up: Entrio publishes no call that accepts a portfolio. Read only with `feature.entrio_name_normalisation.enabled` on. | No |
| `ENTRIO_ANSWERS` | Whether anything is asked of Entrio, and where the cleaned names are read from (ADR 0059): `none` (the default) sends Entrio no request of any kind, so the Entrio source builds no connector and reads no catalogue and no alert, whatever `connector.entrio.enabled` says (a dated note on ADR 0044); `api` lets the Entrio source read, and with `feature.entrio_name_normalisation.enabled` on reads the clean-names call and the versions call (the release, end-of-support and end-of-life dates of the portfolio's versions) of `ENTRIO_BASE_URL` with `ENTRIO_API_KEY` at the end of each run. A response is read up to 64 MiB and 200,000 rows; a larger answer of cleaned names is asked for 2,000 names a run instead. No request carries a name under either value: the read sends opaque keys, Entrio IDs, dates and alert types, and the name of a source tree's root is never sent. | No |
| `ENTRIO_NAMES_SENT` | The kinds of name the file may hold, comma-separated: `vendor`, `product`, `application`, `discovery` (the software titles Software Asset Management discovered). Default all four. A kind left out is never written to the file and its records say `Not sent`. A vendor's name is written only while a kind of record that names it is listed: without `application` the vendor of nothing but applications stays, and `vendor` alone writes nothing. | No |
| `ENTRIO_NAME_OVERRIDES_PATH` | Absolute path of the JSON file of name overrides (ADR 0059), without `..`. Default none. A file that cannot be read or that is malformed stops the start. | No |
| `PUBLISH_TARGET` | Where the deployment publishes its model (ADR 0072): `ardoq` (the default) or `none`; any other text stops the start. With `none` the deployment has no Ardoq environment: no `ARDOQ_BASE_URL` or `ARDOQ_API_TOKEN` of any priority is read, `ARDOQ_WORKSPACE_ID` and `ARDOQ_COMPONENT_TYPE_ID` may be absent, the sync builds no Ardoq client and sends Ardoq nothing, and it reads the sources and builds the curated data as before. It is never a fallback: a missing Ardoq address under `ardoq` still stops the start. Changing it needs `--adopt-publish-target` (Runbook 36). | No The API's `ARDOQ_API_PUBLISH_TARGET` must name the same target; the bootstrap writes both on every run, and Runbook 36 says how two that differ are found |
| `ARDOQ_API_TOKEN` | Global Fallback Ardoq API Token. | No |
| `ARDOQ_BASE_URL` | Global Fallback Ardoq Base URL. | No |
| `ARDOQ_WORKSPACE_ID` | Default Ardoq Workspace ID. | Yes |
| `ARDOQ_BATCH_SIZE` | Operations per Batch API request, 10-5000 (default 500). Larger batches mean fewer requests for a large estate; Ardoq's request size limit bounds them. A request of more than 100 operations is given 300 seconds to answer, as a restore is, where a smaller one is given 30. | No |
| `ARDOQ_BATCH_DELAY_MS` | Pause between two Batch API requests in milliseconds, 0-10000 (default 200), to stay under Ardoq's rate limit. Raise it if Ardoq answers 429. | No |
| `DBFS_BASE_PATH` | Local file path for state, catalogues, backups and evidence. Prefer a Unity Catalog volume, e.g. `/Volumes/<catalog>/<schema>/<volume>/ardoq-sync`; DBFS root and mounts (`/dbfs/...`) are deprecated and unavailable in new Azure Databricks workspaces. | Yes |
| `HMAC_SALT_KEY` | Key that signs threat-intel and drift evidence (HMAC-SHA256). At least 32 characters; a shorter key stops start-up. | Yes |
| `CANONICAL_EVIDENCE_SIGNING_KEY` | At least 32 characters. The canonical model's own key, which signs Task 5's `canonical_data_quality` and `site_rotation` evidence when the sync runs the canonical tasks (`CANONICAL_EXECUTION` `sync`); never the same as `HMAC_SALT_KEY`. The canonical job takes its key from its own secret scope instead. The sync's read model marks an envelope of those two categories signed only when this key verifies it, so with `CANONICAL_EXECUTION` `job` the sync needs it too for `signed` to be true. | No |
| `LAUNCHDARKLY_SDK_KEY` | SDK key for feature flagging. | Yes |

**URL values.** Every URL named value (`ENTRIO_BASE_URL`, `ARDOQ_BASE_URL` and
`ARDOQ_BASE_URL_N`, `COLLIBRA_BASE_URL`, `ACE_BASE_URL`, `ANSIBLE_AWX_URL`,
`VMWARE_VCENTER_URL`, `IRIUSRISK_BASE_URL`, `LUCIDCHART_BASE_URL`, `JIRA_BASE_URL`, `CRIBL_INGEST_URL`,
`DATABRICKS_HOST`) is validated when the configuration loads, and an invalid one
stops the run:

- the scheme must be `https`; plain `http` is refused;
- the host may not be an internal address literal, `localhost`, or a name under
  `.localhost`, `.local` or `.internal`;
- embedded credentials and `..` path segments are refused.

Requests follow no redirect, so give each service's final URL. A source that is
reachable only over plain HTTP or by an internal name needs a TLS endpoint with
a public DNS name in front of it.

**Lookups that fail.** A named value API Management does not hold uses its
default when it has one. Any other failed lookup (a denied identity, throttling,
a server error, a timeout) stops the run; it never falls back to a default.

### Optional Architecture-as-Code Settings

These are APIM named values, not secrets. They are read only when
`ArchitectureAsCodeConnector` is enabled:

| Key | Description | Required |
| :--- | :--- | :--- |
| `ARCHITECTURE_AS_CODE_MANIFEST_PATH` | Path to the versioned JSON or YAML manifest (`.yaml` and `.yml` are read as YAML), or to the root of a modular C4 architecture repository, mounted or checked out on the sync runtime. | When enabled |
| `REFERENCE_PATTERNS_PATH` | Directory of reference pattern files (`{"schemaVersion": 2, "pattern": {...}}`, at most 200), mounted on the sync runtime, against which `implementsPattern` declarations are checked, and whose role profiles raise `--drift` expectations. Unset: the `patternsDir` of the model's `pattern-conformance` policy is used, resolved against the architecture repository's root, wherever the engine runs, and required to stay inside it without passing through a symlink; with neither, every declared `implementsPattern` fails `pattern-conformance`, and drift checks node declarations only. Set it when the library lives outside the architecture repository. An invalid library is logged and audited at sync time (policies are not evaluated for that run) and fails `--drift`. | When any element declares `implementsPattern` |
| `ARDOQ_REFERENCE_TYPE_CONFORMS_TO` | Reference type, numeric id or label, for `ConformsTo` references from a solution to its reference pattern and from each bound element to its building block. Unset or blank: those references are skipped with one warning per batch and the rest of the batch is pushed. | For pattern references |
| `CALM_REFERENCE_TYPE_USES`, `CALM_REFERENCE_TYPE_FLOWS_TO` | Reference types, numeric id or label, of the references a FINOS CALM `connects` or `interacts` relationship and a flow transition become when no governance decorator names another. Default `Uses` and `Flows To`. Read by the sync only; the offline gates use the defaults. | No |
| `CLOUD_NETWORK_REFERENCE_TYPE_LOCATED_IN`, `CLOUD_NETWORK_REFERENCE_TYPE_PEERS_WITH`, `CLOUD_NETWORK_REFERENCE_TYPE_ATTACHED_TO`, `CLOUD_NETWORK_REFERENCE_TYPE_ROUTES_THROUGH`, `CLOUD_NETWORK_REFERENCE_TYPE_GOVERNED_BY` | Reference types, numeric id or label, of the references the cloud network model draws: a resource to the subnet or network it is located in, a network to a peer, a gateway, endpoint, DNS zone or peering to the network it is attached to, a subnet or route table to where its routes lead, and a subnet to a rule set that governs it. Default `Located In`, `Peers With`, `Attached To`, `Routes Through` and `Governed By`. A label is resolved to the ID the workspace's model gives it; a label the model does not hold draws no reference and is counted in one warning. Read on every `Config.load()`, used only with `feature.cloud_network_model.enabled` on (ADR 0060). | No |
| `VMWARE_DEPENDENCY_REFERENCE_TYPE` | Reference type, numeric id or label, of the reference from a VMware virtual machine to each machine it calls, as Azure Migrate's dependency analysis exports them. Default `Depends On`. With `feature.vmware_azure_migrate_dependencies.enabled` on it must be a type no other reference type setting names, since the sync then removes the references of it that two whole reads no longer state, and the job is refused at start when another names it; with the flag off it is read and refuses nothing, and the sync neither draws nor removes a reference of the type. A label is resolved to the ID the workspace's model gives it; a label the model does not hold draws no reference and is counted in one warning. Read on every `Config.load()` (ADR 0064). | No |
| `ARCHITECTURE_REPOSITORY_REFERENCE_TYPE` | Numeric id of a reference type in the architecture workspace used only for element-to-repository links. Links are deleted when undeclared, so never reuse a type with other meaning. Non-numeric values leave links off. | For repository links |
| `ARCHITECTURE_THREAT_MODEL_REFERENCE_TYPE` | Numeric id of a reference type used only for element-to-IriusRisk-component links, under the same rules. | For threat-model links |
| `ARCHITECTURE_RUNTIME_REFERENCE_TYPE` | Numeric id of a reference type in the architecture workspace used only for runtime links, from a deployment or infrastructure node with a `runtime` binding to the AWS, Azure, GCP, OCI or VMware component it is, under the same rules; it must differ from the other link types. The bootstrap reads it from `ardoq.referenceTypes.architectureRuntimeLink`. | For runtime links |
| `THREAT_ENGINE_REFERENCE_TYPE` | Numeric id of a reference type used only for threat-engine links, from an IriusRisk knowledge-base threat to the cloud resource that matched it, under the same rules; it must differ from the two above. The bootstrap reads it from `ardoq.referenceTypes.threatEngineLink`. | For threat-engine links |
| `IRIUSRISK_PROJECTS` | Comma-separated IriusRisk project referenceIds (up to 200) whose threat models are synced as a tree through API v2. Empty: no tree. Invalid entries stop the run. | For the IriusRisk tree |
| `ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID` | Target workspace; falls back to `ARDOQ_WORKSPACE_ID`. | No |

The connector is disabled by default through LaunchDarkly flag
`connector.architecture_as_code.enabled`. The file must be readable by the
runtime. CI validates source content but does not publish to Ardoq.

### Optional Threat-Intelligence Settings

Read on every `Config.load()`, used only when the matching LaunchDarkly flag is
on. Numeric values are validated at load time; an out-of-range value aborts the
load with a `ConfigurationError` that names the key.

| Key | Description | Required |
| :--- | :--- | :--- |
| `GTI_API_KEY` | Google Threat Intelligence API key (secret). | When GTI is enabled |
| `GTI_THREAT_PROFILE_ID` | GTI threat profile whose recommendations are added. Needs Enterprise or Enterprise Plus. | No |
| `GTI_REQUEST_BUDGET` | Maximum GTI requests per sync run, 1 to 5000. Default 300. | No |
| `THREAT_INTEL_MAX_TECHNOLOGIES` | The most technologies one resource tree has looked up in a run, 1 to 2000, taken in a stable order; what is left out is logged. Default 50. | No |
| `THREAT_INTEL_MAX_CVES` | The most CVE IDs one resource tree has looked up in a run, 1 to 5000, taken in a stable order; what is left out is logged. Default 200. | No |
| `SENTINEL_LOG_ANALYTICS_WORKSPACE_ID` | GUID of the Log Analytics workspace behind Microsoft Sentinel. | When Sentinel is enabled |
| `SENTINEL_LOOKBACK_DAYS` | How far back to read STIX objects, 1 to 3650. Default 90. | No |
| `THREAT_INTEL_REFERENCE_TYPE_AFFECTS` | Reference type for Vulnerability -> Component. Defaults to the Connects type. | No |
| `THREAT_INTEL_REFERENCE_TYPE_TARGETS` | Reference type for Actor, Campaign or Malware -> Vulnerability. Defaults to the Connects type. | No |
| `THREAT_INTEL_REFERENCE_TYPE_USES` | Reference type for Vulnerability -> Attack Technique. Defaults to the Connects type. | No |

Sentinel authenticates with the same `DefaultAzureCredential` chain as the rest
of the service. Grant that identity read access (for example Log Analytics
Reader) on the Sentinel workspace; it needs no Sentinel write role.

`HMAC_SALT_KEY` signs threat-intel evidence. Rotating it invalidates
signature checks on evidence written before the rotation, so keep the previous
key available to auditors for the evidence retention period. The read model
records whether an envelope's signature verified when it first publishes the
envelope, with the keys the engine holds then, and never works it out again. So
rotate after the read model has published the evidence signed with the old key:
an envelope it publishes later, or every envelope of a rebuilt read model, is
verified with the current keys only, and one signed with a retired key is served
as unsigned by `signed` in the API and the MCP server (ADR 0031).
`CANONICAL_EVIDENCE_SIGNING_KEY` signs only `canonical_data_quality` and
`site_rotation` evidence, so an auditor checks those two categories with it and
every other category with `HMAC_SALT_KEY` (ADRs 0021 and 0033). The same retention rule applies to its rotation.

### Optional Observed Connection Settings

Read on every `Config.load()`, used only when
`feature.cloud_observed_connections.enabled` is on (ADR 0080, ADR 0087). They name logs the
organisation already collects; the platform turns none on. A kind that is left
blank is not read, and the workloads it would have shown say nothing rather than
that they were seen to call nothing.

| Key | Description | Required |
| :--- | :--- | :--- |
| `AZURE_TELEMETRY_WORKSPACE_IDS` | Comma-separated GUIDs, at most five, of the Log Analytics workspaces that workspace-based Application Insights writes to. The tables `AppDependencies` and `AppRequests` are asked. | No |
| `AZURE_TRAFFIC_WORKSPACE_IDS` | Comma-separated GUIDs, at most five, of the Log Analytics workspaces traffic analytics writes to. The table `NTANetAnalytics` is asked. One workspace may stand in both lists. | No |
| `AWS_FLOW_LOG_GROUPS` | Comma-separated CloudWatch log groups, at most ten, that hold VPC flow logs of the default format in the Standard log class: a name alone for the primary region, or `region:name`, where the region is the primary one or one of `AWS_ADDITIONAL_REGIONS`. A group of any other region is left out with a warning. The flow log must record all or accepted traffic: of refused traffic alone, its instances say `Partly read`. | No |
| `GCP_FLOW_LOG_DATASETS` | Comma-separated BigQuery datasets, at most ten, each as `project.dataset` and each linked to a log bucket of Cloud Logging that holds VPC Flow Logs (ADR 0087). The bucket has to be upgraded to Observability Analytics before it can be linked. A dataset that a log sink fills has another schema and is not read. The flow logs must include their metadata: a record without it names no instance. | No |
| `OCI_FLOW_LOGS` | Comma-separated logs of Oracle Cloud Logging, at most ten, each as `compartment/log group/log` with the OCID of each, that hold VCN flow logs (ADR 0087). They are searched in the region of `OCI_CONFIG_REGION`. | No |
| `CLOUD_CONNECTIONS_WINDOW_HOURS` | How far back each run reads, 24 to 720, a multiple of 24. Default 24. Where a log holds less, the window shown is what it holds. CloudWatch Logs Insights and BigQuery are billed by the data a query scans, so a longer window costs more on every run. A BigQuery query that would scan more than 200 GiB is refused before it runs, at no cost. Oracle Cloud is searched over at most 14 days, whatever is asked, and its window says so. | No |

A value of any other form stops the load with an error that names the key. No
setting is written into a query: a workspace is part of the address of the
request, a log group and the window are its parameters.

### Optional VMware vSphere Settings

Read on every `Config.load()`, used only when `connector.vmware.enabled` is on.
The connector reads vCenter 7.0 Update 2 or later through its REST API.

| Key | Description | Required |
| :--- | :--- | :--- |
| `VMWARE_VCENTER_URL` | vCenter base URL, for example `https://vcenter.example.com`. HTTPS with a DNS name: an IP address literal, or a name under `.local` or `.internal`, stops the load. With Azure Migrate read beside it, its host must be the name Azure Migrate has for that vCenter: the two readings of a machine are matched only within one vCenter, by that name (ADR 0064). | When enabled, unless Azure Migrate is read alone |
| `VMWARE_ARDOQ_WORKSPACE_ID` | Target workspace. Without it the connector stays off. | When enabled |
| `VMWARE_API_TOKEN` | A vCenter session token (secret), sent as the `vmware-api-session-id` header. When set, the user and password are not used. | This, or the user and password |
| `VMWARE_API_USER` | vCenter user the connector opens a session as (`POST /api/session`); the session is ended after the run. | With the password |
| `VMWARE_API_PASSWORD` | That user's password (secret). | With the user |
| `AZURE_MIGRATE_SUBSCRIPTION_ID` | The Azure subscription that holds the Azure Migrate project, as a GUID. Read only with `feature.vmware_azure_migrate.enabled` on, when it also makes `VMWARE_VCENTER_URL` and vCenter's credentials optional (ADR 0064). The engine's Azure identity needs there the reads of the custom role `examples/sample-estate/azure/azure-migrate-reader-role.json`, thirteen named reads of `Microsoft.OffAzure` and nothing else. The built-in role `Azure Migrate Service Reader` also suffices and is broader than its name: beside `Microsoft.OffAzure/*/read` and `Microsoft.Migrate/*/read` it holds `Microsoft.Resources/deployments/*` and `Microsoft.Insights/alertRules/*`, which write, and reads of other providers. With `feature.vmware_azure_migrate_dependencies.enabled` on it also needs the one action of `examples/sample-estate/azure/azure-migrate-dependency-export-role.json`. The sync grants nothing. Not a secret, and written to no node or log line: the session that reads Resource Manager makes no retry of urllib3's, whose warning names the address, and a failure is logged by its kind alone. | With the flag |
| `AZURE_MIGRATE_RESOURCE_GROUP` | The resource group of the Azure Migrate project. When set, only that group's sites are read; blank reads every site of the subscription the identity may read. | No |

With neither a token nor both the user and the password, the connector logs a
warning and stays off. The account needs read access to the inventory only:
the built-in Read-only role on the vCenter, propagated to its children. A
session token expires when vCenter ends the session, so a long-lived
deployment uses the user and password.

### Optional ServiceNow CMDB Settings

Read on every `Config.load()`, used only when `connector.servicenow.enabled` is on
(ADR 0022). The connector reads the Table API; every table is read whole or the
source fails for the run.

| Key | Description | Required |
| :--- | :--- | :--- |
| `SERVICENOW_INSTANCE_URL` | Instance base URL, for example `https://example.service-now.com`; checked by `validate_url`. | When enabled |
| `SERVICENOW_ARDOQ_WORKSPACE_ID` | Target workspace. Without it the connector stays off. | When enabled |
| `SERVICENOW_CLIENT_ID`, `SERVICENOW_CLIENT_SECRET` | OAuth client credentials (the secret is secret); a token is requested from `/oauth_token.do` without following redirects. | These, a token, or the user and password |
| `SERVICENOW_API_TOKEN` | A bearer token (secret), used when no client credentials are set. | As above |
| `SERVICENOW_API_USER`, `SERVICENOW_API_PASSWORD` | Basic authentication (the password is secret). An instance that restricts it accepts only an account with **Web service access only** ticked or the role `snc_basic_auth_api_access` (Runbook 23). | As above |
| `SERVICENOW_BUSINESS_APP_TABLE`, `SERVICENOW_TECH_PRODUCT_TABLE`, `SERVICENOW_KEY_VALUE_TABLE`, `SERVICENOW_RELATIONSHIP_TABLE` | Table names; default `cmdb_ci_business_app`, `sn_tech_product`, `cmdb_key_value` and `cmdb_rel_ci`. Lowercase letters, digits and underscores only. | No |
| `SERVICENOW_CI_CLASSES` | Comma-separated CI classes, at most 50, each read from its own table; default the CSDM service classes and the infrastructure classes. | No |
| `SERVICENOW_TBM_COST_TABLE` | The table of Apptio or Cloudability TBM cost rows (ADR 0023); unset, no cost is read. | No |
| `SERVICENOW_AI_PRODUCT_MODEL_TABLES` | Comma-separated AI product model tables of AI Control Tower, at most 20, read only with `feature.servicenow_ai_control_tower.enabled` on (ADR 0030); default `cmdb_ai_system_component_product_model,cmdb_ai_content_product_model`; `none` reads none. | No |
| `SERVICENOW_AI_DIGITAL_ASSET_TABLES` | Comma-separated AI digital asset tables, at most 20, under the same flag; default the four `alm_ai_*_digital_asset` tables; `none` reads none. | No |
| `SERVICENOW_AI_CI_CLASSES` | Comma-separated runtime AI CI classes, at most 20, read with the CI classes under the same flag; default `cmdb_ci_function_ai,cmdb_ci_appl_ai_application`; `none` reads none. | No |
| `SERVICENOW_AI_ASSET_CI_TABLE` | The table linking an AI digital asset to its configuration items; unset or `none`, only an asset's own `ci` reference is read. The name is the instance's: confirm it there. | No |
| `SERVICENOW_HAM_ASSET_TABLES`, `SERVICENOW_HAM_MODEL_TABLES`, `SERVICENOW_HAM_LIFECYCLE_TABLES`, `SERVICENOW_HAM_CONTRACT_TABLES` | Comma-separated tables of Hardware Asset Management, at most 20 each, read only with `feature.servicenow_ham.enabled` on (ADR 0032); defaults `alm_hardware`, `cmdb_hardware_product_model`, `cmdb_hardware_model_lifecycle` and `ast_contract`; `none` reads none of that layer. The names are the instance's: confirm them there. | No |
| `SERVICENOW_HAM_CI_CLASSES` | Comma-separated hardware CI classes, at most 20, read with the CI classes as Infrastructure CI under the same flag; default `cmdb_ci_esx_server,cmdb_ci_rack,cmdb_ci_chassis_server`; `none` reads none. | No |
| `SERVICENOW_HAM_CONTRACT_ASSET_TABLE` | The table linking a contract to the assets it covers; unset or `none`, no lease end date is set and a contract's cost names no asset. | No |
| `SERVICENOW_SAM_MODEL_TABLES`, `SERVICENOW_SAM_LIFECYCLE_TABLES`, `SERVICENOW_SAM_ENTITLEMENT_TABLES`, `SERVICENOW_SAM_RESULT_TABLES`, `SERVICENOW_SAM_SAAS_TABLES` | Comma-separated tables of Software Asset Management, at most 20 each, read only with `feature.servicenow_sam.enabled` on (ADR 0032); defaults `cmdb_software_product_model`, `sam_sw_product_lifecycle`, `alm_license`, `samp_product_result` and `samp_sw_subscription`; `none` reads none of that layer. No licence key and no subscription user is requested. | No |
| `SERVICENOW_SAM_INSTALL_TABLE`, `SERVICENOW_SAM_RECLAMATION_TABLE` | The software install table and the reclamation candidate table; defaults `cmdb_sam_sw_install` and `samp_sw_reclamation_candidate`; `none` reads none. | No |
| `SERVICENOW_SAM_AI_PRODUCT_KEYWORDS` | Comma-separated words, at most 50 of 2 to 40 letters, digits, spaces and hyphens, that mark a subscribed product as an AI product. None by default, and with none no subscription is a Shadow AI candidate. | No |
| `SERVICENOW_ASSET_COST_CURRENCY` | The three-letter currency of a contract, licence or reclamation amount whose row names none. Unset, such a row is left out of the spend and counted. | No |
| `SERVICENOW_VR_VIT_TABLES` | Comma-separated vulnerable item tables of Vulnerability Response, at most 20, read with `active=true` only with `feature.servicenow_vr.enabled` on (ADR 0032); default `sn_vul_vulnerable_item`. | No |
| `SERVICENOW_VR_TASK_TABLES`, `SERVICENOW_VR_APP_VIT_TABLES`, `SERVICENOW_VR_EXCEPTION_TABLES` | Opt-in tables of remediation tasks, application vulnerable items and deferral requests, at most 20 each; none by default. The names are the instance's: confirm them there. | No |
| `SERVICENOW_BA_CAPABILITY_TABLE`, `SERVICENOW_BA_VALUE_STREAM_TABLE`, `SERVICENOW_BA_STAGE_TABLE` | The tables of business capabilities, value streams and value stream stages, read only with `feature.servicenow_business_architecture.enabled` on (ADR 0046); defaults `cmdb_ci_business_capability`, `u_cmdb_ci_value_stream` and `u_cmdb_ci_value_stream_stage`. Only the first is ServiceNow's own: confirm the other two on the instance. `none` leaves a table unread, and a table the instance lacks is logged and left unread without failing the source; no count is written of a table that was not read. Name three different tables: one named twice is read as the first kind only. | No |
| `SERVICENOW_BA_COLUMNS` | Comma-separated `field=column` pairs that rename a column of those tables, each field once, of `capability_id`, `capability_parent`, `delivery_model`, `executing_entities`, `value_stream_id`, `trigger_event`, `value_delivered`, `client_segment`, `stream_type`, `stage_id`, `stage_value_stream`, `stage_sequence`, `execution_type` and `participating_entities`. Defaults, in that order: `correlation_id`, `parent`, `u_delivery_model`, `u_executing_entities`, `correlation_id`, `u_trigger_event`, `u_value_delivered`, `u_client_segment`, `u_stream_type`, `correlation_id`, `u_value_stream`, `u_sequence`, `u_execution_type` and `u_participating_entities`, all in `ServiceNowBusinessTables` of `src/ardoq_sync/setting_parsers.py`. A column the instance lacks leaves its field unset; without the parent column no level, parent or containment is written. A field that is not one of these, or one named twice, is refused when the settings load, and by the bootstrap. | No |
| `SERVICENOW_BA_ENABLES_RELATIONSHIP` | The name of the CMDB relationship type from a value stream stage (parent) to a capability that enables it (child); default `Enabled by::Enables`. Words around one `::`, at most 80 characters; its case does not matter. | No |
| `SERVICENOW_DECISION_MARKER` | What marks an architectural artifact as an architecture decision, read only with `feature.servicenow_architecture_decisions.enabled` on (ADR 0084): `artifact:<column>=<value>` or `version:<column>=<value>`, one column of the artifact or of its version and the value it holds, by value or by what the instance displays, without regard to case; for example `artifact:architectural_category.name=Architecture Decision`. None by default, and with none no decision is read and the review says so. A column the instance lacks, or a value no artifact carries, is logged and leaves the decisions not read. A column that holds what a decision says, such as `description`, `notes` or `url`, is refused. | No |
| `SERVICENOW_DECISION_PATH` | The path on the instance that opens a decision, with `{sys_id}` once; by default that of the record's form. It names no host, and holds no `//` and no `..`, plain or encoded; of the encoded characters it takes `%2F`, `%3F`, `%3D` and `%26` alone. | No |
| `SERVICENOW_DECISION_REFERENCE_TYPE` | The ServiceNow workspace's reference type from an architecture decision to what it governs: the name of a type or its number; default `Governs`. With the flag on it must differ from every other reference type the sync writes. A reference of this type that a whole read no longer states is removed after two such reads; one a person drew stays. | No |
| `SERVICENOW_WRITE_BACK_MODE` | What the name write-back does with `feature.servicenow_name_write_back.enabled` on (ADR 0059): `dry_run` (the default) plans each correction, sends nothing and forgets what an earlier run sent; `apply` sends each to the staging table, once for the same values and at most 200 requests a run, and needs `SERVICENOW_WRITE_BACK_STAGING_TABLE`. | No |
| `SERVICENOW_WRITE_BACK_STAGING_TABLE` | The import set staging table corrected names are posted to: a table name of lower-case letters, digits and underscores. Default none. The table, its transform map and the fields the map writes are the instance's own. | No |
| `SERVICENOW_DISCOVERY_RUNTIME_REFERENCE_TYPE`, `SERVICENOW_DOG_TAG_APP_REFERENCE_TYPE`, `SERVICENOW_DOG_TAG_TECH_PRODUCT_REFERENCE_TYPE` | The ServiceNow workspace's numeric reference types of the Discovered as, Supported by and Standardized on links. | With their link flags |

The account needs read access to the tables named. A malformed table name or
instance URL stops the load.

### Optional Lucidchart Settings

Read on every `Config.load()`, used only when `connector.lucidchart.enabled` is on
(ADR 0026). The connector finds every Lucidchart document the key's owner can read
with Search Documents and reads each one's contents; a read is whole or the source
fails for the run, a document deleted after the search (404) aside.

| Key | Description | Required |
| :--- | :--- | :--- |
| `LUCIDCHART_API_KEY` | A static Lucid API key (secret) with the `DocumentReadonly` grant, or `DocumentAdmin`, which includes it. Sent as `Authorization: Bearer` with `Lucid-Api-Version: 1`, only to `LUCIDCHART_BASE_URL`. Without it the connector stays off. | When enabled |
| `LUCIDCHART_BASE_URL` | Lucid REST API base URL; default `https://api.lucid.co`, checked by `validate_url` without a query or fragment. | No |
| `LUCIDCHART_ARDOQ_WORKSPACE_ID` | Target workspace; without it, `ARDOQ_WORKSPACE_ID`. With `feature.lucidchart_design_workspace.enabled` on it is the design workspace (ADR 0065): it must be set and must name, in every Ardoq environment and after its per-environment overrides (`_1` to `_4`), another workspace than `ARDOQ_WORKSPACE_ID` and than every other source's, or the run stops with a configuration error. | With the design workspace on |
| `LUCIDCHART_DESIGN_REFERENCE_TYPE` | The design workspace's numeric reference type of the link from a design element to the application, product or resource it designs (ADR 0065); `_1` to `_4` give an environment its own. Without it no such reference is written and a warning names the setting. | No |

### Optional Jira Settings

Read on every `Config.load()`, used only when `connector.jira.enabled` is on
(ADR 0034). The connector reads every project of one Jira Cloud site and every
epic; a read is whole or the source fails for the run.

| Key | Description | Required |
| :--- | :--- | :--- |
| `JIRA_BASE_URL` | The site's address, such as `https://acme.atlassian.net`, checked by `validate_url`. | When enabled |
| `JIRA_USER_EMAIL` | The account the API token belongs to; the user name of HTTP Basic authentication. | When enabled |
| `JIRA_API_TOKEN` | An API token (secret) of that account. Read access to the projects is enough. Sent only to `JIRA_BASE_URL`. | When enabled |
| `JIRA_ARDOQ_WORKSPACE_ID` | Target workspace. Without it the connector stays off. | When enabled |

### Optional Databricks Source Settings

Read on every `Config.load()`, used only when `connector.databricks.enabled` is on
(ADR 0035). The connector reads one workspace's layout; a read is whole or the
source fails for the run. These name a workspace to read, on any cloud, and are
apart from `DATABRICKS_HOST`, the workspace the sync publishes to.

| Key | Description | Required |
| :--- | :--- | :--- |
| `DATABRICKS_SOURCE_HOST` | The workspace URL, on `*.azuredatabricks.net`, `*.cloud.databricks.com` or `*.gcp.databricks.com`, without a path. | When enabled |
| `DATABRICKS_SOURCE_CLIENT_ID`, `DATABRICKS_SOURCE_CLIENT_SECRET` | The OAuth client ID and secret of a service principal of that workspace. Unset, an Azure workspace is read as the sync's Azure identity; a workspace outside Azure needs both. The principal needs to see the catalogs, schemas and tables to be counted, and the warehouses, clusters, jobs, pipelines and endpoints to be listed. | Outside Azure |
| `DATABRICKS_ARDOQ_WORKSPACE_ID` | Target workspace. Without it the connector stays off. | When enabled |

### Optional Product Reference Settings

Read on every `Config.load()`, used only when `connector.product_reference.enabled`
is on (ADR 0037). The source reads no system: the sync builds it from the trees
of the other sources, in a run that read every one of them.

| Key | Description | Required |
| :--- | :--- | :--- |
| `PRODUCT_REFERENCE_ARDOQ_WORKSPACE_ID` | Target workspace. Without it the connector stays off. | When enabled |
| `PRODUCT_REFERENCE_PATH` | The folder, on the sync's runtime, of the product reference library: one JSON file for each technology product whose capabilities are read from its instances (`examples/product-reference-architectures`). With it set, the AWS, Azure, Google Cloud, OCI and VMware sources stamp each resource of a described product with the capabilities it uses and those that were looked for, whether or not the product reference itself is on. AWS then reads each resource of a described type by its identifier. A described resource that could not be read for a reason that may pass holds the scorecards of that run back; a tenancy of Oracle Cloud with more buckets than are read in 300 seconds does so in every run, until the bucket file is taken out of the folder (ADR 0090). Without it every product is drawn at level 1. A folder that is missing, a file that is not a product and a product described twice stop the run. | No |

### Optional Google Cloud Identity Settings

The Google Cloud identity source has no credential of its own (ADR 0055). It is
built when `connector.gcp_identity.enabled` is on, `IDENTITY_ARDOQ_WORKSPACE_ID`
names the workspace the identity sources share and `GCP_SERVICE_ACCOUNT_JSON`,
the credential of the GCP source, names a project. It reads that one project
as that service account, and every request is a read.

| Key | Description | Required |
| :--- | :--- | :--- |
| `GCP_IDENTITY_RESOURCE_REFERENCE_TYPE` | The identity workspace's numeric reference type of the link from a service account to each resource of the GCP source's workspace that runs as it, used for nothing else: links of this type that no account declares any more are deleted, and only when the GCP source's tree was pushed in the same run and every resource said which account it runs as. Without it the accounts' fields are still written, `GCP_Resource_Link_Status` reads `Found, no reference type` and never `Linked`, and a warning names this setting. | No |

What the reader needs:

| Role or permission | Read with it | Without it |
| :--- | :--- | :--- |
| `roles/cloudasset.viewer` on the project (`cloudasset.assets.searchAllResources`, `cloudasset.assets.searchAllIamPolicies`), which the GCP source already needs | The service accounts, their user-managed keys, the resources that run as an account, every IAM policy in the project and, for each role in use, whether it may grant access or act as a service account | The source fails for the run |
| `cloudasset.assets.searchAllIamPolicies` on each folder and on the organisation above the project: a custom role holding that one permission is enough, and `roles/cloudasset.viewer` there gives it with the read of every resource beneath, which this source does not need | The policy set on that folder or organisation | One warning; `Identity_Privilege` says `Not reported` for every account with nothing high among what was read, `Identity_Permission_Count` and `GCP_Impersonator_Count` are left empty, the lists beside them end in `More may exist: Not reported`, and a default account that holds no basic role on the project says `Not reported`. No account is removed from the model |
| `iam.roles.get` on the custom roles in use, as `roles/iam.roleViewer` gives | What a custom role allows: Cloud Asset leaves a role out of a permission search when the reader may not get its definition. Verified live on 2026-12-19: the reader was given `roles/iam.roleViewer` (`testIamPermissions` then returned `iam.roles.get` and `iam.roles.list`, and the role was readable), and a custom role holding `iam.serviceAccounts.actAs`, `storage.buckets.list` and `storage.buckets.update` was bound to a test account on the project for the length of the check. The account was in the resource search at once and the binding in the policy search within ten minutes. The permission search explained the role with `iam.serviceAccounts.actAs`; the search restricted with `roles:(...)` returned the project's policy with that binding alone and all three permissions. The source said `High privilege` of the holder, with the role as the reason, listed it with that role among those who may act as each other account, and said it may act as every service account of the project. The binding, the account and the role were removed afterwards; a deleted custom role stays soft-deleted for some days. What a search does with a custom role the reader may not get was not seen | One warning naming the permission; the holder of such a role says `Not reported` unless it is high otherwise, and who may act as an account is not counted |
| The Policy Analyzer API (`policyanalyzer.googleapis.com`) enabled in the project and `roles/policyanalyzer.activityAnalysisViewer` (`policyanalyzer.serviceAccountLastAuthenticationActivities.query`, `policyanalyzer.serviceAccountKeyLastAuthenticationActivities.query`), only with `feature.gcp_identity_activity.enabled`. Google offers these reports at no additional charge, as a preview, one project at a time. Enabled and granted on the test project on 2026-12-19: both reports then answered 200 with an empty object, Google having observed nothing yet, so an answer with entries was not seen live | When each account and each key last authenticated | One warning for each report; `Identity_Activity` says `Not reported`. A report that is read and holds no record gives a warning of its own, which names no role |

What every identity source says is written to the fields they share with the
values they share (ADR 0054), so one report reads every cloud: ownership,
credential standing, privilege and activity are the `Identity_*` fields, and a
`GCP_*` field holds what Google Cloud alone says. Privilege is that of the
project read and of the folders and organisation above it. A role on a single
resource is listed and never raises the level. A role the account holds in
another project is not read and deny policies are not read. Whether an account
is enabled is what the inventory holds, which was seen to lag IAM by more than
half an hour: read the report as trailing IAM by tens of minutes, and confirm
in IAM an account just disabled or a key just deleted. No key material is
read, since Cloud Asset holds none.

A role is classed by its ID and by what Cloud Asset reports its definition
allows, never by its title. The rules are one data file,
`src/ardoq_sync/connectors/gcp_role_classes.json`, which a reader extends by
adding a role with its reason:

| Level | What gives it |
| :--- | :--- |
| `High privilege` | A role the file names: `roles/owner`, `roles/editor`, `roles/compute.osAdminLogin` (root on every instance in scope) and `roles/secretmanager.secretAccessor` (a secret is a credential for something else). A predefined role whose ID, a version word such as `v1` left out, ends in `admin` or `owner`. A role that holds a `setIamPolicy` permission. A role that lets its holder act as a service account, make a key for one or set the policy of one (`roles/editor` does). A role that holds a permission the file names under `high_permissions` (the value of a secret, the metadata or the login of an instance). A custom role whose permissions do any of these, or write to three services or more. A role that may set the policy of a project, a folder or an organisation is also listed among those who may act as every account beneath. An account that may act as a high privilege account, through every step |
| `Broad read` | `roles/viewer`, `roles/iam.securityReviewer`, `roles/cloudasset.viewer` |
| `Standard` | Any other predefined role, and a custom role that only reads or writes narrowly |
| `Not reported` | Nothing found is high and something was not read: a folder or the organisation, an organisation returned without its own policy, what the roles allow, a custom role's definition, or members that are not read holding a higher class of role |

`Standard` asserts that none of the rules matched. It does not assert that the
role is harmless: a role Google adds later, or one that reads sensitive data
of a single service, is `Standard` until the file names it. The members of a
group, the holders of a basic role on another project (`projectOwner:`,
`projectEditor:`, `projectViewer:`) and a member of a kind the source does not
know are not read, and may each include any service account: where they hold
a higher class of role, or may act as a high privilege account, an account
classed lower says `Not reported`. The holders of a basic role on the project
read are those its policy names. Where everyone (`allUsers`,
`allAuthenticatedUsers`) may act as an account, the account says
`Anyone may act as this account` among its reasons in
`Identity_High_Privilege`, whatever its own level, and every account may act
as it.

Google's service agents are known by the domains Google's service agent
reference lists, each written out under `service_agent_domains.names` of the
rule file, never by the shape of a name or the beginning of a domain: a
`gcp-sa-` domain that is not listed is another project's account, shown and
classed by its roles. When Google adds an agent, add its domain there. The
file is checked on first use; a key that is missing, misspelt or empty where
that would switch a rule off turns the identity source off for the run with
an error that names the key, and stops nothing else. The same is done with a key written twice, a file nested deeper than its lists, a role that is both a high or act-as role and a service agent's, a service agent's role whose ID ends as `high_id_endings` says a high role's does, a project's own domain listed as an agent's, and a role of `high_roles` or `act_as_roles` that `witness_permissions` does not tie to a permission the search asks for: every role of those two lists must be explained by the search of what roles allow wherever it is bound, so a role added to either is added with one permission it holds. A custom role that was not read and is held on a service account's own policy may let its holder act as that account, so its holder says `Not reported` where that account is high privilege, as does whoever may act as the holder, and every account where members that are not read or everyone hold it. A grant on a service account the search returned without the document that names it reaches an account of unknown privilege: a role that acts as an account, or a custom role that was not read, on such an account leaves its holder and whoever may act as the holder `Not reported`, every account when a group or everyone holds it, no list of whom an account may act as whole, and `GCP_Public_Access` `Not reported`. One is left out only while every role it holds is a service agent's
role that is not high privilege and it may act as no account; otherwise it is
a component of kind `Service account, Google managed`, and it is listed on every account it may
act as. An agent says `Managed by Google` only while its address names the project read (`service-<project number>@` or `<project number>@`), it holds no role on any service account, and every role it holds is the one Google's service agent reference gives its domain, bound on the project itself (a role on a folder or the organisation above, its own included, is the estate's doing) (`service_agent_domains.roles` of the rule file, read 2026-12-19); an agent of another project, one named any other way and one holding another service's role are classed like any other account. Such an agent says
`Managed by Google` in `Identity_Privilege`, never `High privilege`, so no
report, broadcast or chart of high privilege identities counts it; what its
roles allow is in `Identity_High_Privilege`, and the report "Google-managed
agents and what they may act as" lists the agents. One the estate gave a role
of its own is `High privilege` like any other account. On the test project five of six agents say `Managed by Google`; the Google APIs agent (`cloudservices.gserviceaccount.com`) holds `roles/compute.instanceGroupManagerServiceAgent`, which the reference does not give its domain, and says `High privilege` until the role is added under its domain in the rule file.

`GCP_Public_Access` says `Public` on an account everyone may act as and on a
project where everyone holds a role, `Not public`, or `Not reported` when the
grants were not read whole; the broadcast "Service account or project open to
everyone" fires on `Public`. `Not public` says only that everyone was found to hold no role that lets them act as the account, or, on the project, no role on it or above: everyone holding some other role on an account's own policy, one that only reads it for instance, leaves the account `Not public`.

A read that was refused or was not whole never gives a clean answer: a count is
written only when what it counts was read whole, a list that may be short ends
in `More may exist: Not reported`, a list of more than fifty entries ends in
`... and N more`, and a key whose expiry cannot be read says
`Not reported`, not `Valid`. A key no account could be given may be any
account's: the standing and the age of every account's keys then say
`Not reported` unless the keys that were placed already show the worst. A
Cloud Run service or job or a Cloud Function
that names no account runs as the default account Google documents: the
Compute Engine default account for a Cloud Run service or job and a function
of the second generation, the App Engine default account for a function of the
first. It is counted and linked under that account, is marked `default
account, not stated by the resource` where the account lists it, and the
account then says `Linked, some by the documented default`. A function that
names neither its account nor its generation is not guessed: the default
accounts' resources are then not counted, and the links of the project are
added to and never removed. An account of another project that holds a role
only on a folder or the organisation is a component while the policies above
the project are read. Cloud Asset answers for what the reader may
search, so the project's facts are whole for the project and say nothing of a
folder or an organisation the reader may not search. A service account
returned without its document, a key no account could be given and a resource
that did not say which account it runs as name their kinds as not read, as
do the accounts of other projects when the policies above the project were
not read or no role could be classed: the
components Ardoq holds of those kinds and the tree lacks are kept, neither
marked nor deleted, and the canonical model and the links keep what they had
for that run.

Last authentication is a statement about the period Google observed, which
each entry of a report gives: `No sign-in recorded` is said only where that
period began at least ninety days before the run, and an account observed for
less says `Not reported`.

No person's address is kept. Everyone who may act as an account is listed and
counted. A person or a group is named by what stands before the `@` of the
address, never by the address or its domain, the same in every cloud's
identity source; a federated identity by its pool and subject. With
`feature.identity_hide_names.enabled` on, the one flag those sources share,
people, groups, domains and federated identities are not named: one entry
counts them by kind (`3 users, 1 group, 2 federated identities (names
hidden)`), the count beside the list stays exact, and the display name of an
account or a resource gives way to a fixed text. No digest of an address is
written in either mode, and an address in any free text a node keeps is
replaced by `<address>` unless it is a service account's.

### Optional Microsoft Entra ID Settings

Read on every `Config.load()`, used only when `connector.entra_id.enabled` is on
(ADR 0047). The source holds no secret of its own: it signs in to Microsoft
Graph as the sync's Azure identity, the one the Azure source uses, for the scope
`https://graph.microsoft.com/.default`. That identity needs these application
permissions of Microsoft Graph, each with admin consent:

| Permission | Read with it | Without it |
| :--- | :--- | :--- |
| `Application.Read.All` | App registrations, service principals, their owners and app role assignments | The source fails for the run |
| `Directory.Read.All` | The organisation, delegated permission grants, directory role definitions and assignments, and the members of a group that holds a role | The source fails for the run. Were only the role listings refused, `Identity_Privilege` would say `Not reported` for a service principal with nothing high among what was read |
| `Policy.Read.All` | Conditional Access policies | `Entra_Conditional_Access` says `Not reported` for a single-tenant application's service principal |
| `AuditLog.Read.All`, with a Microsoft Entra ID P1 or P2 licence | Service principal sign-in activity, only with `feature.entra_sign_in_activity.enabled` | `Identity_Activity` says `Not reported` |

Azure role assignments are read through Azure Resource Graph and Azure
Resource Manager. **Give the identity Reader on the tenant's root management
group** (its ID is the tenant's ID): only then can it list the assignments
there, which shows that it reads them in every subscription. With Reader on a
subscription and no more, Resource Graph answers with that subscription's
assignments and says nothing of the rest, so the roles found are listed, a
controlling one is `High privilege`, and every other service principal says
`Not reported` for `Identity_Privilege`, with a warning that names the remedy.
When the identity cannot sign in to Azure Resource Manager, or Azure Resource
Manager fails, the Azure roles are left out with one warning, `Identity_Privilege`
says `Not reported` where nothing read is high, and the source goes on.

`Entra_Conditional_Access` is about the service principal's own sign-in. Only a
policy for workload identities covers one, which needs a Workload Identities
Premium licence and applies to single-tenant applications registered in the
tenant; a policy for users, even for all users of all applications, does not.
Every request is a read. No secret value, hint, label, thumbprint or owner's
address is kept.

| Key | Description | Required |
| :--- | :--- | :--- |
| `IDENTITY_ARDOQ_WORKSPACE_ID` | Target workspace, shared by the identity sources. Without it the source stays off. | When enabled |
| `ENTRA_GRAPH_BASE_URL` | The Microsoft Graph address of a national cloud, checked by `validate_url`. Default `https://graph.microsoft.com`. Azure roles are read from the global Azure Resource Manager only: with any other address here they are not read. | No |

### Optional AWS IAM Settings

Used only when `connector.aws_iam.enabled` is on (ADR 0054). The source has no
setting of its own: it signs in with the access key the AWS source uses
(`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and, for the partition's
endpoint, `AWS_REGION`), needs `boto3`, and pushes to
`IDENTITY_ARDOQ_WORKSPACE_ID`, the workspace Microsoft Entra ID's identities are
in. Without the key or the workspace it stays off. IAM is one service for the
whole account, so the account is read once whatever the region. Every call is a
read; AWS classes none of the three actions below as a write. The identity that
owns the access key needs them in an identity policy, on every resource:

| Action | Read with it | Without it |
| :--- | :--- | :--- |
| `iam:GetAccountAuthorizationDetails` | Every role, user and group with its trust policy, tags, inline and attached policies and permissions boundary, and the default version of every managed policy in use | The source fails for the run and names the action; the other sources go on |
| `iam:GenerateCredentialReport` and `iam:GetCredentialReport` | The account's credential report: for each user and the root user, whether a console password and MFA are set, and each access key's state, age and last use | One warning; `Identity_Credential_Status`, `Identity_Activity` and `AWS_IAM_Console` say `Not reported` for every user, and the roles are whole |

`sts:GetCallerIdentity`, which names the account, needs no permission. The
shipped least-privilege policy of the AWS source
(`examples/sample-estate/aws/reader-policy.json`) holds the three in a
statement of their own, `IdentityRead`; a reader made from an earlier copy of
it needs them added before the flag is switched on. AWS's `ReadOnlyAccess` and
`SecurityAudit` hold all three. Verified live as the reader, 2026-12-19: with
that policy alone the whole source read an account twice, to the same tree.

Switching the flag on changes two things in the AWS source's own tree, and
only when `IDENTITY_ARDOQ_WORKSPACE_ID` is set: with the flag on and no such
workspace no IAM source is made, and the AWS tree, its listing and its clients
are as they are with the flag off. The source lists the account's EKS clusters, as it does for
`feature.kubernetes_cloud_links.enabled`, because a cluster names the role it
runs as: `AWS-EKS-Cluster` components appear, its reader needs
`eks:ListClusters` and `eks:DescribeCluster`, which the shipped policy holds,
and without them the AWS source's listing fails. And each Lambda function, EKS
cluster and EC2 instance gains `Runs_As_Identity`; no other property of a
resource changes.

An instance's profile is read from EC2's `DescribeInstances`, with
`ec2:DescribeInstances`, which the listing of instances already needs and the
shipped policy holds: at most 100 pages of 1,000 instances a region, through a
client with a connect timeout of 10 seconds, a read timeout of 60 and at most
four attempts. A read that is refused, fails or is cut short fails nothing:
the instances it did not answer for keep what they were listed with and say
`Not reported` in `Runs_As_Identity`, one warning counts them, and in that run
no IAM role is said to run nothing and no link is removed. Cloud Control's
read of one instance is not used: by the type's schema it needs
`ec2:DescribeInstanceAttribute`, `ec2:DescribeInstanceCreditSpecifications`,
`ec2:DescribeLaunchTemplates`, `ec2:DescribeNetworkInterfaces`,
`ec2:DescribeVolumes`, `ssm:DescribeAssociation` and `ssm:ListAssociations`
beside `ec2:DescribeInstances`, and one request an instance. The Cloud Control
clients keep the SDK's own bounds: 60 seconds to connect, 60 to read and five
attempts.

The credential report is as old as IAM keeps it, up to four hours:
`AWS_IAM_Credential_Report_Time` on the account's component says when IAM made
the report the users' credential fields were read from. A row of the report is
taken for a user only when it names the user's ARN and name and has the
header's number of columns; a row that does not, and a user the report names
twice, leave that user `Not reported`, with one warning that counts them.

What a policy allows is read from its `Allow` statements: a `Deny`, a
condition, a permissions boundary and a service control policy are not weighed,
and the boundary is named in `AWS_IAM_Permissions_Boundary`. The status errs
upward, never downward. A resource counts as one named resource only when the
part of its ARN that names it holds no wildcard. The actions that make an
identity `High privilege` wherever a wildcard names the resources, and those
of IAM and STS on one named identity too, are one list,
`src/ardoq_sync/connectors/aws_iam_sensitive_actions.json`: the
well-documented ways to gain access (a policy attached or written, a boundary
or a deny taken away, a new key or password, a trust policy or a provider
changed, a role passed or assumed, code run as a role, a secret's value read),
each with the reason the field shows. It is not every action that matters to
an estate: add an entry to the file to count another. The file is read when
the IAM source first judges a privilege; one that cannot be used fails that
source alone and the error names what is wrong with it. May an identity assume
or pass one named role, it is worth what that role is; a role that was not
read counts as high. A wildcard in the service, the account or the partition
of a resource's ARN is matched as IAM matches it. A user allowed to manage its
own key, password, service-specific credential or second factor, by name or by
`${aws:username}`, is not high for that (the entries marked `own_user` in the
file); the same actions on any other user are, and so is a policy attached to
its own self. `${aws:username}` and `${aws:userid}` are given the value of the
user who holds the policy, in a document of version `2012-10-17`; any other
variable, and either of them in a role's policy, is read as a wildcard. A
`Resource`, an `Action` or an `Effect` of a shape that is not understood gives
`Not reported`, as a trust policy's `Principal` does. Of an access key
only its slot in the report (1 or 2), its state and its dates are kept, never
its ID; of a trust policy who is trusted and whether an external ID is asked
for, never the external ID; of an owner tag that it is there, never its value.
With the flag on the AWS source also writes `Runs_As_Identity` on each Lambda
function, EKS cluster and EC2 instance: the ARN of its role or of its
instance profile, `instance-profile/<name>` where only the name is known, or
`Not reported` where it was not read; an IAM role carries its own in
`AWS_IAM_ARN` and `AWS_IAM_Instance_Profiles`.

| Setting | Meaning |
| :--- | :--- |
| `AWS_IAM_RESOURCE_REFERENCE_TYPE` | The identity workspace's numeric reference type of the link from an IAM role to each Lambda function, EKS cluster and EC2 instance of the AWS source's tree that runs as it, used for nothing else: links of this type that a whole plan no longer holds are deleted. Unset, or not a number, no reference is written and a role with resources says `Found, no reference type` in `AWS_IAM_Resource_Link_Status`. The links are reconciled only in a run that pushed the AWS source's tree whole. `ardoq.referenceTypes.awsIamResourceLink` in the parameter file. |

A user's component carries the user name; of a name that is a mail address,
what stands before the `@`. With `feature.identity_hide_names.enabled` on, the
one flag for every identity source, it is named by its kind and the first
twelve characters of a digest of IAM's unique ID (`IAM user 4f2a9c1b07de`), its `AWS_IAM_ARN`
is left out and a trust policy names a user of the account by the same label.
The whole unique ID, the one `aws iam list-users` shows, is in
`AWS_IAM_Unique_ID` either way. Changing the flag, either way, deletes
nothing: the description of a user's component ends with `Identity key:` and a
digest of the unique ID, and the sync finds the component by it and renames it
in place before the push. No mail address is kept whatever the flag: each one in a name,
an ARN, a policy name or a tag the sync reads is replaced by `<address>`. A
list has an entry for each thing it lists, and one cut at fifty ends with
`... and N more`.

### Optional Oracle Cloud Identity Settings

Read on every `Config.load()`, used only when `connector.oci_identity.enabled`
is on (ADR 0056). The source has no secret of its own and one optional setting: it signs
its requests with the API key of the OCI source (`OCI_CONFIG_TENANCY`,
`OCI_CONFIG_USER`, `OCI_CONFIG_FINGERPRINT`, `OCI_CONFIG_REGION` and
`OCI_CONFIG_KEY_CONTENT`, a key without a passphrase) and pushes to
`IDENTITY_ARDOQ_WORKSPACE_ID`, the workspace the identity sources share.
Without the workspace, the tenancy or the key the source stays off. It works
with `connector.oci.enabled` on or off.

It reads the Identity API of the tenancy's home region for the default identity
domain, and Resource Search, in every region the tenancy is subscribed to, for
the resources a dynamic group's matching rule is resolved against. Every
request is a read. These are the policy statements the key's group needs, each
`Allow group <group> to ... in tenancy`:

| Statement | Read with it | Without it |
| :--- | :--- | :--- |
| `inspect all-resources` | Users with their second factor and last sign-in, groups and their members, dynamic groups and their matching rules, policies and their statements, compartments, identity domains, the tenancy's name, its region subscriptions, and the resources a matching rule is resolved against | Refused users or groups fail the source for the run. A refused listing of dynamic groups, policies, compartments, memberships, identity domains, regions or resources says `Not reported` on what it would have filled, with one warning. Dynamic groups, policies and identity domains that were listed before are kept from the last read that listed them, however many, each with `Not read since <date>` in its description and no part in making or removing a link, and everything else the source read is pushed, published and linked as usual |
| `read users` | Each user's API keys, auth tokens, customer secret keys, OAuth client credentials, SMTP credentials and database credentials: when each was made, when it lapses and whether it is switched off | Oracle answers 404 for every user but the key's own: `Identity_Credential_Status` and `OCI_Identity_Credential_Rotation` say `Not reported` for those users, with one warning that counts them |

The OCI source's group already holds the first statement. The second is the one
to add for this source. It was granted on the test tenancy; verified live on
2026-12-19: with `inspect all-resources` alone the listings of another user's
credentials were refused, and with `read users` beside it the whole read, as
the reader, returned every user's credentials and left no kind unread.

Only metadata is kept. Of a credential the source keeps its kind, the day it
was made, the day it lapses and whether it is inactive: never its value, its
fingerprint, its identifier or its description. A failed request is logged
with its status and the service's code only, since the SDK's own text names the
address asked, which holds an OCID; the SDK's error is not chained to the one
the source raises, so a traceback holds none either. A statement is kept in 256 characters and ends between two words; a
matching rule, which has no spaces, ends between two clauses with the count
of the rest (ADR 0067). Each has a URL's user and password removed, and any
address and any value compared with
`user.name` replaced and characters that are not printed removed. A dog-tag's
raw or invalid value that holds an address is kept with the address replaced,
for every source.

A user's component is named as the console names the user: for a sign-in name
that is an address, what stands before the `@`, never the address or its
domain, the description or another field of the profile. With
`feature.identity_hide_names.enabled` on, the one flag for every identity
source, a user is named `OCI user` and the first twelve characters of a digest
of its OCID instead (`OCI user 4f2a9c1b07d3`), and Microsoft Entra ID's owners are
counted and not named. The OCID is in the component's `oci_id` either way.
Switching the flag deletes nothing: each user's component carries a key in its
description, a digest of the OCID, and the sync renames that same component
in place before the push, so no orphan is made, the deletion breaker counts
nothing and neither name is logged (`ardoq.identity.renamed` carries a count).
With the flag on, the component of a user who has left is given the label too.

Two components of the source that carry one key are not renamed, marked or
deleted, and `ardoq.identity.key_conflict` says how many; a component whose
type is not a person's is never renamed, whatever its description says. A
source may key a person only by an identifier that is no address: the helper
refuses one that holds an `@`.

A kind the key's group is refused for good is not lost and holds nothing
back, however many components it has. Each run that lists the kind keeps it
whole in a file of its own under `carried_kinds/` beside the state file, and a
run that is refused it puts that read back in the tree. The run's state keeps,
under `unread_kinds`, the kind, the day it was first refused, the day it was
last read, whether it is `carried`, `spared` or `withheld`, and how many
components that is; each run logs one warning for it and audits
`sync.kind.unread`; and when the statement is granted the next read replaces
what was carried. Where the file is gone or altered the components Ardoq holds
are kept and say `Not read since`, Bronze keeps the records it last held of
the kind, and nothing is deleted. A kind that was never listed has nothing to
carry (Runbook 17).

`Identity_Privilege` on an Oracle Cloud identity is read from the policy
statements that name it, in the words every identity source uses: `High
privilege` for a statement that manages or uses `all-resources` in the tenancy,
that manages `policies`, `users`, `groups`, `dynamic-groups`, `domains`,
`credentials`, `identity-providers` or `authentication-policies` there, that
uses `dynamic-groups` there, two statements of one holder that together change
users and groups, or, where any statement read tests a tag, one that uses or
manages `tag-namespaces` there; `Broad read` for one that reads
`all-resources` in the tenancy; `Standard` for anything narrower. The root
compartment, named by the tenancy's OCID or its name, is the tenancy. A
condition after `where` and a `deny` statement are not weighed, so the level
is the most the statements allow. A statement that grants a list of
permissions, one outside the documented grammar (a subject keyword given
twice, words after `in tenancy`, another tenancy on an `allow`), a compartment
whose policies were refused and a user whose groups were not returned say
`Not reported` unless something read is high. One statement that cannot be
read may grant anyone anything, so it leaves every identity that is not
already high at `Not reported`; the policy's own component shows the
statement to correct. `Identity_Permission_Count` is written only when the
policies were read whole.

`OCI_Identity_MFA` says what the Identity API's flag says: `MFA enabled`, or
`MFA not activated` for a user who may use a console password and has no
factor the flag knows of. It does not say whether a sign-on policy of the
identity domain demands a factor at sign-in. `Identity_Last_Used` and
`Identity_Activity` say `Not reported` when no user of the read carries a day of
sign-in, since the answer then cannot tell a user who never signed in from a
tenancy that does not record it.

`OCI_Identity_Rule_Resolution` reads a matching rule made of `instance.id`,
`instance.compartment.id`, `resource.id` and `resource.type` (with or without
`resource.compartment.id`) compared with `=`, alone or in one `ANY` or `ALL`.
A rule that names a tag, uses `!=`, nests a group, names a compartment without
a type or is malformed says `Not resolved` and lists no resource. For a rule
that can be read it says `Resolved`, with a count, only when every subscribed
region was searched whole, the search lists every type the rule names, and the
policies show the key's group to see every resource of the tenancy (the first
statement above does); `Resolved in part`, with the resources found and no
count, when the key is not shown to see everything; and `Not reported` when a
region failed, is not ready or carries a name that is no region name, a type
is not one the search lists, or the
inventory holds more than 200,000 records. It never writes a zero that the
read does not prove.

A resolved dynamic group is linked to each resource it admits that the OCI
source's tree of the same run holds, by OCID: a reference from the group, in
the identity workspace, to the resource's component in the OCI source's
workspace. The identity tree is pushed after the OCI tree for that.
`OCI_Identity_Resource_Link_Status` says what became of them: `Linked`, `Partly linked`, `Found, no reference type`, `Not in inventory`, `OCI source not read this run`, `No resources admitted`, `Rule not resolved` or `Not reported`.
`OCI_Identity_Resource_Applications` names the applications of the resources
found, by their dog-tags. A link is written only to a resource that tree
holds, never to one that is not there. Links no group declares any more are
deleted, unless the read was partial: dynamic groups that were not listed, a
rule or an inventory that was not read, a rule resolved in part, an OCID the
OCI tree lacks and a rule that admits more than 2,000 resources each keep
every link as it is, and with `connector.oci.enabled` off, or the OCI source
failed, its workspace is not touched.

A dog-tag or an owner is read from a defined tag where one carries a value,
and from a free-form tag only where no defined tag does, since a defined tag
is set only by who may use its namespace. A defined tag that is empty, or a
defined dog-tag of delimiters alone, carries nothing and hides no free-form tag, and the namespaces are read in the order
the service gives them. The OCI source reads a resource's owner and dog-tag
by the same rule.

| Key | Description | Required |
| :--- | :--- | :--- |
| `OCI_IDENTITY_RESOURCE_REFERENCE_TYPE` | The identity workspace's numeric reference type of the link from a dynamic group to the resources its matching rule admits, used for nothing else: links of this type that no dynamic group declares any more are deleted. Without it the group's fields are still written, its status reads `Found, no reference type` and never `Linked`, and a warning names this setting when there was a link to write (ADR 0056). | No |

The tenancy this was built against keeps its users in identity domains, and the
Identity API answers for the default domain. An identity domain that is not the
default is drawn with `OCI_Identity_Coverage` `Not reported`: its users, groups
and credentials are held by the domain's own API, which this source does not
read. A tenancy without identity domains was not available to verify.

The flag also switches on the readiness product `oci_identity`: the six
`OCI ...` component types, the sixteen `OCI_Identity_*` fields, three reports,
the viewpoint and the link's reference type are checked only with it, and the
bootstrap's blueprint and audit want them only where
`ardoq.readiness.servicenowProducts` names `oci_identity`; for any other set of
products the blueprint and the requirements name nothing of Oracle Cloud's.
Use case `UC-19`, the report "Expiring Application Credentials" and the fifteen
`Identity_*` fields every identity source writes are wanted with `identity`,
`aws_identity`, `gcp_identity` or `oci_identity`, each for the fields its
source writes.

### Optional Architecture Scorecard Settings

Read on every `Config.load()`, used only when
`connector.architecture_scorecard.enabled` is on (ADR 0050). The source reads no
system and makes no request: the sync scores each application from the trees of
the other sources, in a run that read every one of them. The rules ship with the
package, in `src/ardoq_sync/architecture/scorecard_rules.json`. The capability
rules are judged only for the capabilities the library at
`PRODUCT_REFERENCE_PATH` describes; without a library they are not assessed.
The flag also switches on the readiness product `scorecard`: use case UC-22,
its three reports, component types and fields are checked only with it, and
the bootstrap's blueprint and audit want them only where
`ardoq.readiness.servicenowProducts` names `scorecard`.

The scorecards are read in Unity Catalog through `v_architecture_scorecards`
and `v_architecture_scorecard_findings`, in the sync's schema
(`UNITY_CATALOG_SCHEMA`). The first run that publishes scorecards creates
them, so they cannot be granted before it, and the API's identity is not
granted them. An analyst needs `USE CATALOG` on the catalog, `USE SCHEMA` on
that schema, `SELECT` on each of the two views and `CAN USE` on a SQL
warehouse.

| Key | Description | Required |
| :--- | :--- | :--- |
| `ARCHITECTURE_SCORECARD_ARDOQ_WORKSPACE_ID` | Target workspace. Without it the connector stays off. | When enabled |

With the canonical data model on, the same scorecards are staged for the curated
data and read in the Gold views `vw_application_scorecards_current` and
`vw_application_scorecard_findings_current` (ADR 0090), which Terraform grants
with the other Gold views: the scorecards to every consumer group, the rules
failed, which name resources, to the exposure readers alone. There is no setting
for it. A deployment that brings
its own registry of survivorship adds `ArchitectureScorecard` to the sources of
`canonical_name` and `entity_type`; without it the scorecards have no name
there.

### Optional HCP Terraform Settings

Read on every `Config.load()`, used only when `connector.terraform_cloud.enabled`
is on (ADR 0041). The source has no connector: it is declared in the mapping
file `src/ardoq_sync/declared_sources/terraform_cloud.json`, which names these
settings, and is read by the one reader of declared sources. A read is whole or
the source fails for the run. No Terraform state is read unless
`feature.terraform_state_links.enabled` is on, and then only the `arn`, `id` and
`self_link` of managed AWS, Azure, Google Cloud and OCI resources (ADR 0042).
With `feature.terraform_governance.enabled` on the source also reads each
organisation's explorer and registry listings and each workspace's run triggers
and state consumers, with the same token and no further setting (ADR 0043).

| Key | Description | Required |
| :--- | :--- | :--- |
| `TERRAFORM_CLOUD_BASE_URL` | The address of HCP Terraform, `https://app.terraform.io`, or of a Terraform Enterprise host, checked by `validate_url`. | When enabled |
| `TERRAFORM_CLOUD_API_TOKEN` | An API token (secret) that may read the organisations to show. Read access is enough. Sent only to `TERRAFORM_CLOUD_BASE_URL`. | When enabled |
| `TERRAFORM_CLOUD_ARDOQ_WORKSPACE_ID` | Target workspace. Without it the source stays off. | When enabled |
| `TERRAFORM_CLOUD_MANAGED_REFERENCE_TYPE` | The HCP Terraform workspace's numeric reference type of the link from a managed resource to the cloud resource it is, used for nothing else: links of this type that no managed resource declares any more are deleted. Needed by `feature.terraform_state_links.enabled` to write the links; without it the IDs are still read and a warning names this setting. | No |

### Optional Kubernetes Source Settings

Read on every `Config.load()`, used only when `connector.kubernetes.enabled` is on
(ADR 0036). The connector reads the applications of one or more clusters of any
flavour through the Kubernetes API; a read is whole, of every cluster, or the
source fails for the run.

| Key | Description | Required |
| :--- | :--- | :--- |
| `KUBERNETES_CLUSTERS` | A secret: a JSON array with an object for each cluster. `name` is what the cluster is known by (lower-case letters, digits and hyphens, unique in the list); `server` the `https` address of its API server, given by its full DNS name where the address is a private one, as for a cluster on premises: a private or loopback IP address and a name that ends in `.local`, `.internal`, `.svc`, `.cluster` or `.localhost` are refused, and the job has to reach the address over your network; `token` the bearer token of a service account; `caCertificate` the certificate authority of the server's certificate, as PEM or as the base64 a kubeconfig holds, left out where a public authority signed it, as for Red Hat OpenShift Service on AWS with a hosted control plane, whose certificate the `ca.crt` of a service account's Secret does not verify; `excludeNamespaces` an optional list of namespaces to leave out. At most 50 clusters, and no other key. With `feature.kubernetes_openshift.enabled` on, and only then, two entries with the same server address (host, port and path, an unstated port being 443) are refused by an error that names both: they would read one cluster twice and both claim its record (ADR 0063). A value that does not parse stops the run. | When enabled |
| `RED_HAT_CLUSTER_MANAGER_CLIENT_ID`, `RED_HAT_CLUSTER_MANAGER_CLIENT_SECRET` | Two secrets: the client ID and client secret of a Red Hat service account that may only view clusters, exchanged at Red Hat's single sign-on for a token that reads Red Hat's cluster manager (ADR 0063). Read only with `feature.kubernetes_openshift.enabled` and `feature.openshift_cluster_manager.enabled` both on. Neither is logged or shown. Without both, the cluster manager is not read and each OpenShift cluster says `Not reported` in `OpenShift_Cluster_Manager_Record`. | With `feature.openshift_cluster_manager.enabled` |
| `KUBERNETES_ARDOQ_WORKSPACE_ID` | Target workspace. Without it the connector stays off. | When enabled |
| `KUBERNETES_CLOUD_REFERENCE_TYPE` | The Kubernetes workspace's numeric reference type of the link from a cluster to the cloud instances its nodes are and to the managed cluster they belong to, used for nothing else: links of this type that no cluster declares any more are deleted. Needed by `feature.kubernetes_cloud_links.enabled` to write the links; without it the cluster's fields are still written, its status reads `Found, no reference type` (or `Not confirmed`) and never `Linked`, and a warning names this setting (ADR 0052). | No |
| `DATADOG_ORGANISATIONS` | A secret: a JSON array of one to five Datadog organisations, read only with `feature.datadog_observed_connections.enabled` on (ADR 0089). `name` is what the organisation is called in a log line (lower-case letters, digits and hyphens); `site` its Datadog site: `datadoghq.com`, `us3.datadoghq.com`, `us5.datadoghq.com`, `ap1.datadoghq.com`, `ap2.datadoghq.com`, `uk1.datadoghq.com`, `datadoghq.eu`, `ddog-gov.com` or `us2.ddog-gov.com`; `token` a service access token with the one scope `apm_read`; `clusters` the clusters that report to it, each with the `name` it has in `KUBERNETES_CLUSTERS` and, only where the cluster has one environment for all, that `environment`. A cluster stands in one organisation. No other key. A value that does not parse, a site not listed, or a cluster that is not read or is named twice stops the run, and no message repeats the value. Without it a warning says that none is read. | No |

The service account needs only to `get` and `list` namespaces, nodes, Services,
Deployments, StatefulSets, DaemonSets, CronJobs and Ingresses;
`examples/sample-estate/kubernetes/reader.yaml` declares it with its token. The
token does not expire: deleting its Secret in the cluster revokes it. A Key Vault
secret holds 25 KB, about seven clusters with their certificates.

On OpenShift Container Platform, Azure Red Hat OpenShift and Red Hat OpenShift
Service on AWS the same service account is also bound to the `ClusterRole` of
`examples/sample-estate/kubernetes/reader-openshift.yaml`, which adds `list`, the
one verb the connector uses, on the cluster version, the infrastructure, cluster operators, the image
configuration, routes, subscriptions, cluster service versions, machine sets and
machine config pools, and nothing in a namespace's Secrets. The cluster's entry
in `KUBERNETES_CLUSTERS` is unchanged: OpenShift is found from the API groups
the cluster serves, with `feature.kubernetes_openshift.enabled` on (ADR 0063).

Red Hat OpenShift Service on AWS clusters can also be read from Red Hat's
cluster manager, with `feature.openshift_cluster_manager.enabled` on as well.
That reading signs in as a Red Hat service account, created in the Red Hat
Hybrid Cloud Console under the organisation that owns the clusters, and given
a role that only views clusters. Its client ID and client secret are two Key
Vault secrets, named in the bootstrap's parameters as
`sources.kubernetes.clusterManagerClientId` and
`sources.kubernetes.clusterManagerClientSecret`. Rotate the secret in the
console and write the new one to Key Vault; the next run reads it. Red Hat
makes its record of a new account at the account's first request for it, which
the sync sends when the listing says it does not know the account, so nothing
should have to be done by hand. That step ran against a stand-in only: if the
run warns that the cluster listing failed with status 422, the same warning
gives the answer to that request. The sync talks to two Red Hat addresses,
`sso.redhat.com` and `api.openshift.com`, over `https`; the Databricks job's
network must let it reach both. With a service
account configured, `KUBERNETES_CLUSTERS` may be left out: every cluster of
the service then appears from Red Hat's record alone.

With `feature.datadog_observed_connections.enabled` on, the source asks Datadog APM
which services the workloads were seen to call (ADR 0089). The secret is named in
the bootstrap's parameters as `sources.kubernetes.datadogOrganisations`, and the
window is `CLOUD_CONNECTIONS_WINDOW_HOURS`. The job's network must let it reach
`api.<site>` over `https` for each site. Runbook 41 says what to ask of the
platform team. The endpoint is a public beta of Datadog, and no live organisation
has been read.

There is no document or folder filter: the key reads as its owner, so create it
for a dedicated integration user whose shared folders are the scope. Revoking the
key fails the source at its next run; nothing is deleted.

### Optional Ardoq Use-Case Readiness

Read on every `Config.load()`, used by the `ardoq_readiness` operation and by the
check a sync runs after its pushes when `feature.ardoq_readiness_audit.enabled` is
on (ADR 0031). The check sends only GET requests: each configured workspace's
context, under the ID each environment knows it by, and the list of reports.

| Key | Description | Required |
| :--- | :--- | :--- |
| `ARDOQ_EXPECTED_REPORTS` | Comma-separated names of the Ardoq reports the check expects, up to 100 of at most 255 characters each, none holding a comma or a control character. Blank: the reports of the use-case blueprint, sixteen, and with `feature.servicenow_ham.enabled` or `feature.servicenow_sam.enabled` on also "IT Asset Lifecycle", with `feature.servicenow_vr.enabled` on also "Vulnerability Response Posture" (ADR 0032). A listed name that is a blueprint report's, compared without regard to case or surrounding spaces, keeps that report's use cases; any other is the operator's own report, required and under no use case. The bootstrap writes it from `ardoq.readiness.expectedReports`. An invalid entry stops the run. | No |

Every check is `present`, `missing`, `ambiguous` (two or more matches),
`unreachable` (the workspace or report list could not be read) or
`not_configured` (no workspace is configured for the role). A workspace without
a role of its own is checked under the default workspace when one is configured.
Each environment is read by a worker of its own. After an environment's first
failed request, or once the check has run for `CHECK_DEADLINE_SECONDS` (300),
nothing more is sent to it, not even the next page of its report list, and the
rest of its checks are `unreachable`. The three ServiceNow product flags add
their use case, report, component types and fields: UC-15 with HAM or SAM, UC-16
with VR, each field required only where its own product is on (ADR 0032), and
`feature.servicenow_business_architecture.enabled` adds UC-18 the same way (ADR
0046); with
none on, the checks are the fourteen use cases' alone. Network exposure is
switched on the same way: `feature.network_exposure.enabled` adds UC-21, its
four reports, the `Internet` component type and eight fields on the four cloud
workspaces (ADR 0049). `feature.kubernetes_cloud_links.enabled` adds UC-23
the same way, with its report, viewpoint and twelve fields on
`Kubernetes Cluster` (the `kubernetes` product, ADR 0052),
`feature.entrio_name_normalisation.enabled` adds UC-24, its twelve reports, its
viewpoint, the `CMDB Vendor` and `Discovered Software` component types and forty-five fields on the
`servicenow` workspace (the `names` product, ADR 0059),
`feature.cloud_network_model.enabled` adds UC-25 the same way, with twelve
reports, five viewpoints, eight component types, five reference types and
twenty-seven fields on the four cloud workspaces (the `network` product, ADR
0060). `feature.kubernetes_openshift.enabled` widens UC-06 with four reports,
three viewpoints, two broadcasts, the `Installed Operator` component type and 56
fields (the `openshift` product, ADR 0063),
`feature.openshift_cluster_manager.enabled` with one report and 18 fields
(the `openshift_cluster_manager` product), and
`feature.lucidchart_design_workspace.enabled` adds UC-26 with its two reports,
its viewpoint, two component types and the six C4 level types, and thirteen fields on the `lucidchart`
workspace (the `design` product, ADR 0065). The bootstrap's own audit
takes the products from `ardoq.readiness.servicenowProducts` instead, which is
written to no named value, and refuses `openshift_cluster_manager` there
without `openshift`, which it is read only with. The threat intelligence enrichment's
component types, fields and the `affects`, `targets` and `uses` reference types
are checked only when a provider is enabled and configured (a GTI or Sentinel
flag on with its `GTI_API_KEY` or `SENTINEL_LOG_ANALYTICS_WORKSPACE_ID`). The
result keeps every check, about 400 per environment, and holds no token, URL or
response body. It is signed with `HMAC_SALT_KEY` and published as
`ardoq_readiness` evidence, which `v_evidence_ardoq_readiness` reads one row per
check, `GET /api/v1/ardoq-readiness` (scope `sync.read`) serves with the newest
result's counts, and the MCP tool `get_ardoq_use_case_readiness` reads by use
case. Gaps are the result: the operation exits `0` unless the check could not run.

### Optional Unity Catalog Publishing

Read on every `Config.load()`, used only when
`feature.unity_catalog_publish.enabled` is on ([ADR 0008](adr/0008-unity-catalog-read-surface.md)).
Publishing also requires `DBFS_BASE_PATH` to be a Unity Catalog volume
(`/Volumes/...`), because the SQL warehouse reads the publish files from it.

| Key | Description | Required |
| :--- | :--- | :--- |
| `DATABRICKS_HOST` | Workspace URL, for example `https://adb-1234567890123456.7.azuredatabricks.net`. HTTPS on `*.azuredatabricks.net`, `*.cloud.databricks.com` or `*.gcp.databricks.com` only, without a path; validated at load. | When enabled |
| `DATABRICKS_CLIENT_ID`, `DATABRICKS_CLIENT_SECRET` | The OAuth client ID and secret of a service principal of the workspace. Set, the sync signs in with them at the workspace's own token endpoint; unset, an Azure workspace takes the sync's Azure identity. A workspace outside Azure needs both (ADR 0035). | Outside Azure |
| `DATABRICKS_SQL_WAREHOUSE_ID` | ID of the SQL warehouse that runs the load statements (the part after `/sql/1.0/warehouses/` in its HTTP path). | When enabled |
| `UNITY_CATALOG_CATALOG` | Catalog that holds the schema. Lowercase letters, digits and underscores. | When enabled |
| `UNITY_CATALOG_SCHEMA` | Schema for the `catalog_items` and `sync_runs` tables and the `v_` views. Same rules. | When enabled |

A missing key disables publishing with a warning. An invalid catalog or schema
name, or a base path outside `/Volumes/`, disables it with an error. In both
cases the sync itself continues.

### Optional Canonical Data Model

Read on every `Config.load()`, used only when
`feature.canonical_data_model.enabled` is on
([ADR 0015](adr/0015-canonical-data-model-and-provenance.md)). The model also
needs a `DBFS_BASE_PATH` under `/Volumes/`. With `CANONICAL_EXECUTION` `sync`
it also needs `DATABRICKS_HOST`, `DATABRICKS_SQL_WAREHOUSE_ID` and
`UNITY_CATALOG_CATALOG`, as Unity Catalog publishing does; with `job` the sync
only stages files, and the job reads its own warehouse from its environment.
The schemas live in `UNITY_CATALOG_CATALOG`.

| Key | Description | Default |
| :--- | :--- | :--- |
| `CANONICAL_SCHEMA_BRONZE` | Schema of the append-only raw tables, one per source | `01_bronze_raw` |
| `CANONICAL_SCHEMA_SILVER_CLEANSED` | Schema of the cleansed tables, one per source, and `quarantine_items` | `02_silver_cleansed` |
| `CANONICAL_SCHEMA_SILVER_IDENTITY` | Schema of the match candidates and the steward-managed exclusions | `02b_silver_identity` |
| `CANONICAL_SCHEMA_SILVER_CANONICAL` | Schema of the canonical entities, crosswalk, merge history and relationships | `03_silver_canonical` |
| `CANONICAL_SCHEMA_GOLD` | Schema of the Gold dimension, facts and redirect views | `04_gold_architecture` |
| `CANONICAL_EXECUTION` | Who runs Tasks 1 to 5. `sync`: the sync runs them itself, after it publishes to Unity Catalog. `job`: the sync only stages each accepted source's records under `<DBFS_BASE_PATH>/canonical_stage/`, and the canonical Lakeflow job runs the tasks. Terraform sets `job` when it provisions that job | `sync` |
| `CANONICAL_STAGE_PATH` | A Unity Catalog volume path of its own for the canonical stage, in place of `DBFS_BASE_PATH` (`databricks.canonical.stagePath`; absolute, without `..` or a trailing slash). The canonical job writes its state and its evidence there. When it names another path than `DBFS_BASE_PATH`, the sync's read model also lists the evidence on it, whatever the rotation flag says, if it is a directory the sync identity can open; it never creates it, and one it cannot open leaves the read model publishing the sync's own evidence (ADR 0033) | Unset |
| `CANONICAL_STALE_DISCOVERY_DAYS` | Days since ServiceNow Discovery last saw a CI after which data quality calls it stale (`STALE_DISCOVERY_CI`, timeliness); a whole number from 1 to 3650. Terraform sets the canonical job's from `canonical_stale_discovery_days` (ADR 0023) | 14 |
| `CANONICAL_ROTATION_RETENTION_DAYS` | Days a row of the placement and rotation ledgers (`fact_app_active_placement`, `fact_app_site_rotations`) is kept before Task 5 deletes it; a whole number from 365 to 3650. While an application has a placement within it, its first placement, newest site rotation and newest rotation are kept past it; one with none is removed whole. The 35-day and 400-day windows do not apply to these two tables. Terraform sets the canonical job's from `canonical_rotation_retention_days` (ADR 0033) | 2555 |
| `CANONICAL_ROTATION_SLA_DAYS` | Days within which an application must have changed site before `vw_app_site_rotation_compliance` calls it overdue, where it declares no interval of its own; a whole number from 30 to 730. Terraform: `canonical_rotation_sla_days` | 365 |
| `CANONICAL_ROTATION_TIER1_SLA_DAYS` | The same for an application whose criticality is tier 1 or critical; a whole number from 30 to 730. Terraform: `canonical_rotation_tier1_sla_days` | 180 |
| `CANONICAL_ROTATION_MIN_SOAK_HOURS` | Hours a rotation must be seen to hold before it counts, where the application declares none; a whole number from 0 to 720. Terraform: `canonical_rotation_min_soak_hours` | 4 |
| `DATABRICKS_DLT_PIPELINE_ID` | ID of the Lakeflow pipeline that computes the survivorship snapshot; a UUID, stored in lower case. When set, Task 4 applies the pipeline's snapshot to `canonical_entity`; when unset, Task 4 computes the snapshot on the SQL warehouse. Needs `CANONICAL_EXECUTION` `job`, because only the canonical job runs the pipeline before Task 4. Terraform sets it with the pipeline | None |

Each schema name is 1-255 lowercase letters, digits and underscores, and not
only digits; a leading digit is allowed. The five must differ, and none may be
`UNITY_CATALOG_SCHEMA`, so the publishers' tables never share a schema with a
canonical layer. An invalid name, execution or pipeline ID, or a pipeline ID
with `sync` execution, stops `Config.load()`.

Each task can also run on its own, as the canonical job's steps do:
`ardoq-sync --operation canonical_cleanse`, `canonical_identity_xref`,
`canonical_tombstone_sync`, `canonical_survivorship` or
`canonical_gold_reconcile`. They take no other option. Tasks 2 to 5 run as of
the latest batch in the cleansed tables, and the command exits 1 when its task
fails or the model is off.

The canonical job runs as an identity of its own that cannot read API
Management, so its steps never call `Config.load()`. Terraform sets
`ARDOQ_SYNC_CANONICAL_SETTINGS=environment` on the job cluster, and each step
reads its settings from environment variables named like the keys above
(`ardoq_sync.canonical.settings`). Any other value of that variable stops the
step, so a mistyped one never sends it to API Management. A step that reads its
environment reads no feature flag: provisioning the job turns the model on
for it.

| Environment variable | Description |
| :--- | :--- |
| `DATABRICKS_HOST`, `DATABRICKS_SQL_WAREHOUSE_ID`, `UNITY_CATALOG_CATALOG`, `DBFS_BASE_PATH` | As the named values; the warehouse is the canonical identity's own. Required |
| `DATABRICKS_CLIENT_ID`, `DATABRICKS_CLIENT_SECRET` | The service principal the job signs in to the warehouse as. Read by the job and not set by the Terraform module, which deploys an Azure workspace; required for a workspace outside Azure (ADR 0035) |
| `UNITY_CATALOG_SCHEMA` | The sync's schema, which no canonical layer may be |
| `PUBLISH_TARGET` | Where the deployment publishes, `ardoq` or `none`, as the named value (ADR 0072); the Terraform module sets it from `publish_target`. The job repeats it in `ardoq_publishing` of `vw_application_review_coverage_current` (ADR 0077) and does nothing else by it: it builds no Ardoq client and reads no Ardoq setting. Left out, the column says `Not reported`; any other word stops the job |
| `CANONICAL_SCHEMA_*`, `CANONICAL_EXECUTION`, `CANONICAL_STALE_DISCOVERY_DAYS`, `CANONICAL_ROTATION_RETENTION_DAYS`, `CANONICAL_ROTATION_SLA_DAYS`, `CANONICAL_ROTATION_TIER1_SLA_DAYS`, `CANONICAL_ROTATION_MIN_SOAK_HOURS`, `DATABRICKS_DLT_PIPELINE_ID` | As the named values above, checked the same way |
| `CANONICAL_SURVIVORSHIP_REGISTRY`, `CANONICAL_MATCH_REGISTRY` | Overrides as JSON, merged with the defaults as the named values are (sections 3.4 and 3.5) |
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` | The canonical service principal, for the warehouse's Entra ID token; the secret is a reference into its own scope |
| `CRIBL_INGEST_URL`, `CRIBL_AUTH_TOKEN`, `CRIBL_LOG_LEVEL` | Log and audit forwarding, as the named values; off unless the URL and token are set |

A missing required variable, or one that fails its check, stops the step with
the names of what is wrong.

The pipeline does not read API Management. Its source file calls
`ardoq_sync.canonical.dlt_pipeline.register(spark)`, which reads these keys
from the pipeline's `configuration`:

| Pipeline configuration key | Description | Default |
| :--- | :--- | :--- |
| `ardoq_sync.canonical.catalog` | The catalog, as `UNITY_CATALOG_CATALOG` | Required |
| `ardoq_sync.canonical.schema.bronze`, `.silver_cleansed`, `.silver_identity`, `.silver_canonical`, `.gold` | The schemas, as the `CANONICAL_SCHEMA_*` keys above | The medallion names |
| `ardoq_sync.canonical.survivorship_registry` | Overrides of `CANONICAL_SURVIVORSHIP_REGISTRY` (section 3.4), as JSON of at most 64 KiB | None |

The pipeline names its two datasets without catalog or schema, so it publishes
them to its own `catalog` and `schema`. Terraform sets those to the canonical
catalog and Canonical Silver, where Task 4 reads the snapshot; a pipeline created
by hand must do the same. A qualified name would put a schema that begins with
digits, such as `03_silver_canonical`, through Spark's parser, which reads `.03_`
as the start of a number.

Terraform provisions the canonical job and pipeline when
`enable_canonical_medallion_dag` is true (Runbook 19):

| Terraform variable | Description | Default |
| :--- | :--- | :--- |
| `enable_canonical_medallion_dag` | The canonical identity's warehouse and grants, the five schemas, the pipeline, the canonical job and the readers' and stewards' grants; also sets `CANONICAL_EXECUTION` to `job` | `false` |
| `canonical_service_principal_application_id` | Application (client) ID of the job's own service principal, which runs the job and the pipeline; not the sync's | Required with the job |
| `canonical_secret_scope` | Secret scope holding only that service principal's secrets; not `secret_scope`, because `READ` on a scope reads every secret in it | Required with the job |
| `canonical_client_secret_key` | Key of its client secret in that scope | `canonical-client-secret` |
| `canonical_signing_key_key` | Key in that scope of the job's own evidence signing key (`CANONICAL_EVIDENCE_SIGNING_KEY`); not its client secret's or Cribl token's key | Required with the job |
| `canonical_cribl_ingest_url`, `canonical_cribl_token_key` | Cribl forwarding for the job, with the token's key in that scope; set both or neither | Empty |
| `canonical_survivorship_on_pipeline` | Task 4's snapshot on a serverless Lakeflow pipeline (sets `DATABRICKS_DLT_PIPELINE_ID`); `false` computes it on the SQL warehouse | `true` |
| `dbfs_base_path` | The sync's `DBFS_BASE_PATH`; the job watches its `canonical_stage/` folder | Required with the job |
| `canonical_schemas` | The five schema names, equal to the `CANONICAL_SCHEMA_*` named values | The medallion names |
| `canonical_survivorship_registry` | Overrides of `CANONICAL_SURVIVORSHIP_REGISTRY` for the job and the pipeline, as JSON | Empty |
| `canonical_match_registry` | Overrides of `CANONICAL_MATCH_REGISTRY` for the job, as JSON | Empty |
| `read_model_masking_secret_scope`, `read_model_masking_secret_key` | Where the key is that the published views are masked with (`READ_MODEL_MASKING_SECRET_SCOPE`, `READ_MODEL_MASKING_SECRET_KEY`; ADR 0061); set with the group or not at all. Terraform gives the sync's and the job's identities `READ` on the scope, and nobody else | Empty |
| `read_model_unmasked_group` | Account group that reads the masked views unmasked (`READ_MODEL_UNMASKED_GROUP`); required with the secret, and the sync's and the job's identities must be members | Empty |
| `read_model_masking_removed` | Tells a canonical job that finds its Gold views masked and holds no masking secret that the masking was taken away on purpose (`READ_MODEL_MASKING_REMOVED`); without it the job refuses to publish them unmasked. Never set with the secret | `false` |
| `masking_public_domains` | Domains whose hosts free text keeps in a masked deployment, beside the built-in list (`ARDOQ_MASKING_PUBLIC_DOMAINS` on the sync's and the canonical job's tasks; ADR 0061): each of two labels or more and no public suffix such as `co.uk`, at most 200; nothing is set where the list is empty | `[]` |
| `canonical_consumer_groups` | Groups that read `vw_canonical_entity_current` and `vw_fact_entity_relationships_current` | `[]` |
| `canonical_exposure_reader_groups` | Groups that read `vw_fact_entity_exposures_current`, and with it the vulnerability response view, the two cloud security findings views, the cloud network view (`vw_cloud_network_current`), the three VMware views (`vw_vmware_machines_current`, `vw_vmware_installed_software_current`, `vw_vmware_dependencies_current`), the data flow detail (`vw_data_flows_current`), the software installed on an application's machines (`vw_application_installed_software_current`) the hosting, internet exposure and identity privilege details (`vw_hosting_current`, `vw_internet_exposure_current`, `vw_identity_privilege_current`), the running resources a finding names (`vw_architecture_finding_resources_current`), each record by the ID its source gives it (`vw_entity_records_current`), and the scorecard rules failed and the product capabilities, which name resources that lack a protection (`vw_application_scorecard_findings_current`, `vw_application_product_capabilities_current`); product owner Genie groups read them too | `[]` |
| `genie_arb_groups`, `genie_product_owner_groups`, `genie_business_owner_groups`, `genie_c_suite_groups` | Groups of each persona's Genie space, each granted `SELECT` on exactly what its space reads (`python -m ardoq_sync.canonical.genie_ontology`), in Gold and the read schema. Product owner groups are exposure readers | `[]` |
| `canonical_steward_groups` | Groups that write `entity_match_exclusions` (Runbook 19, B) and read the tables they review: `quarantine_items`, `entity_match_candidates`, `entity_merge_history` and `canonical_entity_survivorship_quarantine` | `[]` |

The schema values must match the named values the sync reads, or the sync
would stage for tables the job does not write. With the job, the registries
the job and the pipeline use are Terraform's; the sync's named values apply
only with `CANONICAL_EXECUTION` `sync`. `scripts/bootstrap_platform.py` writes
both from the same registry files, and writes `canonical_schemas` from the same
names as the `CANONICAL_SCHEMA_*` named values. It refuses five schema names
that are not distinct or include `UNITY_CATALOG_SCHEMA`, and, with the job, a
`dbfsBasePath` outside `/Volumes/` or a canonical service principal or secret
scope that is the sync's. Terraform refuses a canonical schema that is
`unity_catalog_schema` too. A missing catalog, an invalid name or an
invalid registry stops the pipeline update before it defines a dataset.

### Optional Environment Masking

Sensitive values go to the Ardoq DEV and QA environments as pseudonyms, and to
UAT and production as they are ([ADR 0061](adr/0061-mask-sensitive-data-in-dev-and-qa.md)).
Off unless `feature.environment_masking.enabled` is on.

| Key | Description | Required |
| :--- | :--- | :--- |
| `ARDOQ_MASKING_KEY` | The deployment's masking key: 64 hexadecimal digits (32 random bytes), kept in Key Vault and read like every other secret. The bootstrap's `--ensure-masking-key` makes it, so nobody handles it (`governance.maskingKey` in its parameter file). Never logged, and kept out of the settings' text form with the tokens. | Once the flag is on and an environment that is not UAT or production is configured; and until an environment that was masked has been renamed back |
| `READ_MODEL_MASKING_SECRET_SCOPE`, `READ_MODEL_MASKING_SECRET_KEY` | The Databricks secret scope, and the key in it, that hold the same masking key for the SQL warehouse, so the published views and Ardoq show one pseudonym for one value. The scope holds nothing else, and only the sync's and the canonical job's identities may read it. Each is 1-128 letters, digits, `.`, `-` or `_`. Set both, with the group below, or none of the three. They name where the key is and are not the key. | With the flag on, in a deployment that publishes to Unity Catalog and whose Ardoq environment of the highest priority is masked; never otherwise |
| `READ_MODEL_UNMASKED_GROUP` | The account group whose members read the published views unmasked. The identities of the sync and the canonical job belong in it, because the platform reads its own views. The API's identity stays out of it in a DEV or QA deployment, and serves pseudonyms. | With the two above |
| `ARDOQ_MASKING_PUBLIC_DOMAINS` | Domains whose hosts free text keeps, added to the built-in list of well-known public vendor, service and project domains (`PUBLIC_DOMAINS` in `src/ardoq_sync/masking/public_domains.py`): comma-separated, each of two labels or more (`vendor.example`) and none a public suffix (a country's code with `co`, `com`, `net`, `org`, `gov`, `ac` or `edu` before it, such as `co.uk`), at most 200. The bootstrap writes it from `governance.maskingPublicDomains`, and Terraform from `masking_public_domains`, to the sync and the canonical job; a change rebuilds the masked views. A value of another shape is left out when the settings load and its fault logged as a warning, without the value; with `feature.environment_masking.enabled` on the run then stops with an error that does not repeat it (audited as `masking.environment.refused`, reason `public_domains`), and with the flag off it goes on. Masked views refuse such a value where their settings load. | No |

**What is masked.** One file says what is sensitive:
`src/ardoq_sync/masking/classification.json`. It names every attribute of the
built-in `ATTRIBUTE_REGISTRY` either as sensitive, with its kind, or as plain;
the kind of a component's name for each source and resource type; and every
column of a published view. `tests/test_masking_classification.py` fails when
an attribute, a source or a view column is in neither list, so a new one cannot
be added without deciding.

| Kind | What it is for | What a masked environment holds |
| :--- | :--- | :--- |
| `name` | A person, an identity, an account, a host, a resource | `masked-` and twelve hexadecimal digits |
| `email` | A mail address | `u-<twelve digits>@masked.invalid` |
| `id` | A cloud account, subscription, tenant or project ID | Another value of the same shape: a UUID for a UUID, twelve digits for twelve digits, `masked-<twelve digits>` for anything else |
| `ip` | An IP address or a range | An address in `10.0.0.0/8` or `fd00::/16` with the same prefix length; the addresses that name no one machine are kept (`0.0.0.0`, `0.0.0.0/0`, `::`, `::/0`, `::1`, `127.0.0.1` and the networks of private, shared, link-local and documentation addresses, such as `10.0.0.0/8`), and so is a MAC address, which is not on the approved list |
| `cost` | A cost figure | The figure times one secret factor between 0.5 and 2.0, the same for every figure of the environment |
| `text` | Free text | The text with each mail address, UUID, twelve-digit account number, Google Cloud project, OCID and IP address in it replaced by its pseudonym, each Azure resource identifier, identity ARN and Google Cloud resource path keeping its shape and losing its names, and every name of the same tree replaced by its pseudonym; its other words as written |
| `url` | A URL whose host names a machine, such as a web site's binding; an attribute only, as no view can mask it | The URL with its host masked as a `name`, or as an `ip` when it is an address, its scheme and port as written, and a host of `*` or none kept |
| `<kind>_list` | Several values in one text, separated by commas, semicolons or line breaks | Each value masked as its kind |
| `plain` | Not sensitive | The value |

The same value always gives the same pseudonym (HMAC-SHA256 with the
deployment's key), so a dashboard's groupings, joins and counts hold whether
the environment is masked or not. Every masked environment of one deployment
shows the same pseudonyms, and so do the deployment's published views; two
deployments, each with its own key, show different ones. A pseudonym cannot be
turned back into its value without the key and the value to compare with.

The canonical model's enterprise entity ID is an `id` in every view column
that holds one ([ADR 0070](adr/0070-mask-the-enterprise-entity-id-in-dev-and-qa.md)).
It is made from a source's name and its record's ID with no key, so the
production value would say which record a masked row is. It is of no shape
shown by its last characters: a masked reader is served `masked-` and twelve
hexadecimal digits, the same in every view, and the API and the MCP tools
return and take that form.

**What is not classified is masked.** A field that a published
`ATTRIBUTE_REGISTRY` entry adds, and the classification does not name, goes as
a `name` pseudonym, or as another number of as many digits if it is a number.
A source or resource type the classification does not name has its
components' names masked. A view with a column the classification does not
name is not published while the views are masked; the publish fails and says
which column. In an evidence envelope, a key that is neither a column, an
attribute nor listed under `envelope_keys` is replaced with everything under
it. A number that is sensitive and is not a cost becomes another number of
the same sign and number of digits.

**Two names, one pseudonym.** Twelve hexadecimal digits make it unlikely, not
impossible. Where two names of one workspace share a pseudonym, each is pushed
under a longer one of 24 digits, so they stay two components, and
`ardoq.masking.qualified` is audited. In a flat catalogue, which is pushed a
batch at a time, the later of two such names takes the long form: each
masked component ends its description with a mark, 24 digits of a keyed
digest of its name in brackets, by which the client knows whose it is. After
a change of an environment's masking state, the first run of a flat source
sends its whole catalogue to that environment and to no other, so that no
item keeps the name of the state before. Two names of one tree
that read alike once its masked names are replaced inside them are told apart
by their parents' pseudonyms, then by eight digits of a digest under the key,
and a component whose name is kept carries a `Masking mark:` line by which it
is found again. An IPv4 pseudonym has 24 bits, the size
of `10.0.0.0/8`: among 10,000 addresses about three pairs read alike, which
merges nothing, since no component is matched on an address.

**Costs.** A cost is scaled and not replaced, so a chart keeps its shape:
order, ratios and each total's share of the whole are as in production; the
amounts are not. The factor is secret, yet one figure a reader knows from
elsewhere gives it away, and with it every other figure of that deployment.
Where that matters, keep cost fields out of DEV and QA by leaving their
attributes out of the published `ATTRIBUTE_REGISTRY` there, which only a
separate deployment can do.

**The views of how an application is built** (ADR 0075). A repository's
address and a container image are masked whole, as the repository's name is,
so that nothing one column hides is readable in the one beside it; an
image's tag and digest stay readable in columns of their own. A technology's
name and its version stay readable. For a container image the technology is
the last part of the image path, so an image named after the organisation's
own build shows that name there: a stated limit.

**Free text.** A description, a finding's summary or a failure reason keeps
its wording, and loses the addresses and identifiers in it. What is pushed to
Ardoq also loses the names of its own tree: each node's name, and each value
of a field of the kind name or id, wherever it occurs as a whole word in a
description or text field of that tree, and in a name kept as text or as it
is (a Kubernetes namespace, `<cluster>/<namespace>`, shows its cluster's
pseudonym). Free text stays readable to the people who develop and test
against DEV and QA: the approved kinds are found in the forms they are
normally written in, and ADR 0061 lists the few ordinary texts that still
change and the rarer forms that are not found. A host's qualified name is
found by its shape and replaced: two labels under a private suffix (`corp`,
`internal`, `prod`, `lab`, `home.arpa` and the others in
`HOST_PRIVATE_SUFFIXES`, `src/ardoq_sync/masking/text_patterns.py`), three
under a public one, with underscores, accented letters, wildcards and service
records. A vendor's own host under a well-known public domain
(`PUBLIC_DOMAINS` in `src/ardoq_sync/masking/public_domains.py`, and those
`ARDOQ_MASKING_PUBLIC_DOMAINS` adds) stays, subdomains included, so links,
registries and the keys of Kubernetes labels read as written. Under a
vendor's tenant suffix (`TENANT_SUFFIXES` in the same file, such as
`blob.core.windows.net`, `<region>.rds.amazonaws.com` or `atlassian.net`)
the estate's labels are replaced and the suffix stays. An estate's host
under a vendor's domain that is no tenant's suffix stays unless its tree
holds it, and so does a host under a suffix the list does not hold. A version after
its word (`Oracle 19.3.0.0`), a file's name (`config.prod`), a package and
its version (`react@18.2.0`) and a Windows path stay; the server of a UNC
path and the account of a home directory are replaced. Nothing can find a
person's name in a sentence, or a host named by one word that the tree does
not hold: those stay. Classify a field as `name` where it holds little
else.

**What masking does not hide.** A masked environment is pseudonymised, not
anonymous. Plain attributes (operating system, version, size, region,
location, support group, vendor, lifecycle dates), the shape of each tree and
the references between components go as they are, so someone who holds a list
of the estate's hosts or assets can recognise a host with a rare combination
of them. ADR 0061 lists the decision for each field that was in doubt.

**The two switches.** `feature.environment_masking_unmask_dev.enabled` and
`feature.environment_masking_unmask_qa.enabled` send real values to DEV or to
QA for as long as one is on, for work that needs them. Nothing sends pseudonyms
to UAT or production: there is no flag for it, and the code has no path to it.
Switching either way renames each component in place, by its ID, on the next
run of each source, so a component keeps its identity, its references, its
place in every dashboard and whatever people added to it. A run that fails half
way is finished by the next. Each change of an environment's state is audited
as `ardoq.masking.state_changed`, with the environment's label and no value.

**A masked environment may be the only one.** A deployment that pushes to DEV
alone, or to QA alone, is masked like any other: a run works out the pseudonym
of every name in its model, so it finds each component under its pseudonym,
changes it, and marks and deletes what the model no longer holds, without any
record of which pseudonym stands for which name. Where the deployment also
pushes to an environment that holds real names, the run reads that one.
Environments numbered 5 to 10 are masked like DEV and QA; only UAT (3) and
production (4) never are. A backup of a masked environment is a backup of its
pseudonyms.

**What the run refuses.** The run stops before any push when the flag is on
and no environment it can mask is configured: a deployment's one tenant under
the unnumbered `ARDOQ_BASE_URL` is production, so a DEV tenant is given as
`ARDOQ_BASE_URL_1` and `ARDOQ_API_TOKEN_1` and a QA tenant as `_2`
(`masking.environment.refused`); when the flag is on, an
environment that is not UAT or production is configured and there is no key;
when the key is not 64 hexadecimal digits; when the sync's state says an
environment holds pseudonyms and the key is missing or is not the key they
were made with (the state holds the key's fingerprint, never the key); and
when the masking of Ardoq, of the read model and of the canonical job's views
do not agree, which is audited as `masking.agreement.refused` with the reason
(Runbook 34 lists them). The last check reads one row a canonical job that
masks writes each run into `masking_settings` in its Gold schema: whether it
masks, and its key's fingerprint. The sync writes the same of itself into
`masking_settings` in the read model's schema first, and the job reads that
before it refreshes a view and refuses for its part
(`canonical.masking.refused`). A job that does not mask and finds a Gold view
masked refuses to unmask it unless `READ_MODEL_MASKING_REMOVED` is true. A
deployment that masks nothing has neither table and issues no statement for
any of this.

**Turning the flag off.** Turn `feature.environment_masking.enabled` off and
leave the key set. The sync's state says which environments hold pseudonyms,
so the next run of each source renames them back in place (state
`reverting`), and after a whole run without a failure the state is cleared
(`off`). No component is made twice and none is lost.

**Changing the key.** Every pseudonym changes with the key. Turn the feature
off, let a whole run rename everything back, run the bootstrap's
`--rotate-masking-key`, and turn the feature on: components keep their IDs and
take their new pseudonyms in place. The run refuses a changed key while its
state says pseudonyms are held. Where the Key Vault and the secret scope hold
different keys, `--repair-masking-key` writes the scope again from the Key
Vault. Runbook 34 says what to do when the old key is lost.

**The published views.** With the secret named, the sync and the canonical job
write, beside every view, a table of its masked rows (`<view>__masked`), and
a view that has a sensitive column serves those rows to everyone outside
`READ_MODEL_UNMASKED_GROUP` and its own query to the members. The masked rows
are worked out by SQL functions (`ardoq_mask_*`, made in the view's schema)
that read the key with `secret()`, and only the publisher runs them:
Databricks reads a secret as whoever runs the query, so a view that called
them would need every reader to hold `READ` on the scope, and a reader who
holds that can read the key. A reader needs `SELECT` on the view and nothing
else; the scope, the functions and the tables of masked rows are granted to no
reader. The key is in no statement. The rows are written again after each
publication, so a masked reader sees the data as of the last one.

A name, a mail address, an identifier and an IP address read the same in a
view as in the deployment's Ardoq environment, and a cost is scaled by the
same factor, rounded to two decimals, or to a whole number in an integer
column. A UUID and a twelve-digit AWS account, in a column or in free text,
show their last four characters in both (`********-****-****-****-********950e`,
`********9012`). Two things differ from Ardoq: free text has its mail
addresses, resource identifiers, OCIDs, projects and IP addresses replaced
by `<address>`, `<resource>`, `<ocid>`, `<project>` and `<ip>`, a host's
qualified name by `<host>`, the
user of a URL and a home directory's account by `<user>`, an account with its
domain by `<login>` and the value of a part of a distinguished name by
`<name>`, and a host named by one word or a person's name in it is not found,
since SQL has no tree to take names from; and a
sensitive column that is not text or a number (a list, for example) reads as
null. Base tables are not masked; they are not granted to readers, and in a
masked deployment a steward group is granted the ones it reviews only where
it is `READ_MODEL_UNMASKED_GROUP`.

**The API and the MCP server** read the published views and nothing else, and
hold no key. In a masked deployment they return what the views hold,
pseudonyms, and work as they do anywhere. An evidence envelope is masked by
the sync before it is published: each value by the key it is under, as the
column or attribute of that name is masked, and a key nobody classified is
replaced with everything under it. Its digest is taken
again over the masked form, and both are published beside the real envelope
(`masked_content`, `masked_sha256`); a masked reader is served them as
`content` and `sha256`, so `digest_valid` is true and the endpoints that read
a result from an envelope (the threat-intelligence snapshot, the readiness
result) find it. `signed` says whether the signature of the real envelope
verified when it was published; the masked form carries no signature of its
own. The typed evidence views (`v_evidence_*`) keep the digest of the real
envelope in `sha256`: join them to `v_evidence` on `evidence_id`. A masked
form is kept beside a fingerprint of the rules that made it (`masked_rules`:
the classification, `MASKING_PUBLIC_DOMAINS`, the key and the masking's
version), and `v_evidence` serves it only while those are the publisher's
rules (ADR 0070). Envelopes published before the views were masked, and
those masked under other rules, are given their masked form up to 2,000 a
publication and 6 MiB of their content, newest first, and are served with no
content and no digest
until then; one that cannot be read or verified is marked
`unmaskable` and a masked reader is served none of it. Only a masked read
model holds the two columns.

The engine's flags do not reach the canonical job, so the views are switched
by these settings and not by the two flags: to work unmasked in Databricks,
add yourself to `READ_MODEL_UNMASKED_GROUP`.

**The platform reads its own views.** The canonical job builds its data
quality tables from the Gold views, and the sync reads Gold views for fields
it writes to Ardoq. Read masked, they would put pseudonyms into those tables
and into every Ardoq environment, production included. The group is therefore
required with the secret, and before a publisher masks its first view it asks
the warehouse whether it is itself a member; if it is not, the publish fails
and nothing is masked. Set the three settings for the sync (named values) and
for the canonical job (Terraform) together, and put both identities in the
group first. The sync checks that they were, before every run.

**Lakebase.** A synced table copies what its source holds, as the identity
of its pipeline reads it, and carries no mask of its own; a masked view
answers by who reads it. So where `read_model_masking_secret_scope` is set,
Terraform makes each synced table of the schema `ardoq_serving` from the
view's table of masked rows (`<view>__masked`), which the publishers write for
every view, and not from the view: the copy holds pseudonyms for every reader,
whoever owns or refreshes it, and `ARDOQ_API_SERVING_STORE=lakebase` serves
the same rows as `warehouse`. The copy keeps the view's name. Setting or
clearing the scope replaces the synced tables, and deleting one drops its
Postgres table with the grants on it (Runbook 34, step 6). The copy's
pipeline reads as the identity Terraform runs as, which needs `SELECT` on the
`<view>__masked` tables the sync's identity owns. Never sync from a base
table: `infra/terraform/lakebase.tf` names each source from the served views
(`src/ardoq_sync/api/serving_tables.json`), and
`tests/test_infra_lakebase.py` holds it to that.

### Optional Log Forwarding (Cribl Stream)

Forwarding starts when both the URL and the token are set; it needs no feature
flag, so it also covers commands that never contact LaunchDarkly
([ADR 0006](adr/0006-forward-logs-to-cribl.md)). The control-plane API never reads
these named values: it reads `CRIBL_INGEST_URL`, `CRIBL_AUTH_TOKEN` and
`CRIBL_LOG_LEVEL` from its own environment, because an identity that can read API
Management reads every engine secret. With `forward_api_logs`, Terraform sets the
URL from `canonical_cribl_ingest_url` and the level from `api_cribl_log_level`
(`DEBUG`, `INFO`, `WARNING` or `ERROR`; default `INFO`), and takes the token from
the `CRIBL_AUTH_TOKEN` key of the Kubernetes Secret `api_cribl_token_secret`
names (default `ardoq-sync-api-cribl`), which the operator creates.

| Key | Description | Required |
| :--- | :--- | :--- |
| `CRIBL_INGEST_URL` | Base URL of a Cribl Stream HTTP/S (Bulk API) Source, for example `https://cribl.example.com:10080`. HTTPS only; no query string; use a DNS name, because internal IP literals are rejected. `/cribl/_bulk` is appended. | To enable forwarding |
| `CRIBL_AUTH_TOKEN` | Auth token configured on the Cribl source (secret). Sent as `Authorization: <token>`. | To enable forwarding |
| `CRIBL_LOG_LEVEL` | Minimum level forwarded: `DEBUG`, `INFO`, `WARNING` or `ERROR`. Default `INFO`. | No |

### Schedule Ownership

| Key | Description | Required |
| :--- | :--- | :--- |
| `SYNC_SCHEDULE_OWNER` | Who runs the 00/06/12/18 UTC schedule: `continuous` (default when unset) or `databricks`. `ardoq-sync --continuous` reads it before every cycle and stops, with exit code 1 and the audit event `scheduler.continuous.refused`, when it is `databricks`. It also stops, with exit code 1, when the value cannot be read: an owner API Management could not return is never taken for `continuous`. Terraform sets it once it has created the Databricks sync job ([ADR 0010](adr/0010-provision-with-terraform-on-aks.md)). | No |

### Control-Plane API Settings

The API (`ardoq-sync-api`) reads its settings from environment variables set by
the hosting platform, not from APIM. Its only secret, `ARDOQ_API_CURSOR_SECRET`,
signs pagination cursors over data the caller may already read, so exposure
grants no access; inject it from the platform's secret store (on AKS, the
Kubernetes secret Terraform creates), never from a file in the repository. With
`ARDOQ_API_REDIS_AUTH=entra` the API authenticates to Redis with its workload
identity, so the Redis URL carries no password. The [API guide](api/README.md#configuration) lists every
`ARDOQ_API_*` variable with its default and allowed range. Values outside a
range, a non-https JWKS URL, a cursor secret under 32 bytes, or a Redis URL
without TLS stop start-up with a configuration error. So does a pod with neither
`ARDOQ_API_DATABRICKS_HOST` nor `ARDOQ_API_DEV_SEEDED=true`: seeded data is
served only when asked for, and never alongside the production settings.
`ARDOQ_API_DATABRICKS_CLIENT_ID` and `ARDOQ_API_DATABRICKS_CLIENT_SECRET` name a service
principal of the workspace; they are set together, and a workspace outside Azure
needs them (ADR 0035).
`ARDOQ_API_CANONICAL_GOLD_SCHEMA` (`<catalog>.<schema>`, optional) names the canonical
Gold schema `GET /api/v1/data-quality-exceptions` reads; Terraform sets it when the
canonical job is provisioned, and without it the collection is empty (ADR 0023).
The policy and drift findings of ADR 0079 have no setting and no flag: a run
with the canonical data model on stages them, and the bounds (500 findings of
a kind, a drift comparison no older than seven days before the run and dated no
more than five minutes after its clock) are
constants of `src/ardoq_sync/architecture_findings.py`.
The review pack of an application reads thirty-two views of the same schema
(ADR 0078) and answers 404 `review-pack-not-configured` without it. An application the newest
load added answers 404 `review-not-written` until Task 5 has run (ADR 0083). Its
sections, bounds and questions are no settings: they are
`src/ardoq_sync/review_pack/rules.json`, which ships with the package, and it
is read from the SQL warehouse whatever `ARDOQ_API_SERVING_STORE` says. Its one
setting is `ARDOQ_API_REVIEW_PACK_SECONDS` (60 by default, 5 to 300; the
Terraform variable `review_pack_seconds`): how long the views are given to
answer one pack before its reads are stopped and the caller is answered 504
`review-pack-timed-out`.
Terraform grants the API's identity the views
(`databricks_grant.api_review_pack_views`); the grant fails until the canonical
job has built them, so apply again after its first run.
`ARDOQ_API_SERVING_STORE` (`warehouse` by default, or `lakebase`) names the store
the reads come from (ADR 0057, Runbook 32). It is a setting of the API's
environment and not a feature flag: the engine does nothing differently. With
`lakebase` the API also needs `ARDOQ_API_LAKEBASE_HOST`,
`ARDOQ_API_LAKEBASE_ENDPOINT`, `ARDOQ_API_LAKEBASE_ROLE` and
`ARDOQ_API_LAKEBASE_SCHEMA`, takes `ARDOQ_API_LAKEBASE_DATABASE` (default
`databricks_postgres`) and `ARDOQ_API_LAKEBASE_MAX_AGE_SECONDS` (default 93600,
60 to 2592000), and refuses to start with `ARDOQ_API_LAKEBASE_PASSWORD` or
`PGPASSWORD` set: it holds no database password and mints a credential each
hour. The connection verifies the server against a named file of certificate
authorities: the one `SSL_CERT_FILE` names, or else the operating system's, and
without either the API does not start. Terraform sets these from
`api_serving_store` and `lakebase_serving_enabled`, both off by default, and
with `lakebase` adds port 5432 to the API's egress policy;
`api_egress_cidrs` must cover the endpoint. The six views only the MCP tools
read are copied only while `api_expose_mcp` is on.

### Feature Flags

The default applies when the flag does not exist in LaunchDarkly. An unreachable LaunchDarkly service or a failed evaluation stops the run instead of using the default.

A flag is removed once it is on by default and turning it off no longer protects anything (ADR 0044). Two were: `feature.model_tree.enabled` and `feature.multi_url_sync.enabled`. Model trees are always pushed, and every configured Ardoq environment is always delivered to; a flag of either name left in LaunchDarkly is no longer read and can be archived there. To stop delivery to a lower environment, remove its URL and token from the configuration.

The table is written by `python -m ardoq_sync.doc_tables` from the flag keys (`src/ardoq_sync/utils/flag_keys.py`) and the feature rows (`src/ardoq_sync/feature_manifest.py`): the flag, its default, and under `Needs` a flag that must be on too. Only the last cell of a row, what the flag gates, is written by hand; the command keeps it, and fails for a flag whose cell is empty.

<!-- generated:flags by python -m ardoq_sync.doc_tables -->
| Flag | Default | Needs | Gates |
| --- | --- | --- | --- |
| `connector.entrio.enabled` | On | - | Entrio connector. Built only with `ENTRIO_ANSWERS=api` (ADR 0059) |
| `connector.azure.enabled` | On | - | Azure Resource Graph connector |
| `connector.aws.enabled` | Off | - | AWS Cloud Control connector |
| `connector.gcp.enabled` | Off | - | GCP Cloud Asset Inventory connector |
| `connector.oci.enabled` | Off | - | OCI Resource Search connector |
| `connector.vmware.enabled` | Off | - | VMware vSphere connector |
| `connector.ansible.enabled` | Off | - | Ansible AWX connector |
| `connector.github.enabled` | Off | - | GitHub connector |
| `connector.collibra.enabled` | Off | - | Collibra connector |
| `connector.ibm_ace.enabled` | Off | - | IBM ACE connector |
| `connector.b2bi.enabled` | Off | - | IBM Sterling B2Bi connector |
| `connector.iriusrisk.enabled` | Off | - | IriusRisk connector |
| `connector.architecture_as_code.enabled` | Off | - | Architecture manifest and repository connector |
| `connector.servicenow.enabled` | Off | - | ServiceNow CMDB connector: Business Applications, Technology Products, Discovery CIs, their relationships and, when `SERVICENOW_TBM_COST_TABLE` is set, the TBM cost records (ADR 0022, ADR 0023) |
| `connector.lucidchart.enabled` | Off | - | Lucidchart connector: every document the API key can read, its pages, groups, shapes and lines (ADR 0026) |
| `connector.jira.enabled` | Off | - | Jira connector: every project of one site and its epics, with the dog-tag their labels name (ADR 0034). To Ardoq it brings names, the hierarchy and dog-tags only: no default maps another field it reads, and no report or use case reads it |
| `connector.terraform_cloud.enabled` | Off | - | HCP Terraform, declared in a mapping file: organisations, projects, workspaces, registry modules and the resources each workspace manages, with the dog-tag a workspace's tags name (ADR 0041) |
| `connector.entra_id.enabled` | Off | - | Microsoft Entra ID connector: a tenant's app registrations, service principals and managed identities with their owners, credential end dates, permissions, roles and Conditional Access coverage, as metadata only (ADR 0047). While it is off the blueprint and the readiness audit ask for none of its types, fields, reports or use case (`UC-19`), and the sync neither writes nor empties an `Entra_*` field, nor an `Identity_*` field unless another identity source is on; the bootstrap is told with `identity` in `ardoq.readiness.servicenowProducts` |
| `connector.aws_iam.enabled` | Off | - | AWS IAM connector: an account's roles, users and root user with who answers for each, how its credentials stand, what its policies allow, who may assume a role, which workloads run as it and when it was last used, as metadata only (ADR 0054). It pushes to the identity workspace and writes the `Identity_*` fields Microsoft Entra ID writes, with `AWS_IAM_*` fields for what only AWS says; the AWS source then writes `Runs_As_Identity` on functions, clusters and instances. While it is off the sync makes no IAM call, neither writes nor empties an `AWS_IAM_*` field or `Runs_As_Identity`, nor an `Identity_*` field unless another identity source is on, and the blueprint and the readiness audit ask for none of its types, fields, reports or viewpoint; on, they ask for them and for the use case (`UC-19`), whether or not the Entra ID source is on. The bootstrap is told with `aws_identity` in `ardoq.readiness.servicenowProducts` |
| `connector.gcp_identity.enabled` | Off | - | Google Cloud identity connector: a project's service accounts and their user-managed keys, with what each account may do in the project and above it, who may act as it, what runs as it and the application its dog-tag names, as metadata only and from the Cloud Asset searches the reader may already make (ADR 0055). With it on the GCP source also stamps `GCP_Service_Account` on each resource that runs as an account, and `GCP_Workload_Identity_Pool` on a GKE cluster, and each account is linked to those resources where `GCP_IDENTITY_RESOURCE_REFERENCE_TYPE` is set. While it is off the blueprint and the readiness audit ask for none of its types, fields or reports, and the sync neither writes nor empties a `GCP_*` identity field, nor a shared `Identity_*` field unless another identity source is on; the bootstrap is told with `gcp_identity` in `ardoq.readiness.servicenowProducts` |
| `connector.oci_identity.enabled` | Off | - | Oracle Cloud identity connector: a tenancy's users, groups, dynamic groups and policies, with each user's second factor, last sign-in and credential dates, each identity's privilege from the policy statements that name it and the resources a dynamic group's matching rule admits, as metadata only (ADR 0056). It signs with the OCI source's key and pushes to the identity workspace. While it is off the blueprint and the readiness audit ask for none of its types, fields, reports or viewpoint, and the sync neither writes nor empties an `OCI_Identity_*` field, nor an `Identity_*` field unless another identity source is on; the bootstrap is told with `oci_identity` in `ardoq.readiness.servicenowProducts` |
| `connector.databricks.enabled` | Off | - | Databricks connector: one workspace's catalogs, schemas, SQL warehouses, clusters, jobs, pipelines and serving endpoints (ADR 0035) |
| `connector.kubernetes.enabled` | Off | - | Kubernetes connector: the namespaces, workloads, Services and Ingresses of one or more clusters of any flavour (ADR 0036) |
| `connector.product_reference.enabled` | Off | - | Product reference: each technology product the other sources hold, with its instances, applications and neighbouring products, and the capabilities in use of those the library describes (ADR 0037) |
| `connector.architecture_scorecard.enabled` | Off | - | Architecture scorecards: each application scored against the five Azure Well-Architected Framework pillars and the NIST SP 800-160 Vol. 2 cyber resiliency objectives, from the fields its resources already carry and the rules of one packaged file; a field that is absent is not assessed, never zero. The readiness check then also covers UC-18 and its reports (ADR 0050) |
| `feature.entrio_cleansing.enabled` | On | - | A model tree's root node that is named as a vendor is given the vendor's normalised name, from the names the name exchange already holds (an override, or an answer of Entrio's that is fresh and the only one). Nothing is sent: no root's name goes to Entrio (ADR 0059, a dated note on ADR 0044). Nothing is renamed with `feature.entrio_name_normalisation.enabled` off or without `vendor` in `ENTRIO_NAMES_SENT` |
| `feature.model_aligner.enabled` | On | - | The push of a model tree may remove components and links; off, nothing is marked or deleted, the records of the design comparison included, while each tree is still pushed through it with every protection and the seven days start over (Runbook 17, ADR 0088) |
| `feature.threat_intel_gti.enabled` | Off | - | GTI enrichment |
| `feature.threat_intel_sentinel.enabled` | Off | - | Sentinel STIX enrichment |
| `feature.unity_catalog_publish.enabled` | Off | - | Publishing catalogs to Unity Catalog |
| `feature.github_dependabot_alerts.enabled` | Off | - | Open Dependabot alert CVEs on GitHub repository nodes |
| `feature.github_dependency_reports.enabled` | Off | - | The libraries of each GitHub repository with their versions, from the report GitHub makes of its dependency graph, for the curated views alone; nothing is added in Ardoq (ADR 0082, Runbook 38) |
| `feature.architecture_repository_links.enabled` | Off | - | References from architecture elements to the GitHub repositories they declare; also needs `ARCHITECTURE_REPOSITORY_REFERENCE_TYPE` |
| `feature.architecture_threat_model_links.enabled` | Off | - | References from architecture elements to the IriusRisk components they declare; also needs `ARCHITECTURE_THREAT_MODEL_REFERENCE_TYPE` |
| `feature.architecture_runtime_links.enabled` | Off | - | References from runtime-bound deployment and infrastructure nodes to the cloud and VMware components they are, per target workspace, for the providers whose tree the run pushed; also needs `ARCHITECTURE_RUNTIME_REFERENCE_TYPE` |
| `feature.threat_engine_links.enabled` | Off | - | References from IriusRisk knowledge-base threats to the cloud resources that match `THREAT_REGISTRY`; also needs `THREAT_ENGINE_REFERENCE_TYPE` and the IriusRisk connector |
| `feature.servicenow_runtime_links.enabled` | Off | - | References from ServiceNow Discovery CIs to the cloud, VMware and Ansible components they are, by the provider IDs, VMware instance UUID, AWS ARN, FQDN or address the CI names, per target workspace, for the sources whose tree the run pushed; also needs `SERVICENOW_DISCOVERY_RUNTIME_REFERENCE_TYPE` and the ServiceNow connector |
| `feature.dog_tag_links.enabled` | Off | - | References from ServiceNow Business Applications and Technology Products to every pushed component whose dog-tag names their APMnnnnn or TRMPnnnnn, per target workspace; also needs `SERVICENOW_DOG_TAG_APP_REFERENCE_TYPE` or `SERVICENOW_DOG_TAG_TECH_PRODUCT_REFERENCE_TYPE` and the ServiceNow connector |
| `feature.terraform_state_links.enabled` | Off | - | Reads each HCP Terraform workspace's current state for the `arn`, `id` and `self_link` of its managed AWS, Azure, Google Cloud and OCI resources and nothing else, stamps each managed resource with its provider and those IDs, and, with `TERRAFORM_CLOUD_MANAGED_REFERENCE_TYPE` set, links it to the cloud resource a tree pushed this run holds under one of them (ADR 0042). Each managed resource that names a cloud resource then says whether the inventory holds it (`cloud_link_status`: `Linked`, `Not in inventory` or `Provider not read this run`), and each AWS, Azure, GCP and OCI resource says whether code manages it (`managed_by_code`: `Managed by code`, `Not managed by code`, or `Unknown` when a workspace's state could not be read) with the workspace and address; the HCP Terraform tree is read before the provider trees and pushed after them. A VMware resource says nothing. The state is never stored; the token goes to `TERRAFORM_CLOUD_BASE_URL` only. A state that cannot be read whole fails the source for the run. Also needs `connector.terraform_cloud.enabled`. |
| `feature.terraform_governance.enabled` | Off | - | Reads, for each HCP Terraform organisation, its private registry's modules and its explorer listing of workspaces, and for each workspace its inbound run triggers and remote state consumers (ADR 0043). Each workspace the explorer lists then says whether it drifted (`Drifted`, `In sync`, or `Not assessed` when HCP Terraform made no assessment), how its last run ended, which modules and providers it used and whether a private registry module is behind the registry's newest released version (`Behind latest version`, `Current`, `No modules`, or `Not reported` when HCP Terraform never ran the workspace itself); each registry module says its newest version, the versions in use and how many workspaces are behind. Dependencies and module use are `connects` references inside the HCP Terraform workspace. Nothing is written to HCP Terraform and no state is read by this step. A listing that is not read whole fails the source for the run, so a Terraform Enterprise host without the explorer must leave the flag off |
| `feature.data_architecture.enabled` | Off | - | Says on each data store of each source's tree, a bucket, a database, a warehouse, a cache, a lakehouse catalog or schema, a Collibra system or data set, a ServiceNow information object, what kind of store it is, its classification (`Public`, `Internal`, `Confidential`, `Restricted`, or `Not classified`; of levels that disagree the most sensitive, with `Classification disagrees`) and where that was read, whether an owner is named, its region and jurisdiction (`Unknown` for a region the rules do not name) and what most needs attention; on everything that holds stores how many there are, how many state no classification, the most sensitive classification and the jurisdictions below it (`Not all known` where a store's is unknown); and with the Databricks source connects each schema to the schemas its tables feed, from Unity Catalog's table lineage, one GET for each table and at most 500 (`Read`, `Partly read` or `Not reported`; lineage never fails the source). The rules are `src/ardoq_sync/data_architecture/rules.json`. The readiness check then also asks for the nineteen fields, the six reports "Data Store Governance (AWS)", "(Azure)", "(Google Cloud)", "(OCI)", "(Databricks)" and "Lakehouse Data Lineage", and widens UC-08 to the stores' workspaces; the bootstrap's own audit does so when `ardoq.readiness.servicenowProducts` names `data`. With the flag off none of it is asked for, written or emptied. No setting, no credential and nothing written to any source (ADR 0051). |
| `feature.cmdb_first.enabled` | Off | - | Treats the ServiceNow CMDB as the system of record (ADR 0045). With a whole ServiceNow tree in the run, the AWS, Azure, Google Cloud, OCI, VMware and Ansible trees are read before anything is pushed and held until their turn. Each configuration item that names a discovered resource, or is of an infrastructure class, says `In CMDB`, `CMDB only, not discovered`, `Source not read this run`, `No identifier to match` or `More than one match`; each discovered resource says `In CMDB`, `Not in CMDB` or `More than one match`. What one side holds and the other does not is listed in `CMDB_Enriched_Fields` or `CMDB_Supplied_Fields`, and a value that differs in `CMDB_Differences`; no field either side was read with is changed. A source the deletion breaker held back is no evidence of what exists, and a run with no whole ServiceNow tree compares nothing and leaves the fields in Ardoq as they were. The ServiceNow connector also asks for `cost_center` and `support_group` of each configuration item. With the flag off the sync neither asks for nor owns the nine fields, and does not read the map. Which column is the home of each data element, and what is compared, is `src/ardoq_sync/cmdb_first/data_elements.json`, rendered in `docs/cmdb_data_elements.md`. The bootstrap's export and audit take it as `cmdb` in `ardoq.readiness.servicenowProducts`. Nothing is written to ServiceNow |
| `feature.entra_sign_in_activity.enabled` | Off | - | Reads each service principal's last sign-in from Microsoft Graph's beta sign-in activity report and sets `Identity_Last_Used` and `Identity_Activity`; needs `AuditLog.Read.All` and a premium licence, and says `Not reported` when the report is refused or holds no record at all, as a tenant without a premium licence is answered (ADR 0047) |
| `feature.gcp_identity_activity.enabled` | Off | - | Reads when each service account and each key last authenticated from Policy Analyzer's activity reports and sets `Identity_Last_Used` and `Identity_Activity` on Google Cloud identities; needs the Policy Analyzer API enabled in the project and `roles/policyanalyzer.activityAnalysisViewer`, which Google offers at no additional charge, and says `Not reported` when a report is refused, cannot be read, holds no record at all or observed the account for less than ninety days. A failure of it never fails the source (ADR 0055) |
| `feature.cloud_security_findings.enabled` | Off | - | Each cloud connector that is on also reads the open findings of its cloud's security service, with the credential it already holds and no further setting (ADR 0048): Microsoft Defender for Cloud's unhealthy assessments and secure score through Resource Graph, AWS Security Hub's active findings in each region read, Google Cloud Security Command Center's active findings of the project, and Oracle Cloud Guard's open problems of the tenancy. Only a finding's ID, resource, title, severity, status, standard, control and dates are read into the model, as `src/ardoq_sync/security_findings/mappings.json` names them. Each resource says `Reported` with its open findings by severity (`Unknown` for a severity word the file does not name), its highest severity and the age of its oldest; each open critical or high finding is a `Security Finding` component under its resource, at most 25 for each, owned by `<source> security findings` so that the source's deletion breaker does not count it. A run that read the service whole deletes the finding components it no longer sees; one that did not leaves them alone. The identity needs `Microsoft.Security/assessments/read` (part of Reader), `securityhub:GetFindings`, `securitycenter.findings.list` or `read cloud-guard-problems`; a cloud that answers that the service is not there for the account (not enabled, not activated, refused by policy, or with nothing assessed yet) makes every resource of that cloud say `Service not enabled`, a service that does not answer or is not read whole makes them say `Not reported`, and neither fails the run. Every AWS region read is asked for its Security Hub findings. A resource says `Reported` only when every region answered whole; with the hub missing in one, the findings of the others are attached and their resources say `Partly reported`, the rest `Service not enabled`, no resource is reported clean and no finding component is removed, and one region that does not answer makes the whole account `Not reported`. Enable the hub in every region read, or take out of `AWS_ADDITIONAL_REGIONS` only a region that has no hub: a region whose hub holds findings must stay configured, because without it its findings are no longer read, resources no region owns (IAM, S3, CloudFront) read clean and the finding components it reported are deleted. Coverage is of the regions configured: the default, one region, vouches only for that region's hub, and a bucket is judged by the regions configured, not by the region it lives in. A `Partly reported` resource on which no finding was read carries no count and no highest severity. `Service not enabled` covers a service that is off and a permission that is missing alike, and each run warns of it with the error code. Nothing is written to a cloud and no plan is turned on. The engine's readiness audit wants the fields and the use case UC-20 only with this flag on; the bootstrap wants them when `ardoq.readiness.servicenowProducts` names `findings`. |
| `feature.network_exposure.enabled` | Off | - | The Azure, AWS, GCP and OCI sources say on every resource whether the internet reaches it (`Internet exposed`, `Not exposed`, or `Unknown` when what was read does not settle it), through which public address or entry point, on which ports and from `0.0.0.0/0` or `::/0`. `Not exposed` is said only on evidence (the resource's network interfaces were read, or every rule set that governs it was read whole); an empty or cut document, a rule open to part of the internet, a load balancer whose targets are not read, an interface that was not read and an AWS instance without an address leave `Unknown`. Each resource that names an application carries the worst state among that application's resources of the tree (ADR 0049). Azure and GCP read the responses they already hold. AWS also lists `AWS::EC2::SecurityGroup`, `AWS::ApiGateway::RestApi` and `AWS::ApiGatewayV2::Api` and reads each of their resources, which needs `ec2:DescribeSecurityGroups` and `apigateway:GET`; OCI makes one more resource search for each of instances, VNICs, subnets, security lists and buckets. A type or a search the identity may not read is logged and left out, and what it would have judged says `Unknown`; the source does not fail. Each tree in which something is reached gains one `Internet` component, with `connects` references along the way in. No IP address is kept and nothing is written to a cloud. The flag also switches the Ardoq content on, as the product `exposure`: with it off the blueprint and the readiness check ask for none of the fields, the `Internet` type, the reports or `UC-21` |
| `feature.cloud_network_model.enabled` | Off | - | The Azure, AWS, GCP and OCI sources build one network model in one vocabulary: networks with their address ranges, subnets, route tables and a bounded summary of their routes, peerings and transit hubs, internet, NAT, VPN, private-connectivity and service gateways, firewalls and rule sets with their rule counts, load balancers, private endpoints and DNS zones. Each says what it is in `network_kind`; a workload says the subnet and network it sits in; a network says its peers, the state of each and whether a peer states another environment. Azure and GCP read the responses they already hold. OCI makes one more resource search for each network type the tenancy holds. It also lists local peering gateways, remote peering connections and DNS zones through the Networking and DNS APIs, in each compartment that holds one, because the search returns too little of them. AWS lists eighteen kinds of network resource through the EC2, Route 53, Direct Connect and Network Firewall `Describe` and `List` operations, a region at a time, each bounded to 50 pages and 5,000 items. A read the identity is refused is logged by its error code and left out, and the root of the tree says `Partly reported` or `Not reported` in `network_read_status` with what was not read; a list cut at a bound says so the same way; the source does not fail. Metadata only: address ranges, names and counts, no rule, no key and no address of a single host. Nothing is written to a cloud. On the first run with the flag on, the networks, subnets, route tables, peerings, gateways, private endpoints and DNS zones already in the Azure, Google Cloud and OCI workspaces change component type once and stay the same components; a report or viewpoint that selects them by their old type must select the new one, and a workspace not yet given the new types keeps the old ones. The same run adds the AWS network, which Cloud Control does not list, and Azure's subnets as new components. An AWS type that is refused or cut at its bound is kept in Ardoq, marked as not read. The flag also switches the Ardoq content on, as the product `network`: with it off the blueprint and the readiness check ask for none of the eight component types, the five reference types, the fields, the reports, the viewpoints or `UC-25` (ADR 0060) |
| `feature.lucidchart_design_workspace.enabled` | Off | `connector.lucidchart.enabled` | The Lucidchart tree is the architects' C4 designs, in a workspace no other source shares, compared with what runs (ADR 0065) |
| `feature.kubernetes_cloud_links.enabled` | Off | - | Reads, from the node listing the Kubernetes source already makes, each cluster's node pools, kubelet versions, operating system images, architectures, instance types and the cloud instances its nodes are, and makes no further request. Says on the cluster whether this run's AWS, Azure, Google Cloud or OCI inventory holds those instances and the managed cluster they belong to, and with `KUBERNETES_CLOUD_REFERENCE_TYPE` set links the cluster to them. A managed cluster's instances are linked only where the `server` the cluster is read from is an address the cloud holds for that managed cluster, so with the flag on the AWS, Azure, Google Cloud and OCI sources keep each managed cluster's addresses (and an AKS cluster's node resource group) on its record, for which the OCI source lists the clusters of each compartment that holds one through the Container Engine API; a cluster on plain virtual machines is linked on its nodes' word and says so. With it off the sync writes none of the cluster's twelve `Kubernetes_*` fields, the version and flavour included, and the readiness check wants none of them, nor the report `Kubernetes Cluster Footing`, the viewpoint or UC-23 (the `kubernetes` product of `ardoq.readiness.servicenowProducts`). **Prerequisite:** with it on the AWS source also lists `AWS::EKS::Cluster` and reads each cluster for its endpoint, so its reader must hold `eks:ListClusters` and `eks:DescribeCluster` first; without them the AWS source fails, as for any type it cannot list, because clusters that were not read would otherwise be taken for clusters that were deleted (ADR 0052). |
| `feature.identity_hide_names.enabled` | Off | - | One flag for every identity source. Off, the component of a person carries the name the cloud shows: of a sign-in name that is a mail address, what stands before the `@`, and never the address, its domain or another field of the profile. On, for an estate that must hold no person's name, the component is named by its kind and the first twelve characters of a digest of its identifier (`IAM user 4f2a9c1b07de`, `OCI user 4f2a9c1b07d3`), the same on every run, and the names of Microsoft Entra ID's owners are left out while their count stays. The identifier is kept in a field (`AWS_IAM_Unique_ID`, `oci_id`), so an administrator still finds the person in the console. Switching it, either way, deletes nothing: the description of a person's component ends with `Identity key:` and a digest of the identifier, the sync finds the component by it and renames it in place before the push, so no orphan is made, the deletion breaker counts nothing and no name is logged; with the flag on, the component of a person who has left is given the label too (ADR 0054, ADR 0056). The Google Cloud identity source makes no component for a person, so it renames nothing and writes no key: with the flag on, the people, groups, domains and federated identities that may act as a service account are counted by kind in one entry and none is named, and a display name, which is free text, is not kept (ADR 0055) |
| `feature.gke_cluster_contents_excluded.enabled` | Off | - | The Google Cloud source leaves out what GKE publishes to the asset inventory from inside each cluster (the asset types of a `k8s.io` API group: Pods, roles and the rest). Turn it on only where the Kubernetes source reads every GKE cluster of the scope, since those objects are then read there. The search cannot leave a type out on the server, so the objects are passed over as they are paged, counted in the log and bounded at 100,000, above which the source fails. Turning it on removes the components already pushed for those objects: above the disappearance breaker's share the Google Cloud tree is withheld until an operator accepts the deletion once (ADR 0052). |
| `feature.environment_masking.enabled` | Off | - | Sends pseudonyms for sensitive values to every configured Ardoq environment that is not UAT or production, and real values to those two (ADR 0061). The values are those `masking/classification.json` names; anything it does not name is masked. Needs `ARDOQ_MASKING_KEY`; the run stops before any push without it. A masked environment may be the only one the deployment pushes to. Off, every environment is sent the same values, and one that was masked is renamed back in place by the next run (see Optional Environment Masking). |
| `feature.environment_masking_unmask_dev.enabled` | Off | - | While on, DEV is sent real values, for work that needs them; off, pseudonyms again. Each switch renames the environment's components in place on the next run and is audited as `ardoq.masking.state_changed`. Read only with `feature.environment_masking.enabled`. |
| `feature.environment_masking_unmask_qa.enabled` | Off | - | The same switch for QA. |
| `feature.kubernetes_openshift.enabled` | Off | - | On a cluster of the Kubernetes source whose `GET /apis` names the group `config.openshift.io`, also reads what OpenShift says of itself, each read optional: the `ClusterVersion`, the `Infrastructure`, the cluster operators, the cluster's image configuration, machine sets, machine config pools, Operator Lifecycle Manager's subscriptions and cluster service versions, and routes. `GET /apis` itself is a required read: a cluster that does not answer it with its list of groups fails the source, because to take it for a plain cluster would remove its routes and operators from Ardoq and push its platform namespaces. A group the cluster does not serve is not asked for, nor are the machine config pools of a cluster with a hosted control plane, which has none; a read answered 403, 404 or 406 is one warning and what it would have filled says `Not reported`; any other failure fails the source. Routes and cluster service versions are asked for as the server's table, routes a namespace at a time and with no object in a row, so a route's inline TLS key and certificates never leave the cluster, and the image registry operator's own configuration, which holds a secret, is not read. Subscriptions are listed whole, because their table holds neither the installed version nor the approval nor the state: the environment variables an administrator set in a subscription's `spec.config` are received with it and never read, kept or logged. Operators in a namespace the cluster's `excludeNamespaces` names are left out, and `OpenShift_Installed_Operators` says how many a cluster has, ending `(truncated)` where more than the 500 kept were found; those beyond the 500 are not removed from Ardoq. The reader's role says to give an operator a credential from a Secret, through `spec.config.envFrom` or an `env` entry's `valueFrom.secretKeyRef`, so that only the Secret's name is in what is listed. A project's display name and requester are taken from the namespace already listed. With the flag on, the `openshift` and `openshift-*` namespaces of an OpenShift cluster, and those Red Hat keeps on a cluster it manages (`dedicated-admin` and its fleet agent's), are left out with the other platform namespaces: at the first run with it on, the components Ardoq holds of those namespaces and of what runs in them are removed, as for any resource a source stops returning. The Azure source keeps what Azure Resource Graph holds of each `Microsoft.RedHatOpenShift/openShiftClusters` resource and, under the same fields, of each `hcpOpenShiftClusters` resource (hosted control planes, whose master size says `Not reported` and whose worker profiles, worker count and encryption at host are summed from the node pools the same query returns, and a classic cluster's worker profiles and count are read from the read-only `workerProfilesStatus` where it holds a profile), never a pull secret, a service principal, an identity or a key, and with `feature.kubernetes_cloud_links.enabled` also on a cluster is tied to it by its API server address and says `Azure Red Hat OpenShift`, or `Red Hat OpenShift Service on AWS (by instance tags)` where every EC2 instance its nodes name was found and carries Red Hat's reserved tags; a cluster whose record Red Hat's cluster manager holds is never written over. With it off the sync writes none of the 56 `OpenShift_*` and `ARO_*` fields of the feature, builds no route or operator component, and the readiness check wants none of them, nor the `Installed Operator` component type, the four reports, the three viewpoints or the two broadcasts (the `openshift` product of `ardoq.readiness.servicenowProducts`). **Prerequisite:** the reader's service account must be bound to the `ClusterRole` of `examples/sample-estate/kubernetes/reader-openshift.yaml`; without it every OpenShift field says `Not reported` (ADR 0063). |
| `feature.openshift_cluster_manager.enabled` | Off | `feature.kubernetes_openshift.enabled` | Read only with `feature.kubernetes_openshift.enabled` also on. The Kubernetes source signs in to Red Hat as the service account of `RED_HAT_CLUSTER_MANAGER_CLIENT_ID` and `RED_HAT_CLUSTER_MANAGER_CLIENT_SECRET` (a client credentials exchange at `sso.redhat.com`, repeated each time the token lapses during a long reading, at most twenty times) and reads Red Hat's cluster manager at `api.openshift.com` with `GET` alone: the cluster listing, asked for with `search=product.id = 'rosa'` (after one request for the account's own record where Red Hat does not know the account yet), and for each cluster of the product `rosa` its node pools or machine pools and its ingresses. Both addresses are fixed. A listed cluster's record lands on the cluster the source read: the one that reports the record's cluster ID and was read from the API server address the record states, or, where the cluster reports no ID or the record states none, the one read from that address. That cluster then says `Red Hat OpenShift Service on AWS`. A record two clusters claim is given to neither, and a cluster that reports a record's ID from another address than the record states says `Listed at another address`. A listed cluster the source did not read becomes a `Kubernetes Cluster` of its own, named as Red Hat names it followed by ` (ROSA)` so that it cannot take a configured cluster's name, and `KUBERNETES_CLUSTERS` may then be left out. Fills `OpenShift_Cluster_Manager_Record` (`Found`, `Not listed`, `Listed at another address`, `Claimed by more than one cluster` or `Not reported`), `ROSA_Cluster_Manager_ID`, `ROSA_Cluster_Name`, `ROSA_State`, `ROSA_Version`, `ROSA_Channel_Group`, `ROSA_Available_Upgrades`, `ROSA_Region`, `ROSA_AWS_Account_ID`, `ROSA_Control_Plane`, `ROSA_API_Listening`, `ROSA_Ingress_Listening`, `ROSA_Private_Link`, `ROSA_Multi_AZ`, `ROSA_FIPS`, `ROSA_Worker_Pools`, `ROSA_Worker_Count` and `ROSA_Limited_Support_Reasons`. A service account that is not configured or is refused, and equally a Red Hat that cannot be reached or answers what is no listing, leaves `OpenShift_Cluster_Manager_Record` saying `Not reported` with one warning, leaves the other 17 fields as Ardoq holds them, removes nothing from Ardoq and does not fail the run: the clusters the source read are pushed as they were read, each keeping its identity key. With a service account configured, a cluster taken off `KUBERNETES_CLUSTERS` while Red Hat cannot be read is kept until a reading succeeds. A cluster's pools or ingresses that are refused say `Not reported` for that cluster alone. Off, no request is made to Red Hat, none of those 18 fields is written, and the readiness check wants neither them nor the report `Red Hat OpenShift Service on AWS Clusters` (the `openshift_cluster_manager` product of `ardoq.readiness.servicenowProducts`). **Prerequisite:** the two secrets in Key Vault, a role for the service account that views clusters, and outbound `https` to both addresses (ADR 0063). |
| `feature.vmware_platform_properties.enabled` | Off | - | The VMware source also asks vCenter's Virtual Infrastructure JSON API, under `/sdk/vim25/8.0.1.0` and with the session it already holds, for four properties of each virtual machine and four of each host, 100 objects to a request (ADR 0053). A virtual machine then carries `vmware_secure_boot` (`Enabled`, `Disabled`), `vmware_virtual_tpm` (`Present`, `Absent`), `vmware_encryption` (`Encrypted`, `Not encrypted`; the key's identifier is not kept) and `vmware_firmware`; a host `vmware_maintenance_mode` (`In maintenance mode`, `In service`), `vmware_esxi_version`, `vmware_esxi_build` and `vmware_esxi_version_status` (`Behind newest in estate` against the newest version among the hosts read, by version and then build, and `Newest in estate` only when every host's version and build were read); a host, a cluster and a datastore `vmware_vsan`. Needs vCenter 8.0 Update 1 or later: an older vCenter, a refused privilege or an answer that cannot be read ends the reading with a warning, every status it did not read says `Not reported`, and the inventory still syncs. A virtual machine vCenter answers for without its firmware, as it does for an orphaned or inaccessible machine or an encrypted one whose key is unavailable, says `Not reported` and never `Disabled`, `Absent` or `Not encrypted`; a host says vSAN `Disabled` only when vCenter returned the setting as off. With `feature.terraform_state_links.enabled` on as well, the `id` of a managed `vsphere_virtual_machine`, and of no other `vsphere` resource, is read from state, a virtual machine is also known by its BIOS UUID (`bios_uuid`), and each virtual machine says whether code manages it in `vmware_managed_by_code` (`Not reported` when its BIOS UUID was not read; a machine is matched by that UUID and nothing else), with `vmware_terraform_workspace` and `vmware_terraform_address`; a host, cluster, datastore, datacenter or network says nothing, because the provider knows them by vCenter's own ID, which another vCenter repeats, and a licence's `id` is its key. No setting is added. With the flag off the twelve fields are none of the sync's, so it neither writes them nor empties a field of the same name a workspace keeps by hand, the readiness check looks for neither the fields nor the report "VMware Platform Security", and the blueprint holds no field, report, viewpoint, broadcast or chart of the feature; name `vmware` in `ardoq.readiness.servicenowProducts` for the bootstrap's blueprint and audit to want them. Built from VMware's published documentation; not run against a live vCenter. Also needs `connector.vmware.enabled`. |
| `feature.messaging_internals.enabled` | Off | - | The Azure, AWS, GCP and OCI sources also say what is inside their messaging and streaming services: Event Hubs and Service Bus namespaces with their event hubs, consumer groups, schema groups, queues, topics and subscriptions, read from Resource Manager with GET requests; Kinesis streams and registered consumers, Firehose delivery streams, MSK clusters and topics, SNS topics and subscriptions, SQS queues and Lambda event source mappings, through Cloud Control; Pub/Sub topics, subscriptions and schemas and Managed Kafka clusters, from the Cloud Asset Inventory page already read; and Oracle Cloud's streams and stream pools, from the Streaming administration API, with its queues and notification topics by kind alone. Each is linked to what feeds it and what it sends to with `connects` references, and says what needs attention. Metadata only; a type or listing the reader may not read says `Not reported` and fails nothing. Every read is bounded and none of the bounds is a setting: in one run, 5,000 listings and 20,000 resources inside namespaces for Azure, 5,000 requests for Oracle Cloud and, in each AWS region, 5,000 reads of a messaging resource by its identifier and 2,000 resources a nested type is listed under; what a bound cuts is named as not read, with a warning. What an Azure namespace holds is named as its resource ID ends, with each listing it is in (`namespace/eventhubs/hub/consumergroups/group`), a topic's subscriptions written `subscription` (`namespace/topics/topic/subscription/name`), since what follows `subscriptions/` is how an Azure subscription is written; a name past 250 characters is cut and ends in a digest of the ID. With it on the readiness check also asks for the four component types, the twenty-seven fields and the four reports (ADR 0062). **Switching it on changes the component type of every messaging resource Ardoq already holds**: on the first run whose workspace model holds the new types, a namespace, a cluster, a stream, a topic, a queue, a subscription and a schema the cloud sources already synced become `Message Broker`, `Message Channel`, `Message Consumer` or `Message Schema`; until the model holds them each keeps the type it had and the run warns once for each type it lacks. Change with it any report, viewpoint, broadcast or dashboard that selects those components by the type they had; with the flag off again they are mapped to the type they had before. No setting and no secret is added: Azure is read with the credential of the inventory, for the scope `https://management.azure.com/.default`, and needs the `Reader` role it already has. That host is the public Azure cloud's and is not a setting: in a sovereign cloud (Azure Government, Azure operated by 21Vianet), where Resource Manager answers on another host, the listings are not read and a namespace says `Not reported`. AWS needs the read actions `docs/ardoq_sync_capabilities.md` lists, which the shipped policy `examples/sample-estate/aws/reader-policy.json` holds in the statements `MessagingMetadataRead` and `KafkaTopicMetadataRead`; the second holds `kafka-cluster:Connect`, without which Cloud Control lists no topic of an MSK cluster, and no action that reads or writes a message. Google Cloud needs nothing more. Oracle Cloud's reader group needs `read streams` and `read stream-pools` in the tenancy, which read no message; with `inspect` alone a stream pool says `Partly read` and a stream `Not reported`. The flag also switches on the readiness product `messaging`; a parameter file's `ardoq.readiness.servicenowProducts` names `messaging` for the blueprint export and the audit to want its types, fields and reports |
| `feature.vmware_azure_migrate.enabled` | Off | - | The VMware source reads the estate from Azure Migrate's discovery, as the sync's own Azure identity and with `GET` requests only to the `Microsoft.OffAzure` resource provider at version `2023-06-06` (ADR 0064). It needs `AZURE_MIGRATE_SUBSCRIPTION_ID`, optionally `AZURE_MIGRATE_RESOURCE_GROUP`, and on that scope the custom reader role of `examples/sample-estate/azure/azure-migrate-reader-role.json` or the broader built-in `Azure Migrate Service Reader`. Without `VMWARE_VCENTER_URL` it is the inventory: each discovered machine becomes the virtual machine vCenter would make of it, keyed by its instance UUID, under the datacenter and host it names, and a read of the sites, the machines or the vCenters that fails fails the source. With the flag off a machine is keyed by vCenter's own ID and the tree, the node IDs and the raw records are what they were; switching it on changes each machine's record ID in Bronze and the canonical model once and no component in Ardoq, which is matched by its name and keeps it. Beside vCenter it enriches: vCenter keeps the tree and every field its API returns, and a machine gains `vmware_discovery_source`, its guest operating system and support status, FQDN, addresses, disk and adapter counts, `vmware_installed_software_count`, `vmware_server_software`, and the SQL Server instances, databases and IIS and Tomcat web applications found on it as components under it; when Azure Migrate cannot be read the inventory syncs without it. The two readings of a machine are matched only within one vCenter: a machine of Azure Migrate is the machine vCenter listed when it has the same instance UUID and its vCenter has the instance UUID vCenter reports of itself (one `GET` of the service content under `/sdk/vim25`, vCenter 8.0 Update 1 or later, asked only with Azure Migrate on), whatever name Azure Migrate has for that vCenter; a machine of a vCenter with another instance UUID stays a component of its own, with a warning. Only where either side gives no instance UUID of the vCenter are the two compared by name, Azure Migrate's against the host of `VMWARE_VCENTER_URL`, and a vCenter known by another name then shows every machine twice, with a warning that says why. One vCenter two sites discovered is one datacenter, and a machine both list is one machine. A next page of a listing is read only within the subscription, and the resource group when one is set. A listing of SQL Server instances, databases, web applications or hosts that is refused, fails or is cut deletes nothing: its kinds are named as not read and the run keeps the components last read of them, marked with the day (ADR 0054). When the whole discovery fails beside vCenter the SQL Server instances, databases and web applications are kept so; what vCenter stopped listing under its own datacenters is removed as on any run, and what Azure Migrate alone drew of other vCenters, their machines with their datacenters, hosts, networks and datastores, is spared in Ardoq and kept in Bronze, marked as not read, until the discovery is read again; so are the datastores of other vCenters while a site's hosts are refused. The source names those kinds as not read by the root of each tree, and every datacenter on every run, so that the run keeps the record of the Bronze copy the first run that fails is judged by (ADR 0060, Runbook 20). A tenant that changes from vCenter to Azure Migrate alone loses its clusters and keeps a component only where both readings give it one name (ADR 0064, "Changing reading"). Pending updates, clusters, vSphere tags and custom attributes are not read: Azure Migrate returns none of them to a read-only identity, nor server-to-server dependencies, which have the flag below. No run-as account is listed and, with this flag alone, nothing is exported or refreshed |
| `feature.vmware_azure_migrate_dependencies.enabled` | Off | `feature.vmware_azure_migrate.enabled` | With the flag above on, the VMware source also reads the dependencies between servers that Azure Migrate's agentless dependency analysis recorded (ADR 0064). **It is the one flag that has the sync's Azure identity do more to a source than read it**: once in a run for each VMware site, at most 20, it calls `Microsoft.OffAzure/vmwareSites/exportDependencies/action` for the last 30 days, waits at most 180 seconds, and fetches the file the answer names. The identity needs the custom role of `examples/sample-estate/azure/azure-migrate-dependency-export-role.json`, which holds that one action; the status of the export is a read of the reader role. The file is fetched over HTTPS only from a storage account's blob endpoint of the Azure environment the export was asked of (`blob.core.windows.net` in global Azure, `blob.core.usgovcloudapi.net` in Azure Government and `blob.core.chinacloudapi.cn` in Azure operated by 21Vianet; a fixed table chosen by Resource Manager's address, no setting; the source asks global Azure's Resource Manager only, so the other two rows are not reached today), without the identity's token, without following a redirect and up to 64 MiB; its address is never logged or kept, for which the file's session makes no retry of urllib3's, whose warning names the address with its signature, and the exporter repeats the fetch itself, at most four times; and its content is read as untrusted text within bounds (2,000,000 rows, 200,000 pairs of servers, 16,384 characters a line, 64 cells a row), beyond which none of it is read; a row that cannot be read is left out and counted, and nothing in the file fails the source. The operation is polled at `Azure-AsyncOperation` when the answer has it and at `Location` when it has not. A dependency between two virtual machines of the tree is a reference from the one that calls to the one called, of the type `VMWARE_DEPENDENCY_REFERENCE_TYPE` holds; an address outside the tree is counted and listed, never made a component. A machine gains `vmware_dependency_status` (`Reported` or `Not reported`) and, when reported, the counts of machines it calls, machines that call it, outside addresses and machines called in another datacenter, with bounded lists of machines, ports, processes and, in `vmware_dependency_destination_addresses` and `vmware_dependency_source_addresses`, the outside addresses. A refused, failed, unfinished or unreadable export, and a machine nobody watched, say `Not reported` and never a count of this run; a machine whose export was not read shows what the last export that was read said of it, with the day in `vmware_dependency_last_read`. A dependency that has ended leaves the machine's counts, lists and rows of the read model with the first export that is read and no longer lists the pair, and its reference leaves Ardoq after two whole reads in a row that do not list it, at most 1,000 in a run: the VMware source owns the type (ADR 0060), the first such read adds `Not stated since <day>` to the reference, and one drawn by hand, without the line that says the sync wrote it, is never removed. A read is whole only when every site's export was read, no row was left out, no machine calls more than 200 others and no row names a server by a name or an address two servers share; a server whose dependency analysis is off shows what was last read of it joined by what its peers report since, in its references, its fields and its rows of the read model alike, under the day of the oldest read joined, and a reference to a server Azure Migrate does not discover or lists as deleted is kept as last kept. The source does not fail for an export, and after a 401 or 403 no other site is asked. Unverified: no export was run (`docs/testing.md`) |
| `feature.servicenow_ai_control_tower.enabled` | Off | - | Reads the AI Control Tower tables through the ServiceNow connector: AI product models, AI digital assets with their links, and the runtime AI CI classes (ADR 0030). A configured table the instance lacks fails the ServiceNow source for the run |
| `feature.aws_ai_discovery.enabled` | Off | - | Adds `AWS::Bedrock::Agent`, `AWS::Bedrock::Guardrail` and `AWS::Bedrock::KnowledgeBase` to the types the AWS connector lists (ADR 0030). A type Cloud Control does not support in the region fails the AWS source for the run |
| `feature.servicenow_ham.enabled` | Off | - | Reads Hardware Asset Management through the ServiceNow connector: hardware product models with their support dates, hardware assets, contracts and the hardware CI classes (ADR 0032). An asset that names a configuration item the run read adds no component: its facts are set on that item. A configured table the instance lacks fails the ServiceNow source. |
| `feature.servicenow_sam.enabled` | Off | - | Reads Software Asset Management through the ServiceNow connector: software models and their life cycle, installs, entitlements, compliance results, reclamation candidates and subscriptions (ADR 0032). No licence key and no subscription user is read. A configured table the instance lacks fails the ServiceNow source. |
| `feature.servicenow_vr.enabled` | Off | - | Reads the active vulnerable items of Vulnerability Response and sets counts, one remediation status and CVE IDs on the configuration item or Business Application each names (ADR 0032). It creates no component; the CVE IDs are an input of threat intelligence, which stays behind its own flags. A configured table the instance lacks fails the ServiceNow source. |
| `feature.servicenow_business_architecture.enabled` | Off | - | Reads the business architecture through the ServiceNow connector: each business capability with its parent, level (`L1` at the top, counted from the parents), identifier, delivery model and executing entities; value streams with their type; their stages in sequence; and which capabilities enable each stage (ADR 0046). A capability the connector already read is enriched, never added twice. Every table and column name is a setting (`SERVICENOW_BA_*`). A table the instance lacks is logged and not read, and the source does not fail for it. Off, no request and no record differs. |
| `feature.servicenow_flow_relationships.enabled` | Off | - | The ServiceNow source also reads four relationship types of the CMDB in the one relationship read it already makes: `Receives data from::Sends data to` and `Exchanges data with::Exchanges data with`, which the curated data keeps as recorded data flows, and `Connects to::Connected by` and `Connected by::Connects`, which it keeps as dependencies that say nothing of data (ADR 0074). Each is typed for the canonical model alone: none becomes a reference or a field in Ardoq, and every request sent to Ardoq is the one sent with the flag off. An instance that lacks a type answers no row for it and the source does not fail. On, every record also says in `cmdb_flows` whether a flow of it was found (`Found`, `None found`), which is how the curated data tells an application whose flows were read and are none from one whose flows were not read; the field has no Ardoq field. Off, no request and no record differs. |
| `feature.servicenow_architecture_decisions.enabled` | Off | - | The ServiceNow source also reads the architecture decisions of ServiceNow Enterprise Architecture, their versions and what each is related to, with GET requests alone (ADR 0084). It never asks for a document, a body, a note, a comment or a description. `SERVICENOW_DECISION_MARKER` says which artifacts are decisions; without it nothing is requested. Each decision is a component of the type Architecture Decision in the ServiceNow workspace, with a `Governs` reference to each application, capability and technology product it is related to, and the review pack lists the decisions of an application with their state, version, owner and address. A table the instance lacks or answers no row of is logged, the source does not fail, and the review says the decisions were not read (Runbook 39). It says so as well where the account was not given every row ServiceNow counts, and shows the decisions it was given. Off, no request and no record differs. |
| `feature.cloud_observed_connections.enabled` | Off | - | The Azure, AWS, Google Cloud and OCI connectors also read which workload was seen to call which, from the logs the organisation already collects: application telemetry (`AppDependencies`) and traffic analytics (`NTANetAnalytics`) in the Log Analytics workspaces the settings name, VPC flow logs in the CloudWatch log groups they name (ADR 0080), VPC Flow Logs in the BigQuery datasets they name and VCN flow logs in the logs of Oracle Cloud they name (ADR 0087). Each log is asked for totals by pair over a window of whole days, with a bound on its rows and its time; no line of a log is kept, no command, address with its path, or user of a call is selected, and an address outside the organisation that called a workload is never read. Each virtual machine, EC2 instance, Compute Engine instance, OCI instance and Application Insights component then says what it was seen to call, a failed attempt included, or that a log was not read or did not settle who called and why, and the curated data shows it as observed connections beside those of VMware. The platform turns no logging on, and nothing of it is sent to Ardoq. How often a connection was seen says that it was seen, never how much was sent. A cloud for which no log is named is not read, and a warning says so. Off, no request and no record differs. |
| `feature.datadog_observed_connections.enabled` | Off | - | The Kubernetes source also asks Datadog APM which services called which, at the site of each organisation `DATADOG_ORGANISATIONS` names, for each day of `CLOUD_CONNECTIONS_WINDOW_HOURS` and each environment the workloads state (ADR 0089). A Deployment, StatefulSet, DaemonSet or CronJob of a cluster of any cloud, or one the organisation runs itself, is tied to a service only by Datadog's labels on it or on its pod template, or by the plain values of `DD_SERVICE` and `DD_ENV`. Each then says what its service was seen to call, or that it was not read or not in full and why, and the curated data shows it as observed connections with the note `observation_note` where several workloads of one application state one name, or where the service called may be a store or a queue of that name. Only that one endpoint is asked, with GET; no trace, log, user or count is read, nothing is written to Datadog and nothing is sent to Ardoq. A refusal or an outage of Datadog fails nothing. Without the setting nothing is asked and a warning says so. The endpoint is a public beta of Datadog and has not been read live. Off, no request and no record differs. |
| `feature.site_rotation_attestation.enabled` | Off | - | Each connector reads, from the responses it already fetches, whether a resource is active, standing by or stopped and where it is hosted (`active_state`, `hosting_site`, `hosting_unit`), and ServiceNow binds vCenter hosts, clusters and datacenters and reads six more relationship types. Task 5 of the canonical job then records where each application is active and every move between sites, zones and ESXi hosts, each move with a signed `site_rotation` envelope, and the readiness check adds `UC-17` (ADR 0033). The region of an AWS or OCI resource is its `Location` only with the flag on: the sync then owns the field on the components of both and the readiness check asks their workspaces for it, and with the flag off it does neither. No request is added for a resource and no node ID changes. Read once when a sync run starts; what of it is still to be verified on a live system is listed in Runbook 31 and ADR 0033. Off, with `AWS_ADDITIONAL_REGIONS` unset, every request, tree, blueprint and readiness result is as before, a declared `rotation` block reaches no tree, and the sync neither writes nor empties the eight rotation fields; the ledger rows already written stay. Whatever it says, `AWS_ADDITIONAL_REGIONS` adds its regions' requests and roots, the read model holds `v_evidence_site_rotations`, lists the evidence of a `CANONICAL_STAGE_PATH` it can open, and marks a `site_rotation` or `canonical_data_quality` envelope signed only when `CANONICAL_EVIDENCE_SIGNING_KEY` verifies it, and ServiceNow's site is its region in survivorship |
| `feature.entrio_name_normalisation.enabled` | Off | - | The ServiceNow source also reads `application_type` and `manufacturer` of each business application; each application and technology product is stamped with the names Entrio or the override file gives (`Normalised_Vendor_Name`, `Normalised_Product_Name`, `Name_Match_Status`, `Name_Match_Reason`, `Name_Match_Source`, `Entrio_ID`, `Name_Correction`, `Name_Correction_Reason` and the fields that say how old the answer is, what it was before and how many answers Entrio holds) and each application with `Application_Sourcing`; with `feature.servicenow_sam.enabled` also on, Software Asset Management's discovery models are read (the table and columns of `connectors/servicenow_name_fields.json`) and each publisher and product is a `Discovered Software` named the same way; with `ENTRIO_ANSWERS=api` each technology product carries the dates Entrio states for its version, which fill an end-of-life or end-of-support date only where ServiceNow states none; four findings on names join the data quality exceptions; the portfolio in `vw_entrio_portfolio` is written to a file with `ENTRIO_PORTFOLIO_TRANSPORT=file` and Entrio's answers are read with `ENTRIO_ANSWERS=api`. Off, no request differs and nothing is stamped, exported or asked (ADR 0059) |
| `feature.entrio_vendor_profile.enabled` | Off | - | With the name normalisation on and `ENTRIO_ANSWERS=api`: each matched vendor's profile and newest alert are read from Entrio, each application and product is told of its vendor, of how the vendor and the product are hosted, on which public clouds, and of their categories and taxonomy, and a `CMDB Vendor` is published beside the records it supplies (ADR 0059) |
| `feature.servicenow_name_write_back.enabled` | Off | - | With the name normalisation on: the ServiceNow source also reads the dedicated fields of a corrected name and of Entrio's two dates, and each correction is planned for a record read from the application or product table (none for discovered software, for a product Software Asset Management added from a model, from a `Stale` answer or while Entrio holds more than one answer for the name); with `SERVICENOW_WRITE_BACK_MODE=apply` each is sent to `SERVICENOW_WRITE_BACK_STAGING_TABLE` through the Import Set API, and not again once ServiceNow has answered for it: a record ServiceNow does not hold the values of says `Not held` or `Refused` with the reason, until its values change or one run in `dry_run` forgets what was sent. A value that starts as a formula, holds `<` or `>` or a control or format character, or an Entrio ID that is not an identifier, is not sent. Off, nothing is planned or written (ADR 0059) |
| `feature.gcp_resource_manager_tags.enabled` | Off | - | The GCP source asks Cloud Asset search for `tags` and `effective_tags` in the request it already makes, and needs no further permission. Each node carries the tags in force on its resource under `resource_manager_tags`, short key to short value, and the keys it inherits from its project, folder or organisation under `resource_manager_tags_inherited`. The dog-tag is read from the resource's labels and its own tags together, and from an inherited tag only when those hold none, so turning the flag on gives an application to the unlabelled resources of a tagged project and changes no labelled one. Network tags are not read (ADR 0038) |
| `feature.aligner_orphan_deletion.enabled` | On | - | The model aligner deletes the components its own source pushed that the tree no longer contains, after 7 days missing and under the 20% deletion breaker, in every environment; off, nothing is newly marked or deleted, links no longer stated are kept, and the seven days start over once it is on (Runbook 17) |
| `feature.clear_unsourced_fields.enabled` | On | - | Each push sends as empty the fields the sync owns (every published `ATTRIBUTE_REGISTRY` target, a target only a built-in default maps to on the components of a source that carries it, `Survey_Owner_Email` and the two risk scores) that the component's type holds in the workspace model and its source no longer supplies; off, a field keeps its last value until the source supplies another. Applies only when the workspace context could be read (ADR 0024) |
| `feature.canonical_data_model.enabled` | Off | - | The canonical data model: each run hands its accepted sources' records over, and runs Tasks 1 to 5 itself with `CANONICAL_EXECUTION` `sync` or stages them for the canonical job with `job`; also needs the settings under Optional Canonical Data Model. The canonical job's own steps read no flag |
| `feature.merged_record.enabled` | Off | `feature.canonical_data_model.enabled` | One Ardoq component for each real thing (ADR 0086): the records that the cloud, VMware, Ansible and ServiceNow sources hold of one thing, as the canonical data model matched them, share the component of the source that discovers it, which takes the values of the merged record. The components of the other records go as orphans do, after 7 days and under the 20% deletion breaker, and one with a link a person made is kept. Turned off again, each source's component is pushed as before. Needs the fields `Merged_From` and `Merged_Value_Sources` in the workspace models |
| `feature.ardoq_readiness_audit.enabled` | Off | - | After a sync's pushes, checks every configured Ardoq environment against the use-case blueprint with GET requests only (workspace contexts and the report list) and signs the result as `ardoq_readiness` evidence, read through `v_evidence_ardoq_readiness`, `GET /api/v1/ardoq-readiness` and the MCP tool `get_ardoq_use_case_readiness` (ADR 0031). A check that fails is logged and audited as `ardoq.readiness.failed`; the sync's result is unchanged |
<!-- /generated:flags -->

---

### Azure Access

Every Azure call uses `DefaultAzureCredential`. Grant the identity only what it needs:

| Call | Scope | Role |
| :--- | :--- | :--- |
| Read APIM named values (all configuration) | The API Management instance | A custom role with `Microsoft.ApiManagement/service/namedValues/read` and `Microsoft.ApiManagement/service/namedValues/listValue/action`. The sync lists the named values once with `read`, so a setting APIM does not hold costs no call; without `read` it looks each one up and logs a warning. The built-in API Management Service Reader Role cannot read secret values; Contributor can but is broader than needed. |
| Read the secret of a named value that is a Key Vault reference | The Key Vault the references name | Key Vault Secrets User (or Get under access policies). API Management refuses to return the value of such a named value, so the sync reads the secret itself; the vault's firewall, if on, must admit where the sync runs. |
| Azure Resource Graph inventory | Each subscription to sync | Reader |
| Sentinel threat intelligence | The Sentinel Log Analytics workspace | Log Analytics Reader |
| Observed connections of Azure workloads (`feature.cloud_observed_connections.enabled`) | Each workspace named in `AZURE_TELEMETRY_WORKSPACE_IDS` and `AZURE_TRAFFIC_WORKSPACE_IDS` | Log Analytics Data Reader, which a condition can narrow to the tables `AppDependencies`, `AppRequests` and `NTANetAnalytics`. Log Analytics Reader covers it and more. Without it the workloads say `Not read` with the reason. |
| Unity Catalog publishing | The Azure Databricks workspace | Add the identity as a workspace service principal with the Databricks SQL entitlement and `CAN USE` on the SQL warehouse. In Unity Catalog grant `USE CATALOG`; `USE SCHEMA`, `CREATE TABLE` and `MODIFY` on the schema; `READ VOLUME` and `WRITE VOLUME` on the volume. In a deployment that masks its views, `CREATE FUNCTION` on the schema too (ADR 0061). With the canonical job, Terraform also grants `USE SCHEMA` on the Gold schema and `SELECT` on `vw_app_site_rotation_compliance`, which the rotation posture step reads (ADR 0033). No Azure RBAC role is needed. |

APIM named values are looked up by their **Name** (identifier), which must equal
the key in this guide. Names may contain letters, digits, periods, dashes and
underscores.

On Azure Databricks, give the cluster a service principal through the
`AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_CLIENT_SECRET` environment
variables, sourced from Databricks secrets; `DefaultAzureCredential` reads them.
Elsewhere, a managed identity works without environment variables.

A credential failure or a 401/403 from APIM stops the run with an
authentication error, and throttling, a server error or a timeout stops it with
an API error; none of them falls back to default values. Only a named value
that does not exist (404) does.

When `AZURE_SUBSCRIPTION_ID` is set, Resource Graph queries that subscription;
results are paged 1,000 records at a time until complete, and more than 1,000
pages fails the source. The bootstrap writes that named value from
`azure.subscriptionId`. Without it the query covers every subscription the
sync's identity can read, and the tree's root names none of them.

The credentials of the other clouds are named values the bootstrap writes from
the parameter file, each secret as a Key Vault reference: `sources.aws`
(`accessKeyId`, `secretAccessKey` and, optionally, `region`, `additionalRegions`
and `flowLogGroups`), `sources.gcp`
(`serviceAccountJson`) and `sources.oci` (`tenancy`, `user`, `fingerprint`,
`region`, `keyContent`). A source left out of the file gets none, and its
connector builds no client.

### Source Access Beyond Azure

| Connector | Reads | Grant |
| :--- | :--- | :--- |
| AWS | Cloud Control `ListResources` for `AWS::EC2::Instance`, `AWS::S3::Bucket`, `AWS::RDS::DBInstance`, `AWS::Lambda::Function`, `AWS::ECS::Cluster`, `AWS::ECS::Service`, `AWS::ElasticLoadBalancingV2::LoadBalancer`, `AWS::DynamoDB::Table`, `AWS::SQS::Queue` and `AWS::ECR::Repository` | The permissions in each type's `handlers.list.permissions` (its CloudFormation registry schema), for example `rds:DescribeDBInstances` and `lambda:ListFunctions`, and, for buckets, functions, load balancers, tables, queues, image repositories and the Bedrock types, which are read again by identifier, the permissions in `handlers.read.permissions`. The AWS managed policy `ReadOnlyAccess` covers both (run against a live account on 2026-12-15, and with the container, load balancer, table, queue and repository types on 2026-12-17). `examples/sample-estate/aws/reader-policy.json` is the narrower policy: Cloud Control's `cloudformation:ListResources` and `cloudformation:GetResource`, the 67 read actions those handlers name, without their three KMS actions, the two EKS cluster reads (`eks:ListClusters`, `eks:DescribeCluster`) and, in a statement of their own, the three IAM actions of the AWS IAM source (ADR 0054). A reader holding it alone read the sample estate whole on 2026-12-17, and the AWS IAM source on 2026-12-19. Add the handlers' actions of any type you add to the source's list. A type the role cannot list or read fails the source for that run, since the others alone would read as its resources deleted. |
| AWS, observed connections (`feature.cloud_observed_connections.enabled`) | CloudWatch Logs Insights over the log groups of `AWS_FLOW_LOG_GROUPS`, and `DescribeNetworkInterfaces` in their regions | `logs:StartQuery` and `logs:GetQueryResults` on those log groups, and `logs:StopQuery` and `ec2:DescribeNetworkInterfaces`, which take no resource. The statements `FlowLogQuery` and `FlowLogInterfaces` of `examples/sample-estate/aws/reader-policy.json` hold them; narrow the log group there to the ones named. A live query on 2026-12-27 needed no more than the two log actions on the ARN of the group, without `:*` at its end, and neither `logs:DescribeLogGroups` nor `logs:FilterLogEvents`; `logs:StopQuery` was not tried. (The managed policy `CloudWatchLogsReadOnlyAccess` holds the three on logs, for every group.) Without it the instances say `Not read` with the reason. |
| GCP | Cloud Asset `SearchAllResources` in the project the service account key names | `roles/cloudasset.viewer` and `roles/serviceusage.serviceUsageConsumer` on the project, with the Cloud Asset API enabled in it (run against a live project on 2026-12-15). |
| GCP, observed connections (`feature.cloud_observed_connections.enabled`) | BigQuery `jobs.query` over the datasets of `GCP_FLOW_LOG_DATASETS` | `roles/bigquery.jobUser` on the project the service account key names, where the queries run and are billed, and `roles/bigquery.dataViewer` on each linked dataset. The BigQuery API has to be enabled in the project. Run as the reader on 2026-12-28 with these two and no other. Without them the instances say `Not read` with the reason. |
| Google Cloud identity | Cloud Asset `SearchAllResources` and `SearchAllIamPolicies` in the project the service account key names, and `SearchAllIamPolicies` on each folder and the organisation above it; optionally Policy Analyzer's `activities:query` | `roles/cloudasset.viewer` on the project, as the GCP source needs; `cloudasset.assets.searchAllIamPolicies` on each folder and the organisation for the roles held there, `iam.roles.get` for custom roles, and the Policy Analyzer API with `roles/policyanalyzer.activityAnalysisViewer` for last authentication. Run against a live project on 2026-12-19: the two searches answered as the reader, the project had no folder or organisation above it, and Policy Analyzer answered 403 because its API is not enabled there |
| OCI | Resource Search `query all resources` in the tenancy, as the user whose API key the settings hold | A policy that lets the user's group `inspect all-resources in tenancy`, `read instances in tenancy` and `read load-balancers in tenancy` (run against a live tenancy on 2026-12-15 and 2026-12-17: with the first alone the search returns no compute instance and no load balancer, and no error for either). With `feature.messaging_internals.enabled` on, also `read streams in tenancy` and `read stream-pools in tenancy` (ADR 0062), which grant the two get requests and neither producing nor consuming; run as the reader on 2026-12-20, with `inspect` alone a stream pool says `Partly read` and a stream `Not reported`. The whole policy of the reader is then: `Allow group <group> to inspect all-resources in tenancy`, `... to read instances in tenancy`, `... to read load-balancers in tenancy`, `... to read users in tenancy` (for the Oracle Cloud identity source), `... to read buckets in tenancy` (for the capabilities of buckets, below), `... to read streams in tenancy` and `... to read stream-pools in tenancy`. The API key must have no passphrase: the source passes none. The resilience of buckets, volumes and databases, the host names of an Autonomous Database and the addresses of a Kubernetes cluster (ADR 0087) need no more than `inspect all-resources` (run as the reader on 2026-12-28). With `PRODUCT_REFERENCE_PATH` naming a library that describes an Oracle bucket, `read buckets in tenancy` lets the source read each bucket's own document (ADR 0090). It grants no object. Without it the buckets say nothing of their capabilities, one warning names the statement and nothing fails. That statement was not tried on a live tenancy. |
| OCI, observed connections (`feature.cloud_observed_connections.enabled`) | Logging Search over the logs of `OCI_FLOW_LOGS`, and the listings of VNIC attachments, subnets and private addresses | `Allow group <group> to read log-content in tenancy`, or in the compartments of the logs, beside `inspect all-resources`. Run as the reader on 2026-12-28; without it the service answers 404 and the instances say `Not read: a log was not found or may not be read`. |
| Datadog, observed calls of Kubernetes workloads (`feature.datadog_observed_connections.enabled`) | `GET /api/v1/service_dependencies` at the site of each organisation in `DATADOG_ORGANISATIONS` | A service access token with the scope `apm_read` alone, which reads and never writes. Without it the workloads say `Not read` with the reason. Taken from Datadog's documentation; not run against a live organisation. |
| GitHub | Organisation repositories, their contributors and `package.json`; with `feature.github_dependabot_alerts.enabled`, open Dependabot alerts | Repository metadata and contents read; a repository whose contributors or contents the token cannot read fails the source for that run. For alerts, add "Dependabot alerts: read" (fine-grained token) or the `security_events` scope. Without it the connector logs a warning and syncs repositories without alerts. With `feature.github_dependency_reports.enabled` on, the dependency report of each repository needs "Contents: read" (fine-grained token), which reading `package.json` needs already; a repository the token may not read says so and fails nothing. |
| Ansible AWX | `/api/v2/hosts/` and `/api/v2/job_templates/` | Read access to the inventories and job templates. Templates AWX refuses the token for (401 or 403) are logged and skipped, and hosts still sync; any other failure fails the source. |
| VMware vSphere | `/api/vcenter/datacenter`, `cluster`, `host`, `vm` and each virtual machine's detail, `datastore`, `network`; `/api/session` | The Read-only role on the vCenter, propagated to its children. |
| Lucidchart | `POST /documents/search` (`{"product": ["lucidchart"]}`) and `GET /documents/{id}/contents` | An API key with the `DocumentReadonly` grant, whose owner can read the documents to sync. Search Documents allows 300 requests and Document Contents 100 requests per 5 seconds per account; the connector keeps at most four contents reads in flight. A 403, including Lucid's answer for a document deleted mid-run, fails the source for that run. |
| ServiceNow | `/api/now/table/<table>` for the Business Application, Technology Product, CI class, key-value, relationship and TBM cost tables | Read (ACL `read`) on those tables; rows the ACLs hide are not read, and a page the instance refuses fails the source for that run. |
| Collibra | `/rest/2.0/assets`, `/relationTypes`, `/relations` and `/domains`; with `COLLIBRA_SENSITIVITY_ATTRIBUTE_TYPE_IDS`, `/rest/2.0/attributes` filtered by those types, paged by cursor (by offset on a server without cursors) | Read access to the communities and domains to be synced, and to the attributes of those types. The Core API filters attributes by type and by one asset only, so every asset's attributes of those types are paged and those of assets outside the tree are dropped as each page is read. A failed attribute page fails the source for that run. |

New hierarchy information is recorded as fields, never as new tree levels, so
existing node IDs and `TYPE_REGISTRY` depths do not change: Azure
`resource_group` and `kind`, AWS `region` and `vpc_id` (when Cloud Control returns it),
OCI `compartment_id` and `compartment`, and Collibra `domain` and `community`.
Collibra communities and domains are also synced as their own branch, with each
asset referencing its domain.

**Collibra data sensitivity.** `COLLIBRA_SENSITIVITY_ATTRIBUTE_TYPE_IDS` lists up
to 20 attribute type IDs (UUIDs, comma-separated) that hold an asset's data
sensitivity or classification; they are your organisation's own, found under the
asset model's attribute types. The connector reads them by type, sorted by ID,
and gives each table and system its most sensitive value (restricted, secret or
high, then confidential or medium, then internal, then public or low) as
`Data_Sensitivity` and `data_sensitivity`; a system takes the most sensitive of
its own and its tables'. Rich text loses its markup. Without the setting no
attribute is read. The built-in `ATTRIBUTE_REGISTRY` maps `data_sensitivity` to
`Data_Sensitivity` (ADR 0031); the canonical model ranks Collibra first for
`data_sensitivity`, for a value stated on the asset itself. A value a system
takes from its tables is marked (`collibra_rolled_up_sensitivity_rank`) and
never lowers what a source states for the same entity: it survives where none
is stated or where it ranks above the stated one, and the provenance names the
source of the value that survived (ADR 0073). A stated value is ranked when it
is one of the model's words (restricted, secret, high; confidential, medium;
internal; public, low), whatever its case; any other label, such as "Highly
Confidential", keeps its place against every such value.

**Collibra relation types.** `COLLIBRA_RELATION_TYPES` (bootstrap parameter
`sources.collibra.relationTypes`) names the relation types the connector reads,
what each means and its direction (ADR 0073): comma-separated rules
`<relation type>=<meaning>[:<end>]`. The relation type is its public ID, found
under the operating model's relation types, or its resource ID (a UUID). The
meaning is `contains` (the structure between a table and its system), `element`
(a column or other data element belongs to a table or data set) or `flows`
(lineage). The end is `head`, the default, or `tail`, and names the side that
holds, that is the table or data set, or that sends; Collibra reads a type's
role from its head. Left out, the setting is Collibra's out-of-the-box types:

```
SchemaContainsTable=contains,TableIsPartOfDatabase=contains:tail,
TechnologyAssetHasSchema=contains,TechnologyAssetGroupsTechnologyAsset=contains,
ColumnIsPartOfTable=element:tail,DataSetContainsDataElement=element,
DataElementTargetsDataElement=flows
```

(one line in the setting). Setting it replaces the defaults, so repeat those
that are still wanted. A type of your own is added by its public ID, for
example `SystemContainsTable_C=contains` or `TableFlowsToTable_C=flows`; a type
is no longer found by the words of its role. `none` reads no relation. At most
40 rules; a rule that is not well formed stops the run. A type Collibra does
not hold is named in the log and the others are read; a list of relation
types that was not read whole resolves none, the log says so, and with a rule
of `contains` configured the source fails for the run. Each system and table
says in `collibra_containment` and `collibra_flows` what was found, or
`None found`, `Not reported: ...` or `Not read: ...` with the reason; the log
line `Collibra relations: ...` gives the counts. A read is at most 200 pages
of 1,000 a type; after a cut read of the relations of data elements, up to
1,000 ends of flows are asked for one at a time, for at most 300 seconds in
all; a request of those that fails stops them, leaves the flows marked as not
read and keeps the source. Without a cursor the read
is by offset, which Collibra does not sort: on a catalogue that changes
during the read a relation may be missed or repeated. The defaults and the request
shapes were read from Collibra's documentation on 2026-12-26 and were not
verified against an instance: check the first run's log line on yours.

Unity Catalog volumes do not support appends or random writes; the store only
writes whole files sequentially. Whether file replacement is atomic on volumes
is not documented, so crash safety of state writes on volumes is unverified.

## 3. JSON Registries (Business Logic)
Registries allow you to update architectural mapping without code changes. These are stored as JSON strings in APIM.

An absent or empty registry uses the built-in defaults, which cover every
workspace's sources (`src/ardoq_sync/default_registries.py`, ADR 0031), so a
published registry need hold only a tenant's overrides and stays well inside the
4,096-character limit of an APIM named value. A published registry is
merged over its defaults, its own entries winning: `TYPE_REGISTRY` and
`THREAT_REGISTRY` key by key, `ATTRIBUTE_REGISTRY` as section 3.2 describes, and
the canonical registries as sections 3.4 and 3.5 do. Publishing one type or threat
mapping therefore keeps every other default mapping, the ServiceNow CSDM types among
them; to change a default, publish its key with the new value (a default cannot be
removed, only remapped). Earlier releases replaced the type and threat defaults with
the published registry, so a registry written for them still works, its keys
winning over the defaults. A registry that is not
valid JSON, is not a JSON object, or breaks its own format (non-string values in
the three Ardoq registries; unknown attributes, sources or rules in the two
canonical registries) stops the run with a `RegistryValidationError`, so a typo
can never sync components with the default mappings.

### 3.1 `TYPE_REGISTRY`
Maps source resource types to Ardoq Component Type IDs or Names.
- **Key Format:** tried in this order, the first present winning:
  `Source_ResourceType_Depth`; for an architecture element with a C4 level,
  `Source_C4Level_Depth` and `Source_C4Level` (for example
  `ArchitectureAsCode_Container_1` and `ArchitectureAsCode_Container`); then
  `Source_Depth`. Keys are matched exactly as the connector emits them, case
  included. A key no node produces maps nothing, and the node takes
  `ARDOQ_COMPONENT_TYPE_ID`. Azure Resource
  Graph reports resource types in lower case, and the depth is the node's level
  in its tree (an Azure resource is at depth 2, under its subscription and
  region).
- **Example Value:**
```json
{
  "Azure_microsoft.compute/virtualmachines_2": "Infrastructure CI",
  "AWS_AWS-EC2-Instance_2": "Infrastructure CI",
  "GitHub_GitHubRepository_1": "SDLC Component",
  "IBM_ACE_IntegrationServer_0": "Technical Service Offering",
  "IriusRiskLibrary_Threat_0": "Manage Technical",
  "Collibra_CollibraCommunity_0": "Data Community",
  "Collibra_CollibraDomain_1": "Data Domain",
  "Ansible_AWXJobTemplate_2": "Automation Template",
  "ArchitectureAsCode_Risk Register_0": "Risk Register",
  "ArchitectureAsCode_Risk_1": "Risk",
  "ArchitectureAsCode_Technology Catalogue_0": "Technology Catalogue",
  "ArchitectureAsCode_Technology Standard_1": "Technology Standard",
  "ThreatIntel_Threat Intelligence_0": "Threat Intelligence",
  "ThreatIntel_Vulnerability_1": "Vulnerability",
  "ThreatIntel_Threat Actor_1": "Threat Actor",
  "ThreatIntel_Attack Technique_1": "Attack Technique"
}
```

Lucidchart defaults map `Lucidchart_LucidchartDocument_0` to `Diagram`,
`Lucidchart_LucidchartPage_1` to `Diagram Page`, and `Lucidchart_LucidchartShape`
and `Lucidchart_LucidchartGroup` to `Diagram Element`. Shapes and groups nest to
any depth, so they are keyed by their type alone. That key, `<source>_<type>`, is
the last one tried for any node, so a `Lucidchart_<C4 level>` entry, such as
`Lucidchart_Container`, or a `Lucidchart_<depth>` entry gives shapes a type of
their own.

The IriusRisk knowledge base (`Threat`, `Weakness`, `Countermeasure`) is
published under the source `IriusRiskLibrary`. A registry that still has the
earlier `IriusRisk_Threat_0`, `IriusRisk_Countermeasure_0` or
`IriusRisk_Weakness_0` keys keeps working: each is read as its
`IriusRiskLibrary_` key, with a warning to rename it in APIM.

### 3.2 `ATTRIBUTE_REGISTRY`
Maps metadata from the source (Azure tags, GitHub labels) to Ardoq fields.
- **Format:** `Source_Field_Name`: `Ardoq_Internal_ID`, the field's API key in
  Ardoq. Each value is sent in the component body's `customFields`, as Ardoq's
  Batch API takes custom fields (ADR 0024).
- **Merged with the defaults.** The built-in entries
  (`DEFAULT_ATTRIBUTE_REGISTRY` in `src/ardoq_sync/default_registries.py`) map
  every attribute a connector, the architecture model, the enrichers and the
  sync's own posture produce, across all twenty-two workspaces: identity and
  dog-tags, CSDM, portfolio, TBM cost, C4 and patterns, NFRs and policy findings,
  the technology catalogue, runtime bindings, risk and threat intelligence,
  Dependabot, data quality, AI governance and posture (ADR 0031; the architect
  operating guide lists every field). They sit under the published registry,
  whose entry wins for the same source key, so a published registry names only
  what a tenant renames. A default entry's field is
  published only where the workspace model has it: when the workspace's fields
  cannot be read, it is held back with one warning per batch. A target only a
  default maps to is emptied only on the components of a source that carries
  it; on any other component a field of that name is left as people keep it.
- **Checked against the workspace model.** Before each push the client reads the
  workspace context (`GET /api/v2/workspaces/{id}/context`) once per run. A field
  is published only where the component's type holds it and it is neither
  calculated nor read-only; any other is left out with one warning per batch
  naming it. When the context cannot be read (an older Ardoq, a failed request),
  published entries are sent unchecked, as before, and the defaults are held
  back.
- **Sync-owned fields are emptied when their source stops.** Every field this
  registry maps, and `Survey_Owner_Email`, `Inherent_Risk_Score` and
  `Residual_Risk_Score`, belong to the sync. Where the workspace model gives the
  component's type such a field and the node no longer supplies a value for it,
  the push sends it as `null`, so a stale value or a hand edit does not outlive its
  source. `feature.clear_unsourced_fields.enabled` turns this off; the survey
  answer fields below are never sent.
```json
{
  "tags.cost_center": "ardoq_field_cost_center_id",
  "properties.version": "ardoq_field_version_id",
  "sys_id": "ServiceNow_SysID"
}
```
- **Reference patterns.** Architecture elements bound to a pattern carry
  `pattern_id`, `pattern_role` and `pattern_conformance` (`Compliant`,
  `Non-Compliant` or `Exempt`); published pattern components carry
  `pattern_id`, `pattern_version`, `pattern_category`, and building blocks
  `pattern_role`, `cardinality`, `allowed_c4_levels` and
  `allowed_technologies`. The built-in registry maps them to the fields
  below; a published entry renames one:
  ```json
  {
    "pattern_id": "Reference_Pattern_ID",
    "pattern_role": "Pattern_Role",
    "pattern_conformance": "Resiliency_Compliance_Status",
    "pattern_resiliency_score": "Resiliency_Score",
    "pattern_rto_minutes": "RTO_Minutes"
  }
  ```
  `pattern_resiliency_score` (0 to 100) and `pattern_rto_minutes` are set on the
  solution only.
  A pattern attribute a published registry maps to nothing is left out, with
  one warning per batch.
- **C4 and runtime.** Architecture elements carry `c4_level` and
  `technologies` (their declared names, sorted and comma-joined). Every
  discovered node that is an instance of a technology product carries
  `technology_product`, `technology_product_id`, `technology_category` and
  `technology_vendor`; a runtime-bound deployment or infrastructure node
  carries `runtime_provider` and `runtime_resource_id` and, when the run
  discovered its resource, `runtime_resource_name`, `runtime_region` and the
  resource's technology fields. An extra field of the same name wins. The
  built-in registry maps each to the field of its own name in title case
  (`c4_level` to `C4_Level`, `technologies` to `Technologies`); a published
  entry renames one, for example:
  ```json
  {
    "c4_level": "C4_Level",
    "technologies": "Technology_Stack",
    "technology_product": "Technology_Product",
    "technology_category": "Technology_Category",
    "technology_vendor": "Technology_Vendor",
    "runtime_region": "Runtime_Region"
  }
  ```
- **Governance facts.** An architecture element's own declared `nfr` offers
  `nfr_tier`, `nfr_rto_minutes`, `nfr_rpo_minutes` and `nfr_multi_zone`; an
  element that declares technologies, when the repository has a `10-standards/`
  catalogue, offers `technology_catalog_status` (the worst of `approved`,
  `uncatalogued`, `deprecated` and `prohibited` among them); and once the
  policies were evaluated, every element offers `policy_violation_count` and
  `policy_violations` (its findings no exception waived, as `<severity> <rule>:
  <message>` joined with `; `, at most 2,000 characters; 0 and empty when it has
  none). Each published `Technology Standard` carries `technology_status`,
  `technology_cpe`, `technology_replacement` and `technology_owner`, empty when
  unset. An extra field of the same name wins, and the built-in registry maps
  each to the field of its own name in title case.
- **Posture.** Each run works out, from what the run itself found, a posture on
  each node it applies to: `drift_status` (`In Sync`, `Phantom`,
  `Configuration Drift`, `Resiliency Drift` or `Not Observable`) and
  `drift_summary` (at most 500 characters) on an architecture element;
  `dog_tag_status` (`Valid`, `Missing` or `Malformed`) on a cloud resource below
  the grouping tiers and on the node types another source tags; and
  `ai_governance_posture` (`Governed`, `Shadow AI Candidate`, `Unapproved AI` or
  `High Risk Review`) on a node with an approval status or risk tier, or on a
  cloud AI resource the ServiceNow AI inventory does not list. They map by default
  to `Drift_Status`, `Drift_Summary`, `Dog_Tag_Status` and
  `AI_Governance_Posture`; an architecture element's `aiGovernance` adds
  `ai_guardrails_required` and `ai_human_in_the_loop` (checkboxes) and
  `declared_aigf_controls`. A posture that could not be worked out is left unset,
  and Ardoq keeps the value it holds (ADR 0031).
- **Survey answers.** `Business_Criticality`, `Data_Classification`,
  `DR_Plan_Verified` and `Architecture_Notes` are the fields an Ardoq survey asks
  people to fill in. An entry that maps onto one is ignored with one warning per
  batch, so a sync never overwrites an answer.

### 3.3 `THREAT_REGISTRY`
Maps infrastructure types to automated threat vectors for Security Architecture.
- **Format:** `Substring_Match`: `Ardoq_Threat_Component_ID`
```json
{
  "s3": "iriusrisk_threat_s3_misconfiguration",
  "sql": "iriusrisk_threat_sql_injection_db",
  "vm": "iriusrisk_threat_unpatched_vm"
}
```
Only AWS, Azure, GCP, OCI and VMware nodes are matched.

### 3.4 `CANONICAL_SURVIVORSHIP_REGISTRY`
Decides which source supplies each attribute of `canonical_entity`. The first
source in the attribute's list whose record holds a value wins, and
`_attr_provenance` records which source that was.
- **Format:** `canonical_attribute`: `[source, source, ...]`, most trusted
  first, at most 32 sources, none named twice.
- **Attributes:** `canonical_name`, `entity_type`, `c4_level`, `region`,
  `owner_email`, `application_criticality`, `data_sensitivity`, `pattern_id`,
  `pattern_role`, `pattern_conformance`, `exploitation_state`, `dog_tag_apm`,
  `dog_tag_trmp`, `csdm_class`, `csdm_lifecycle_stage`, `csdm_lifecycle_status`,
  `tbm_cost_pool`, `tbm_tower`, `tbm_sub_tower` and `cost_center`.
  `inherent_risk_score` and `csdm_domain` are computed from the survived values,
  not chosen, so the registry cannot name them.
- **Sources:** the names the connectors publish under (`ArchitectureAsCode`,
  `Ansible`, `AWS`, `Azure`, `Collibra`, `Entrio`, `GCP`, `GitHub`,
  `IBM_ACE`, `IBM_B2BI`, `IriusRisk`, `IriusRiskLibrary`, `Lucidchart`, `OCI`, `ServiceNow`, `VMware`) and the
  threat-intelligence providers (`GTI`, `Sentinel`). A source that cannot
  supply an attribute is skipped for it: only `GTI` and `Sentinel` supply
  `exploitation_state`, and they supply nothing else.

| Attribute | Default precedence | Where a record holds it |
| :--- | :--- | :--- |
| `canonical_name` | `Entrio`, `ArchitectureAsCode`, `ServiceNow`, `Collibra`, `IriusRisk`, `GitHub`, `IBM_ACE`, `IBM_B2BI`, `Ansible`, the clouds, `Lucidchart` | Its natural name; for Entrio, `normalizedName` first |
| `entity_type` | The clouds (`Azure`, `AWS`, `GCP`, `OCI`, `VMware`), `Ansible`, `IBM_ACE`, `IBM_B2BI`, `ArchitectureAsCode`, `ServiceNow`, `GitHub`, `Collibra`, `IriusRisk`, `Entrio` | Its cleansed type |
| `c4_level` | `ArchitectureAsCode`, `Lucidchart` | Its C4 level; a Lucidchart shape's from its custom data |
| `region` | The clouds, `Ansible`, `IBM_ACE`, `IBM_B2BI`, `ArchitectureAsCode`, then `ServiceNow` | Its cleansed region; for ServiceNow, the site it gives (`hosting_site`), which it gives only with `feature.site_rotation_attestation.enabled` on (ADR 0033). A published override that names `ServiceNow` for `region` takes that site too, so with the flag off ServiceNow supplies no region; the data quality consistency checks still compare the region its records report |
| `owner_email` | `ArchitectureAsCode`, `ServiceNow`, `Entrio`, `Collibra`, `GitHub`, the clouds, `Lucidchart` | The field `owner_email`, `ownerEmail`, `Owner`, `OwnerEmail`, `tags.Owner` or `tags.owner_email`, lower-cased, when it is an e-mail address (as the Ardoq mapper requires of an owner) |
| `application_criticality` | `Entrio`, `ServiceNow`, `ArchitectureAsCode`, `Lucidchart` | The field `application_criticality`, `applicationCriticality` or `Application_Criticality`, upper-cased; for an architecture element without it, `TIER_` and its `nfr_requirements.tier`, when it has one |
| `data_sensitivity` | `Collibra`, `ServiceNow`, `ArchitectureAsCode`, `Lucidchart` | The field `data_sensitivity`, `dataSensitivity`, `Data_Sensitivity` or `data_classification`, upper-cased |
| `pattern_id`, `pattern_role`, `pattern_conformance` | `ArchitectureAsCode` | Its reference-pattern binding |
| `exploitation_state` | `GTI`, `Sentinel` | The most severe state among the entity's exposures from that provider: `Wide`, then `Confirmed`, `Suspected`, `Reported` |
| `dog_tag_apm`, `dog_tag_trmp` | `ServiceNow`, `ArchitectureAsCode`, `Entrio`, `GitHub`, the clouds, `Ansible`, `Collibra`, `IBM_ACE`, `Lucidchart` | The well-formed primary key the connector stamped; for Entrio, the first parsed from its raw `dog_tag`, `dogtag` or `u_dog_tag` |
| `csdm_class` | `ServiceNow`, `ArchitectureAsCode`, `Collibra`, `GitHub`, `IBM_ACE`, `IBM_B2BI`, the clouds, `Ansible` | The declared `csdm_class` when it is a CSDM 5.0 class, else the class the record's entity class stands for |
| `csdm_lifecycle_stage`, `csdm_lifecycle_status` | `ServiceNow`, `ArchitectureAsCode` | The field of the same name |
| `tbm_cost_pool`, `tbm_tower`, `tbm_sub_tower` | `ServiceNow`, `ArchitectureAsCode`, the clouds | The field of the same name, or the tag |
| `cost_center` | `ServiceNow`, `Entrio`, `ArchitectureAsCode`, the clouds | The field `cost_center` or `costCenter`, or the tag `cost_center` or `CostCenter` |

A field is read at a record's top level or in its `extra_fields`, under any of
those spellings, which are the ones the Ardoq mapper reads. A blank value is no
value, and a record its source no longer holds supplies nothing while its
entity has one that the source still holds. Architecture manifests' `fields`,
ServiceNow records and Lucidchart shape custom data supply `owner_email`,
`application_criticality` and `data_sensitivity`, and Collibra
`data_sensitivity`; otherwise they stay empty.

When no source has a value, `application_criticality` is `UNSPECIFIED` and
`data_sensitivity` is `UNCLASSIFIED`, with provenance `DEFAULT_POLICY`; any
other attribute stays null, with provenance `NONE`. `inherent_risk_score`, with
provenance `DERIVED`, adds 40, 30, 20 or 10 for criticality `TIER_1` or
`CRITICAL`, `TIER_2` or `HIGH`, `TIER_3` or `MEDIUM`, `TIER_4` or `LOW`; 30, 20
or 10 for sensitivity `RESTRICTED` or `SECRET`, `CONFIDENTIAL`, `INTERNAL`; and
30 for any GTI exploitation state. It is at most 100.

Each attribute the registry names replaces that attribute's default list; the
others keep theirs. An unknown attribute or source stops the run. When
`DATABRICKS_DLT_PIPELINE_ID` is set, the pipeline reads the same overrides from
its configuration key `ardoq_sync.canonical.survivorship_registry` and merges
them the same way.
```json
{
  "owner_email": ["Collibra", "ArchitectureAsCode", "Entrio"]
}
```

### 3.5 `CANONICAL_MATCH_REGISTRY`
Sets which identity-resolution rules apply and in what order.
- **Format:** `RULE`: `{"priority": 1-100, "enabled": true|false}`; priority 1
  is applied first.
- **Rules and defaults:**

| Rule | Priority | Enabled |
| :--- | :--- | :--- |
| `EXACT_NATURAL_KEY` | 1 | Yes |
| `EXACT_DOG_TAG` | 2 | Yes |
| `EXACT_CPE` | 3 | No |
| `EXACT_CLEANSED_NAME_TYPE` | 4 | Yes |
| `CROSS_WORKSPACE_LINK` | 5 | No |
| `FUZZY_NAME_REGION` | 6 | No |
| `SINGLETON` | 7 | Yes |

What each rule joins. Records of one source are never joined. Records of the
classes `KNOWLEDGE_BASE`, `RISK`, `REFERENCE_PATTERN` and `SECURITY_FINDING`
(the IriusRisk knowledge base, an architecture's risk register, risks and
reference patterns, and what a cloud's security service says of a resource,
ADR 0048) are never matched, so each stays its own entity even when another
source has a record of the same name and type. The classes are decided in
`ardoq_sync.canonical.classification`
([ADR 0015](adr/0015-canonical-data-model-and-provenance.md)).
An architecture element's `runtime`, `repositories` and `threatModelComponents`
come from its manifest, which the sync adds to its staged record:

| Rule | Joins two records when |
| :--- | :--- |
| `EXACT_NATURAL_KEY` | A cloud node's provider ID (`azure_id`, `identifier`, `full_name`, `oci_id` or `vmware_id` in its fields), a VMware machine's `instance_uuid` or an AWX host's `fqdn` equals, case aside, the `runtime` binding of an architecture node or a runtime binding a ServiceNow Discovery CI names |
| `EXACT_DOG_TAG` | Both records hold the same `APMnnnnn` as their own key (a ServiceNow Business Application, a declared software system, a Collibra system or an Entrio application) or the same `TRMPnnnnn` (a Technology Product or a technology standard); a record that only carries a tag is related to the application or product instead (ADR 0022) |
| `EXACT_CPE` | Both records name the same CPE as their own `cpe`; CPEs a record lists under `technologies`, what it runs, never match |
| `EXACT_CLEANSED_NAME_TYPE` | Their cleansed names and entity types are equal |
| `CROSS_WORKSPACE_LINK` | An architecture element declares a GitHub repository (`repositories`) or an IriusRisk component (`threatModelComponents`) that the other record is |
| `FUZZY_NAME_REGION` | Same entity type and region, and cleansed names at least 90% alike by edit distance; a second key adds the name's first three letters, so a type and region held by more than 50 records still compares the names that start alike |
| `SINGLETON` | Never; it is the rule of a record nothing joined |

A key shared by more than 100 records (50 for fuzzy names) is too generic and
joins nothing. `EXACT_CPE`, `CROSS_WORKSPACE_LINK` and `FUZZY_NAME_REGION`
stay off by default: no source yet gives a record its own CPE, a linked
repository or threat model is usually related to an element rather than the
same thing, and a near name can join different things. Each setting the
registry gives replaces that setting of the rule; the merged rules must give
enabled rules different priorities and apply `SINGLETON` last, and
`SINGLETON` cannot be disabled. Otherwise the run stops.

Stewards separate records that were wrongly joined by adding a row to
`entity_match_exclusions` (`node_id_a`, `node_id_b`, `reason`, `excluded_by`,
`excluded_at`), where a node ID is `<source>:<source record ID>` and the pair
may be written either way round. The next run keeps the two apart, even through
other records, and logs a `SPLIT`.
```json
{
  "FUZZY_NAME_REGION": {"enabled": true}
}
```

---

## 4. Multi-Environment Configuration
The module supports up to 10 environments. Priority is determined by the numeric suffix (4=Prod, 1=Dev).

| Key Pattern | Priority | Default Label |
| :--- | :--- | :--- |
| `ARDOQ_BASE_URL_4` | Highest | PROD |
| `ARDOQ_BASE_URL_3` | High | UAT |
| `ARDOQ_BASE_URL_2` | Medium | QA |
| `ARDOQ_BASE_URL_1` | Low | DEV |

**Requirements per Environment:**
- `ARDOQ_BASE_URL_N`: The URL of the environment.
- `ARDOQ_API_TOKEN_N`: The token for that specific environment (falls back to `ARDOQ_API_TOKEN`).
- `ARDOQ_ORG_LABEL_N`: (Optional) The X-org header if using Ardoq Multi-tenancy.
- `<workspace setting>_N`: (Optional) The ID environment `N` knows a workspace by,
  for an environment that is its own Ardoq organisation: `ARDOQ_WORKSPACE_ID_3`,
  `ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID_3`, `AZURE_ARDOQ_WORKSPACE_ID_3` and so
  on for every workspace setting. Unset means the configured ID.

**Per-environment workspace IDs.** The sync keeps the configured IDs throughout:
sync state, backups, the API and Unity Catalog name a workspace by them. Each
environment's client resolves them to its own in every request it makes (reads,
batches, trees, links, purges, deletions), and a workspace listed from an
environment is filed under its configured ID, so a restore finds its backups. An
override is read only for a workspace setting that is set; a source without its
own workspace follows the default workspace's override. The run stops before any
push when an override is not 1-128 letters, digits, `-` or `_`, when one workspace
is given two IDs in one environment, when an override is another configured
workspace's ID, or when two workspaces resolve to one ID. A workspace ID that is
not a workspace setting, such as one given to `--purge`, is sent unchanged to
every environment. The bootstrap writes these from
`ardoq.environments.<name>.workspaces` and refuses the same configurations.

---

## 5. Registry Validation Rules
The `RegistryValidator` utility performs a pre-flight check on all JSON strings.
1.  **JSON Syntax:** Must be valid JSON (no trailing commas).
2.  **Size Limit:** each registry is one API Management named value, at most 4,096 characters. The bootstrap refuses a registry longer than that as compact JSON; the sync reads registries only from API Management, so keep each one within the limit.
3.  **Type Mapping:** An unmatched source type uses `ARDOQ_COMPONENT_TYPE_ID`;
  add explicit `TYPE_REGISTRY` entries when a source type needs a distinct
  component type. Architecture-as-Code keys use
  `ArchitectureAsCode_<type>_<depth>`; risks use `Risk Register` (depth 0) and
  `Risk` (depth 1). Threat-intel keys use `ThreatIntel_<type>_<depth>` with
  `Threat Intelligence` at depth 0 and `Vulnerability`, `Threat Actor`,
  `Intrusion Set`, `Campaign`, `Malware` or `Attack Technique` at depth 1.

---

## 6. Working with the Registries
1.  **Registry Versioning:** API Management does not version named values, so keep each environment's registries in its bootstrap parameter file (`registries.typeRegistry`, `attributeRegistry` and `threatRegistry`) under version control and regenerate the named values from it (Runbook 00), rather than editing them in the portal.
2.  **Drift Prevention:** Always update registries in **DEV (Priority 1)** first. Once verified, promote the JSON string to UAT and then to PROD.
3.  **Naming Convention:** Use `snake_case` for source keys and `PascalCase` or `kebab-case` for Ardoq IDs to maintain visual distinction in the configuration.
