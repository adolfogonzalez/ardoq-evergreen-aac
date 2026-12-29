# Ardoq Sync: Capability Reference

This document lists everything the application does, traced through the code
from each entry point to the calls it makes. It was written against commit
`f4c6e67` (2026-11-08) and updated for the fixes of
[ADR 0014](adr/0014-destructive-operations-cover-every-environment.md), [ADR 0016](adr/0016-fail-a-source-on-a-truncated-read.md) and the
strict-typing change (pull request #35). Where it
describes behaviour, it describes what the code does, not what the design
documents intend; section 17 lists the behaviour that remains as it is by
decision.

For why the platform is built this way, read the
[architecture guide](ardoq_sync_architecture.md) and the
[decision records](adr/README.md). For how to operate it, read the
[runbooks](ardoq_sync_runbooks.md).

## Contents

1. [Entry points](#1-entry-points)
2. [Configuration](#2-configuration)
3. [Feature flags](#3-feature-flags)
4. [A sync run, step by step](#4-a-sync-run-step-by-step)
5. [Source connectors](#5-source-connectors)
6. [Mapping to Ardoq and pushing](#6-mapping-to-ardoq-and-pushing)
7. [Catalog lifecycle and the deletion breaker](#7-catalog-lifecycle-and-the-deletion-breaker)
8. [Threat engine](#8-threat-engine)
9. [Threat intelligence](#9-threat-intelligence)
10. [Architecture as Code](#10-architecture-as-code)
11. [Backup, restore and workspace migration](#11-backup-restore-and-workspace-migration)
12. [Storage, evidence and Unity Catalog](#12-storage-evidence-and-unity-catalog)
13. [Logging, audit and Cribl](#13-logging-audit-and-cribl)
14. [Control-plane API](#14-control-plane-api)
15. [Deployment and CI](#15-deployment-and-ci)
16. [Platform bootstrap](#16-platform-bootstrap)
17. [Observed behaviour to be aware of](#17-observed-behaviour-to-be-aware-of)
18. [Limits](#18-limits)

## 1. Entry points

| Command | Defined in | What it runs |
|---|---|---|
| `ardoq-sync` | `src/ardoq_sync/main.py` | The sync engine and its operations (below) |
| `ardoq-sync-api` | `src/ardoq_sync/api/server.py` | The control-plane API under uvicorn |
| `ardoq-sync-acceptance` | `src/ardoq_sync/api/acceptance.py` | An end-to-end check of a deployed API |
| `ardoq-sync-mcp` | `src/ardoq_sync/mcp/__init__.py` (`main`), then `src/ardoq_sync/mcp/server.py` | A read-only Model Context Protocol server on stdin and stdout; `--dev-seeded`, `--architecture-path`. Needs the `api` extra: without pydantic it says so and exits 1 |
| `python -m ardoq_sync.connectors.architecture_as_code <path>` | `src/ardoq_sync/connectors/architecture_as_code.py` | Validates a manifest or C4 repository and prints its counts |
| `python -m ardoq_sync.architecture.policy_engine <paths>` | `src/ardoq_sync/architecture/policy_engine.py` | Runs the policy rules; `--json`, `--github`, `--patterns` |
| `python -m ardoq_sync.architecture.pr_policy` | `src/ardoq_sync/architecture/pr_policy.py` | The pull-request gate; changed paths on stdin |
| `python -m ardoq_sync.architecture.diagrams <path> --out <dir>` | `src/ardoq_sync/architecture/diagrams.py` | Generates C4 diagrams; `--check` compares only |
| `python -m ardoq_sync.architecture.diagrams [<path>] --products --inventory <dir> --out <dir>` | `src/ardoq_sync/architecture/product_diagrams.py` | C4 diagrams of the discovered technology products; `--check` compares only |
| `python -m ardoq_sync.doc_tables [<page> ...]` | `src/ardoq_sync/doc_tables.py` | Rewrites the tables of the guides that restate the code (flags, sources, workspaces, the names of the sources, the evidence of each source and feature); `--check` compares only and exits 1 with the difference |
| `python -m ardoq_sync.architecture.drift <path> --inventory <dir>` | `src/ardoq_sync/architecture/drift.py` | Drift against saved cloud inventory, without APIM |
| `python -m ardoq_sync.intel.exposure_check <path> --snapshot <file>` | `src/ardoq_sync/intel/exposure_check.py` | Exposure check against a threat-intel evidence file |
| `python scripts/bootstrap_platform.py` | `scripts/bootstrap_platform.py` | Generates a new environment's configuration |

### `ardoq-sync` modes

Exactly one mode runs. With none, the command runs one sync.

| Flag | Behaviour |
|---|---|
| *(none)* | One sync of every enabled source. `--sources A,B` limits it (at most 20 names, letters, digits and `_`); naming a source that is not enabled is an error. |
| `--verify-secrets` | Loads configuration and prints `ENTRIO_API_KEY`, `ENTRIO_BASE_URL` and the token and URL of each Ardoq environment, under the names API Management holds them by (`ARDOQ_API_TOKEN_<priority>` and `ARDOQ_BASE_URL_<priority>`, or the unnumbered pair), masked (at most the last 4 characters, and only when the value is longer than 8). |
| `--continuous` | Before each cycle reads `SYNC_SCHEDULE_OWNER`; stops with exit 1 once it is `databricks`, or when it cannot be read. Otherwise backs up every workspace, then syncs, then sleeps until the next of 00, 06, 12, 18 UTC. A failed backup does not stop the sync. |
| `--backup` | Backs up every workspace (section 11), then deletes expired backups. |
| `--restore WS TS` | Restores a workspace to `TS` (`YYYYMMDDThhmmssZ`) or `latest`. |
| `--migrate` | The interactive purge and delete wizard (section 11). |
| `--migrate-iriusrisk` | Pushes the IriusRisk threat libraries into Ardoq. |
| `--archive-iriusrisk` | Saves every non-archived IriusRisk project to storage. |
| `--reset-masking-names forget-departed-names` | Removes the record of the names of the masked trees and the sync state's count of its writes, for an operator who accepts that the names that left their trees before are then known to nothing (ADR 0061, Runbook 34); audited as `ardoq.masking.record_reset`. Any other word, an empty one included, changes nothing, is audited as `ardoq.masking.record_reset_cancelled` and exits 1; it never runs a sync. |
| `--drift [--fail-on-drift]` | Drift against the last synced cloud inventory; writes signed evidence; exit 3 on drift with `--fail-on-drift`. |
| `--operation OP` | What the Databricks job runs. `OP` is one of `scheduled`, `sync`, `resync`, `purge`, `delete`, `archive`, `backup`, `restore`, `iriusrisk_migrate`, `intel_enrich`, `accept_orphans`, or a canonical data model task: `canonical_cleanse`, `canonical_identity_xref`, `canonical_tombstone_sync`, `canonical_survivorship`, `canonical_gold_reconcile` (the canonical job's steps; they take no other argument). |

`--operation` takes these arguments, and rejects each one where it does not apply:

| Argument | Used by | Rule |
|---|---|---|
| `--sources` | `sync`, `resync`, `accept_orphans`, plain sync | `resync` requires it; `accept_orphans` requires exactly one |
| `--workspace-id` | `purge`, `delete`, `archive`, `backup`, `restore`, `accept_orphans` | Required by these; 1-128 letters, digits, `-`, `_` |
| `--confirm` | `purge`, `delete`, `restore`, `accept_orphans` | Required; must equal `--workspace-id` |
| `--backup-kind` | `backup` | `auto` (default) or `full` |
| `--target` | `restore` | `YYYYMMDDThhmmssZ` or `latest` (default) |
| `--environment` | `restore`, `--restore` | An Ardoq environment priority, 1-10; default the highest |
| `--providers` | `intel_enrich` | `gti`, `sentinel`; empty means every enabled provider |
| `--request-id` | every operation except `scheduled` and the canonical tasks | `job_` and 32 hex digits |

Empty values count as unset, because the Databricks job always passes every
parameter. `scheduled` is one `--continuous` cycle: backup, then sync.

Exit codes: 0 success, 1 failure (including Ctrl+C and SIGTERM), 2 invalid
arguments, 3 drift found with `--fail-on-drift`. A sync that finishes still
exits 1 when Ardoq refused a push, when every source failed, or when a run for
named sources (`--sources`) lost one of them. `--backup` exits 1 when any
workspace of any environment was not backed up, and a restore exits 1 when it
did not complete.

## 2. Configuration

### Environment

The engine reads three environment variables, and only to find API
Management: `AZURE_SUBSCRIPTION_ID`, `RESOURCE_GROUP_NAME`, `APIM_SERVICE_NAME`.
Everything else is an APIM named value read through `DefaultAzureCredential`
with `namedValues/listValue`, or, for a named value that is a Key Vault
reference, from the vault it names (`src/ardoq_sync/settings_sources.py`).

- A missing named value falls back to its default, or stops the run if it is
  required.
- An authentication or authorisation failure (401, 403, no usable identity)
  always stops the run and is audited as `secrets.access.denied`.
- Any other lookup API Management could not answer (throttling, a server error,
  a timeout) stops the run too. Only a named value it does not hold (404) takes
  its default. Connector factories and connector discovery pass these failures
  on instead of leaving the source out.
- Values are cached for the life of the process.

### Named values

Required: `ENTRIO_API_KEY`, `ENTRIO_BASE_URL`, `ARDOQ_WORKSPACE_ID`,
`ARDOQ_COMPONENT_TYPE_ID`, `DBFS_BASE_PATH`, `LAUNCHDARKLY_SDK_KEY`, and at
least one Ardoq environment. A deployment whose `PUBLISH_TARGET` is `none`
needs no Ardoq environment, workspace or component type (ADR 0072).

| Group | Named values | Notes |
|---|---|---|
| Publishing target | `PUBLISH_TARGET` | `ardoq` (the default) or `none`; any other text stops the start. With `none` the deployment has no Ardoq environment: the sync reads, stages and curates, builds no Ardoq client, reads no Ardoq address or token, sends Ardoq nothing, and says in its audit events, its evidence and its log that Ardoq was not updated. A workspace setting that is not set then reads as `unpublished`, or `unpublished-<source>`. Each target refuses the sync state the other wrote until `--adopt-publish-target` starts it over. The API and the MCP server are told by `ARDOQ_API_PUBLISH_TARGET` and refuse what is done in Ardoq (ADR 0072, Runbook 36). It is never a fallback: with `ardoq`, a missing Ardoq address stops the start. |
| Ardoq environments | `ARDOQ_BASE_URL_<n>`, `ARDOQ_API_TOKEN_<n>`, `ARDOQ_ORG_LABEL_<n>` for `n` 1-10 | Priority 4 PROD, 3 UAT, 2 QA, 1 DEV. Per-environment token and org label fall back to `ARDOQ_API_TOKEN` and `ARDOQ_ORG_LABEL`. Without any `_n` URL, `ARDOQ_BASE_URL` becomes environment 4. |
| Ardoq model | `ARDOQ_COMPONENT_TYPE_ID`, `ARDOQ_FALLBACK_COMPONENT_TYPE_ID`, `ARDOQ_REFERENCE_TYPE_CONTAINS`, `ARDOQ_REFERENCE_TYPE_CONNECTS`, `ARDOQ_REFERENCE_TYPE_CONFORMS_TO`, `CALM_REFERENCE_TYPE_USES`, `CALM_REFERENCE_TYPE_FLOWS_TO`, `CLOUD_NETWORK_REFERENCE_TYPE_LOCATED_IN`, `CLOUD_NETWORK_REFERENCE_TYPE_PEERS_WITH`, `CLOUD_NETWORK_REFERENCE_TYPE_ATTACHED_TO`, `CLOUD_NETWORK_REFERENCE_TYPE_ROUTES_THROUGH`, `CLOUD_NETWORK_REFERENCE_TYPE_GOVERNED_BY`, `VMWARE_DEPENDENCY_REFERENCE_TYPE` | Reference types are a numeric ID or a label; defaults `Contains`, `Connects`, `Uses` and `Flows To`, `Located In`, `Peers With`, `Attached To`, `Routes Through` and `Governed By` for the cloud network model (ADR 0060), and `Depends On` for VMware's server dependencies (ADR 0064). Without `CONFORMS_TO`, pattern references are skipped. The two CALM types are what a FINOS CALM relationship and flow become when no decorator names another. |
| Workspaces | `ARDOQ_WORKSPACE_ID` and one `<SOURCE>_ARDOQ_WORKSPACE_ID` per connector | A connector is built only with its own workspace ID. Architecture as code, IriusRisk and Lucidchart use `ARDOQ_WORKSPACE_ID` when theirs is not set; Entrio always does. |
| Storage | `DBFS_BASE_PATH` | State is `<base>/sync_state.json`. |
| Registries | `TYPE_REGISTRY`, `ATTRIBUTE_REGISTRY`, `THREAT_REGISTRY` | JSON objects of string to string. Absent or empty uses the built-in defaults, which cover the sources of every workspace (`src/ardoq_sync/default_registries.py`, ADR 0031); a published registry is merged over them, its own entries winning (ADR 0024, ADR 0025), so it holds only overrides; malformed JSON stops the run. |
| Ardoq readiness | `ARDOQ_EXPECTED_REPORTS` | Up to 100 comma-separated report names the readiness check expects; blank uses the use-case blueprint's: sixteen, one more for each of the ServiceNow products of ADR 0032 that is on, and three more with the architecture scorecards on (ADR 0031, ADR 0050). |
| Connectors | `GITHUB_*`, `COLLIBRA_*`, `ACE_*`, `B2BI_*`, `ANSIBLE_*`, `IRIUSRISK_*`, `AWS_*`, `GCP_SERVICE_ACCOUNT_JSON`, `OCI_CONFIG_*`, `VMWARE_*`, `SERVICENOW_*`, `LUCIDCHART_*`, `JIRA_*`, `DATABRICKS_SOURCE_*`, `AZURE_SUBSCRIPTION_ID` | See section 5. Base URLs pass the SSRF check; `LUCIDCHART_BASE_URL` defaults to `https://api.lucid.co`. |
| Architecture as Code | `ARCHITECTURE_AS_CODE_MANIFEST_PATH`, `REFERENCE_PATTERNS_PATH`, `ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID` | |
| Cross-workspace links | `ARCHITECTURE_REPOSITORY_REFERENCE_TYPE`, `ARCHITECTURE_THREAT_MODEL_REFERENCE_TYPE`, `ARCHITECTURE_RUNTIME_REFERENCE_TYPE` | Numeric only; anything else leaves those links off. |
| Observed connections | `AZURE_TELEMETRY_WORKSPACE_IDS`, `AZURE_TRAFFIC_WORKSPACE_IDS` (at most 5 GUIDs each), `AWS_FLOW_LOG_GROUPS`, `GCP_FLOW_LOG_DATASETS`, `OCI_FLOW_LOGS` (at most 10 each), `CLOUD_CONNECTIONS_WINDOW_HOURS` (24-720 in whole days, default 24) | Used only with `feature.cloud_observed_connections.enabled` on (ADR 0080, ADR 0087). Any other form stops the load. |
| Observed calls of Kubernetes workloads | `DATADOG_ORGANISATIONS` (a secret JSON array of 1-5 organisations, each with its name, site, token and clusters); the window is `CLOUD_CONNECTIONS_WINDOW_HOURS` | Used only with `feature.datadog_observed_connections.enabled` on (ADR 0089). A site off the closed list, a cluster not in `KUBERNETES_CLUSTERS` or in two organisations, or any other key stops the run. |
| Threat intel | `GTI_API_KEY`, `GTI_THREAT_PROFILE_ID`, `GTI_REQUEST_BUDGET` (1-5000, default 300), `SENTINEL_LOG_ANALYTICS_WORKSPACE_ID`, `SENTINEL_LOOKBACK_DAYS` (1-3650, default 90), `THREAT_INTEL_REFERENCE_TYPE_AFFECTS`, `_TARGETS`, `_USES` | The three reference types default to the Connects type. |
| Unity Catalog | `DATABRICKS_HOST`, `DATABRICKS_SQL_WAREHOUSE_ID`, `UNITY_CATALOG_CATALOG`, `UNITY_CATALOG_SCHEMA` | `DATABRICKS_HOST` must be the `https://` URL of a workspace on `*.azuredatabricks.net`, `*.cloud.databricks.com` or `*.gcp.databricks.com`, with no path. Outside Azure the sync signs in with `DATABRICKS_CLIENT_ID` and `DATABRICKS_CLIENT_SECRET` (ADR 0035). |
| Logs | `CRIBL_INGEST_URL`, `CRIBL_AUTH_TOKEN`, `CRIBL_LOG_LEVEL` | Forwarding needs both URL and token. Level is `DEBUG`, `INFO`, `WARNING` or `ERROR`. |
| Evidence | `HMAC_SALT_KEY`, `CANONICAL_EVIDENCE_SIGNING_KEY` | The first signs the sync's evidence; the second, the canonical model's own, signs only `canonical_data_quality` when the sync runs the canonical tasks. Content hashes are not keyed. |
| Schedule | `SYNC_SCHEDULE_OWNER` | `continuous` (default) or `databricks`. Terraform sets it. |

### Built-in registry defaults

These apply only when the named value is absent or empty.

- `TYPE_REGISTRY` maps `<source>_<resourceType>_<depth>` or `<source>_<depth>`
  to an Ardoq component type name or ID: for example
  `GitHub_GitHubRepository_1` to `SDLC Component`, and `AWS_AWS-EC2-Instance_2`
  and `VMware_VMwareVirtualMachine_2` to `Infrastructure CI`. Keys are matched exactly as the connectors emit them
  (Azure Resource Graph types are lower case); a key no node produces maps
  nothing. Lucidchart documents map to `Diagram`, pages to `Diagram Page`, and
  shapes and groups at any depth, by the keys `Lucidchart_LucidchartShape` and
  `Lucidchart_LucidchartGroup`, to `Diagram Element`. A Jira site maps to
  `Delivery Tool`, a project to `Project` and an epic to `Initiative`. A Databricks
  workspace maps to `Data Platform`, a catalog to `Data Catalog`, a schema to
  `Data Schema`, a job or a pipeline to `Data Pipeline`, a serving endpoint to
  `AI Service` and a warehouse or a cluster to `Infrastructure CI`. The earlier `IriusRisk_Threat_0`, `IriusRisk_Countermeasure_0` and
  `IriusRisk_Weakness_0` keys are read as their `IriusRiskLibrary_` keys, with
  a warning.
- `ATTRIBUTE_REGISTRY` maps `sys_id` and `service_now_id` to `ServiceNow_SysID`,
  `dog_tag_apm` and `dog_tag_trmp` to `Dog_Tag_APM` and `Dog_Tag_TRMP`, the four
  `csdm_*` and three `tbm_*` keys to their `CSDM_*` and `TBM_*` fields,
  `cost_center` to `Cost_Center` and `calm_unique_id` to `CALM_Unique_ID`. A
  published registry overrides a key it names; the rest are published only where
  a workspace's model holds the field.
- `THREAT_REGISTRY` maps resource-type substrings `s3`, `ec2`,
  `virtualmachine`, `vmwarevirtualmachine`, `sql` and `rds` to IriusRisk threat
  IDs. A VMware virtual machine matches both of its keys, which name the same
  threat, so it records one match.

### URL validation

Every outbound URL that comes from configuration passes `validate_url` in
`src/ardoq_sync/utils/security.py`. It rejects:

- every scheme but `https`;
- URLs longer than 2048 characters;
- embedded credentials;
- loopback, private, link-local, reserved, multicast and unspecified literal
  addresses, including integer, hex, octal and short IPv4 forms;
- `localhost` and names under `.localhost`, `.local` and `.internal`;
- `..` in the path after up to three rounds of percent-decoding.

Other DNS names are not resolved. Every HTTP session speaks HTTPS only (the
plain-HTTP adapter is removed), retries GET only, three times, on 429 and 5xx,
honours `Retry-After`, verifies TLS and follows no redirect: a redirect raises
an error, because its target was never validated and API keys sent as custom
headers would follow it. Clients called from several threads use one session
per thread.

## 3. Feature flags

Flags are evaluated through OpenFeature with the LaunchDarkly provider
(`src/ardoq_sync/utils/feature_flags.py`). Both SDKs are core dependencies, so
the sync cannot start without them. The run stops if the SDK key is missing,
LaunchDarkly cannot be reached at start-up, or any single flag evaluation fails.

| Flag | Default | Effect |
|---|---|---|
| `connector.entrio.enabled` | on | Entrio connector; built only with `ENTRIO_ANSWERS=api` (ADR 0059) |
| `connector.azure.enabled` | on | Azure connector |
| `connector.aws.enabled`, `.gcp.`, `.oci.`, `.vmware.`, `.ansible.`, `.github.`, `.collibra.`, `.ibm_ace.`, `.b2bi.`, `.iriusrisk.`, `.architecture_as_code.`, `.servicenow.`, `.lucidchart.`, `.jira.`, `.databricks.` | off | The other connectors |
| `feature.entrio_cleansing.enabled` | on | A tree root named as a vendor takes the vendor's normalised name from the names the name exchange holds; no name is sent to Entrio, and nothing is renamed with the name normalisation off (ADR 0059) |
| `feature.model_aligner.enabled` | on | The push of a tree may remove components and links; off, nothing is removed and every other protection holds |
| `feature.threat_intel_gti.enabled` | off | GTI enrichment |
| `feature.threat_intel_sentinel.enabled` | off | Sentinel enrichment |
| `feature.unity_catalog_publish.enabled` | off | Unity Catalog catalogs and the API read model |
| `feature.github_dependabot_alerts.enabled` | off | Dependabot CVEs on repositories |
| `feature.github_dependency_reports.enabled` | off | The GitHub source also asks GitHub for the dependency report (software bill of materials) of each repository, after everything else is read: its libraries with their versions, in any language GitHub's dependency graph supports, for the curated model only. Nothing is added in Ardoq. Each repository says `Read`, `Partly read`, `Not available` or `Not permitted`, and one that cannot be read changes nothing of another (ADR 0082) |
| `feature.architecture_repository_links.enabled` | off | Element to GitHub repository links |
| `feature.architecture_threat_model_links.enabled` | off | Element to IriusRisk component links |
| `feature.architecture_runtime_links.enabled` | off | Runtime-bound node to discovered cloud and VMware component links |
| `feature.threat_engine_links.enabled` | off | Threat-engine matches as references from knowledge-base threats |
| `feature.cloud_security_findings.enabled` | off | Each cloud connector also reads its cloud's open security findings (Microsoft Defender for Cloud, AWS Security Hub, Google Cloud Security Command Center, Oracle Cloud Guard), stamps each resource with its open findings by severity, highest severity and oldest open age, and adds each open critical or high finding as a `Security Finding` component under its resource; a cloud that answers that the service is not there for the account (not enabled, not activated, refused by policy, or with nothing assessed yet) says `Service not enabled`, a service that does not answer or is not read whole says `Not reported`, and neither fails the run; every AWS region read is asked, and with the hub missing in one the findings of the others are attached under `Partly reported`, no resource is reported clean and no finding is removed until every region is read whole; a service that is not enabled or not permitted is warned of in every run; finding components are owned apart from the resources, outside the deletion breaker, and a closed one is deleted by the next whole read; in Databricks the Gold views `vw_security_findings_current` and `vw_security_finding_counts_current` give the findings and each resource's counts from the newest whole read, to the exposure groups only, and are empty with the flag off; the API does not serve findings yet (ADR 0048, `src/ardoq_sync/security_findings/`, `src/ardoq_sync/canonical/security_findings_views.py`) |
| `feature.aligner_orphan_deletion.enabled` | on | The aligner deletes its source's own orphans after 7 days |
| `feature.servicenow_ai_control_tower.enabled` | off | The ServiceNow connector also reads the AI Control Tower product model, digital asset and runtime AI CI tables (ADR 0030) |
| `feature.aws_ai_discovery.enabled` | off | The AWS connector also lists `AWS::Bedrock::Agent`, `AWS::Bedrock::Guardrail` and `AWS::Bedrock::KnowledgeBase` (ADR 0030) |
| `feature.servicenow_ham.enabled` | off | The ServiceNow connector also reads Hardware Asset Management, and the readiness check adds UC-15's hardware fields (ADR 0032) |
| `feature.servicenow_sam.enabled` | off | The ServiceNow connector also reads Software Asset Management, and the readiness check adds UC-15's licence fields (ADR 0032) |
| `feature.servicenow_vr.enabled` | off | The ServiceNow connector also reads Vulnerability Response's active vulnerable items, and the readiness check adds UC-16 (ADR 0032) |
| `feature.servicenow_business_architecture.enabled` | off | The ServiceNow connector also reads the capability hierarchy with how each capability is delivered, value streams and their stages, and the readiness check adds UC-18 (ADR 0046) |
| `feature.servicenow_flow_relationships.enabled` | off | The ServiceNow connector also reads the relationship types `Receives data from::Sends data to`, `Exchanges data with::Exchanges data with`, `Connects to::Connected by` and `Connected by::Connects` in its one relationship read, for the curated model only: each is typed (`RECEIVES_DATA_FROM`, `EXCHANGES_DATA_WITH`, `CONNECTS_TO`, `CONNECTED_BY`) and none is a connection of the node, so no reference is added in Ardoq; every record then says in `cmdb_flows` whether a flow of it was found (ADR 0074) |
| `feature.servicenow_architecture_decisions.enabled` | off | The ServiceNow connector also reads the architecture decisions of ServiceNow Enterprise Architecture, their versions and what each governs, as components of the type Architecture Decision with a `Governs` reference, and as the decisions of an application in the review pack; never what a decision says. Reads nothing until `SERVICENOW_DECISION_MARKER` says what marks a decision (ADR 0084) |
| `feature.merged_record.enabled` | off | The records that the clouds, VMware, Ansible and ServiceNow hold of one thing share one Ardoq component, with the values of the merged record; needs `feature.canonical_data_model.enabled` (ADR 0086) |
| `feature.cloud_observed_connections.enabled` | off | The Azure, AWS, Google Cloud and OCI sources also read which workload was seen to call which, from logs the organisation already collects: application telemetry and traffic analytics in the Log Analytics workspaces named, VPC flow logs in the CloudWatch log groups and the BigQuery datasets named, VCN flow logs in the logs of Oracle Cloud named. Totals by pair over a window of whole days, for the curated model only: nothing is added in Ardoq, no log is switched on and no line of one is kept. A log that did not answer makes its workloads say `Not read` with the reason and fails nothing (ADR 0080) |
| `feature.datadog_observed_connections.enabled` | off | The Kubernetes source also asks each Datadog organisation named which services called which, one day of the window at a time, and states it on the workloads that state the service by Datadog's own labels or variables. For the curated model only: nothing is added in Ardoq and nothing is written to Datadog. What Datadog does not answer makes the workloads say `Not read` or `Partly read` with the reason and fails nothing. The endpoint is a public beta and no live organisation has been read (ADR 0089) |
| `feature.site_rotation_attestation.enabled` | off | Connectors read each resource's active state, site and unit from the responses they already fetch, the canonical job keeps the placement and rotation ledgers, the sync stamps the rotation fields and the readiness check adds UC-17 (ADR 0033) |
| `feature.gcp_resource_manager_tags.enabled` | off | The GCP source reads each resource's Resource Manager tags, inherited ones included, from the search it already makes; nodes carry them, and a resource that states no dog-tag itself takes the one it inherits (ADR 0038) |
| `feature.data_architecture.enabled` | off | The sync stamps each data store with its kind, classification, owner status, residency and what needs attention, the Databricks source reads Unity Catalog's table lineage and connects schema to schema, and the readiness check adds the nineteen fields and six reports of the stamps (ADR 0051) |
| `feature.messaging_internals.enabled` | off | The Azure, AWS, GCP and OCI sources also say what is inside their messaging and streaming services: Event Hubs and Service Bus namespaces with their event hubs, consumer groups, schema groups, queues, topics and subscriptions, read from Resource Manager with GET requests; Kinesis streams and registered consumers, Firehose delivery streams, MSK clusters and topics, SNS topics and subscriptions, SQS queues and Lambda event source mappings, through Cloud Control; Pub/Sub topics, subscriptions and schemas and Managed Kafka clusters, from the Cloud Asset Inventory page already read; and Oracle Cloud's streams, queues and notification topics by kind alone. Each is linked to what feeds it and what it sends to with `connects` references, and says what needs attention. Metadata only; a type or listing the reader may not read says `Not reported` and fails nothing. With it on the readiness check also asks for the four component types, the twenty-four fields and the four reports (ADR 0062) |
| `feature.cmdb_first.enabled` | off | The ServiceNow CMDB is the system of record and the discovery sources enrich it (ADR 0045): each configuration item and each AWS, Azure, Google Cloud, OCI, VMware and Ansible resource says whether the other side holds it, what the other side holds that it does not and on which values the two differ. The readiness check adds its fields and reports. The map of data elements is `docs/cmdb_data_elements.md` |
| `feature.network_exposure.enabled` | off | The Azure, AWS, GCP and OCI sources say on every resource whether the internet reaches it, through what and on which ports, from the inventories they already read; AWS lists three more resource types and OCI makes five more searches. `Not exposed` is said only on evidence, and the Ardoq fields, reports and use case `UC-21` are wanted only with the flag on (ADR 0049) |
| `feature.cloud_network_model.enabled` | off | The Azure, AWS, GCP and OCI sources build one network model in one vocabulary: networks, subnets, route tables and routes, peerings, transit hubs, gateways, rule sets, load balancers, private endpoints and DNS zones, with workloads placed in their subnet and network. Azure and GCP make no request more; OCI makes one more search for each network type; AWS makes eighteen listings a region. A refused read says `Not reported` and does not fail the source. The Ardoq types, fields, reports, viewpoints and use case `UC-25` are wanted only with the flag on (ADR 0060) |
| `feature.vmware_platform_properties.enabled` | off | The VMware source also reads secure boot, virtual TPM and encryption of each virtual machine, and maintenance mode, version and vSAN of each host, from vCenter's Virtual Infrastructure JSON API (ADR 0053) |
| `feature.entrio_name_normalisation.enabled` | off | Each ServiceNow application and technology product is given the names Entrio or an override file gives, how the match stands, how old the answer is and whether a correction is due; each application says how it was sourced (`In-House` for `application_type` Homegrown); each technology product carries the lifecycle dates Entrio states for its version, which fill a date only where ServiceNow states none; with Software Asset Management on, each discovered software title is named the same way; four findings on names join the data quality exceptions; the portfolio Gold holds is written to a CSV file for upload to Entrio (ADR 0059) |
| `feature.entrio_vendor_profile.enabled` | off | What Entrio publishes of each matched vendor, its hosting, cloud providers and taxonomy and those of each product among them, and a vendor component beside the applications and products it supplies (ADR 0059) |
| `feature.servicenow_name_write_back.enabled` | off | Corrected names are planned and, when applying is asked for, sent to an import set staging table of ServiceNow (ADR 0059) |
| `feature.environment_masking.enabled` | off | Every configured Ardoq environment that is not UAT or production is sent pseudonyms for the values `masking/classification.json` names as sensitive, and for anything it does not name; UAT and production are sent the model as it is (ADR 0061) |
| `feature.environment_masking_unmask_dev.enabled`, `feature.environment_masking_unmask_qa.enabled` | off | While one is on, DEV or QA is sent real values; each switch renames the environment's components in place and is audited |
| `feature.vmware_azure_migrate.enabled` | off | The VMware source reads the estate an Azure Migrate appliance discovered, with `GET` requests to Azure Resource Manager as the engine's own Azure identity: the inventory itself without a vCenter URL, and beside vCenter the guest's operating system, addresses, software, SQL Server and web applications. With the flag off the VMware tree, its node IDs and its raw records are unchanged (ADR 0064) |
| `feature.vmware_azure_migrate_dependencies.enabled` | off | With the flag above, the VMware source also asks each Azure Migrate site to export the dependencies between its servers and reads the file: references between the virtual machines, and on each machine whom it calls and who calls it. The one action on a source, beyond reading, the engine's Azure identity is asked to hold. The reference of a dependency that has ended leaves Ardoq after two whole reads in a row that do not list it (ADR 0064) |
| `feature.lucidchart_design_workspace.enabled` | off | The Lucidchart tree is the architects' C4 designs: it goes to a workspace no other source shares, after the running sources, each shape at a C4 level is compared with what runs and the differences are listed (ADR 0065) |

A connector is enabled only when its flag is on **and** its workspace and
credentials are configured **and** its SDK is installed.

## 4. A sync run, step by step

`SyncManager` in `src/ardoq_sync/sync/manager.py` runs these steps.

1. **Start.** Every module in `connectors/` is imported and each connector's
   `create()` returns it or `None`. A failure in one connector is logged and
   skipped, except a lookup API Management could not answer or a setting the
   connector refuses as unsafe (a B2Bi connection string naming a file database
   or a local host), which stops the run. `--sources` then narrows the list. A run ID
   (`YYYYMMDDThhmmssZ-xxxxxxxx`) joins this run's audit events, evidence and
   Unity Catalog rows; `run.start` is audited.
2. **State.** The state file is loaded: last-run time, the day's processed
   Entrio alert IDs, pending upserts and deletes per source, stale markers and
   the last push time. On a new UTC day the alert cache is cleared. A full
   resync also clears the window and the cache.
3. **Extract**, every connector on its own thread:
   - A native-delta source (Entrio) takes the delta path (section 5).
   - Every other connector calls `fetch_data()`. The result is saved as
     `<source>_raw.json` (Bronze) and diffed against its catalog (section 7).
     The diff stages the new catalog; step 7 writes it.
   - A connector that raises is logged and skipped for the run, and step 9
     names it in `failed_sources`.
   Results are merged on the main thread into the pending buffers.
4. **Flat push.** Buffers are sent when there are 500 or more pending items, 15
   minutes have passed since the last push, or nothing has been pushed yet. Each
   source pushes to its own workspace. Flat items match on workspace and name
   (the first of `normalizedName`, `name`, `display_name`, `displayName`), all
   use `ARDOQ_COMPONENT_TYPE_ID`, and are described as
   `Synced from <source>. Type: <type>`. A failed push keeps that source's buffer
   for the next run. Garbage-collected deletes are recorded with reason
   `catalog_gc` (section 13).
5. **Model trees**. For each
   connector with `fetch_resource_tree`:
   1. Build the tree from the records step 3 extracted, so each provider is read
      once per run; a connector whose extraction failed builds no tree. Tree-only
      connectors read their tree here. Save it as `<source>_tree_raw.json`
      (drift and the product diagrams read these), with each architecture
      element's runtime binding and declared links. A tree that comes back empty
      while its catalogue does not, as IriusRisk's does without
      `IRIUSRISK_PROJECTS`, leaves the catalogue for the canonical model.
   2. For an Architecture-as-Code source, write its policy report as signed
      `architecture_policy` evidence.
   3. Stamp each node that is an instance of a technology product with its
      product, product ID, category and vendor. The Architecture-as-Code tree
      is built last, and its runtime-bound nodes take their resource's name,
      region and product from the cloud and VMware trees this run pushed
      (section 10). Bronze, saved in step 1, keeps the trees as read.
      With `feature.cmdb_first.enabled` on and a whole ServiceNow tree in the
      run, the AWS, Azure, Google Cloud, OCI, VMware and Ansible trees are read
      before any tree is pushed and held until their turn, and each
      configuration item and each discovered resource is stamped with what the
      other side holds before its tree is saved, so Bronze, Unity Catalog and
      Ardoq carry the same stamps (ADR 0045, `docs/cmdb_data_elements.md`).
      The stamps are fields of their own: every field a source was read with
      reaches Bronze unchanged. A source the deletion breaker held back is
      left out of the comparison, and a tree that could not be compared keeps
      the values Ardoq holds for those fields.
   4. Rewrite the names of depth-0 nodes through Entrio cleansing.
   5. Record threat-engine matches (section 8).
   6. Add threat-intel nodes and write `threat_intel` evidence (section 9).
   7. Push through the model aligner, or push directly. Nodes that share a
      name are renamed first. The aligner logs up to 10 orphaned component
      names and removes the source's own orphans after 7 days (section 6).
   A failure in one tree is logged and does not stop the others.
6. **Links.** Repository, threat-model, runtime and threat-engine links are
   reconciled (section 6).
7. **Save state.** If a native-delta source was left out of this run, its time
   window and alert cache are left where they were. If one failed, or could not
   read a company an alert names, the alert cache is saved and the window stays,
   so the next run reads the rest again. The aligner's orphan marks are saved
   under `aligner_orphans`. The catalogs staged in step 3 are written only after
   the state file, so a run that stops in between repeats its changes instead of
   losing them.
8. **Publish.** Catalogs go to Unity Catalog, then the API read model: every
   source this run enabled, one row per source (items read, upserts, deletes,
   stale count, breaker tripped), the environments pushed, and new evidence.
   Neither can fail the run.
9. `run.complete` is audited with `failed_sources`: the sources whose
   extraction or tree failed, comma-separated, or `none`. An exception anywhere
   above audits `run.failure` and re-raises. Either way, every connector's session or connection pool is
   closed.

### Intel enrichment run

`--operation intel_enrich` runs step 5 only, reading each tree afresh and
deleting no orphans. It refuses to run if model trees
are disabled or no threat-intel provider is enabled and configured, and can be
limited to named providers. A run limited to some of the enabled providers
writes its evidence under `threat_intel_partial`, so the newest `threat_intel`
envelope always covers every provider. It is audited as
`intel_enrichment.start`, `.complete` and `.failure`.

## 5. Source connectors

Every connector lives in `src/ardoq_sync/connectors/`. The source name is
what `--sources` accepts and what Unity Catalog records.

| Source name | Needs | Reads | Tree it builds |
|---|---|---|---|
| `Azure` | `AZURE_ARDOQ_WORKSPACE_ID`; `azure-mgmt-resourcegraph` (without it the connector is off) | One Resource Graph query: `Resources \| project id, name, type, kind, location, resourceGroup, tags, properties, zones`, 1000 per page, scoped to the `AZURE_SUBSCRIPTION_ID` named value, which the bootstrap writes from `azure.subscriptionId` (without it the query covers every subscription the identity can read, under one root); more than 1000 pages fails the source | Subscription, then region, then resource. A resource's node ID is a 12-hex digest of its ARM ID; a resource listed without an ID is passed over with a warning that names the first 20 such types, and its type is named unread, in every case the read gives it, so nothing of that type is deleted while one of them cannot be named; one without a type either holds, for that run, every type the source holds in its tree, its last Bronze copy or Ardoq: what the tree lacks is kept, marked as not read, nothing of the source is newly marked, deleted or removed and none of its threat links is reconciled until a read names a type for everything, and the run says so once with since when (`sync.read.held`, Runbook 17). The connector says it names its types in no set case (`case_insensitive_types`), so the aligner, Bronze, the run's state and the threat links match an unread type whatever its case; every other source keeps two types that differ in case alone apart. Extra fields: `azure_id`, `resource_group`, `tags`, `kind` when the resource has one (`functionapp,linux` tells a Function App from a web app), and resiliency fields (section 10). |
| `AWS` | `AWS_ARDOQ_WORKSPACE_ID`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_REGION`; `boto3` | Cloud Control `list_resources` for `AWS::EC2::Instance`, `AWS::S3::Bucket`, `AWS::RDS::DBInstance`, `AWS::Lambda::Function`, `AWS::ECS::Cluster`, `AWS::ECS::Service`, `AWS::ElasticLoadBalancingV2::LoadBalancer`, `AWS::DynamoDB::Table`, `AWS::SQS::Queue` and `AWS::ECR::Repository` only, in `AWS_REGION` and each region of `AWS_ADDITIONAL_REGIONS` (at most ten, each under a root `aws-<region>`; a bucket two regions list is read once); a type or a region the credentials cannot list, or more than 1,000 pages of one type, fails the source. Cloud Control lists a bucket, a table and an image repository by name alone, a queue by its URL, a load balancer by its ARN and a function or a Bedrock guardrail without its tags, so each of those, and each of a type the product reference library describes (ADR 0090), is then read by identifier (`get_resource`, four at a time): a read that fails fails the source, and a resource deleted since the list is kept as listed. The credentials come from `sources.aws` of the bootstrap parameter file | Account and region, then resource type and CloudFormation stack, then resource. A resource connects to its stack (from the `aws:cloudformation:stack-name` tag). Extra fields: `identifier`, `region`, `vpc_id`, and `properties`: the scalar properties a runtime binding could expect (text of at most 256 characters, numbers, booleans) and `Arn` (an RDS instance's `DBInstanceArn` and a Bedrock resource's ARN are kept under `Arn` too); nested documents and longer text are not kept. An AWS tag value may hold no comma, so a dog-tag of two keys is written with a space: `APM10001 TRMP20001`. |
| `GCP` | `GCP_ARDOQ_WORKSPACE_ID`, `GCP_SERVICE_ACCOUNT_JSON`; `google-cloud-asset` | Cloud Asset `search_all_resources` in the service account's project, with a read mask that adds `versioned_resources` (each path is the protocol buffer's field name: Cloud Asset refuses the JSON API's camel-case names over gRPC); the key comes from `sources.gcp` of the bootstrap parameter file; more than 100,000 resources fails the source | Project, then location, then asset. Extra fields: `labels`, `full_name`, resiliency fields, and the capabilities of a bucket and a Cloud SQL instance where the product reference library describes them, read from the same answer (ADR 0090). |
| `OCI` | `OCI_ARDOQ_WORKSPACE_ID`, `OCI_CONFIG_TENANCY`, `OCI_CONFIG_KEY_CONTENT`, `_USER`, `_FINGERPRINT`, `_REGION` (`sources.oci` of the bootstrap parameter file); `oci` | Resource Search, `query all resources`, following `next_page`, in the region of `OCI_CONFIG_REGION`; more than 1000 pages fails the source. A result whose state is terminated or deleted is left out. The private key reaches the SDK as content, never as a file. A search result without an availability domain sits under `global`. The group needs `read instances` beside `inspect all-resources`, or no compute instance is returned, `read streams` and `read stream-pools` for the messaging internals (ADR 0062), `read log-content` for observed connections (ADR 0087), and `read buckets` for the capabilities of buckets (ADR 0090), which are read one request a bucket, at most 2,000 and 300 seconds a run, only where the product reference library describes a bucket. For the types it holds, one more search each gives the fields that show resilience of buckets, volumes and MySQL systems, and the Database API those of an Autonomous Database with its host names; one that is refused leaves its fields out and fails nothing | Tenancy, then availability domain, then resource. A resource's node ID ends in 12 hex digits of a digest of its OCID. Extra fields: `oci_id`, `compartment_id`, the compartment's name, `tags`. The owner is read from a free-form tag named `Owner`, and from a defined tag of that name when no free-form tag names one, namespaces in name order. |
| `VMware` | `VMWARE_VCENTER_URL`, `VMWARE_ARDOQ_WORKSPACE_ID`, and `VMWARE_API_TOKEN` or both `VMWARE_API_USER` and `VMWARE_API_PASSWORD`; vCenter 7.0 Update 2 or later. Or, with `feature.vmware_azure_migrate.enabled` on, `VMWARE_ARDOQ_WORKSPACE_ID` and `AZURE_MIGRATE_SUBSCRIPTION_ID`, with or without vCenter's settings (ADR 0064) | The vCenter REST API under `/api/vcenter`: the datacenters, then for each its clusters (and each cluster's hosts), datastores, networks and hosts, then each host's virtual machines and each machine's detail. Lists are scoped this way because vCenter answers an unscoped list with an error above 4,000 virtual machines, 2,500 hosts or 1,000 networks. A token is sent as the `vmware-api-session-id` header; without one, the connector opens a session with the user and password (`POST /api/session`, retried on 429 and 5xx) and ends it after the run, dropping the header either way. A list, detail or identifier that cannot be read, a list of 4,000 items or more, or more than 50,000 items of one kind fails the source | Datacenter, then cluster, or the datacenter's standalone group for hosts outside a cluster and for its datastores and networks, then hosts, virtual machines, datastores and networks. A virtual machine connects to its host and to the datastores and networks its disks and network adapters use; a disk on a datastore name two datastores of the datacenter share links to neither. A record without its ID, name, datacenter or, for a virtual machine, host is skipped. Extra fields: `vmware_id`, `datacenter` and `cluster` names, and each kind's own: power and connection state, CPU count, memory, guest OS, instance UUID, datastore type and capacity, network type, HA and DRS, a virtual machine's hardware version, and the dog-tag of the item's vSphere tags. A cluster is a technology product (`product-vmware-cluster`), as a virtual machine, a host, a datastore and a network are. With a product reference library that describes them, a cluster, a virtual machine and a datastore carry `product_capabilities` (ADR 0039): the cluster from its list item (`ha_enabled`, `drs_enabled`), the virtual machine from the detail already read (`boot.type`, CPU and memory hot-add) and the datastore from its detail (`thin_provisioning_supported`, `multiple_host_access`), which is requested once for each datastore and only when the library describes the datastore. The vCenter REST API returns no vSAN, secure boot, virtual TPM, encryption, host maintenance mode or host version. With `feature.vmware_platform_properties.enabled` on they are read from vCenter's Virtual Infrastructure JSON API instead (ADR 0053), which vCenter 8.0 Update 1 and later serve under `/sdk/vim25` and which takes the same session: one `RetrievePropertiesEx` request to the property collector for every 100 virtual machines and every 100 hosts the inventory listed, naming four properties of each and nothing else. A virtual machine carries `vmware_secure_boot`, `vmware_virtual_tpm`, `vmware_encryption` and `vmware_firmware`; a host `vmware_maintenance_mode`, `vmware_esxi_version`, `vmware_esxi_build`, `vmware_esxi_version_status` (against the newest version among the hosts read) and `vmware_vsan`; a cluster `vmware_vsan` when a host of it uses vSAN, and a datastore from its type. Of an encrypted machine only the fact is kept, never its key's identifier. A request that fails, on an older vCenter or for want of a privilege, ends this reading with a warning; what it did not read says `Not reported` and the source does not fail. A virtual machine answered for without its firmware (orphaned, inaccessible, or encrypted with its key unavailable) and a host without its vSAN setting (disconnected) say `Not reported`, never off; `Newest in estate` is said only when every host's version and build were read, hosts of one version being told apart by their build; and an answer of any shape is read as far as it can be without raising. The fields ride on the nodes as every other VMware field does, so the Bronze copy and the Unity Catalog read model carry them without a change. VMware Tools state is not read by vCenter's reading. None of this has been run against a live vCenter. With `feature.vmware_azure_migrate.enabled` on and `AZURE_MIGRATE_SUBSCRIPTION_ID` set, the source also reads what an Azure Migrate appliance discovered of the estate (ADR 0064), and `VMWARE_VCENTER_URL` becomes optional: `GET` requests only, to `https://management.azure.com` at version `2023-06-06` of `Microsoft.OffAzure`, as the engine's Azure identity, which needs on the project's resource group the thirteen reads of the custom role `examples/sample-estate/azure/azure-migrate-reader-role.json` (the built-in role `Azure Migrate Service Reader` also suffices and is broader than its name: beside `Microsoft.OffAzure/*/read` and `Microsoft.Migrate/*/read` it holds `Microsoft.Resources/deployments/*` and `Microsoft.Insights/alertRules/*`, which write, and reads of other providers). It lists the VMware sites and each one's machines, vCenters and hosts, the SQL Server instances and databases and the IIS and Tomcat web applications, and a machine's software where the machine listing left it out. With that flag on a virtual machine is keyed by its instance UUID in both readings, so one machine is one component whichever read it; with it off a machine is keyed by vCenter's own ID, as before, and switching it on changes the machine's record ID in Bronze and the canonical model once and no component in Ardoq, which is matched by its name and keeps it. No log line holds the subscription ID: the session makes no retry of urllib3's, whose warning names the address, a read is repeated by the reader at most four times, and a failure is logged and raised by its kind alone. Without a vCenter URL the discovery is the inventory: a datacenter for each vCenter and datacenter name, a group that says clusters are not reported, the hosts, the machines, the datastores their disks use and the networks their adapters name, and a listing of sites, machines or vCenters that fails fails the source. Any other listing that is refused, fails or is cut deletes nothing: the source names its kinds as not read (SQL Server instances and databases, web applications, or datastores when a site's hosts are not listed) and the run keeps the components last read of them, marked with the day (ADR 0054). Beside vCenter, vCenter owns the tree and its fields, the discovery adds the guest's fields to the machines both saw and the machines of other vCenters, and a failure of it leaves vCenter's tree with a warning and keeps the SQL Server instances, databases and web applications as last read; what vCenter stopped listing under its own datacenters is removed as on any run, and what Azure Migrate alone drew of other vCenters, their machines with their datacenters, hosts, networks and datastores, is spared in Ardoq and kept in Bronze, marked as not read, until the discovery is read again; so are the datastores of other vCenters while a site's hosts are refused (ADR 0060's kinds unread by root). The readings are matched only within one vCenter: a machine of Azure Migrate is the machine vCenter listed when it has the same instance UUID and its vCenter has the instance UUID vCenter reports of itself (one `GET` of the service content under `/sdk/vim25`, vCenter 8.0 Update 1 or later, asked only with Azure Migrate on), whatever name Azure Migrate has for that vCenter; a machine of a vCenter with another instance UUID stays a component of its own, with a warning. Only where either side gives no instance UUID of the vCenter are the two compared by name, Azure Migrate's against the host of `VMWARE_VCENTER_URL`, and a vCenter known by another name then shows every machine twice, with a warning that says why. One vCenter two sites discovered is one datacenter, and a machine both list is one machine. A next page of a listing is read only within the subscription, and the resource group when one is set. A tenant that changes from vCenter to Azure Migrate alone loses its clusters, has every host and machine moved beneath the group that says clusters are not reported, and keeps a component only where both readings give it one name. A machine gains `vmware_discovery_source`, `vmware_vcenter`, `vmware_guest_os_version`, `vmware_os_support_status` and its end date, `vmware_guest_fqdn`, `vmware_ip_addresses`, `vmware_tools_status`, disk and adapter counts, `vmware_installed_software_count`, `vmware_server_software`, and the counts of SQL Server instances and web applications, which are components beneath it of the types `Database Server`, `Database` and `Web Application`. The list of installed software reaches the read model and the Gold view `vw_vmware_installed_software_current`, beside `vw_vmware_machines_current`; both, and the view of dependencies, are granted to the exposure readers only. Of the values treated as sensitive the feature adds IP addresses (`vmware_ip_addresses`, `vmware_dependency_destination_addresses`, `vmware_dependency_source_addresses`, and `destination_address` in the view of dependencies) and host names (`vmware_guest_fqdn`, `vmware_vcenter`, `vmware_web_server`, `vmware_web_bindings`, `vmware_dependency_targets`, and the names of machines, hosts and SQL Server instances); no name or email of a person, no account name, no subscription or tenant ID and no cost (ADR 0064). Clusters, vSphere tags, hardware version, the security properties of ADR 0053, and pending updates are not in what Azure Migrate serves to a reader; no run-as account is listed and, with that flag alone, nothing is exported. With `feature.vmware_azure_migrate_dependencies.enabled` on as well, the source does the one thing that is not a read: for each site, once in a run and for at most 20 sites, one `POST` of `exportDependencies` for the last 30 days, which needs `Microsoft.OffAzure/vmwareSites/exportDependencies/action` and no more (`examples/sample-estate/azure/azure-migrate-dependency-export-role.json`). The operation is waited for at most 180 seconds at an address of Resource Manager within the subscription, `Azure-AsyncOperation` when the answer has it and `Location` when it has not; the file it names is fetched over HTTPS only from a storage account's blob endpoint of the Azure environment the export was asked of (`blob.core.windows.net` in global Azure, `blob.core.usgovcloudapi.net` in Azure Government and `blob.core.chinacloudapi.cn` in Azure operated by 21Vianet), on a session without the identity's token, with redirects refused and at most 64 MiB, and its address is never logged or kept: the session makes no retry of urllib3's, whose warning names the address with its signature, and the exporter repeats the fetch itself. Only global Azure's row of that table is reached today. The file is untrusted: read by its documented columns, as CSV or a ZIP of one CSV, and not at all beyond 2,000,000 rows, 200,000 pairs, 16,384 characters a line or 64 cells a row; a row that cannot be read is left out and counted, the export is then read in part, and nothing in the file fails the source. Rows are matched to the machines of their site by display name, FQDN or adapter address, an ambiguous one matching nothing. A virtual machine then has a reference of the type `VMWARE_DEPENDENCY_REFERENCE_TYPE` holds, `Depends On` unless set, to each machine it calls, at most 200, and carries `vmware_dependency_status`, `vmware_dependency_outbound_count`, `vmware_dependency_inbound_count`, `vmware_dependency_external_count`, `vmware_dependency_cross_datacenter_count`, `vmware_dependency_targets`, `vmware_dependency_ports`, `vmware_dependency_processes`, `vmware_dependency_destination_addresses` and `vmware_dependency_source_addresses`; an address that is no machine of the tree is counted and listed and is no component. A machine says `Reported` only when its site's export was read and the machine is in it or has dependency analysis enabled; otherwise `Not reported` and no count of this run, and no failure of an export fails the source. An export that was not read empties nothing: the machine shows the counts, lists and references of the last export that was read, with the day in `vmware_dependency_last_read`. A dependency that has ended leaves the machine's counts, lists and rows of the read model with the first export that is read and no longer lists the pair, and its reference leaves Ardoq after two whole reads in a row that do not list it, as the cloud network model's references do (ADR 0060): the VMware source owns the type, each reference of it the sync writes says so in its description, and one drawn by hand is never removed. A read is whole only when every site's export was read, no row was left out, no machine calls more than 200 and no row names a server by a name or an address two servers share; a server whose dependency analysis is off shows what was last read of it joined by what its peers report since, in its references, its fields and its rows of the read model alike, under the day of the oldest read joined, and a reference to a server Azure Migrate does not discover or lists as deleted is kept as last kept. The list of a machine's dependencies reaches the read model and the Gold view `vw_vmware_dependencies_current`. The API version, the roles' actions and the empty listings were read live; no discovered estate was, and no export was run. |
| `Ansible` | `ANSIBLE_AWX_URL`, `ANSIBLE_ARDOQ_WORKSPACE_ID`, `ANSIBLE_AWX_TOKEN` | `/api/v2/hosts/` and `/api/v2/job_templates/`, following `next` links. A failed or malformed page, a `next` link to another host or more than 1000 pages fails the source; templates alone are skipped when AWX refuses the token for them (401 or 403) | Inventory, then inventory group, then hosts and job templates (with `playbook`). |
| `GitHub` | `GITHUB_ARDOQ_WORKSPACE_ID`, `GITHUB_ORG_NAME`, `GITHUB_API_TOKEN` | `/orgs/<org>/repos` (pages of 100; a failed or malformed page, or more than 100 pages, fails the source), each repository's contributors (only from an https URL on the API host, since the request carries the token; another URL, a failed or refused read, or a body that is not a list fails the source, and 204 or 404 means none) and, for a repository whose primary language is JavaScript, TypeScript, Vue, Svelte, HTML, CSS or unknown, its `package.json` (a failed or refused read fails the source; 404 means none, and a file that cannot be parsed gives no libraries), and open Dependabot alerts when that flag is on (pages of 100, following `next` links; an entry that is not an object is skipped and a missing or non-string link ends the read, while a failed or malformed page, a link to another host or more than 100 pages leaves the run with no alerts, since some of them would understate every count) | Organisation, then repository, with contributors, the primary language and npm dependencies as nodes the repository connects to. Repository fields: `html_url`, `default_branch`, `last_commit_date`, `open_issues_count`, `topics`, and with alerts `dependabot_open_alerts`, `dependabot_highest_severity` (empty with no open alert, and left out when an open alert has a severity the connector does not know) and up to 200 CVEs as known vulnerabilities. With `feature.github_dependency_reports.enabled` on, each repository's record also carries its libraries with their versions for the curated model, from GitHub's dependency report (`src/ardoq_sync/connectors/github_dependencies.py`, ADR 0082); none reaches Ardoq. |
| `Collibra` | `COLLIBRA_BASE_URL`, `COLLIBRA_ARDOQ_WORKSPACE_ID`, `COLLIBRA_API_KEY` | `/rest/2.0/assets`, `domains`, `relationTypes`, `relations`; assets are read only of the types the connector maps, by the IDs `/rest/2.0/assetTypes` gives them (`typeIds`; the service owner tried that parameter by hand on a Collibra instance on 2026-11-23, and no output is kept), or unfiltered when Collibra names none of those types, sorted by ID; a failed or malformed page, or more than 200 pages of one, fails the source | Communities and domains; System and Application assets; Table and Data Set assets parented under the nearest system that contains them, through the relation types `COLLIBRA_RELATION_TYPES` names as `contains` (by default Collibra's out-of-the-box types: a table in a schema or database of a technology asset). A relation is told by the ID of its type, never by a name (ADR 0073). Relations of the types named `flows` (by default `DataElementTargetsDataElement`) become connections from the sending table to the receiving one and from its system to the other's, a flow between columns lifted to their tables through the types named `element`; the curated model holds them as `Flows To`. Relations are read by cursor, 1,000 a page: containment past 200 pages fails the source, flows are cut there, counted and logged. Each system and table says in `collibra_containment` and `collibra_flows` whether something was found, none was found, none was reported or it was not read, with the reason. Read from Collibra's documentation on 2026-12-26 and not verified against an instance. With `COLLIBRA_SENSITIVITY_ATTRIBUTE_TYPE_IDS`, `/rest/2.0/attributes` of those types is read in pages of 1000 sorted by ID (a failed or malformed page fails the source), and each table and system carries its most sensitive value as `Data_Sensitivity` and `data_sensitivity`, a system the most sensitive of its own and its tables'; in the curated model the value a system takes from its tables never lowers one another source states (ADR 0073). |
| `IBM_ACE` | `ACE_BASE_URL`, `ACE_ARDOQ_WORKSPACE_ID`, `ACE_API_USER` and `ACE_API_PASSWORD`; without the credentials the source is off and the log says so, because the administration API is never read anonymously. A role with `read+` on the node and on each integration server is enough (seen live on 2026-12-18); a server the role may not read fails the source | An integration node's administration API from `/apiv2/servers` down, each listing with `depth=2`, which is what makes a node give a child's `active` block and properties (confirmed against a live ACE 12.0.4.0 node on 2026-12-18). Under each server the `applications`, `rest-apis` and `services` collections are read, since a node lists the three apart. A stopped server is not asked for its children, which it answers with a 503. A level that cannot be read fails the source, except a 404 below the server list, which means the parent went away between reads | Server, then application, REST API or service, then message flow (with the `state` of its `active` block as `deployment_status`), then message node, labelled with a protocol (HTTP/HTTPS, SOAP, MQSuite or TCP/IP) from its class (`descriptiveProperties.className`; the HTTP nodes are the `ComIbmWS` classes). |
| `IBM_B2BI` | `B2BI_DB_CONNECTION_STRING`, `B2BI_ARDOQ_WORKSPACE_ID`; `SQLAlchemy` | Four fixed read-only queries: `SI_SERVICE_INSTANCE`, `WFD`, `TP_PROFILE`, `MAP_VERSION`, at most 100,000 rows each; a query that fails or exceeds the cap fails the source. The connection string may not name a file database (`sqlite`) or a loopback, link-local or unspecified host, which stops the run, nor carry an option that turns TLS or the server certificate check off (`sslmode` of `disable`, `allow` or `prefer`, `encrypt=no`, `TrustServerCertificate=yes`, `ssl=false`). A PostgreSQL URL for `psycopg2` or `psycopg` without `sslmode` is given `sslmode=require`; for the other databases, whether an unset option means TLS is the driver's and the server's default, so set it in the string; pooled connections are checked before use | Adapters, business processes, trading partners and maps, without parents. |
| `Entrio` | `ENTRIO_BASE_URL` (required by configuration) and `ENTRIO_ANSWERS=api`, without which nothing is asked of Entrio | As Entrio's published API reference documents them (ADR 0059), none yet run against a tenant: the key exchanged for a token at `auth/getToken`, then `web_api/getAllMyOrgCatalog` by page (more than 10,000 pages fails the read), `web_api/alerts/GetAlerts` in windows of five days, `web_api/companies/GetCompanyById`, `web_api/cleanNames` and, for the name normalisation, `web_api/MapIds` and `web_api/getVersions`; a response is read up to 64 MiB; the catalogue's `managers` are dropped | No tree. Flat catalog only, through the delta path below. With `feature.entrio_name_normalisation.enabled` its answers also give each ServiceNow application and product a normalised vendor and product name, and each technology product Entrio's lifecycle dates (Runbook 33). |
| `IriusRisk` | `IRIUSRISK_BASE_URL`, `IRIUSRISK_API_TOKEN`, optional `IRIUSRISK_ARDOQ_WORKSPACE_ID`, `IRIUSRISK_PROJECTS` | API v2 projects; for each project in `IRIUSRISK_PROJECTS`, its components, threats and countermeasures, in pages of 500; a failed or malformed page, or more than 50 pages of one collection, fails the source | Flat catalog: non-archived projects by name. Tree: project, then component, then threat and countermeasure, with names that carry their component and project, for the listed projects only. |
| `ArchitectureAsCode` | `ARCHITECTURE_AS_CODE_MANIFEST_PATH` | A manifest file or a C4 repository directory | Section 10. |
| `Lucidchart` | `LUCIDCHART_API_KEY` (a static Lucid API key with the `DocumentReadonly` grant), optional `LUCIDCHART_BASE_URL` (default `https://api.lucid.co`) and `LUCIDCHART_ARDOQ_WORKSPACE_ID` (else `ARDOQ_WORKSPACE_ID`) | Every request carries the key as a bearer token, `Lucid-Api-Version: 1` and `Accept: application/json`, with redirects refused. `POST /documents/search` with `{"product": ["lucidchart"]}`, following the `Link` header's `next` URL only on the configured host, for at most 500 pages; trashed documents and other products are skipped. Then `GET /documents/{id}/contents` for each document, the ID percent-encoded, by at most four workers. A document that answers 404 after the search is skipped with a warning; any other status (403 included, which Lucid also gives for a deleted document), a network error after retries, a malformed body, an off-host link or the page limit fails the source | Document, then page, then groups and shapes, each under the innermost container shape or group that holds it, else the page; a containment cycle fails the read. A shape is named by its text with markup stripped, else its class and ID. Lines between two shapes of a page become connections. Extra fields: the document's `view_url`, `edit_url`, `version`, `last_modified`, `page_count` and `custom_tags`; a shape's `shape_class`, `text`, `custom_data` and, from custom data, `owner_email`, `application_criticality`, `data_sensitivity`, `c4_level` (set on the node when it is a C4 level) and the dog-tag; the document's dog-tag from its custom attributes (ADR 0026) |
| `Jira` | `JIRA_BASE_URL` (the site), `JIRA_USER_EMAIL` and `JIRA_API_TOKEN` (the account and its API token) and `JIRA_ARDOQ_WORKSPACE_ID` | Every request carries the account and token as HTTP Basic credentials and `Accept: application/json`, with redirects refused. `GET /rest/api/3/project/search` by `startAt`, 50 a page, for at most 200 pages, with `expand=lead,description`. Then `GET /rest/api/3/search/jql` with `issuetype = Epic ORDER BY key` and the fields `summary`, `status`, `labels`, `project` and `duedate`, 100 a page, following `nextPageToken` for at most 1,000 pages. Any status but 200, a network error after retries, a malformed body, a project or an epic without a key or either page limit fails the source | Site, then projects by key, then each project's epics by key; a repeated project or epic is listed once, and an epic of a project the listing did not return is left out with a warning. Extra fields: a project's `project_key`, `project_type`, `url`, `epic_count`, `open_epic_count` (epics whose status category is `new` or `indeterminate`), `project_category`, `lead_name`, `owner_email` where Jira gives the lead's address, and `archived`; an epic's `issue_key`, `status`, `status_category`, `jira_labels`, `url` and `due_date`. An epic's labels of the form `dog-tag-apm12345` are its dog-tag, and a project carries the keys of all its epics. Jira records are never matched to the estate and are not scored for data quality (ADR 0034). To Ardoq, Jira brings names, the hierarchy and dog-tags only: a site, its projects and their epics as components under one another, each with its name and description, the `Dog_Tag_APM` and `Dog_Tag_TRMP` an epic's labels name, and a project lead's address as `Survey_Owner_Email`. No built-in default maps any other extra field above to an Ardoq field (an operator's own `ATTRIBUTE_REGISTRY` entry can), and no report, viewpoint or use case reads a Jira component |
| `TerraformCloud` | `TERRAFORM_CLOUD_BASE_URL`, `TERRAFORM_CLOUD_API_TOKEN` and `TERRAFORM_CLOUD_ARDOQ_WORKSPACE_ID` | Declared in `src/ardoq_sync/declared_sources/terraform_cloud.json` and read by the reader of declared sources (ADR 0041); there is no connector module. Every request carries the token as a bearer token and `Accept: application/vnd.api+json`, with redirects refused. `GET /api/v2/organizations`; for each organisation its `projects` and `registry-modules`; for each project `GET /api/v2/organizations/<org>/workspaces` with `filter[project][id]`; for each workspace `GET /api/v2/workspaces/<id>/resources`. Each by `page[number]`, 100 a page, until `meta.pagination.next-page` is null, for at most 200 pages and 100,000 records. Any status but 200, a network error after retries, a malformed body, a record without its `id`, a record returned twice or either limit fails the source | Organisation, then its projects and registry modules, then each project's workspaces, then each workspace's managed resources, each level by ID. Only the fields the file names are carried: an organisation's `plan`, `managed_resource_count` and `default_execution_mode`; a project's `workspace_count`; a workspace's `workspace_id`, `terraform_version`, `execution_mode`, `resource_count`, `locked`, `auto_apply`, `working_directory`, `repository` and `terraform_tags`; a resource's `address`, `module`, `provider` and `provider_type`; a module's `module_provider`, `namespace`, `registry` and `status`. A workspace's tags of the form `dog-tag-apm12345` are its dog-tag. No variable or output is read. No state is read unless `feature.terraform_state_links.enabled` is on (ADR 0042): then `GET /api/v2/workspaces/<id>/current-state-version` names the JSON state, which is downloaded with the token from the same host and, through one redirect, without it from the signed address the host names. Of the state only the `arn`, `id` and `self_link` of managed `aws_`, `azurerm_`, `google_` and `oci_` resources are read, the `self_link` for Google Cloud only and from `projects/` on; each such resource carries `cloud_provider` and `cloud_resource_ids`, each workspace `state_read`, and with `TERRAFORM_CLOUD_MANAGED_REFERENCE_TYPE` set a reference goes from the managed resource to the cloud resource a tree pushed this run holds under one of those IDs. A Google Cloud resource is found by its Cloud Asset full name without `//<service>.googleapis.com/`. The tree is read before the provider trees and pushed after them, so that each managed resource that names a cloud resource carries `cloud_link_status` (`Linked`, `Not in inventory` or `Provider not read this run`) and `cloud_resource_name`, and each AWS, Azure, GCP and OCI resource carries `managed_by_code` (`Managed by code`, `Not managed by code`, or `Unknown` when a workspace's state could not be read), `terraform_workspace` and `terraform_address`; both are written before the Bronze copy, and neither when the tree was not read. A VMware resource carries none. With `feature.vmware_platform_properties.enabled` on as well (ADR 0053), managed `vsphere_virtual_machine` resources of the `vsphere` provider are read too and no other type: a VMware virtual machine is matched by its BIOS UUID, kept on the node as `bios_uuid` only with both flags on, and says whether code manages it in `vmware_managed_by_code`, `vmware_terraform_workspace` and `vmware_terraform_address`. A VMware host, cluster, datastore, datacenter or network says nothing and is never linked, because vCenter's own ID of them is repeated by every other vCenter a workspace may manage; and the `id` of a `vsphere_license`, which is the licence key, is never read. A state that is not answered 200, is not a state document or is larger than 64 MiB fails the source; a workspace with no state does not. With `feature.terraform_governance.enabled` on (ADR 0043) the source also reads, for each organisation, `registry-modules` and `GET /api/v2/organizations/<org>/explorer?type=workspaces`, and for each workspace `run-triggers` with `filter[run-trigger][type]=inbound` and `relationships/remote-state-consumers`, each to its last page or the source fails. A workspace the explorer lists carries `terraform_drift_status` (`Drifted`, `In sync` or `Not assessed`), its last run, its modules and providers with their versions and `terraform_module_status` (`Behind latest version`, `Current`, `No modules` or `Not reported`), judged against the newest released version the private registry holds; a registry module carries its newest version, the versions in use and how many workspaces are behind; each workspace names what triggers it and what reads its state, and each dependency and each use of a registry module is a `connects` reference in the tree. Nothing is written to HCP Terraform |
| `EntraID` | `IDENTITY_ARDOQ_WORKSPACE_ID` and optional `ENTRA_GRAPH_BASE_URL` (default `https://graph.microsoft.com`); the token comes from the sync's Azure identity for `<address>/.default` | Every request is a read, carries the token in its own header and refuses redirects (ADR 0047). From Microsoft Graph v1.0: `GET /organization`; `/applications` with owners expanded; `/servicePrincipals` twice, with app role assignments and with owners expanded, since one relation is expanded in a request; `/oauth2PermissionGrants`; and, each optional, `/identity/conditionalAccess/policies` and `/roleManagement/directory/roleDefinitions` and `/roleAssignments` with the principal expanded, and `/groups/{id}/transitiveMembers` for each group that holds a role. A service principal that came without its app role assignments is asked for them at `/servicePrincipals/{id}/appRoleAssignments`. With `feature.entra_sign_in_activity.enabled`, `/beta/reports/servicePrincipalSignInActivities`. From Azure Resource Manager, optional: two Azure Resource Graph queries over `authorizationresources`, the first scoped to the tenant's root management group, the built-in role definitions, and the role assignments at the root management group (`$filter=atScope()`), which a caller with Reader there may list and which shows the read to be whole. A listing is 100 a page, follows `@odata.nextLink` only on the configured host, for at most 2,000 pages and 500,000 records; a relation that held 20 entries is read again in full. A required listing that answers anything but 200, a network error after retries, a malformed body, an off-host or repeated next link, either limit or a failed sign-in fails the source. An optional listing whose first answer is 400, 403 or 404 is not offered: one warning, and the fields say `Not reported` or are absent. Azure Resource Manager is read only beside the global Graph address and is not required: a failed sign-in to it or a 401 is also not offered, and any other failure of it is one warning and Azure roles that are not reported | Tenant, then app registrations by object ID with each one's service principal beneath it, then other service principals, managed identities, protected APIs and Conditional Access policies beneath the tenant. Of a credential only its kind, key ID and end date are kept; of an owner the display name. A Microsoft service principal is shown only when it holds a permission or a role or is the API of one. Each identity is stamped with its ownership, credential, privilege, Conditional Access and activity status. Roles are classed by ID and by what their definitions allow: a built-in directory role by its template ID against those Microsoft marks as privileged and the two directory synchronisation runs as, a custom one by the actions it allows, an Azure role by whether its definition allows everything, every write or the granting of roles. A role a group holds is listed on the service principals in the group. An application permission that reads says `Broad read`. Conditional Access covers a service principal only through a policy for workload identities. Owners or roles that were not read, or were read only in part, say `Not reported`, never `No owner`, `Standard` or `No permissions` |
| `AwsIam` | `IDENTITY_ARDOQ_WORKSPACE_ID` and the AWS source's `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and optional `AWS_REGION`; `boto3`. No setting of its own | Every call is a read, made with the session the AWS source builds, on clients with a connect timeout of 10 seconds, a read timeout of 60 and at most four attempts (ADR 0054). STS `GetCallerIdentity` for the account; IAM `GetAccountAuthorizationDetails`, filtered to users, roles, groups and the managed policies in use, 100 a page for at most 2,000 pages and 500,000 records, keeping of each managed policy only its default version; and the credential report, by `GenerateCredentialReport` until it is `COMPLETE` (at most 15 times, two seconds apart) and `GetCredentialReport` (at most 64 MiB). IAM is one service for the account, so the region chooses only the endpoint. The authorization details that are refused, fail or pass a bound fail the source, naming `iam:GetAccountAuthorizationDetails` on a refusal. A credential report that is refused, late, too large or unreadable is one warning, and every user says `Not reported` for its credentials, console access and activity | The account, then each role, the root user and each user beneath it, each kind in the order of its ARNs. A role or user of the account that a role's trust policy names connects to that role. Of an access key only its slot in the report, its state and its dates are kept, never its ID; of a trust policy who is trusted and whether an external ID is asked for; of the tags the dog-tag and whether an owner tag is set. Each identity is stamped with its ownership, credential, privilege and activity status in the `identity_*` fields Entra ID's identities carry, a role with who may assume it and the workloads that run as it, a user with its console access and unused credentials. Privilege is read from `Allow` statements alone: by the reach of each statement's resource, by one list of the actions that give access or read a secret, and through the roles an identity may assume or hand on, each role's worth worked out once; a user's own key, password and second factor on its own self are not counted, and a policy, a resource, an action or a principal that was not understood gives no clean answer. A credential report row is found by the user's ARN, a row that is not whole or is repeated is refused, and the account says when the report was made. With the flag on, the AWS source stamps `runs_as_identity` on functions, clusters and instances, listing EKS clusters and asking EC2's `DescribeInstances` for each instance's profile (at most 100 pages of 1,000 a region; a read that fails fails nothing and the instances say `Not reported`), and with `AWS_IAM_RESOURCE_REFERENCE_TYPE` set each role is linked to those of the same run that run as it. A user is named by its user name, or by its kind and the start of a digest of IAM's unique ID with `feature.identity_hide_names.enabled` on, and its component is renamed in place when the name changes; no mail address is kept, every text is bounded and cleaned of control, format, separator and surrogate characters, and a column of the credential report that was not answered gives `Not reported` |
| `GCPIdentity` | `IDENTITY_ARDOQ_WORKSPACE_ID`, which the identity sources share, `GCP_SERVICE_ACCOUNT_JSON`, the GCP source's credential, whose `project_id` is the project read, and optional `GCP_IDENTITY_RESOURCE_REFERENCE_TYPE` for the links to the resources that run as an account | Every request is a read (ADR 0055). From Cloud Asset Inventory, with the client the GCP source uses: one `SearchAllResources` for `iam.googleapis.com/ServiceAccount`, `iam.googleapis.com/ServiceAccountKey` and the eight asset types that run as a service account (Compute Engine instances and instance templates, GKE clusters and node pools, Cloud Run services and jobs, Cloud Functions of both generations), with a read mask; one `SearchAllIamPolicies` for every policy in the project; for each folder and the organisation the results name above the project, one `SearchAllIamPolicies` there limited to the policy set on it; and for the project and each of those, one `SearchAllIamPolicies` with `policy.role.permissions:(...)`, whose answer names for each role in use the permissions it holds that grant access or act as a service account, and one more restricted with `roles:(...)` to the custom roles in use, at most twenty, for the permissions that class a custom role. No result's document is held: each is reduced to the values the source needs as the pager yields it. Pages are 500, a search is bounded at 100,000 results and 60 seconds a call. The two project searches are required: a refusal or any failure of either fails the source. A search above the project, or a permission search, that answers 400, 403 or 404 is not offered: one warning, and `Identity_Privilege` says `Not reported` wherever nothing found is high; any other failure of it fails the source. With `feature.gcp_identity_activity.enabled`, two `GET` requests to `https://policyanalyzer.googleapis.com/v1/projects/{project}/locations/global/activityTypes/{serviceAccountLastAuthentication, serviceAccountKeyLastAuthentication}/activities:query`, paged, with the token in its own header and redirects refused; a refusal, a failure or a report with no record is one warning, an account observed for less than ninety days is `Not reported`, and never fails the source | Project, then its service accounts by email, then each account's user-managed keys. An account of another project is shown when it holds a role on the project, on a folder above it or on the organisation, or any role on a service account here, or a resource here runs as it; a Google service agent, known by Google's domains alone, only when a role it holds is high privilege or is not a service agent's role, or it may act as an account. A role above the project is known only when the policies above it were read; when they were not, accounts of other projects are a kind that was not read and Ardoq keeps them. A Cloud Run service or job or a Cloud Function that names no account is counted and linked under the default account Google documents and marked as not stated by the resource; a service account returned without its document, a key no account could be given and a resource that did not say its account each names its kinds as not read, so the aligner spares the components Ardoq holds of those kinds and the canonical model and the links keep what they had for that run. A count is written only when what it counts was read whole, and a list that may be short ends in `More may exist: Not reported`. Everyone who may act as an account is listed and counted: a person or a group is named by what stands before the `@` of the address, or with `feature.identity_hide_names.enabled` on people, groups, domains and federated identities are counted by kind in one entry and none is named; an address in free text is replaced by `<address>`. Each account is linked to the resources of the GCP source's tree that run as it and says what became of them in `GCP_Resource_Link_Status`. Of a key only its ID, algorithm, origin, dates and state are kept; Cloud Asset holds no key material. Each account says its kind, whether it is a default account that still holds Editor or Owner, its ownership by dog-tag, the standing and age of its keys, its privilege with the reasons, who may act as it, whom it may act as, what runs as it and its activity. An account connects to each account it may act as. Roles are classed by the rules of `src/ardoq_sync/connectors/gcp_role_classes.json`, a custom role by its permissions alone. What was not read, or was read only in part, says `Not reported`, never `Standard`, `No permissions` or `Unused` |
| `OCIIdentity` | `IDENTITY_ARDOQ_WORKSPACE_ID`, the OCI source's `OCI_CONFIG_*` settings, its API key among them, and optional `OCI_IDENTITY_RESOURCE_REFERENCE_TYPE`; `oci` SDK | Every request is a read, signed with the OCI source's key, with a connect and a read timeout and the SDK's bounded retry (ADR 0056). From the Identity API: `ListUsers` and `ListGroups`, both required; and, each optional, `ListUserGroupMemberships` for each group, `ListDynamicGroups` and `GetDynamicGroup` for each (the listing returns no matching rule), `ListPolicies` in the tenancy and in each compartment `ListCompartments` returns, `ListApiKeys`, `ListAuthTokens`, `ListCustomerSecretKeys`, `ListOAuthClientCredentials`, `ListSmtpCredentials` and `ListDbCredentials` for each user, `ListDomains`, `GetTenancy` and `ListRegionSubscriptions`. From Resource Search, in every subscribed region, `ListResourceTypes` for the names of the types the search lists and `query all resources` for the OCID and compartment of each resource. A listing is 100 a page, for at most 1,000 pages and 100,000 records; policies are read in at most 2,000 compartments, credentials for 2,000 users and rules for 2,000 dynamic groups. Users or groups that are refused or fail, and any optional listing that fails with anything but a refusal, fail the source. An optional listing answered 401, 403 or 404 is one warning, and what it would have filled says `Not reported`; dynamic groups, policies and identity domains that were listed before are kept from that read, however many, marked `Not read since <date>`, and the rest is published as usual; where that read is lost what Ardoq and Bronze hold is kept and marked. The reader needs `inspect all-resources in tenancy` and, for the credentials of users other than its own, `read users in tenancy` | Tenancy, then each identity domain, user, group, dynamic group and policy beneath it, in OCID order; a user is connected to its groups and a policy to the groups and dynamic groups its statements name. Of a credential only its kind, state, the day it was made and the day it lapses are kept, never its value, fingerprint, identifier or description; of a user no address. Each identity writes the fifteen `Identity_*` attributes every identity source shares (ownership from an owner tag or a dog-tag, credential standing, privilege, activity) and sixteen of its own: a console user's second factor, credentials due for rotation after 90 days, a group's members, the resources a dynamic group's matching rule admits and where a policy is attached. Privilege is the most the policy statements that name an identity allow: `High privilege` for managing or using `all-resources` in the tenancy, managing what governs access there, or changing users and groups together; `Broad read` for reading `all-resources` there. A matching rule is `Resolved` only when made of an instance's or a resource's identifier, compartment and type compared with `=`; any other says `Not resolved` and lists nothing. A resolved dynamic group is linked, by a reference of `OCI_IDENTITY_RESOURCE_REFERENCE_TYPE`, to each admitted resource the OCI source's tree of the same run holds, says what became of them (`Linked`, `Partly linked`, `Found, no reference type`, `Not in inventory`, `OCI source not read this run`, `No resources admitted`, `Rule not resolved` or `Not reported`) and names those resources' applications; the tree is pushed after the OCI tree, a link is never written to a resource that tree lacks, and a partial read deletes no link. Policies, memberships, credentials or an inventory that were not read, or were read in part, say `Not reported`, never `Standard`, `No permissions`, `No credentials` or `Resolved`. An identity domain other than the default is drawn and says `Not reported` |
| `Databricks` | `DATABRICKS_SOURCE_HOST` (a workspace on Azure, AWS or Google Cloud), optional `DATABRICKS_SOURCE_CLIENT_ID` and `DATABRICKS_SOURCE_CLIENT_SECRET` (a service principal of it; without them an Azure workspace is read as the sync's identity) and `DATABRICKS_ARDOQ_WORKSPACE_ID` | Every request carries a bearer token and `Accept: application/json`, with redirects refused. The token is an Entra ID token, or the answer of `POST /oidc/v1/token` with the client credentials grant and the scope `all-apis`. `GET /api/2.1/unity-catalog/catalogs`, then for each catalog `/schemas` and `/table-summaries`; `GET /api/2.0/sql/warehouses`, `/api/2.1/clusters/list`, `/api/2.2/jobs/list`, `/api/2.0/pipelines` and `/api/2.0/serving-endpoints`. Each listing follows `next_page_token` for at most 1,000 pages; a listing without its key is empty. Any status but 200, a network error after retries, a malformed body, a record without its name or ID or the page limit fails the source | Workspace, then catalogs and one group for each kind of resource present, then schemas and resources, each in name or ID order and once. Left out: system catalogs, `information_schema`, clusters a job or a pipeline started, and foundation model endpoints. Extra fields: the workspace's `url` and `cloud`; a catalog's `catalog_type`, `isolation_mode`, `schema_count`, `table_count` and `view_count`; a schema's `catalog_name`, `table_count` and `view_count`; a warehouse's size, type, `serverless`, cluster bounds and `auto_stop_minutes`; a cluster's runtime, node type, worker bounds, `data_security_mode` and `auto_termination_minutes`; a job's `schedule`, `schedule_timezone` and `paused`; an endpoint's `task` and `served_entities`. An owner or creator that is an address is `owner_email`, any other `owner_name`. Properties and tags are kept as `tags` and carry the dog-tag. No running state is read (ADR 0035) |
| `Kubernetes` | `KUBERNETES_CLUSTERS` (a secret JSON array naming each cluster, its API server, a read-only service account's token and the server's certificate authority) and `KUBERNETES_ARDOQ_WORKSPACE_ID` | Every request carries the cluster's bearer token and `Accept: application/json`, is verified against the cluster's certificate authority where one is given, and follows no redirect. For each cluster: `GET /version`, `/api/v1/nodes`, `/api/v1/namespaces`, `/apis/apps/v1/deployments`, `/apis/apps/v1/statefulsets`, `/apis/apps/v1/daemonsets`, `/apis/batch/v1/cronjobs`, `/api/v1/services` and `/apis/networking.k8s.io/v1/ingresses`, each across all namespaces. Each listing follows `metadata.continue` for at most 1,000 pages of 500; a null or absent `items` is an empty listing. Any status but 200, a network error after retries, a malformed body, a record without its name or the page limit fails the source, for any cluster of the list | Cluster, then its namespaces, then the workloads, Services and Ingresses each holds, in name order and once. Left out: `kube-system`, `kube-public`, `kube-node-lease`, the namespaces a cluster's entry excludes and the `kubernetes` Service; Pods, ReplicaSets and Jobs are not read. Extra fields: the cluster's `server`, `kubernetes_version`, `distribution` (EKS, GKE, K3s or RKE2 by the version's mark, AKS or OKE by a node's label, otherwise Kubernetes), `node_provider` and `region`; a workload's `namespace`, `replicas`, `images` and `service_account`, and a CronJob's `schedule` and `suspended`; a Service's `service_type` and `ports`; an Ingress's `ingress_class` and `hosts`. Labels are kept as `tags`, the `app.kubernetes.io` labels as `app_name`, `app_part_of`, `app_component`, `app_version` and `managed_by`. The dog-tag is read from labels and annotations and the owner from an `owner` annotation, each the namespace's where a resource has none. A Service is connected to the workloads its selector picks and an Ingress to the Services it routes to. With site rotation attestation on, a workload carries `active_state` and every resource `hosting_site` and `hosting_unit`; without it no state is read (ADR 0036). With `feature.kubernetes_cloud_links.enabled` on, the cluster also carries one field, `kubernetes_cluster`, that holds everything it says of what it runs on: its `kubernetes_version` and `distribution` again and, from the node listing already read, `node_pools`, `kubelet_versions`, `node_os_images`, `node_architectures` and `node_instance_types` (each one text: at most 50 sorted values joined by commas, of at most 2,000 characters), the `cloud_provider` most of its nodes name, at most 500 IDs of the cloud instances its nodes are with the number of nodes on each, `cloud_nodes_total`, the number of nodes that name another provider and the number that name no instance (a Fargate or virtual node, or an ID in no known form). A node is not trusted: an ID is taken only in the form its provider writes an instance in, and a text is kept without control characters, bounded, and never starting as a spreadsheet formula would. After the cloud providers' trees are pushed the field gains `cloud_link_status` (`Linked` (the managed cluster was confirmed, every node names an instance, each was found and a reference type is set), `Partly linked` (confirmed, and some were found, or some nodes name no instance, or the cluster has more nodes than the 500 instance IDs it names, or nodes of another provider), `Linked on the nodes' word` (the instances are no managed cluster's: they are linked, and nothing but the nodes' own word ties the cluster to them), `Not confirmed` (the instances are a managed cluster's and the inventory does not show the cluster read to be that one: nothing is linked), `Found, no reference type` (instances were found and `KUBERNETES_CLOUD_REFERENCE_TYPE` is not set), `Not in inventory` or `Provider not read this run`), `cloud_nodes_linked` and `cloud_cluster_name`. An ID is looked up among the inventory's instances and scale sets only. A managed cluster's instances (those that carry `aws:eks:cluster-name`, `goog-k8s-cluster-name` or `goog-gke-node`, `aks-managed-poolName`, or sit in the resource group an AKS cluster says it keeps its nodes in) are linked only when every one carries the mark of one cluster, that cluster is one resource of the inventory in the instances' own region, project or subscription, and the server the cluster was read from is an address the inventory holds for it (`Endpoint` on AWS, `fqdn` or `privateFQDN` on Azure, the cluster's endpoints on Google Cloud; host and port compared, 443 where none is written). Short of that nothing is linked, no cluster is named and the instances are unresolved. With the flag on the AWS, Azure and Google Cloud sources keep those addresses on the managed cluster's record, from the reads they already make and, on AWS, one read of each EKS cluster. With `KUBERNETES_CLOUD_REFERENCE_TYPE` set the cluster is linked to each instance and to its managed cluster; an ID the inventory lacks keeps the links Ardoq already holds from being deleted (ADR 0052). With `feature.kubernetes_openshift.enabled` on, each cluster is first asked `GET /apis`, and one that names the group `config.openshift.io` is an OpenShift cluster (a cluster that does not answer that request with its list of groups fails the source): its `distribution` is `OpenShift`, the namespaces `openshift` and `openshift-*` are left out, and it carries one more field, `openshift_platform`. Each of its other reads is optional and made only where its API group is served: `GET /apis/config.openshift.io/v1/clusterversions`, of which the one named `version` is read (version, channel, cluster ID, the available updates and the last five entries of the history), `/infrastructures`, of which `cluster` is read (platform, infrastructure name, control plane and infrastructure topology), `/clusteroperators` (how many, which are degraded or unavailable, and the state of `image-registry`), `/images`, of which `cluster` is read (the registry's internal and external hostnames and the allowed, blocked and insecure registries), `/apis/machine.openshift.io/v1beta1/machinesets` and `/apis/machineconfiguration.openshift.io/v1/machineconfigpools` (names and counts; `Hosted control plane` where the control plane topology is `External`), `/apis/operators.coreos.com/v1alpha1/subscriptions` (listed whole, because its table lacks the fields read; nothing of a subscription's `spec.config` is read or kept) and, as a table (`Accept: application/json;as=Table;g=meta.k8s.io;v=v1`) with `includeObject=Metadata` and the selector `!olm.copiedFrom`, `/clusterserviceversions`, and for each namespace kept, at most 2,000, `/apis/route.openshift.io/v1/namespaces/{namespace}/routes` as a table with `includeObject=None`, so that neither a route's `spec.tls`, with its key, nor its metadata, whose annotations may repeat the key, is sent. A route therefore carries no label of its own, and takes its dog-tag and owner from its namespace. The image registry operator's own configuration is not read: it holds a secret. A read answered 403, 404 or 406, or a table answered as anything but a `Table`, is one warning and its fields say `Not reported`; any other failure fails the source. A project's `openshift.io/display-name` and `openshift.io/requester` come from the namespace already listed. A route is an `OpenShiftRoute` under its namespace with its host, path, TLS termination, insecure traffic policy, target services and admission, connected to the Services it names; an installed operator is an `OpenShiftOperator` under the cluster for each subscription, and for each cluster service version no subscription names, at most 500 of them in namespace and name order (beyond, the type is named unread, so none is removed) and none of a namespace the cluster's entry excludes, with its package, channel, catalog source, approval, installed version, state, display name and phase. Routes are read in every kept namespace or reported unread, never in part. Routes or operators whose group is served and whose listing was not read (for operators, either of the two) are named in `unread_resource_types`, so what Ardoq holds of them is kept. After the cloud trees are pushed, with `feature.kubernetes_cloud_links.enabled` also on, `managed_service` says `Azure Red Hat OpenShift` where the cluster was confirmed to be an Azure Red Hat OpenShift resource, `Red Hat OpenShift Service on AWS (by instance tags)` where no managed cluster was found and every EC2 instance its nodes name was found and carries the tags `red-hat-managed=true` and `red-hat-clustertype=rosa`, and otherwise `Not confirmed`. No AWS API lists a Red Hat OpenShift Service on AWS cluster. With `feature.openshift_cluster_manager.enabled` also on, and the optional secrets `RED_HAT_CLUSTER_MANAGER_CLIENT_ID` and `RED_HAT_CLUSTER_MANAGER_CLIENT_SECRET` of a Red Hat service account that may only view clusters: `POST https://sso.redhat.com/auth/realms/redhat-external/protocol/openid-connect/token` (client credentials), `GET https://api.openshift.com/api/clusters_mgmt/v1/clusters` with `search=product.id = 'rosa'` and `order=id` (where its first page answers 422, `GET /api/accounts_mgmt/v1/current_account` once and the listing again), and for each cluster of product `rosa` `GET .../clusters/{id}/node_pools` or `.../machine_pools` and `.../clusters/{id}/ingresses`; both hosts are fixed. A listed cluster's version, available upgrades, state, region, AWS account, control plane, listening methods and pools land on the cluster read in the cluster, by its cluster ID and the API server address it was read from, which then says `Red Hat OpenShift Service on AWS`; a listed cluster that was not read stands as a cluster of its own, named as Red Hat names it followed by ` (ROSA)`, and `KUBERNETES_CLUSTERS` may then be left out. A cluster manager that is refused, unreachable or answers what is no listing is one warning: the clusters read are pushed, say `Not reported` in their record and keep its other fields and their identity key, and nothing is removed; with a service account configured the cluster type is named unread too, so a cluster taken off `KUBERNETES_CLUSTERS` meanwhile is kept (ADR 0063) |
| `ProductReference` | `PRODUCT_REFERENCE_ARDOQ_WORKSPACE_ID`; optional `PRODUCT_REFERENCE_PATH`, the folder of the product reference library | No system. The sync hands it each tree as it is pushed, with its technology products stamped, and builds it last. A run in which another source with a tree failed, was held back by a breaker or was left out builds none, and what Ardoq holds is kept. More than 2,000 products fails the source | Vendor, then its products, then the capabilities of each product the library describes, in name order. A product carries `instance_count`, `sample_instances` (five), `instance_regions`, `application_count`, `reference_level` (1, or 2 with capabilities), its category and vendor, the dog-tag keys of its instances (at most 200 applications) and connections to the products its instances connect to. A capability carries `capability_in_use`, `instances_in_use`, `instances_observed` and `source_property`. A hardware model of the CMDB is a product at level 1, counted by the records that name it. A capability is read by the AWS, Azure, Google Cloud, OCI and VMware sources from a resource's document as its node is built, and stamped on it as `product_capabilities`, with the ones looked for beside it in `product_capabilities_looked_for`, which has no field in Ardoq (ADR 0090). The tree is not copied to the canonical model (ADR 0037) |
| `ArchitectureScorecard` | `ARCHITECTURE_SCORECARD_ARDOQ_WORKSPACE_ID` | No system and no request. The sync hands it the trees the run pushed, with their posture fields, and builds it after every other tree, the product reference included. A run in which another source with a tree failed, was held back by a breaker or was left out builds none, and what Ardoq holds is kept; so does a run that could not load a field a rule reads (repository alerts switched on and refused, a cloud findings read that failed, an unreadable rotation view, a posture that could not be worked out). A cloud whose findings service is not enabled for the account is no failed read: the scorecards are built and the findings rule is not assessed for that cloud's resources. More than 5,000 applications fails the source. A source read whole that has no tree holds nothing back. The rules are the 25 of `src/ardoq_sync/architecture/scorecard_rules.json`; a file that does not parse, or that names a field, source or resource type nothing writes, stops the run | The set, then one scorecard for each application a dog-tag names, then one finding for each rule the application fails. A scorecard carries a score from 0 to 100 for each of the five Azure Well-Architected Framework pillars (`waf_reliability_score` and so on) and each of the eight NIST SP 800-160 Vol. 2 cyber resiliency objectives (`nist_continue_score` and so on) that at least one rule could be judged for, `waf_overall_score` and `nist_overall_score`, the pillars and objectives not assessed, the techniques of the rules it passes, the counts of rules passed, failed and not assessed, the share of rules that could be judged, the count of its resources and when the run that scored it started (`scorecard_scored_at`). A score is never built on missing data: a field that is absent, a number that is missing and a capability the product reference library does not describe for the product are not assessed, never zero and never a pass, and a score is at most 99 while one of its rules fails. A cloud's security finding and the node that stands for the internet are not counted as resources; a resource whose highest open finding is critical or high fails a rule, and one whose findings were not reported, or whose cloud's findings service is not enabled, is not assessed. Zones are counted over an application's running resources, each resource type by itself, for AWS, Azure, Google Cloud and OCI. A finding carries the rule's ID, pillar, technique, objectives and weight, how many resources fail it of how many were judged, up to ten failing names and what to change. The four goals are not scored. A score is evidence read from configuration, not a certificate. Its rows are published to the read model (ADR 0050), and its tree is copied for the canonical model with a class of its own, for the review (ADR 0090) |
| `ServiceNow` | `SERVICENOW_INSTANCE_URL`, `SERVICENOW_ARDOQ_WORKSPACE_ID`, and `SERVICENOW_CLIENT_ID` and `SERVICENOW_CLIENT_SECRET`, or `SERVICENOW_API_TOKEN`, or `SERVICENOW_API_USER` and `SERVICENOW_API_PASSWORD` | The Table API, pages of 1,000 ordered by `sys_id`: Business Applications (with `application_type` and `manufacturer` when `feature.entrio_name_normalisation.enabled` is on, ADR 0059), Technology Products, each `SERVICENOW_CI_CLASSES` class from its own table, `cmdb_key_value` dog-tags, `cmdb_rel_ci` relationships of the canonical types and, with `SERVICENOW_TBM_COST_TABLE`, TBM cost rows. A non-200 or malformed page, a redirect or more than 1,000 pages fails the source; only an empty page ends a table. With `feature.servicenow_ai_control_tower.enabled`, also the AI Control Tower tables of `SERVICENOW_AI_PRODUCT_MODEL_TABLES`, `SERVICENOW_AI_DIGITAL_ASSET_TABLES` and `SERVICENOW_AI_CI_CLASSES` and the links of `SERVICENOW_AI_ASSET_CI_TABLE`, read the same way (ADR 0030); their names are not confirmed against a live instance. With `feature.servicenow_ham.enabled`, `feature.servicenow_sam.enabled` or `feature.servicenow_vr.enabled`, also the tables of Hardware Asset Management, Software Asset Management or Vulnerability Response that their settings name, read the same way; installs only where they name an item and a normalised product, vulnerable items only while active, and no licence key or subscription user (ADR 0032); their names are not confirmed against a live instance. With `feature.servicenow_business_architecture.enabled`, also the capability table again for its parent, identifier and delivery columns, the value stream and stage tables and the relationships of the type `SERVICENOW_BA_ENABLES_RELATIONSHIP` names (ADR 0046); a table the instance lacks is logged and left unread, and every name is a setting, read on 2026-12-18 from a live instance under the defaults | The instance, a group per kind, then each record with its CSDM class and domain, life cycle, owner, TBM placement, dog-tag, runtime bindings and `cmdb_relationships` (ADR 0022); AI product models, AI digital assets and AI CIs with their risk tier, approval status, model family and hosting type, an asset `DEPLOYED_AS` its CIs and `INSTANCE_OF` its product model; with HAM, hardware product models, a hardware asset folded onto the CI it names or a node of its own, and serial number, warranty and support dates; with SAM, installed software on its CI, software entitlements, licence compliance on each product and SaaS subscriptions; with VR, counts, a remediation status and CVE IDs on each CI or Business Application and no threat component; with the business architecture, each capability's level, parent, identifier, delivery model, executing entities and counts of applications and stages, `ValueStream` and `ValueStreamStage` records, each with its stream's type, and the typed relationships `CONTAINS` (capability to child, stream to stage) and `ENABLED_BY` (stage to capability) |

A connector that cannot read its whole inventory raises, and the source fails
for that run: it pushes nothing, deletes nothing and stages nothing for the
canonical model. A partial inventory would read as resources deleted. A record
without its identifier is skipped and counted in a warning, never filed under a
made-up one. A connector that could only read nothing (Azure without its SDK;
Collibra, Entrio and Ansible without their key) is off for the run.
Messages raised from a failed read carry the cause through `sanitize_for_log`.

Every connector but IBM B2Bi stamps the dog-tag (`utils/dog_tag.py`, ADR 0022);
B2Bi's fixed metadata queries select no tag column. A connector stamps the
`APMnnnnn` and `TRMPnnnnn` keys its tags, labels, topics, host variables or
fields name, as `dog_tag_apm`, `dog_tag_apm_all`, `dog_tag_trmp`,
`dog_tag_trmp_all` and `dog_tag_raw`, and any token that is no key as
`dog_tag_invalid`. vSphere tags are read with their category names as keys; a
refused tag read is logged and the tree syncs without tags.

Entrio's delta path, in order:

1. Fetch the full catalog if there was no previous run or the last one was more
   than 5 days ago. The full catalog replaces the stored one, clears the alert
   cache, and every item becomes an upsert.
2. Otherwise read alerts between the last run and now (`dd-mm-yyyy`), skip
   alert IDs already seen today, and refetch each affected `companyId`. An
   alert counts as seen only once its company has been read. A company that
   cannot be read leaves its alerts unseen and keeps the window where it was,
   so the next run reads them again.
3. Merge the refetched companies into the stored catalog by `entrioID`.

Entrio reports no deletions through this path.

Entrio cleansing sends nothing. With `feature.entrio_name_normalisation.enabled`
on and `vendor` in `ENTRIO_NAMES_SENT`, a depth-0 node of a source's tree whose
name is a vendor's, by an override or by an answer of Entrio's that is fresh
and the only one, takes the vendor's normalised name. Every other root keeps
the name its source gave, and no root's name leaves the estate (ADR 0059).

**Cloud network model (ADR 0060).** With `feature.cloud_network_model.enabled`
on, the Azure, AWS, GCP and OCI connectors say of every network resource what it
is and how it connects, in the same fields and the same words whichever cloud
wrote them. Nothing is written to a cloud. It is metadata only: address ranges,
names, states and counts. No rule, no key and no address of a single host is
kept; a route to one host (`/32`, `/128` or a bare address) is counted and
neither shown nor kept, and a next hop given as an address says only what it
is.

| Cloud | Read from | Requests more |
| :--- | :--- | :--- |
| Azure | The `properties` of the Resource Graph response already held: virtual networks with their address space, subnets and peerings, route tables, NAT, virtual network, VPN and ExpressRoute gateways, connections, ExpressRoute circuits, local network gateways, Virtual WANs, virtual hubs and their connections, Azure Firewalls, network security groups, load balancers, application gateways, private endpoints, public and private DNS zones and their virtual network links, and the subnets of network interfaces, virtual machines, scale sets, clusters and web apps | None. A subnet that Resource Graph returns only inside its virtual network becomes a component beneath it |
| AWS | `DescribeVpcs`, `DescribeSubnets`, `DescribeRouteTables`, `DescribeVpcPeeringConnections`, `DescribeInternetGateways`, `DescribeNatGateways`, `DescribeTransitGateways`, `DescribeTransitGatewayAttachments`, `DescribeVpnGateways`, `DescribeVpnConnections`, `DescribeCustomerGateways`, `DescribeVpcEndpoints`, `DescribeSecurityGroups` and `DescribeNetworkAcls` of EC2, `DescribeConnections` and `DescribeDirectConnectGateways` of Direct Connect, `ListHostedZones` and `GetHostedZone` of Route 53, `ListFirewalls` and `DescribeFirewall` of Network Firewall | Eighteen listings a region, each to at most 50 pages and 5,000 items, and at most 50 reads of one hosted zone or one firewall. Hosted zones and Direct Connect gateways, which belong to the account, are listed in the first region only |
| GCP | The resource document of the Cloud Asset search page already held: networks with their peerings, subnetworks, routes, firewalls, routers and their NAT, VPN gateways and tunnels, interconnects and attachments, forwarding rules, Network Connectivity hubs and spokes, managed zones and record sets, the Shared VPC role of a project, and the network interfaces of instances and clusters | None, and no field more in the read mask |
| OCI | `query <type> resources return allAdditionalFields` for VCNs, subnets, route tables, security lists, network security groups, internet, NAT and service gateways, local peering gateways, remote peering connections, DRGs and their attachments, IPSec connections, virtual circuits, CPEs, load balancers, network load balancers, network firewalls, DNS zones, VNICs and instances | One search for each of those types the tenancy holds, each to its last page; a search network exposure already made is not made again. For local peering gateways, remote peering connections and DNS zones, of which the search returns too little, one listing more through the Networking or DNS API in each compartment that holds one (two for DNS zones, one a scope) |

Each network resource carries `network_kind`, one of `Network`, `Subnet`,
`Route table`, `Route`, `Peering`, `Gateway`, `Transit hub`, `Firewall`,
`Rule set`, `Load balancer`, `Private endpoint` and `DNS zone`. Beside it:

- A network: `network_address_ranges`, `network_subnet_count`,
  `network_workload_count`, `network_peer_networks` with the state of each,
  `network_connection_state` (the state furthest from connected among its
  peerings), `network_peering_scope`, `network_environment_crossing` and
  `network_cross_environment_peers`. Two networks cross environments only when
  each states one in its own `environment` or `env` tag and they differ; a
  network that states none says `Not known`, never `Same environment`.
- A subnet: its ranges, `network_name`, `network_route_table`,
  `network_default_route` (where `0.0.0.0/0` leads: a gateway type, a transit
  hub, a peering, a virtual appliance, `System route`, `Blackhole` for an AWS
  route whose target is gone, `None`, or `Not reported` when no route table
  was read for it), `network_rule_sets` and `network_workload_count`. A
  default route of the subnet's table comes first. Without one an Azure subnet
  says `NAT gateway` when it has one and else `System route`; a route of the
  table to `Internet` still leaves through the subnet's NAT gateway. Google
  Cloud's default route is the one of lowest priority that applies to every
  instance, not the first listed; one for tagged instances alone is said only
  when there is no other.
- A route table: `network_route_count` and `network_routes`, the first 20
  routes as destination and next hop, in sorted order.
- A gateway: `network_gateway_type`. A rule set: `network_inbound_rule_count`
  and `network_outbound_rule_count`, never a rule. A load balancer:
  `network_load_balancer_scheme`. A private endpoint: `network_private_service`.
  A DNS zone: `network_dns_zone_name`, `network_dns_visibility` and
  `network_dns_record_count`.
- Any other resource that sits in a subnet: `network_subnets` and
  `network_name`.

`network_workload_count` counts the resources read in the same run that sit in
the subnet or network, load balancers and private endpoints among them. Zero
means none that the inventory lists, not that nothing runs there.

The root of each tree carries `network_read_status`: `Reported` when every part
was read, `Partly reported` when a read was refused or failed, or a list was cut
at its bound, and `Not reported` when no network resource was read at all;
`network_unread` names what is missing. A read the identity is refused never
fails the source. Any other error from AWS fails the source for the run, as
a failed listing of resources does, except a service other than EC2 that has
no endpoint in a region, which is unread there, and a zone or firewall deleted
between its listing and its detail read, which stays as listed. An AWS
resource type that was not listed whole (refused, cut at its bound, or without
an endpoint) is also named to the aligner: the components Ardoq holds of it
are kept and marked as not read, never orphaned or deleted for being absent.
That is said of the region's own tree: a type refused in one region spares
nothing in a region that listed it whole. An Azure virtual network with more
than 3,000 subnets names the subnet type for the whole source, so a subnet
beyond the bound is not taken for deleted: until that network's subnets are
listed whole again, no subnet is deleted in any network of the subscription.
A network's subnets are records of their own and are not kept inside the
network's catalogue record, which stays far below the length a catalogue line
may have at 3,000 subnets.

Which region a component belongs to is read from the sync's own records (the
source's last Bronze copy and the run's state), never from where the
component stands in Ardoq. A component is taken for gone only when those
records place it under a region that listed its type whole this run; one they
cannot place is kept, in Ardoq and in Bronze alike. A component is known by
its name as read, never by the name it was pushed under, so of two firewalls
of one name, the one a region that listed whole no longer holds and its
namesake in a region that is refused are both kept while the refusal lasts.
A component Ardoq knows by a name qualified because of a namesake,
`<name> (<parent's name>)`, is never one of the names as read: it is kept,
saying it was not read, while any region of its source is refused its type,
whether its resource is gone or not, and goes after the grace period once
every region has listed the type whole. Moving a region's top component under
a parent of your own, or renaming it, therefore deletes nothing. The Bronze
copy keeps the record of a component found gone, with `found_gone_since`,
until Ardoq has deleted a component of its type and name or the region lists
it again, so a run that could not tell what is gone does not keep the
component for good; the aligner says what it deleted by type, so a deletion
of another type under the same name takes no such record. The canonical
model, drift and the product diagrams leave such a record out. A run with
the aligner or orphan deletion off keeps none, so nothing grows while a
refusal lasts; the record of a source that is no longer configured is
dropped.

The records are used only while they are what the last push left. For a
source that says per region what it read, the run's state keeps a digest of
its Bronze copy, whether the last push left that copy, and the records found
gone it vouches for (`tree_copies`); any other source keeps none. When the
copy cannot be read, when a run pushed the tree without writing it (a
deletion breaker held the source back, or the copy could not be kept), or
when the copy is another than the digest names (a Bronze copy restored
without the state, a state reset, the first run after an upgrade), every
component of a type that was not listed everywhere is kept, what earlier runs
found gone is forgotten, and the run warns that the last Bronze copy is not
used. Deletion under the regions that listed whole resumes with the run after
one that wrote the copy and pushed; a component that went missing during such
a run stays until its type is listed in every region again. A job that is
stopped leaves no copy trusted: as soon as a source's Bronze copy is written,
the saved state says that it is not yet trusted, and the run's own save
trusts it once the tree was pushed, at the cost of one more read and write
of the state file a run for each such source. A tree that would be pushed
without its Bronze copy first has the saved state say so, and is not pushed
when that write fails. A volume restored whole, state and Bronze together, is
not detected: after restoring it, reset the sync state, or the sources
restored, before the next run. Reset it as well after rolling back across
the release that keeps this record.

A network's `network_peer_networks` lists every peer with its state, the ones
the tree does not hold among them: an AWS VPC of another account or region by
its ID, an OCI gateway elsewhere as "another network". A peering that is
`Disconnected` draws no `Peers With` reference and no environment crossing. A
VPC peering that is deleted, rejected, failed or expired stays in EC2's
listing for two hours to two days; it is not a component.

A reference of the model that no longer holds is deleted. After a cloud's
tree is pushed, a reference of the five types below between two of that
source's components which the tree no longer states is removed, so a peering
that was deleted, or asked for and rejected, leaves no `Peers With` behind.
That happens only for a tree read with no gap that could hide such a
reference: a refused or cut listing of peerings leaves `Peers With` alone, one
of transit gateway attachments `Attached To`, a list cut inside a resource
all five, and a source held back or a tripped deletion breaker everything.
References to or from another source's component, of any other type, or of a
component carried from an earlier read are never touched. At most 1,000 go in
a run; a run that removed any logs how many went for each source and audits
`sync.tree_references.removed`.

Only a reference the sync itself wrote is removed, and only after two whole
reads in a row. The description of each reference of the five types ends with
`Source: <source> | Synced reference`; a reference without that line was
drawn by hand or by another tool, is never deleted, and is counted in the
audit event `sync.tree_references.by_hand`. The mapper writes the line only
for the four clouds; another source's relationship of the same type is
written as it always was. The first whole read that does not state a reference adds
`Not stated since <day>` to its description and leaves it; the next whole
read that still does not state it deletes it, and a read that states it again
restores its description. A reference drawn by hand between the same two
components and of the same type as one the tree states is that reference: the
push takes it over. The clean-up does not run while
`feature.model_aligner.enabled` or `feature.aligner_orphan_deletion.enabled`
is off. None of the five `CLOUD_NETWORK_REFERENCE_TYPE_*` settings may equal
another reference type setting: `ARDOQ_REFERENCE_TYPE_CONTAINS`,
`ARDOQ_REFERENCE_TYPE_CONNECTS`, `ARDOQ_REFERENCE_TYPE_CONFORMS_TO`, the type
of another source's relationship or link, or another of the five; the
settings refuse to load if one does.

Four limits of that line, each on the side of keeping a reference. One that a
run with the model on wrote before the line existed, and that no tree states
any more, is never removed and is counted as drawn by hand until somebody
deletes it in Ardoq. A person who copies the line exactly into a reference
they drew makes it the sync's to remove. A description cut at a length limit
loses the line, and the reference is then left. And changing a reference's
description by its ID, which marks one `Not stated since <day>`, is tested
against a fake Ardoq and has not been run against a live tenant.

References join the model: a resource is `Located In` its subnet and a subnet
in its network; a network `Peers With` another; a gateway, a peering, a private
endpoint or a DNS zone is `Attached To` its network; a subnet or a route table
`Routes Through` the gateway, hub or peering its routes name; a subnet is
`Governed By` its rule sets. Each reference type has a setting
(`CLOUD_NETWORK_REFERENCE_TYPE_*`), a numeric ID or a label, defaulting to the
name. In Ardoq a network, subnet, route table, peering, gateway, transit hub,
private endpoint and DNS zone become the component types `Network`, `Subnet`,
`Route Table`, `Network Peering`, `Network Gateway`, `Transit Hub`,
`Private Endpoint` and `DNS Zone`; a load balancer, a firewall, a rule set and
a route keep the type they had. A resource that was a component before the
flag is the same component after it, with a new type; where the workspace has
not been given the new types yet, it keeps the type it had until it has.

The flag adds components in two clouds. AWS had none of the network, because
Cloud Control lists no network type: each VPC, subnet, route table, peering,
gateway, endpoint, security group, network ACL, hosted zone, Direct Connect
resource, firewall and transit gateway attachment is a new component under its
region, beneath a type component for its kind, and a transit gateway
attachment carries no `network_kind`. Each is named by its identifier
(`vpc-...`, `sg-...`), never by its `Name` tag; a hosted zone and a Direct
Connect resource are named `<name> (<identifier>)`. Azure gains a component
for each subnet, a sibling of its virtual network under the same parent, named
`<network>/<subnet>`. Google Cloud and OCI gain none.

A DNS zone's component is named by its domain, in AWS with the zone's ID after
it. The catalogue lists the fields that hold an address range
(`ADDRESS_BEARING_ATTRIBUTES`) or a host name (`HOSTNAME_BEARING_ATTRIBUTES`)
and the kinds whose name is one (`HOSTNAME_NAMED_KINDS`), for whatever masks
them outside production: the name of a `DNS zone`, and so the `resource_name`
of its row in the Gold view, is masked with those fields.

The use case `UC-25`, "Cloud Network Topology and Connectivity", holds for each
cloud the reports "Network Topology", "Networks and Subnets Without Workloads"
and "Peerings Across Environments", a viewpoint for each cloud and the
cross-cloud viewpoint "Cloud Network Topology". The Gold view
`vw_cloud_network_current` holds one row for each resource the model said
something of in the newest batch of its cloud; it holds address ranges, so it
is granted with the exposure views to the restricted readers only.

The AWS identity needs these read-only actions for the network model, beside
what it already holds: `ec2:DescribeVpcs`, `ec2:DescribeSubnets`,
`ec2:DescribeRouteTables`, `ec2:DescribeVpcPeeringConnections`,
`ec2:DescribeInternetGateways`, `ec2:DescribeNatGateways`,
`ec2:DescribeTransitGateways`, `ec2:DescribeTransitGatewayAttachments`,
`ec2:DescribeVpnGateways`, `ec2:DescribeVpnConnections`,
`ec2:DescribeCustomerGateways`, `ec2:DescribeVpcEndpoints`,
`ec2:DescribeSecurityGroups`, `ec2:DescribeNetworkAcls`,
`directconnect:DescribeConnections`,
`directconnect:DescribeDirectConnectGateways`, `route53:ListHostedZones`,
`route53:GetHostedZone`, `network-firewall:ListFirewalls` and
`network-firewall:DescribeFirewall`. Without one of them that part of the model
says `Not reported`. The Azure, Google Cloud and OCI identities need nothing
more than they hold. The shipped least-privilege policy of the AWS source
(`examples/sample-estate/aws/reader-policy.json`) holds the twenty in a
statement of their own, `NetworkMetadataRead`; a reader made from an earlier
copy of it needs them added before the flag is switched on.

The observed connections (ADR 0080) need, on AWS, `logs:StartQuery` and
`logs:GetQueryResults` on the log groups named, and `logs:StopQuery` and
`ec2:DescribeNetworkInterfaces`, which take no resource: the statements
`FlowLogQuery` and `FlowLogInterfaces` of the same policy. On Azure they need
Log Analytics Data Reader on each workspace named, which a condition can narrow
to `AppDependencies`, `AppRequests` and `NTANetAnalytics`. On Google Cloud they
need `roles/bigquery.jobUser` on the project and `roles/bigquery.dataViewer` on
each linked dataset, and on OCI `read log-content` where the logs are
(ADR 0087).

OCI's resource search returns no detail of a local peering gateway and no
scope of a DNS zone. For local peering gateways, remote peering connections and
DNS zones the connector therefore lists the type through the Networking or the
DNS API, in each compartment that holds one: at most 50 compartments a type and
20 pages of 100 a listing. It keeps of a peering its VCN or DRG, its peer, its
state and whether the peer is in another tenancy, and of a zone its scope, so
two VCNs joined by local peering gateways are joined by a `Peers With`
reference and a zone says `Public` or `Private`. A group that may
`inspect all-resources` in the tenancy may make the three listings. One that is
refused or fails is named on the root, and what it would have said stays
`Not reported`. A DRG is joined to its VCNs through its attachments, which the
search returns whole.

Bounds: 200 entries read of any list inside one resource, 500 routes of one
route table, 3,000 subnets made beside one Azure virtual network (Azure's own
limit, so a network within it is never cut), 200 peers of
one network, 20 names shown in one field, 256 characters a name and 1,000 a
field. A list cut at a bound, inside a resource or of resources, is named in
`network_unread`, and the root then says `Partly reported`.

**Network exposure (ADR 0049).** With `feature.network_exposure.enabled` on,
the Azure, AWS, GCP and OCI connectors say on every resource of their tree
whether the internet reaches it. Nothing is written to a cloud, and no IP
address, or anything derived from one, is kept: a resource is named by its
name and a rule by its ports.

| Cloud | Read from | Requests more |
| :--- | :--- | :--- |
| Azure | The `properties` of the Resource Graph response already held: public IP addresses and what they are attached to, network security groups and their inbound rules, network interfaces, load balancers and application gateways with their front ends and backends, virtual machines and the interfaces they name, scale sets, and `publicNetworkAccess`, `networkAcls.defaultAction` and `allowBlobPublicAccess` of a platform service | None |
| AWS | The properties Cloud Control returns for instances (`PublicIp`, `PrivateIp`, `Ipv6Addresses`, security groups), databases (`PubliclyAccessible`), load balancers (`Scheme`) and buckets (`PublicAccessBlockConfiguration`), and the listing of `AWS::EC2::SecurityGroup`, `AWS::ApiGateway::RestApi` and `AWS::ApiGatewayV2::Api` | Three listings a region and one read for each security group and each API |
| GCP | The resource document of the Cloud Asset search page already held: firewalls, instances and their IPv4 and IPv6 access configurations and network tags, forwarding rules, addresses, Cloud SQL instances, buckets and clusters | None, and no field more in the read mask |
| OCI | `query <type> resources return allAdditionalFields` for `instance`, `vnic`, `subnet`, `securitylist` and `bucket` | Five searches, each to its last page. A VNIC is matched to its instance in memory; the record keeps the instance's identifier |

Each resource carries `internet_exposure`:

- `Internet exposed` when it states a public endpoint, when a public
  application gateway fronts it (the gateway calls it, whatever its security
  group admits), or when a public address or a public entry point leads to it
  and a rule set that governs it allows the whole internet in.
- `Not exposed` only on evidence: it states no public endpoint; or its network
  interfaces were read and show no public address, and no door of its tree is
  open; or every rule set that governs it was read whole and none allows the
  whole internet in.
- `Unknown` in every other case: an empty document, a list cut at its bound
  (200 keys or rules; 1,000 rules of an Azure security group), a rule nobody
  understood, a rule set not read.

A door of a tree is open when a public entry point passes traffic to back ends
the inventory does not tie to it (an AWS or Google Cloud load balancer, an API
gateway, an Azure API Management service or front door, an OCI load balancer),
when a public address is attached to something that was not read (a firewall,
a bastion), or when a kind of entry point could not be listed. No resource of
that tree is then `Not exposed` for want of a public address.

The evidence has to be whole. A resource with several interfaces is judged on
each: every interface it names or counts was read and is tied to it, and each
one that holds an address or is fronted has a rule set of its own, read whole.
An IPv6 address is an address. An AWS instance is never `Not exposed` for want
of an address, because a Classic Load Balancer, an accelerator and a
distribution's origin are not listed; with an address its security groups
decide. A Google Cloud instance on another project's network (a Shared VPC),
and an OCI instance with an interface that was not tied to it, say `Unknown`.

A source is the whole internet when it is a range of prefix length zero,
however written (`0.0.0.0/0`, `::/0`, `0::/0`), or the cloud's word for it. A
private range opens nothing. Any other source (a public range, half of the
internet, a service tag, a prefix list) is neither counted as open nor kept,
and its rule set counts as not read whole. Every inbound rule of an Azure
security group is weighed in priority order; a deny closes the ports it names
only when its source is the whole of an address family and its destination is
every destination, and nothing when it names source ports; an allow that names
no destination port, and two rules of one priority, leave the group not read
whole. An exposed resource also carries
`exposure_path` (`Internet -> entry point -> resource`, by name),
`exposure_entry_points`, `exposure_open_ports` (such as `tcp/443, tcp/80`, or
`all`; at most 20) and `exposure_source_range`. Every resource carries
`exposure_role`: `Resource`, `Entry point`, `Public address`, `Rule set` or
`Network attachment`. A resource that names an application by its dog-tag
carries `application_internet_exposure`, the worst state among the resources of
its tree that name the same application, and `exposure_application_criticality`,
the business criticality of that application, to rank the exposure reports by.
The criticality is the one the ServiceNow Business Application holding the
dog-tag states in the same run; it is left empty, never assumed, when the run
holds no ServiceNow tree, when no application or more than one holds the key,
and when the application states none.

A tree in which anything is reached gains one node, `<root>#internet` of type
`InternetBoundary`, connected to each attached public address and each resource
or entry point that is open by itself; a public address and an exposed entry
point are connected to what they lead to. The mapper sends each connection as a
`connects` reference. The fields are written while the tree is built, so the
Bronze copy and the Unity Catalog read model hold them too.

An AWS exposure type whose listing is refused or unsupported, and an OCI search
of one type that fails, is logged and left out: the source does not fail, and
what it would have judged says `Unknown`; when the type is an API gateway, so
does every instance of the region without a public address. Any other failure
of an AWS listing fails the source as for every type. Not judged, and so
`Unknown`: a bucket whose public access is not blocked outright, a platform
service that says nothing of its network or whose firewall lets address ranges
in, a Cloud SQL instance with a public address open to some networks, a Google
Cloud instance with an address and no open rule (firewall policies are not
read), an OCI instance in a tenancy that holds a network security group, and
the targets behind an AWS, Google Cloud or OCI load balancer. A network ACL and
a web application firewall are not read; each can only narrow what a security
group opens, so `Internet exposed` can overstate and `Not exposed` cannot.

In Ardoq the feature is the product `exposure`, which the flag switches on as a
ServiceNow product is switched on (ADR 0032): the eight fields, the `Internet`
component type, the four reports and the use case `UC-18` are asked of a tenant
only with the flag on, and `ardoq.readiness.servicenowProducts` of the
bootstrap takes `exposure`.

## 6. Mapping to Ardoq and pushing

`ArdoqModelMapper` (`src/ardoq_sync/sync/mapper.py`) turns a tree into batch
operations.

- **Once each:** a batchId is defined by one component operation; a node the
  tree holds twice is skipped with a warning, though the references only it
  declares are kept. A reference is sent once per source, target and type, and
  a node never references itself.

- **Component type:** `TYPE_REGISTRY["<source>_<resource_type>_<depth>"]`, then
  for a node with a C4 level `["<source>_<c4Level>_<depth>"]` and
  `["<source>_<c4Level>"]`, then `["<source>_<depth>"]`. A type name is converted to an ID through the live
  metamodel. With no match, `ARDOQ_COMPONENT_TYPE_ID` is used. A type the
  workspace metamodel does not contain is replaced by
  `ARDOQ_FALLBACK_COMPONENT_TYPE_ID`. If the metamodel cannot be read, the push
  goes ahead without the check. The metamodel's `componentTypes` may be a list
  of type objects or an object keyed by type ID; type names resolve in both.
- **Fields:**
  - Extra fields are flattened one level, so `tags.Owner` and `Owner` both
    resolve, and mapped through `ATTRIBUTE_REGISTRY`.
  - The built-in `ATTRIBUTE_REGISTRY` maps every attribute below to a field
    (`src/ardoq_sync/default_registries.py`, ADR 0031); a published entry
    renames one, and a pattern attribute a published entry maps to nothing is
    left out.
  - `c4_level`, `technologies` (declared names, sorted and joined), the stamped
    `technology_product`, `technology_product_id`, `technology_category` and
    `technology_vendor`, and the hydrated `runtime_provider`,
    `runtime_resource_id`, `runtime_resource_name` and `runtime_region` are
    registry sources too; an extra field of the same name wins.
  - An architecture element's own `nfr_tier`, `nfr_rto_minutes`,
    `nfr_rpo_minutes` and `nfr_multi_zone`, its `technology_catalog_status`, and,
    once its policies were evaluated, `policy_violation_count` and
    `policy_violations` (0 and empty without findings) are registry sources too,
    behind an extra field of the same name (section 10).
  - Every node except an architecture repository's risks, patterns and
    technology catalogue offers `data_quality_score` (0 to 100: the share of its
    expected attributes present, an UNSPECIFIED criticality or UNCLASSIFIED
    sensitivity counting as missing), `data_quality_status` (`Complete`,
    `Incomplete` from 50, `Critical Gap` below) and `missing_required_fields`
    (the missing names, sorted), behind an extra field of the same name. A node
    is expected to have an owner, a criticality and a sensitivity; a cloud or
    VMware node, or a deployment or infrastructure node, a region too; an
    architecture element its C4 level and technologies
    (`src/ardoq_sync/sync/node_quality.py`, ADR 0020).
  - Each run stamps posture on the nodes it pushes, after the Bronze copy and
    never over a field the node already carries (`src/ardoq_sync/sync/posture.py`,
    ADR 0031): `drift_status` (`In Sync`, `Phantom`, `Configuration Drift`,
    `Resiliency Drift`, `Not Observable`) and `drift_summary` (at most 500
    characters) on runtime-bound architecture nodes, compared with the run's own
    cloud and VMware trees; `dog_tag_status` (`Valid`, `Missing`, `Malformed`) on
    types that carry an APMnnnnn or TRMPnnnnn tag; `ai_governance_posture`
    (`Governed`, `Shadow AI Candidate`, `Unapproved AI`, `High Risk Review`) on
    AI components, a cloud AI product being a shadow candidate only in a run whose
    ServiceNow tree holds AI records and none of them names it;
    `lifecycle_posture` (`Supported`, `Approaching End of Support`, `Past End of
    Support`, `Past End of Life`, `Disposed`) on a node with an end-of-life or
    end-of-support date, and `vr_exposure_posture` (`Clean`, `Managed Within SLA`,
    `SLA Breached`, `Deferred Risk`, `Critical Unpatched Exposure`) on a node with
    a Vulnerability Response remediation status (ADR 0032). A posture that
    cannot be worked out is logged and left unset.
  - `Survey_Owner_Email` is the first of `Owner`, `OwnerEmail` and `tags.Owner`
    that is a valid email address.
  - `Business_Criticality`, `Data_Classification`, `DR_Plan_Verified` and
    `Architecture_Notes`, the fields an Ardoq survey asks people for, are never
    published, whatever the registry maps; one warning per batch names them.
  - `Inherent_Risk_Score` and `Residual_Risk_Score` are 3 if
    `Application_Criticality` or `Data_Sensitivity` contains "high", tier 1 or
    restricted, 2 if either contains "medium", tier 2 or confidential,
    otherwise 1. A tier counts as a whole number (not "tier 10") and a
    classification as a word no prefix negates (not "unrestricted").
  - Registry fields that collide with `rootWorkspace`, `typeId`, `name`,
    `description` or `parent` are dropped.
  - Every field is sent in the component body's `customFields`, as Ardoq's Batch
    API takes custom fields (ADR 0024).
  - Before a push the client reads the workspace context
    (`GET /api/v2/workspaces/{id}/context`) once per run
    (`src/ardoq_sync/field_model.py`). A field is sent only where the
    component's type holds it and it is neither calculated nor read-only; any
    other is left out with one warning per batch. Every `ATTRIBUTE_REGISTRY`
    target and `Survey_Owner_Email` and the two risk scores are the sync's own:
    where the type holds one and the node supplies no value, it is sent as null,
    so Ardoq empties it, unless `feature.clear_unsourced_fields.enabled` is off.
    Survey answer fields are never sent.
  - When the context cannot be read, fields are sent unchecked and nothing is
    emptied, except the built-in default `ATTRIBUTE_REGISTRY` entries a published
    registry does not restate: their fields wait until a workspace model confirms
    them, with one warning per batch.
- **Description:** the node's description followed by
  `Source: <source> | Type: <type>`. That provenance line is how the aligner
  knows a component is its source's own.
- **Identity:** a component matches on workspace and name. Nodes of one tree
  that share a name are renamed before the push to `<name> (<parent's name>)`,
  with `[<8 hex digits>]` of a digest of the node ID added when that is still
  not unique; the names depend only on the tree, so they are the same on every
  run. When a namesake comes or goes the tree names a node otherwise, and the
  run renames its component in place by its `_id`, in the environment it
  reads and in the primary, from the record of what the last push named each
  node (`pushed_names` in sync state, ADR 0069). Every other environment is
  pushed by name: the node makes a new component there and the old one ages
  out. A resource its source renamed is a new component, as before. A name too long
  for its digest ends between two words. The batch ID is the node ID. An ID longer than 128 characters, or one
  with a space, is sent as its first 115 characters and 12 hex digits of its
  SHA-256, so IDs that differ only at the end stay distinct.
- **References:**
  - Contains, from each parent to its child.
  - Connects, for each entry in `connections`.
  - The declared type, for each entry in `relationships`.
  - ConformsTo, from an element bound to a pattern to its building-block node.
  References whose other end is outside the tree are dropped and logged. All
  components are sent before any reference.

The Ardoq client (`src/ardoq_sync/sync/client.py`) sends the batch to one
environment; `ArdoqMultiClient` (`src/ardoq_sync/sync/multi_client.py`) fans it
out to every environment, and `CrossWorkspaceLinkReconciler`
(`src/ardoq_sync/sync/link_reconciler.py`) plans the cross-workspace links.

- **Batch requests.** Requests go to `/api/v2/batch` in chunks of 100. A chunk
  repeats the defining operation of any batch ID it refers to that an earlier
  chunk defined. Chunks are 1 second apart.
- **Reads.** Components, references and workspaces are read 1000 per page, up
  to 1000 pages. The metamodel comes from `/api/v2/models/<id>`, falling back to
  `/api/model/<id>`, and is cached per workspace.
- **Mapper per environment.** Each environment builds its operations with a new
  mapper and its own metamodel, so parallel environments never mix type IDs.
- **Workspace IDs per environment.** An environment that is its own Ardoq
  organisation knows each workspace by its own ID, `<setting>_<priority>`. The
  sync keeps the configured IDs; each environment's client resolves them in every
  request, on copies of the operations, and a conflicting override stops the run
  at start-up (`docs/ardoq_sync_config_management.md`, section 4).
- **Fan-out.** The highest-priority environment is pushed first and alone; if it
  fails, the run fails. The others are then pushed in parallel, three attempts
  each with 1 s and 2 s waits. An environment that fails all three logs `DRIFT
  ALERT` and is reported as `drifted`. Reads always go to the primary.
- **Cross-workspace links.**
  - Each environment matches both ends by lower-cased name and component type.
  - It creates the missing references and keeps existing ones.
  - It deletes stale references only when every declared link matched exactly
    one component at each end.
  - Repository links must name a repository in the synced GitHub organisation.
  - Threat-model links must name a component that IriusRisk returned in this run.
  - Threat-engine links run from an IriusRisk knowledge-base threat to the
    matched resource; the managed targets are the components the reconciled
    cloud sources pushed, so links to another source's resources in the same
    workspace are left alone (section 8).
  - Runtime links run from a runtime-bound deployment or infrastructure node to
    the AWS, Azure, GCP, OCI or VMware component it is, with
    `feature.architecture_runtime_links.enabled` and a numeric
    `ARCHITECTURE_RUNTIME_REFERENCE_TYPE`. Only providers whose tree the run
    pushed are reconciled, and only to their own components; a binding the
    provider's tree lacks blocks stale deletion in that workspace, and a run
    whose architecture tree was not pushed changes none (section 10).
  - The result is audited as `cross_workspace_links.reconciled`.
- **Orphans.** The model aligner logs every component the tree lacks. A
  component is the source's own when its last provenance line names the source,
  or the retired `ThreatEngine`. IriusRisk knowledge-base components belong to
  `IriusRiskLibrary`, including those an earlier release published as
  `IriusRisk` with a `Threat`, `Weakness` or `Countermeasure` type, so the
  IriusRisk threat-model tree in the same workspace never deletes them.
  - An own orphan is marked in sync state and deleted, by ID in every
    environment, once it has been missing for 7 days; a returning one is
    unmarked.
  - If more than 20% of the source's own unmarked components go missing in one
    run, nothing is deleted and `aligner.deletion_breaker.tripped` is audited.
  - A component of a type ServiceNow held rows back of is neither marked nor
    deleted (ADR 0085). ServiceNow leaves out the rows the account may not read
    and still counts them. A table with fewer rows than counted keeps every
    component of the types it gives; a short table of a configuration item class
    keeps every type but those known to have been read whole, since the class of
    the missing row is not stated. It has no flag and no age limit.
  - Other sources' components in a shared workspace, and components people
    added, are never deleted.
  - Threat-intelligence components (`ThreatIntel`) the tree no longer carries
    are removed with the source's orphans only when every enabled provider was
    asked and none reported an error, and no other connector pushes a tree to
    that workspace.
  - The components a tripped breaker held back are kept in sync state. If the
    removal was deliberate, `--operation accept_orphans` with the workspace, the
    source and the confirmation marks them, audits `aligner.orphans.accepted`,
    and they are deleted 7 days later unless they return.
  - `feature.aligner_orphan_deletion.enabled` (on) can turn deletion off, and
    `feature.model_aligner.enabled` (on) that of the design comparison's records
    too. With either off, links no longer stated are kept as well, every other
    protection holds, each run says so (`aligner.deletion.off`), and the seven
    days start over (ADR 0088).

### Environment masking

With `feature.environment_masking.enabled` (ADR 0061), each configured Ardoq
environment that is neither UAT nor production stands behind a
`MaskedEnvironmentClient` (`sync/masked_client.py`), and everything the fan-out
sends it from the model passes through it just before it is sent.

- **What is replaced.** A component's name, by the kind its source and resource
  type have in `masking/classification.json`; its description, with the mail
  addresses, project IDs, OCIDs, IP addresses, hosts (an estate's labels
  under a vendor's tenant suffix included), costs, distinguished names,
  accounts with their domain, URL users, Kubernetes service accounts and home
  directories' accounts in it replaced, encoded forms included, and its UUIDs
  and account IDs shown by their last four characters
  (`masking/text_patterns.py`, `masking/public_domains.py`), cloud
  resource identifiers losing their names, and every name of the same tree
  replaced by its pseudonym (`masking/names.py`), its other words kept as
  written so that DEV and QA stay readable; each field, by the kind of the attribute the registry maps to it;
  and the identifiers a batch names its own components by, which are cloud
  resource IDs. The provenance line of a description is kept, since ownership
  is read from it.
- **Pseudonyms.** HMAC-SHA256 of the value with the deployment's key
  (`ARDOQ_MASKING_KEY`, made by the bootstrap's `--ensure-masking-key`), cut
  to a form that keeps the value's shape: a name, a mail address, an
  identifier, an IP address. A cloud account, subscription or tenant ID in a
  field or in text is shown by its last four characters (`********9012`,
  `********-****-****-****-********950e`), and keeps a keyed pseudonym where
  it is a component's name, so two that end alike stay two components. A
  cost is scaled by one secret factor. The same
  value gives the same pseudonym on every run, in every masked environment of
  the deployment and in its published views; another deployment, with its own
  key, gives another.
- **Fail closed.** A field, a source or a resource type the classification
  does not name is masked, and so is a key of an evidence envelope nobody
  listed, with everything under it. Two names of one workspace that share a
  pseudonym are pushed under a longer one each (`ardoq.masking.qualified`),
  in a tree and in a flat catalogue. A kept name is kept as text, so an
  address, an account or a host written into it is replaced, and so is the
  masked name of another component of its tree; a Lakebase
  copy of a masked deployment is made from the masked rows, never from a
  view.
  The run stops before any push when the feature is on and no environment it
  can mask is configured (`masking.environment.refused`), when a masked
  environment has no key, when the key is malformed, when it is not the key
  the sync's state says the pseudonyms were made with, and when the masking of
  Ardoq, of the read model and of the canonical job's views disagree
  (`masking/agreement.py`, `masking.agreement.refused`). A canonical job that
  runs on its own refuses for itself before it refreshes a view
  (`canonical/masking_agreement.py`, `canonical.masking.refused`): against
  what the sync recorded of its masking where the job masks, and against
  unmasking a view it was not told to where it does not. A deployment that
  masks nothing reads and writes nothing for either check.
- **A masked environment may be the only one.** The pseudonym of a name is
  worked out from the name and the key, so a run finds each component of its
  model under its pseudonym without any record of the pairs: the masked client
  serves the aligner what the environment holds under the model's names
  (`held_as_modelled`), and the run compares, updates, marks and deletes as it
  does anywhere. A name the model no longer holds cannot be worked out, so
  such a component is handled under the name it is held by, which is the same
  in every masked environment of the deployment. Where an environment that
  holds real names is configured too, the run reads that one. Where a list of
  bare names reaches an environment (the orphans to delete, the components to
  mark as unread), every form a name can be held under there is looked for.
- **Switching.** Before each push, a component the source owns that is held
  under the other form of its name, masked or real, is renamed in place by its
  ID, in atomic batches, and `ardoq.masking.renamed` is audited with a count.
  Where both forms exist, the push updates the right one and the other is
  deleted once it holds no component. This runs in both directions on every
  push, so nothing is left twice and a half-done switch is finished by the next
  run.
- **State.** The state each such environment is in (`masked`, `unmasked`,
  `reverting`) is kept with the sync state under `environment_masking`, with
  the fingerprint of the key; a run that sees it change audits
  `ardoq.masking.state_changed` with the environment's label. Every name
  a masked tree holds is kept in a file of its own beside the sync state
  (`masking_departed_names.json`), by workspace and source: a digest of the
  name under the key, its pseudonym and its number of words, and no real
  value (51 to 75 bytes a name, 19.5 MiB for 100,000 nodes with three name
  fields, at most 1,000,000 names and 128 MiB). It is written before each
  masked push that brings a new name. A name on record that the tree no
  longer holds has
  left, and a run of words of the tree's kept names, descriptions and
  free-text fields is replaced by its pseudonym only when the digest of that
  run is the one on record (`masking/departed.py`); nothing is read back
  from an environment to decide it, so an environment masked again, or added
  later, is sent the same. The text fields are read as they are sent, from
  the operations of the push. No entry and no part is dropped for its age
  and no reset of the state touches the record: only a change of key
  discards a part of it, and only `--reset-masking-names` removes it. A full
  record makes room from the names that left and that no text named in the
  last whole run, nor the text of the tree being pushed, and where they are
  too few the masked push is refused
  (`ardoq.masking.withheld`), as it is where the record cannot be written
  or is not provably whole: unreadable for any reason but that none was
  ever written, malformed in any part, gone, or older than the count of its
  writes that the sync state keeps (`masking_names_generation`). Nothing is
  sent with a record that is incomplete, and a deleted file is never taken
  for a first run. A record another process wrote over this run's is found
  after the fact, before the next write and at the end of the run, whose
  state then refuses the next run's masked pushes (`record_replaced`): a
  volume offers no exclusive create, so this is detection, not prevention. The names a source has on record are looked up in every
  workspace it is pushed to, and are written down while every environment
  is unmasked too. A read that comes back empty, partial or failed dates
  and drops nothing.
- **Turned off.** With the flag off, an environment the state says holds
  pseudonyms is renamed back in place by the next run of each source
  (`reverting`), and the state is cleared after a whole run without a failure.
  Nothing is made twice, however often the feature is turned on and off.
- **What is not masked.** Backup, restore, purge and the readiness check act
  on what an environment holds and are given its own client: a backup of DEV
  holds DEV's pseudonyms, and restores them. Reference types, component types,
  workspace names and the names of fields are not values and go as they are.
  A person's name inside free text cannot be found and stays. Plain
  attributes and the shape of a tree go as they are, so a masked environment
  is pseudonymised and not anonymous (ADR 0061, "Consequences").
- **Unity Catalog.** With `READ_MODEL_MASKING_SECRET_SCOPE`,
  `READ_MODEL_MASKING_SECRET_KEY` and `READ_MODEL_UNMASKED_GROUP`, the
  publisher writes the masked rows of every view into a table beside it, with
  SQL functions that give the same pseudonyms from a Databricks secret, and a
  view with a sensitive column serves those rows to everyone outside the
  group (`masking/views.py`, `UnityCatalogSemantics.refresh_view` and
  `materialise_masked`). No view calls anything that reads the key: Databricks
  reads a secret as whoever runs the query, so a reader is granted the view
  and nothing else, and only the sync and the canonical job may read the
  scope. The platform reads its own views, so a publisher that is not itself
  a member of the group refuses to mask. Section 2 of the configuration
  guide lists what differs between a view and Ardoq.
- **The API and the MCP server** read only those views and work on masked
  data as on any other. An evidence envelope is published with its masked
  form beside it, its digest taken over that form (`masking/documents.py`,
  `store/evidence.py::with_content`), so a masked reader's `digest_valid` is
  true and the snapshot and readiness endpoints find their envelopes.
- **The key.** The bootstrap makes it (`--ensure-masking-key`) in Key Vault
  and in the secret scope, replaces it on `--rotate-masking-key` and writes
  the scope again from the Key Vault on `--repair-masking-key`; it is never
  printed, and is in no Terraform state.

Not verified against a live Ardoq tenant: the client is tested through the
fake Ardoq (`tests/test_masked_client.py`). The SQL, the masked rows and what
a reader with `SELECT` on a view can and cannot read were checked on a
Databricks SQL warehouse (`docs/testing.md`). The bootstrap's key commands
were tested against a fake Key Vault and a fake workspace, not live ones.

### Data stores

With `feature.data_architecture.enabled` on (ADR 0051), the tree of each source that
reads an estate's data stores (AWS, Azure, Google Cloud, OCI, Databricks,
Collibra, ServiceNow) is stamped after it is read and before it is pushed, by `stamp_data_architecture()`
(`src/ardoq_sync/data_architecture/stamps.py`), from the rules in
`src/ardoq_sync/data_architecture/rules.json`. No request is made.

- **What a data store is.** A resource whose type the rules name: object
  storage, relational and NoSQL databases, warehouses, file storage, caches,
  search indexes, Databricks catalogs and schemas, Collibra systems and data
  sets, and ServiceNow information objects and databases. A type is compared
  as its source writes it (`AWS-S3-Bucket` for `AWS::S3::Bucket`). A node that
  only groups the resources of its own type, as the AWS source's type level
  does, is no store, and a component an architecture repository declares is
  not judged.
- **Classification.** Every tag, label and stamped field the rules list is
  read, from `tags`, `labels`, GCP's `resource_manager_tags` and OCI's
  `defined_tags` by namespace. The most sensitive of `Public`, `Internal`,
  `Confidential` and `Restricted` that any of them states is believed;
  otherwise `Not classified`. The origin says which tag or field was believed,
  and where the levels stated disagree the store lists
  `Classification disagrees`. A value that names no level is not copied, and
  a level that is negated or part of a hyphenated word (`Not Public`,
  `public-facing`) states none.
- **Owner.** `Owner named` when a tag or field the rules list names one,
  otherwise `No owner`. A placeholder the rules list (`none`, `n/a`, `tbd`,
  `unknown`, `no owner`, `not set` and the like) names nobody, however it is
  punctuated or capitalised, and neither does a value without a letter. What
  the store states of its owner itself decides, a placeholder included; a
  Google Cloud tag the resource inherits counts only where the store states
  nothing. `managed_by` is not read as an owner.
- **Residency.** The jurisdiction of the store's own location; without one,
  of the nearest thing above it that states a location or is a region by its
  type (`Region`, `GCPLocation`). The name of anything else is never read as a
  region. Regions are listed whole, each under one jurisdiction, and a region
  whose name ends in a digit also matches its zones, one letter or a hyphen
  and one letter after it; anything else, an AWS local zone included, is
  `Unknown`. A short place name only Google Cloud uses (`ca`, `de`, `in`) is
  read on Google Cloud resources alone. An S3 bucket takes its region from its
  own regional host name and never from the client that listed it. A store
  that says it is `global` says `Global`, which is no jurisdiction; the level
  Azure and Google Cloud file a resource without a location under is not read
  as a location. A geo-redundant Azure storage account also names the region
  of its copy in `Data_Secondary_Region`, read from the
  `properties.secondaryLocation` Resource Graph already answers with, and is
  counted in the jurisdiction of both: a copy in another jurisdiction lists
  `Replicated to another jurisdiction`, a copy in a region the rules do not
  name lists `Residency unknown`, and neither is `One jurisdiction`. A store of
  AWS, Google Cloud or OCI replicated to another region says the region it is
  in alone: those sources keep nothing of where a replica is.
- **Attention.** `Sensitive data without an owner` for a `Confidential` or
  `Restricted` store with no owner, otherwise the first gap of
  `Not classified`, `Classification disagrees`, `No owner` and
  `Residency unknown`, otherwise `None`.
- **Holders.** Everything above a store says how many stores it holds, how
  many of them state no classification, the most sensitive classification
  among the rest and their jurisdictions. Every store below is counted, each
  once, a schema and the catalog that holds it both, and the two counts are
  over the same stores. The spread is `One jurisdiction`, `Several jurisdictions`,
  or `Not all known` when a store counted has no known jurisdiction.
- **Applications and flows.** A store that names its application says the
  same spread of that application's stores in the same tree. A connection
  between two stores not known to be in one jurisdiction is named on both,
  each with the other's jurisdiction, `Global` or `Unknown`. A tree is stamped alone, so
  reports group across sources by dog-tag.
- **No tag supplies a field.** Every store and holder carries each of its
  fields, with a value or with none, and a node with a tag named like a field
  of the stamps carries that field with none, so the mapper never publishes a
  tag's value as one.
- **Lineage.** The Databricks source asks
  `GET /api/2.0/lineage-tracking/table-lineage` once for each table, at most
  500, and connects each schema to the schemas its tables feed
  (`src/ardoq_sync/data_architecture/lineage.py`). Each schema says `Read`,
  `Partly read` or `Not reported`; lineage never fails the source.
- **Ardoq.** Nineteen fields, a report "Data Store Governance" for each of
  AWS, Azure, Google Cloud, OCI and Databricks, "Lakehouse Data Lineage", the
  viewpoints "Data Domain to Data Store" and "Lakehouse Lineage", nine
  broadcasts and the charts on the "CDO Data and AI" dashboard. The blueprint
  and the readiness check ask for them only while the flag is on, as for a
  ServiceNow product (the product `data`); with it off they are as before.

### Messaging and streaming internals

With `feature.messaging_internals.enabled` on (ADR 0062), the four cloud sources
say what is inside their messaging and streaming services, and
`stamp_messaging()` (`src/ardoq_sync/messaging/stamps.py`) links each tree
after it is read and before it is pushed. What is read, and from which
property, is in one rules file, `src/ardoq_sync/messaging/rules.json`. Only
metadata is read: never a message, a key, a connection string, the value of a
shared access policy or the definition of a schema.

- **Azure.** Resource Graph lists a namespace and nothing in it, so
  `AzureMessagingReader` (`src/ardoq_sync/messaging/azure_reader.py`) lists,
  with GET requests to Resource Manager as the identity the inventory is read
  with, an Event Hubs namespace's event hubs, their consumer groups and its
  schema groups, and a Service Bus namespace's queues, topics and their
  subscriptions. A namespace says its tier, capacity, zone redundancy, network
  access, Kafka surface, encryption and sign-in modes, the names and rights of
  its authorization rules, its geo-recovery pairing and its network rule set:
  the default action, how many IP and virtual-network rules it holds, public
  network access and whether trusted services pass, and never an address. An
  Event Hubs namespace also says each region it is replicated in with the
  replica's role, and, on the `Premium` and `Dedicated` tiers, each
  application group by name with the names of its throttling policies, never
  the client identifier of a group. What is inside a namespace carries the
  namespace's tags, so it is its application's, and is named as its resource
  ID ends, with each listing it is in
  (`namespace/eventhubs/hub/consumergroups/group`, `namespace/queues/queue`),
  so that the `$Default` group of every event hub, a schema group called as
  an event hub is and a queue of one name in two namespaces each keep a name
  of their own. A topic's subscriptions are written `subscription` in the
  name (`namespace/topics/topic/subscription/name`), since what follows
  `subscriptions/` is how an Azure subscription is written and a masked
  environment masks it; the resource ID keeps `subscriptions`. A Pub/Sub
  subscription's BigQuery table that the tree does not hold is shown by its
  resource path, `projects/<project>/datasets/<dataset>/tables/<table>`.
  A name past 250 characters, the bound the tree puts on any
  name, is cut and ends in a digest of the resource's ID. A namespace's ID
  is taken apart by the naming rules Azure states for each segment, so a
  resource group named in any script is read, and each segment is
  percent-encoded into the request path; an ID of another shape is not
  read, and every kind it would hold is named unread. A
  tier that lacks a listing
  (schema groups and topics on `Basic`, application groups on `Basic` and
  `Standard`) is not asked for it.
- **AWS.** Cloud Control lists `AWS::Kinesis::Stream`,
  `AWS::KinesisFirehose::DeliveryStream`, `AWS::MSK::Cluster`,
  `AWS::MSK::ServerlessCluster`, `AWS::Lambda::EventSourceMapping`,
  `AWS::SNS::Topic` and `AWS::SNS::Subscription` beside the `AWS::SQS::Queue`
  it already lists, and, once for each stream or cluster read,
  `AWS::Kinesis::StreamConsumer` and `AWS::MSK::Topic`. Topics are asked for
  of provisioned clusters alone, as a serverless cluster has no topic listing,
  and a cluster that does not answer (one older than Apache Kafka 3.6.0, or
  not active) leaves the type named as not read while the other clusters are
  asked. A subscription nobody has confirmed has no identifier of its own and
  is passed over. An SNS endpoint is kept among a subscription's properties
  only when it is an ARN: an email address, a telephone number or a URL is
  dropped where it is read, and reaches no node, table or file. In each
  region at most 5,000 messaging resources are read by their identifier in
  one run; a type past the bound is named as not read, and a nested type is
  not listed once the reads are spent. A resource whose own read answers with
  nothing says `Not reported`, and what is listed under it (a stream's
  registered consumers, a cluster's topics) is named as not read in its
  region, since it cannot be asked for without the resource's own read.
  Kinesis, Firehose and MSK were read live on 2026-12-28 (`docs/testing.md`). The
  reader needs `kinesis:ListStreams`, `kinesis:DescribeStreamSummary`,
  `kinesis:ListTagsForStream`, `kinesis:ListTagsForResource`,
  `kinesis:ListStreamConsumers`, `kinesis:DescribeStreamConsumer`,
  `firehose:ListDeliveryStreams`, `firehose:DescribeDeliveryStream`,
  `firehose:ListTagsForDeliveryStream`, `kafka:ListClusters`,
  `kafka:ListClustersV2`, `kafka:DescribeCluster`, `kafka:DescribeClusterV2`,
  `lambda:ListEventSourceMappings`, `lambda:GetEventSourceMapping`,
  `lambda:ListTags`, `sns:ListTopics`, `sns:GetTopicAttributes`,
  `sns:ListTagsForResource`, `sns:GetDataProtectionPolicy`,
  `sns:ListSubscriptions`, `sns:ListSubscriptionsByTopic` and
  `sns:GetSubscriptionAttributes`; and, for the topics of an MSK cluster,
  `kafka-cluster:Connect`, `kafka-cluster:DescribeTopic` and
  `kafka-cluster:DescribeTopicDynamicConfiguration`. `Connect` is needed
  because Cloud Control lists a cluster's topics through the cluster's own
  API, which answers no identity that may not connect; with no read or write
  action on a topic the reader reads and writes no message. The shipped
  least-privilege policy (`examples/sample-estate/aws/reader-policy.json`)
  holds all of them in two statements, `MessagingMetadataRead` and
  `KafkaTopicMetadataRead`; a reader made from an earlier copy needs them
  added before the flag is switched on. A type the reader is refused, by its
  own policy or by a service control policy of its organisation, is named as
  not read and the source reads on.
- **Google Cloud.** Pub/Sub topics, subscriptions and schemas and Managed
  Service for Apache Kafka clusters, from the document Cloud Asset Inventory
  already returns with each asset: no request is added. A push endpoint is kept
  as its host alone. Pub/Sub Lite is not read: Google closed it to new
  customers on 2024-09-24 and turns it down on 2027-01-31, and names Pub/Sub
  and Managed Service for Apache Kafka, both read here, as where to move
  (`https://docs.cloud.google.com/pubsub/lite/docs`, read 2026-12-20).
- **Oracle Cloud.** The resource search lists a stream with no document and
  does not list a stream pool, so `OciMessagingReader`
  (`src/ardoq_sync/messaging/oci_reader.py`) asks the Streaming administration
  API for each stream the search found (partitions, retention and its pool),
  for the stream pools of the tenancy and of each compartment, and for each
  pool: whether it is private, whether a key of the customer's encrypts it and
  that it answers Kafka clients. The key's identifier and the bootstrap
  servers are not kept, and no cursor is opened. The reader's group needs
  `read streams` and `read stream-pools` in the tenancy; with `inspect` alone
  a pool is listed and says `Partly read`, and a stream says `Not reported`.
  A connect harness, a queue and a notification topic or subscription says
  what it is and no more.

A resource that names another, a consumer its stream, a delivery stream its
bucket, a subscription its dead-letter topic, is linked to it by the IDs the
inventory already keys resources with, as a `connects` reference drawn the way
messages pass. A name the tree does not hold stays a name in a field. A channel
says `No consumer` only where every consumer of its kind is a resource listed
under it (a Service Bus topic), and `No consumer recorded` where the control
plane names only some (an event hub, a Kinesis stream) or a subscription may be
held in another project or account that the read does not list (a Pub/Sub or
SNS topic). Neither is said, and the channel says `Not reported`, while a kind
that could take from it was not read (a consumer, or a delivery stream) or a
consumer was listed without its document. A channel without a dead-letter
target says `Not reported` too while a kind that names dead-letter targets was
not read or one of it was listed without its document, and so does a resource
none of whose internals were read. AWS judges this region by region for an SQS
redrive queue and an SNS subscription's dead-letter queue, which AWS requires
in the region that names them; a Lambda event source mapping's on-failure
destination may be in another region (AWS Lambda Developer Guide, "Retain
discarded batch records for a Kinesis Data Streams event source in Lambda"),
so while a mapping of any region was not read no channel of the source says
`No dead-letter target`. Only `No
consumer` and `No dead-letter target` are broadcast. `Messaging_Consumer_Count`
is written only when it is the count: the channel was read whole, and so was
every kind that could take from it; consumers found while something was not
read are linked and not counted.

A type or listing the reader may not read is logged (by AWS once for each type
in each region, by Azure for each listing refused), named in the source's
unread resource types so that nothing of it is taken for deleted, and says
`Not reported`; the source's inventory is as it would be with the flag off. So
is the type of a resource a listing holds and the tree cannot make one of: an
Azure row without a name, or with one no request path holds, and an Oracle
Cloud stream pool without its identifier. A
type AWS refuses in one region is named unread under that region's root alone
(`unread_resource_types_by_root`, ADR 0060): the channels of the other regions
are judged, what is gone from a region that listed the type whole is deleted
after the grace period, and what the refusing region holds of it is kept
until that region lists it whole again. With the flag off no request is added,
no node carries a field, and a namespace, queue or topic keeps the component
type it had. With it on, a resource takes its new type once the workspace
model holds it, and keeps the type it had until then. The Gold view
`vw_messaging_current` (`src/ardoq_sync/canonical/messaging_views.py`) holds
the same fields for each cloud's newest batch.

## 7. Catalog lifecycle and the deletion breaker

`LifecycleOrchestrator` (`src/ardoq_sync/sync/lifecycle.py`) handles every
source that takes the full-fetch path.

1. **Identity.** An item's identity is the first non-empty `id`, `Identifier`,
   `identifier` or `name`, or else a content hash. Records of one fetch that share
   an identity, as overlapping pages return them, collapse to the last one read,
   with an info line giving the count, so the catalog, the upserts and the
   breaker each see the item once.
2. **Changes.** An item is an upsert when its content hash (16 hex of SHA-256,
   ignoring the identity keys) differs from the stored one.
3. **Breaker.** If more than 20% of the items that were active last time are now
   missing (an empty fetch counts as 100%), the source's changes for this run are
   discarded, its stale markers are kept, and
   `lifecycle.deletion_breaker.tripped` is audited. An item of a type the read
   may lack records of is not counted as missing. One of a type that could not be
   read under some of the source's roots alone is counted, once (ADR 0085).
4. **Stale and delete.** A newly missing item is marked stale. It is
   hard-deleted once it has been stale for 7 days, unless the read may lack
   records of its type: a kind the source could not list, or one of a ServiceNow
   table that held rows back (ADR 0085). Its 7 days then start at the first read
   that lacks it and gave its type whole. Stale items stay in the stored catalog
   until they return or are deleted.
5. **Save.** A catalog that changed is staged, and written after the sync state
   has been saved (section 4, step 7).

## 8. Threat engine

For nodes from AWS, Azure, GCP, OCI and VMware, every `THREAT_REGISTRY` key that appears
in the lower-cased resource type records one match per resource and threat
(`src/ardoq_sync/sync/threat_engine.py`). No node is added.

With `feature.threat_engine_links.enabled` on, a numeric
`THREAT_ENGINE_REFERENCE_TYPE` and the IriusRisk connector enabled, each match
becomes a `Threatens` reference from the knowledge-base threat (the
`iriusrisk_threat_<ref>` node the IriusRisk library migration publishes) to the
resource. A threat missing from the libraries is unresolved and blocks stale-link
deletion in that workspace. Only cloud sources whose tree this run pushed are
reconciled: one with no matches left has its links removed, and one that was
left out of the run, failed or was not pushed keeps them. Without one of the
three, the run logs why, once.
Earlier versions pushed matches as `Threatens: <resource>` components; the
aligner removes those (section 6).

## 9. Threat intelligence

`ThreatIntelEnricher` (`src/ardoq_sync/intel/enricher.py`) considers nodes that
declare technologies or known CVEs. A provider that fails or runs out of budget
leaves a partial result and an error in the report; it never fails the push.

**Google Threat Intelligence** (`src/ardoq_sync/intel/gti.py`, VirusTotal v3
API with `X-Apikey`):

- **Requests.** Every request counts against the per-run budget (default 300).
  One enricher serves every source in the run, so they share the budget.
- **Technologies.** Up to 50 distinct technologies are searched per run, with
  5 results each. A technology with a CPE matches a vulnerability only when the
  CPE part, vendor and product are equal; without a CPE it matches by name.
- **Declared CVEs.** Each is looked up exactly.
- **Related threats.** For a vulnerability whose `exploitation_state` is
  Reported, Suspected, Confirmed or Wide, the enricher fetches related threat
  actors, campaigns, malware families and ATT&CK techniques.
- **Threat profile.** With `GTI_THREAT_PROFILE_ID`, the profile's recommended
  threats are added as well.

**Microsoft Sentinel** (`src/ardoq_sync/intel/sentinel.py`, Log Analytics
`ThreatIntelObjects` table, Entra token):

- **Vulnerabilities.** STIX vulnerability objects named by the CVEs collected
  so far, both declared CVEs and GTI matches.
- **Related objects.** `targets` and `exploits` relationships to those
  vulnerabilities, and the threat actors, intrusion sets, campaigns, malware and
  attack patterns at their other end.
- **Limits.** The lookback window defaults to 90 days and each query returns at
  most 500 rows.
- **TLP:RED.** Objects marked TLP:RED, by `TLPLevel` or by either STIX TLP:RED
  marking definition, are withheld and audited as `sentinel.tlp.withheld`.

**Output:**

- **Merged nodes.** Records from both providers are merged by identity: CVE ID
  for vulnerabilities, kind and name otherwise.
- **Placement.** They are published under a `Threat Intelligence` root in the
  source's own workspace.
- **References.** Vulnerability to component uses the Affects type, actor to
  vulnerability the Targets type, vulnerability to technique the Uses type.
- **Fields.** Provider IDs, exploitation state, risk ratings, exploit
  availability, TLP and the contributing sources.
- **Evidence.** Each tree that had something to check writes `threat_intel`
  evidence: objects, links, exposures, errors and what a limit cut (`capped`).
  An enrichment limited to some of the enabled providers, or one that ran
  without the ServiceNow software inputs its tree takes (ADR 0032), writes
  `threat_intel_partial` instead.

**Exposure check** (`src/ardoq_sync/intel/exposure_check.py`) makes no provider
calls.

- It verifies a snapshot's digest, and its HMAC when `--signing-key-env` names a
  variable holding the key.
- It matches each component's CPE technologies, name matches recorded in the
  snapshot, and declared CVEs.
- `--fail-on exploited` exits 1 if any match is exploited.
- A snapshot older than `--max-age-days` (default 7), or with no date, produces
  a warning, not a failure.

## 10. Architecture as Code

### Inputs

A **manifest** is a JSON or YAML file (`.yaml`, `.yml`) of at most 5 MiB with
`schemaVersion` 1 or 2 and up to 10,000 `components`. Duplicate keys are
rejected. YAML is read by `src/ardoq_sync/architecture/yaml_loader.py`: JSON's
data model only, with anchors, aliases, tags, non-string keys and extra
documents refused, and YAML 1.1 booleans, dates and prefixed numbers kept as
strings. Every object's keys are closed: an unknown key fails, naming the file,
the element and the allowed keys; `fields` is the open map for Ardoq attributes.
The contract is also published as a JSON Schema,
`examples/architecture-repository/.schema/architecture-v2.schema.json`.

- **Every component:** `id` (up to 100 letters, digits, `.`, `_`, `-`), `name`,
  `type`, optional `description`, `fields`, `parentId`, `relationships`
  (`target`, `typeId`).
- **Schema 2 only:** `technologies`, `knownVulnerabilities`, `c4Level`, `nfr`,
  `external`, `exposure`, `runtime`, `repositories`, `threatModelComponents`,
  `implementsPattern`, and at the top level `risks`, `deployments`,
  `interfaces`, `policyExceptions`.

A **repository** is a directory folded into one schema 2 manifest
(`src/ardoq_sync/architecture/repository.py`):

| Section | Holds |
|---|---|
| `01-context/` | Context elements |
| `02-containers/` | Container elements |
| `03-components/` | Component and Code elements |
| `04-deployment/` (or `04-deployments/`) | DeploymentNode elements and `deployments` |
| `05-infrastructure/` | InfrastructureNode elements |
| `06-security/` | `risks` and `policyExceptions` |
| `07-interfaces/` | `interfaces.json` or `*.interfaces.json` (or `.yaml`, `.yml`), and the spec files they point to |
| `08-requirements/` | Markdown requirements with `id`, `title`, `status`, `elements` front matter |
| `09-decisions/` | MADR files named `NNNN-title.md` with a `# Title` heading |
| `10-standards/` | The technology catalogue, as JSON or a Markdown table (`name`, `status`, `cpe`, `replacement`) |
| `policies/` | Policy overrides (below) |

Declaration files are JSON with `schemaVersion: 2`, or YAML, where
`schemaVersion` may be left out; one path holds one file, so `orders.json`
beside `orders.yaml` fails. An element's `c4Level`
defaults to its section's level. The reader refuses symlinks, skips dotfiles,
and stops at 5000 files, 50 MiB, a 5 MiB file or 10 directory levels.

A **FINOS CALM** source (ADR 0029) is a JSON or YAML document with a pinned CALM
1.2 or 1.3 `$schema`, or a directory holding `architectures/`, `decorators/` and
`controls/` beside the optional `08-requirements/`, `09-decisions/`,
`10-standards/` and `policies/`. `src/ardoq_sync/architecture/calm_loader.py`
reads it through the repository reader and projects it onto a schema 2 manifest
(`calm_model.py`, `calm_decorators.py`, `calm_projection.py`), which the same
validation rules below then check:

- CALM's keys only, on every object; `unique-id`s follow the element ID pattern
  and are unique across the source; every reference resolves; a node has at most
  one `composed-of` container and containment has no cycle.
- Every URI resolves without a request: the two CALM `$schema` values, the
  decorator `$schema` `https://ardoq-sync.internal/calm/decorator/v1/<type>.json`
  or the published `https://calm.finos.org/release/1.3/meta/decorators.json`,
  CCC control URIs of release v2025.10, URLs listed in `controls/pinned-urls.json`,
  or relative paths to files inside the root. `$id` and `adrs` are labels and are
  never resolved.
- C4 levels follow a fixed table (`network` InfrastructureNode, a `deployed-in`
  host DeploymentNode, `actor`, `system` and `ecosystem` Context, others
  Container, Component or Code by parent); `connects` and `interacts` become
  `Uses` references, flows `Flows To` references and `flow-<id>.mmd` sequence
  diagrams; interfaces become interface declarations.
- `ardoq-sync/governance`, `runtime`, `security` and `pattern-binding`
  decorators carry the schema 2 keys CALM has no place for. A decorator of another
  type is skipped and logged once per type, after only its `unique-id`, `type`
  and `$schema` are checked. `fields` and `nfr` hold at most 100 keys each, and a
  source's decorators set at most 1,000,000 element keys.
- Node controls naming `CCC.Core.CN01`, `CN02`, `CN04`, `CN08` or `CN14` imply
  `encryptionInTransit`, `encryptionAtRest`, `monitored`, `multiZone` and
  `backupRetentionDays` (`calm_controls.py`); a contradiction with a declared NFR
  fails. On a runtime node `nfr-resiliency` trusts the implied values and drift
  compares CN02, CN08 and CN14 with the provider; elsewhere they are published
  only. Policy violations and drift findings carry `cccControlIds`, the controls
  of the capabilities they compared; the policy report adds
  `declaredCccControlIds`, every control the model declares.
- The decorator `ardoq-sync/ai-governance` carries the schema 2 key
  `aiGovernance` (ADR 0030): `aiSystemId`, `modelProductTrmp`, `aiRiskTier`
  (Unacceptable, High, Medium, Low), `approvalStatus` (Approved, Pending,
  Rejected, Unapproved), `guardrailsRequired`, `humanInTheLoop`,
  `groundingDatasets` and `mcpServers`, at most 100 of each list, every dataset
  and MCP server element declared in the model. A control requirement may be a
  mitigation of the pinned FINOS AIGF release v3: its page under
  `https://air-governance-framework.finos.org/mitigations/`, with or without
  `.html`, or a bundle document whose `control-id` is `AIGF.MI-01` to
  `AIGF.MI-25` (`aigf_controls.py`). An unknown page or identifier fails, and
  nothing is fetched. The policy report adds `aigfControlIds` and
  `declaredAigfControlIds`.
- Each element carries its `unique-id` as `calm_unique_id`; before the upsert,
  `src/ardoq_sync/sync/calm_identity.py` renames in place, per environment and by
  component ID, a component whose `unique-id` moved to a new name, when
  `CALM_Unique_ID` is writable on its type, exactly one component of the source
  carries it and the new name is free once the run's renames are made. A
  component whose `unique-id` the model dropped takes the old name in exchange;
  a component of the source that carries another `unique-id` and keeps the name
  is taken over by the upsert and audited as
  `ardoq.calm.name_taken_over`. When the primary environment's rename fails, or
  a pending rename cannot be planned because the field model cannot be read,
  the workspace's tree is not pushed that run.

Validation rules:

- **C4 parents.**
  - Context: none or Context.
  - Container: none or Context.
  - Component: Container.
  - Code: Component.
  - DeploymentNode: none or DeploymentNode.
  - InfrastructureNode: none, DeploymentNode or InfrastructureNode.
  Hierarchies may be at most 100 deep and must have no cycles.
- **NFRs.** `multiZone`, `encryptionAtRest`, `encryptionInTransit` and
  `monitored` are booleans. `tier` is 1-3. `rtoMinutes` and `rpoMinutes` are
  0-525,600. `backupRetentionDays` is 0-3650.
- **Deployments.** A deployment maps a Container or Component onto a
  DeploymentNode or InfrastructureNode, with an optional reference type.
- **Interfaces.** Each has `kind` (api, event, protocol), `exposure` (internal,
  partner, public), `protocol`, and optionally `authentication`, `tlp` and
  `specPath`. A spec path must resolve to a file inside the source.
- **`runtime`.** Allowed on deployment and infrastructure nodes only. It names
  a `provider` (aws, azure, gcp, oci, vmware) and a `resourceId`, with an optional
  `resourceType` and up to 50 `properties`. Two nodes cannot bind the same
  resource.
- **`repositories`.** 1-20 `owner/name` entries.
- **`threatModelComponents`.** 1-50 `{project, component}` IriusRisk
  referenceIds.
- **`implementsPattern`.** Allowed on Context or Container elements. It names a
  pattern `id` and `roleBindings` from element ID to snake_case role.
- **Risks** (`src/ardoq_sync/architecture/risk.py`).
  - Required fields: an ID like `RISK-0047`, `category`, `statement`,
    `likelihood` and `impact` (low to critical), `riskOwner`, `reviewCadence`
    (monthly to annual), and `componentIds`.
  - Optional: `controlRefs` and an `exception` with `reason`, `expires` and
    `approvedBy`.
  - A high or critical risk must cite a control or carry an unexpired
    exception. Every loader except the sync and drift fails on a breach (the
    pull-request gate, the policy CLI, manifest validation, diagrams, the
    exposure check). During a sync and in drift, each breach is audited as
    `policy.violation` with `policy=risk-mitigation` and recorded as
    `riskPolicyViolations` in the evidence, and the model is still published.

### Publishing

The tree has one node per element, plus:

- a `Risk Register` root with one node per risk, connected to the components
  each risk affects;
- one node per implemented pattern, with one child per building block;
- with a `10-standards/` catalogue, a `Technology Catalogue` root with one
  `Technology Standard` per entry (`technology_status`, `technology_cpe`,
  `technology_replacement`, `technology_owner`, empty when unset). Each element
  that declares technologies connects to the standards they resolve to (by CPE
  product, then by name, as the `approved-technology` rule resolves them) and
  carries `technology_catalog_status`, the worst of approved, uncatalogued,
  deprecated and prohibited. The canonical model never matches catalogue records.

Each element also carries its own declared NFRs and, when the policies were
evaluated, its findings that no exception waived, as registry sources (section 6).

Each element carries its pattern, its role, the solution's conformance status
(Compliant, Non-Compliant or Exempt) and, on the solution itself, the resiliency
score and effective RTO. Where solutions overlap, the innermost binding wins.

### Policy rules

`evaluate()` in `src/ardoq_sync/architecture/policy_engine.py` runs these rules.
A policy file in `policies/` selects a rule by `kind` and may set `severity`,
`enabled` and that rule's parameters. Values are plain, never expressions.

| Rule | Default severity | Checks | Parameters (default) |
|---|---|---|---|
| `c4-structure` | error | Containers have a Context parent; nothing is modelled inside an external system | `requireContainerContext` (true) |
| `naming-standards` | warning | Element IDs are kebab-case; no two siblings share a name | none |
| `approved-technology` | error | Each declared technology is catalogued, matched by CPE then name, and not blocked | `blockStatuses` (deprecated, prohibited), `requireCatalogued` (true) |
| `interface-security` | error | Partner, public and external elements declare interfaces; those interfaces name an authentication protocol; their APIs and events have a `specPath` | `exposures` (partner, public), `requireAuthentication`, `requireSpec` (true) |
| `nfr-resiliency` | error | Critical elements are deployed, and their nodes (with inherited NFRs) provide the required capabilities, retention and RTO/RPO | `tiers` (1), `riskImpacts` (critical), `requires` (all five), `minBackupRetentionDays` (1), `checkRecoveryObjectives` (true) |
| `adr-completeness` | warning | Decision statuses are MADR statuses | `requireElements` (false) |
| `pattern-conformance` | error | Each `implementsPattern` conforms (below) | `patternsDir` (none), `enforceOnTiers` (none), `blockStatuses` (retired) |
| `ai-governance` | error | Each element that declares `aiGovernance`: guardrails required for a guardrail tier or a public, partner or external exposure; a human in the loop for a human-in-the-loop tier; no Unacceptable element Approved; every MCP server authenticated; hosting nodes of the element and its grounding datasets encrypted at rest and monitored, and each mapped to a node where the model has a runtime layer; no external element grounded on restricted or secret data. Violations carry `aigfControlIds` (ADR 0030) | `guardrailTiers` (High, Unacceptable), `humanInTheLoopTiers` (High, Unacceptable) |

- **Protected elements.** A pattern-bound element that is tier 1, or named by a
  critical-impact risk, is always checked for multi-zone and both kinds of
  encryption, even when `nfr-resiliency` is disabled or configured otherwise.
  Only an unexpired exception naming that element can waive those failures.
- **Exceptions.** An unexpired exception waives a violation of its rule, for one
  element or for the whole model. An expired exception, or one naming an unknown
  rule, is itself an error.
- **Evidence.** During a sync, policy errors are audited as `policy.violation`
  and written as evidence; they do not block the push. CI is what blocks
  merges.

### Reference patterns and conformance

**A library** (`src/ardoq_sync/architecture/patterns.py`) is a directory of
`<id>.json` files or `<id>/pattern.json` folders, each
`{"schemaVersion": 2, "pattern": {...}}`. Limits: up to 200 patterns, 50 MiB, 5
MiB per file, no symlinks. It comes from `--patterns` or
`REFERENCE_PATTERNS_PATH`, or else from the `pattern-conformance` policy's
`patternsDir`: a relative path resolved against the architecture repository's
root, wherever the engine runs, that must stay inside the repository and pass
through no symlink.

**A pattern** has:

- `id`, `name`, `version`, `category`, and a `status` of draft, approved,
  deprecated or retired;
- `buildingBlocks`: each a role with allowed C4 levels, allowed technologies, a
  cardinality (`1`, `1..*`, `0..1`) and an optional resiliency profile;
- `relationships`: required or permitted;
- `minimumResiliency`.

**Inheritance.** A pattern may `extends` one other, up to 5 levels. A child may
only narrow what it inherits. Adding C4 levels or technologies, widening a
cardinality, loosening a resiliency profile, or making a required relationship
optional is rejected. A pattern cannot extend a retired one.

**Conformance** (`src/ardoq_sync/architecture/conformance.py`) checks each
solution for:

- **Roles.** Every role it binds exists in the pattern.
- **Cardinality.** Each role has the right number of elements, counting only
  elements at an allowed C4 level.
- **Relationships.** Each required relationship exists. Relationships are rolled
  up from descendants, so one declared by a child counts.
- **Technologies.** Bound elements use technologies the role allows.
- **Resiliency.** The infrastructure each bound element runs on meets the role's
  profile: tier, multi-zone, both encryptions, monitoring, retention, RTO and
  RPO. A hosting node's tier, inherited down its runtime parents, must be at
  most the profile's tier; a node with no tier fails.
- **Scope.** Every bound element is inside the solution's software system or is
  a node it runs on.
- **Status.** The pattern's status (not approved is a warning; blocked statuses
  are errors).
- **Catalogue.** With a technology catalogue, every technology a role allows is
  approved.

Each solution gets a resiliency score (the share of resiliency checks passed)
and an effective RTO (the largest RTO stated by its nodes).

### Drift

`--drift` and `python -m ardoq_sync.architecture.drift` compare runtime
bindings with the saved `<provider>_tree_raw.json` files
(`src/ardoq_sync/architecture/drift.py`). A provider with no file is listed as
not evaluated.

| Finding | Meaning |
|---|---|
| Phantom | A binding with no discovered resource |
| Shadow | A discovered resource no binding claims (counted in full, at most 500 listed) |
| Configuration | The bound resource's type or a declared property differs, or the property is not reported. Types compare case-insensitively with `::` read as `-`, so `AWS::RDS::DBInstance` equals `AWS-RDS-DBInstance` |
| Resiliency | The bound resource shows less multi-zone, encryption at rest or backup retention than the node declares or the pattern roles it hosts require |
| Not observable | A required capability no verified provider field shows |

Resiliency is observed only from these fields
(`src/ardoq_sync/architecture/resiliency_evidence.py`):

- **AWS RDS instances:** `MultiAZ`, `StorageEncrypted`, `BackupRetentionPeriod`.
- **Azure, any resource:** `zones`. Two or more zones is multi-zone, exactly one
  is single-zone, none is not observable.
- **Azure storage accounts:** each encryption service's `enabled` flag.
- **Azure Cosmos DB:** retention from a Periodic backup policy.
- **GCP Cloud SQL:** `availabilityType`.
- **GCP disks:** a customer-managed or customer-supplied key.
- **OCI buckets, block and boot volumes:** `kmsKeyId`, a key of the tenancy's own
  vault. Without one, encryption is not observable: Oracle encrypts with a key of
  its own and no field says so.
- **OCI MySQL HeatWave systems:** `backupPolicy`, and `isHighlyAvailable`. False
  is single-zone. True is not observable, since the instances may stand in one
  availability domain.
- **OCI Autonomous Databases:** `kmsKeyId`, `backupRetentionPeriodInDays`, and the
  two Data Guard fields. No standby is single-zone; one is not observable, for the
  same reason.

VMware inventory shows no resiliency field, so every capability a node bound to
it requires is not observable. A VMware binding's `resourceId` is
the vCenter identifier, such as `vm-101` or `domain-c8`; it is unique within one
vCenter only. VMware datacenters and clusters carry it too, unlike the other
clouds' accounts and regions, so a deployment node can bind a cluster; an
unbound datacenter or cluster, like an OCI compartment, is never counted as
shadow. An inventory file that resolves outside the directory, through a
symlink, fails the command.

A resiliency finding is high severity when the node hosts a tier 1 element, an
element named by a critical-impact risk, or a tier 1 pattern role. Phantom,
shadow, configuration and high resiliency findings count as drift; open ports
are not checked. The engine's `--drift` audits `drift.report` and writes
`architecture_drift` evidence.

### Designs against what runs

With `feature.lucidchart_design_workspace.enabled` on (ADR 0065), the Lucidchart
tree is the architects' C4 designs and Ardoq's other workspaces stay the record
of what runs.

- **A workspace of its own.** `LUCIDCHART_ARDOQ_WORKSPACE_ID` must be set and
  must name, in every Ardoq environment and after its per-environment overrides (`_1` to `_4`),
  another workspace than `ARDOQ_WORKSPACE_ID` and than every other source's.
  Otherwise the connector is not built and the run stops with a configuration
  error that names the settings. At the start of a run the workspace of every
  connector of the run, those declared in mapping files included, is compared
  with it; when one shares it the designs are not pushed, compared or linked,
  the source counts as failed to push and `design.workspace.shared` is audited.
- **Neither side writes to the other.** The designs are pushed only to their
  workspace. ServiceNow's dog-tag links are given the design tree as pushed
  and empty: they plan no reference into the design workspace and delete
  those an earlier run left there. Every reference the feature writes starts
  at a design element, so it belongs to the design workspace.
- **One decision for a run.** The flag is read when the Lucidchart connector
  is built. The tree stage asks the connector what it was built to read, so a
  flag switched while the run extracts changes nothing until the next run.
- **Conventions.** A shape or group is a design element when its custom data
  names a `c4_level`. It may also name a dog-tag, a `design_kind`, a
  `technology` and a `provider` with a `resource_id`
  ([the conventions](architect_operating_guide.md#drawing-a-design-in-lucidchart)).
  A line runs from its first endpoint to its second, and its text is kept. A
  value outside the conventions is left out and named in
  `Design_Convention_Issues`. A design element takes the Ardoq type of its
  level: `Context`, `Container`, `Component`, `Code`, `DeploymentNode` or
  `InfrastructureNode`.
- **The comparison.** As the trees of AWS, Azure, Google Cloud, OCI, VMware,
  Kubernetes and ServiceNow are pushed, the run keeps the dog-tag keys their
  records carry and the pairs of keys their connections join. The Lucidchart
  tree is pushed after them. Before it is, each design element is given
  `Design_Running_Status` (`Running`, `Not running`, `Not observable`,
  `No dog-tag or binding`) and `Design_Running_Components`, and the differences
  are added to the tree under one `Design Consistency` record as `Design
  Finding` records: `Designed, not running`, `Running, not designed`,
  `Relationship designed, not running` and `Relationship running, not
  designed`. Relationships are compared without direction, between keys that
  are both designed and carried by a running record. An element bound to a resource is judged by
  the drift engine: phantom is `Not running`. At most 500 differences of a kind
  are listed; the totals are on the consistency record. One difference found
  twice, as from an element drawn on two pages, is one record, and a key whose
  every element is bound to a resource that is there is not called not
  running.
- **The records are not the designs'.** The consistency record and the
  differences are owned by "Lucidchart design consistency". The run writes
  all there is of them into the design tree, so once that tree is pushed
  every one it lacks is deleted in that run, whatever the orphan-deletion
  setting, the orphan marks and the aligner's breaker say; a read that
  returns no design leaves none; the deletion breaker never counts them; and
  with the flag off they go with the tree's orphans after the grace period.
  A tree that is refused or was not read touches nothing.
- **Not read is not "not running".** When a running source the run is set to
  read was not read, or none took part, the comparison says `Compared in
  part` and names it, such an element says `Not observable` and nothing is
  listed as designed and not running: one whose read failed, whose connector
  could not be built, or which a source filter or an unfinished restore left
  out of the run. So too when the run holds a running source's read back as
  one that may be partial (a deletion breaker, an empty read it could not
  confirm, or a kind not listed of which nothing kept can be used), which the
  summary names as held back this run; when the aligner withheld its orphans
  at an earlier push and no push has answered that since, as with orphan
  deletion off, which the summary names apart as not answered; and when a running source could not list a kind of resource,
  under every root or some (ADR 0060): the summary names the kinds not read,
  what the source carried forward of them from an earlier read is not taken
  as running, and a binding into that source that finds no resource says
  `Not observable`.
- **Not read is not "not designed" either.** When a breaker holds the read of
  the designs back, the comparison says `Compared in part`, its summary says
  so, and nothing is listed as running and not designed; what the designs
  that were read prove is still listed.
- **A kit of ready-made shapes.** `python -m ardoq_sync.architecture.diagrams
  --design-kit --out <dir>` writes `c4-design-kit.lucid`, a Lucid Standard
  Import package generated from `architecture/design_kit.json`: one shape for
  each C4 level and each kind, on three pages, each carrying `c4_level` and
  `design_kind` set and `dog_tag`, `technology`, `provider` and `resource_id`
  empty. `--check` fails when the checked-in package
  (`examples/lucid-design-kit`) is out of date. Lucid imports it as a
  document; it is no shape library. Each page of it carries the marker
  `ardoq_sync_design_kit` with the value `1` in the page's own custom data,
  and with the design
  workspace on the connector leaves a document with such a page out of its
  read, logs it once and names it in the comparison's summary, so the kit
  shared with the integration user designs nothing.
- **A comparison never fails the run.** One that raises is logged, audited as
  `design.comparison.failure`, and the designs are pushed as read with a
  consistency record that says `Comparison failed` and no difference.
- **Links.** With `LUCIDCHART_DESIGN_REFERENCE_TYPE` set, a design element is
  linked to the ServiceNow Business Application or Technology Product that
  alone owns a key it names, and to the discovered resource it is bound to. A
  binding to a resource that is not there links nothing and is listed as a
  difference; it is never an unresolved link. A source that could not list a
  kind of resource, under every root or some, says nothing of what is gone: a
  reference to a component of that kind is kept as it was, its description
  says since when the kind was not read, and the run warns and audits
  `cross_workspace_links.spared`. Nothing is linked to what the source
  carried forward of the kind. The reference goes once a read that lists the
  kind whole no longer finds the component, and loses the line when it is
  linked again (ADR 0060).
- **Read model.** The differences are records of the Lucidchart batch, and the
  Gold view `vw_design_consistency_current` lists those of the newest batch.
  `vw_design_comparison_current` holds the record of the comparison of that
  batch as one row: its status, its summary, the elements compared and the
  total of each kind. No row there means no comparison was made.
- **Who is trusted.** Whoever can edit a document shared with the integration
  user can claim any key or binding; the sync checks its form, not its owner.
  A false claim changes nothing in a running workspace
  ([ADR 0065](adr/0065-lucidchart-designs-in-a-workspace-of-their-own.md)).
- **In Ardoq.** The product `design`: the reports "Design and Running
  Differences" and "Design Elements and What Runs", the use case UC-26 "Design
  and Running Consistency" and the viewpoint "Design to Running", which
  follows a design through its levels, code among them, to the CMDB's
  application and product and to a resource in every type a cloud or VMware
  tree takes, the network model's while its product is on. The fields the
  sync owns follow the decision the Lucidchart connector was built with.

Ardoq's own Lucidchart integration, Lucid's import of Ardoq data and the AI
Visual Importer are configured by an operator
([Runbook 35](ardoq_sync_runbooks.md#runbook-35-lucidchart-designs-the-design-workspace-and-ardoqs-native-lucidchart-integration));
the sync calls none of them. Where they draw what Ardoq holds, the generated
Lucid packages are not needed: `python -m ardoq_sync.architecture.diagrams ...
--no-lucid` builds none.

### Diagrams

`src/ardoq_sync/architecture/diagrams.py` generates diagrams from the model.

- **Mermaid views:** a system context view, a container view per system, a
  component view per container, and a deployment view per runtime root.
- **Structurizr:** one DSL workspace with the same views. It leaves out Code
  elements, which Structurizr does not support.
- **Lucid Standard Import:** `workspace.lucid`, a ZIP holding only
  `document.json`, one page per Mermaid view in their order
  (`src/ardoq_sync/architecture/lucid_import.py`, ADR 0026). Elements are
  rectangles laid out on a fixed grid, boundaries and deployment nodes rectangle
  containers drawn behind what they hold, external elements grey, and every line
  attached to a shape at both ends; each element carries its ID, C4 level, type,
  technology and dog-tags as custom data. `document.json` holds only documented
  keys; `product=lucidchart` goes with the import request. A `document.json`
  over 1.5 MiB stops the command before anything is written.
- **Relationships:** each end is rolled up to the nearest visible ancestor.
- **Reproducibility:** output is ordered by ID, so an unchanged model produces
  identical files. The package's one member has a fixed time (1980-01-01),
  system and attributes, `ZIP_DEFLATED` at level 9, and sorted ASCII JSON, so
  its bytes are identical on every run and Python version on one platform.
- **Writing:** `--check` writes nothing and fails on stale files; a package is
  current when it holds the same `document.json`, however another platform's
  zlib compressed it, and such a package is not rewritten either. Writing
  refuses symlinks; packages are read and written as bytes, the other views as
  UTF-8 text.

`--products --inventory <dir>` draws the technology products of the sync's
staged inventory instead (`src/ardoq_sync/architecture/technology_products.py`
classifies, `src/ardoq_sync/architecture/product_diagrams.py` draws),
with or without a manifest path; a manifest adds the relationships it declares.

- **Inventory:** each source's `<source>_tree_raw.json` in the directory, else
  its `<source>_raw.json`, whose records are classified by their own identity,
  name, type and place fields (CloudFormation `TypeName` and `Identifier`, Cloud
  Asset `assetType`, Resource Graph `kind` and `location`). Hierarchy, links,
  runtime bindings and resiliency come from the trees, which every tree-building
  connector stages; a raw record gives none of them.
  Records are kept per source, so two sources that use one ID do not collide. A file over 256 MiB, one that is not a JSON list, or
  one that resolves outside the directory fails the command.
- **Products:** a node is an instance of a named product (for example
  `product-aws-s3-bucket`, `product-azure-functions` for a site of kind
  `functionapp`, `product-vmware-virtual-machine`), of
  `product-<source>-<type>` for another resource type of a cloud, VMware,
  Ansible or IBM source, or of none. Accounts, regions, datacenters, clusters
  and other depth 0 and 1 tiers are context unless the tier is itself the
  product (an ACE integration server, a GitHub repository, an IriusRisk
  component, a Collibra system). People, findings, declared elements, Entrio
  entries and Lucidchart shapes are not products. More than 5,000 products fails the command.
- **Per product:** the instance count, the regions (a `region`, `location` or
  `datacenter` field, else the nearest context tier above), up to five sample
  names, the distinct CVEs and the resiliency capabilities observed as present.
- **Relationships:** parents, connections, typed relationships and Collibra
  lineage between instances are rolled up to their products, as are an
  architecture element's relationships, repositories and threat-model
  components. An element stands for the product its runtime binding names, or
  that of the node it is deployed on. Two instances of one product draw no
  relationship.
- **Views:** `c4-products-landscape.mmd` (one boundary per vendor, each product
  labelled with its instance count), `c4-products-container-<vendor>.mmd`,
  `c4-product-<product>.mmd` with the product's upstream and downstream
  products, the Structurizr workspace `products-workspace.dsl`, and its Lucid
  package `products-workspace.lucid`: the landscape and one page per vendor,
  each product with its ID, vendor, category, instance count and shape as
  custom data.

### Pull-request gate

`src/ardoq_sync/architecture/pr_policy.py` reads changed paths on stdin and the
PR description from an environment variable. Its defaults are the example
manifests and the example repository. Changed paths, manifest globs and
directories are compared in one normal form, so `./arch`, `arch/` and an
absolute path to it name the same repository. A `--repository` outside the
working directory is refused. It fails when:

- a changed path points outside the working directory;
- a changed source does not load (an expired risk exception included);
- the description cites no risk declared in the changed sources and has no
  `No risk impact:` line followed by at least 10 characters;
- a changed source breaks a rule at error severity;
- a changed policy has no `Policy change:` line followed by at least 10
  characters: a file in `policies/`, a `06-security/` file that declares or
  removes `policyExceptions`, a manifest declaring them, a changed CALM security
  decorator, or a CALM decorator deleted or unreadable.

`examples/calm-architecture` is among the default repositories. A change inside the pattern library (`--patterns`) re-checks every source.
Findings are printed as escaped GitHub workflow annotations.

## 11. Backup, restore and workspace migration

**Backup** (`src/ardoq_sync/sync/backup.py`) reads every component and
reference of a workspace. Backups run against every configured environment that
holds the workspace.

- **Full or delta.** A full backup is taken when none exists or the last full
  one is 7 days old. Otherwise a delta records upserts and deletes against the
  rebuilt previous state; no changes means no file.
- **Storage.** Files are `backups/<key>_backup_<full|delta>_<stamp>.json` for
  the highest-priority environment and `backups/env-<priority>/...` for each
  lower one, at most 50 MiB each. Retention runs per directory.
- **Configured IDs.** A workspace an environment lists under its own ID
  (`<setting>_<priority>`) is filed under its configured ID, as restores and
  API-requested backups look it up.
- **Workspace key.** A workspace ID made only of lower-case letters, digits,
  `_` and `-`, up to 96 characters, is its own key. Any other ID is filed under
  a readable prefix and 16 hex digits of the SHA-256 of the exact ID, so two IDs
  that differ only in case, or only after the length limit, never share a
  chain. A workspace's backups are the files whose whole key is its key.
- **Retention.** After a backup of every workspace (`--backup`, `--continuous`
  or `--operation scheduled`), full backups older than 14 days and their deltas
  are deleted, but only when a newer full backup exists. The newest chain is
  never deleted. A single-workspace backup does not run retention.

**Restore** runs against one environment: the highest-priority one by default,
or the priority given by `--environment N`, the `environment` job parameter or
the API request. An unconfigured priority fails the run.

1. Rebuild the target state from the last full backup at or before the target,
   plus its deltas.
2. Compare it with the live workspace.
3. Up to 5,000 operations, send the difference as one request, which Ardoq
   applies as a single transaction so a failed restore leaves the workspace as
   it was: reference deletes, component deletes, creates for the components the
   workspace no longer holds (parents first), updates by ID for those it still
   holds, then reference creates and updates. Above 5,000 operations, send
   bounded resumable `atomic=True` phases (`src/ardoq_sync/sync/restore_phases.py`),
   splitting oversized subtrees into topological create slices resolved via
   `GET /api/v2/components` and verifying post-restore parity; reset sync state
   only when restoring the primary environment.

Every writable field in the backup is restored: name, description, parent,
custom fields, colour, icon, image and shape for a component; source, target,
description, display text and custom fields for a reference. Nothing is matched
by name, so components that share a name stay apart and a renamed component is
renamed back. A re-created component takes its backed-up ID as batch ID, so its
children and references resolve within the request. Ardoq cannot change a
component's type in an update, so a component whose type changed after the
backup keeps its current type, with a warning; a reference whose type changed
is deleted and created again. Deletes are recorded with reason `restore`,
trigger `operator`.

**Migration** (`src/ardoq_sync/migration.py`) runs on every configured
environment. The highest-priority one goes first and alone; if its archive or
change fails, nothing else is touched. The others then run concurrently, three
attempts each; an environment without the workspace is skipped. The operation
fails, naming each failed environment, if any failed.

- **Wizard.** `--migrate` lists workspaces, asks for IDs to purge and to delete,
  and requires the action word typed back for each list.
- **Archive first.** In each environment, the workspace is archived (components
  and references, with the environment's priority, label and host) to
  `archives/<priority>/<ws>_<stamp>.json` in storage, with an escaped HTML
  ledger beside it as `.html`, before anything is changed there. Both files are
  created exclusively, made read-only and never deleted; state records their
  paths per environment. An environment that cannot be archived is left alone.
- **Rerunning a deletion.** If a lower environment failed, rerunning the same
  deletion finishes it: PROD, which no longer holds the workspace, is skipped
  because its archive is on record. Without that archive a missing PROD
  workspace still fails the operation.
- **Purge or delete.** A purge deletes every component (reason `purge`). A
  delete removes the workspace and its metamodel (`ardoq.workspace.deleted`).
- **Afterwards.** Sync state and the stored catalogs are reset, so the next run
  pushes every item again. Queued deletions, stale markers with the catalog
  rows they refer to, orphan marks and the archive record are kept.
- **API path.** API-requested purges and deletes go through the same steps
  without prompting; `confirm` must equal the workspace ID.

Events are audited as `migration.<action>.start`, `.success`, `.failure` and
`.cancelled`. `--archive-iriusrisk` writes to `archives/iriusrisk/`.

**IriusRisk migration** reads `/api/v1/libraries` and each library's detail. It
flattens risk patterns into Threat, Weakness and Countermeasure nodes, all at
depth 0, under the source `IriusRiskLibrary`, and pushes them to the IriusRisk
workspace. Records of different libraries that share a name are told apart as
in section 6. It ignores the IriusRisk connector flag.

## 12. Storage, evidence and Unity Catalog

`DatabricksStore` (`src/ardoq_sync/store/databricks.py`) keeps everything under
`DBFS_BASE_PATH`. It is one object to its callers and passes each call to the
collaborator that owns that family of files: the folder and its writes
(`volume_folder.py`), the state and the record of masked names (`state_file.py`),
the catalogues (`catalog_files.py`), the staged batches (`stage_batches.py`), the
raw copies (`raw_files.py`), and evidence, backups and archives (`kept_files.py`).

- **Paths.** Every path is resolved and must stay inside the base directory.
- **Names.** A source, an evidence category or a run ID is filed under its
  lower-case form; a workspace under its workspace key (section 11).
- **Writes.** Files are written to a temporary file, synced and swapped in.
  Permissions are set where the mount allows (0700 directories, 0600 files).
- **Size limits.** The state file is capped at 50 MiB and a backup at 512 MiB, on
  read and write. Backups are written compact, and each has a small
  `.counts.json` beside it, so listing backups never reads a whole one.
- **Catalogs.** `<source>_catalog.jsonl` is streamed line by line. Lines over
  1 MiB or invalid JSON are skipped, and string values are sanitised.
- **Damaged state.** A state file that is not valid JSON, or not a JSON object,
  stops the run: starting empty would forget stale markers and queued deletions
  while the catalogues still remember their items. A copy is kept as
  `sync_state.json.corrupt`, `state.corrupt` is audited, and Runbook 3 says how
  to start over. Containers of the wrong type inside a valid file are reset.

**Evidence** (`src/ardoq_sync/store/evidence.py`) is
`{schema, category, source, createdAt, sha256, hmacSha256, content}`, with schema
`ardoq-sync.evidence/v2`. The digest covers canonical JSON of the schema,
category, source, creation time and content, so an envelope cannot pass for
another category or a newer run, and the HMAC of the same payload uses
`HMAC_SALT_KEY` (at least 32 characters), or is null without one. Version 1
envelopes, whose digest covers the content alone, still verify, but are refused
where a caller needs their category. Files go to `evidence/<category>/<stamp>_<digest12>.json`.
They are created exclusively, then made read-only. Verification compares in
constant time; without a key it checks only the digest.

**Unity Catalog** (`src/ardoq_sync/sync/unity_catalog.py`, behind its flag)
requires `DBFS_BASE_PATH` to be a `/Volumes/` path.

- **Catalog rows.** For each source the publisher writes normalised rows (one
  per item, one per stale item; payloads over 64 KiB are dropped) to
  `publish/<run>/`. It then replaces that source's rows in `catalog_items` with
  one `INSERT ... REPLACE WHERE`, and appends a `sync_runs` row.
- **Views.** Consumers query `v_catalog_items`, `v_sources` and `v_sync_runs`.
- **Enabled sources.** Every run appends one `enabled_sources` row per
  connector it created, including those `--sources` left out;
  `v_enabled_sources` shows the newest run's rows.
- **Statements.** They run through the SQL Statement Execution API as the
  engine's Entra identity. Every value is a named parameter, and statements are
  cancelled after 15 minutes. A result split into chunks is read to its last
  chunk; a result the warehouse truncated is an error.

**The API read model** (`src/ardoq_sync/sync/read_model.py`) merges six more
tables, each with its own view:

- `sync_run_results`: one row per source per run;
- `environments`: updated in place, keeping the last successful push time;
- `backups`: new backups are added and backups that retention removed are
  dropped, 100 IDs per statement;
- `evidence`: everything written since the newest published envelope, less a
  one-day overlap. Envelopes over 16 MiB are not published; each one left out
  is audited as `read_model.evidence.skipped` with its file and the reason;
- `architecture_scorecards` and `architecture_scorecard_findings`: one row for
  each application's scorecard and one for each rule it fails, appended by each
  run that pushed scorecards (ADR 0050). `v_architecture_scorecards` and
  `v_architecture_scorecard_findings` both show the newest run of the
  scorecards table, so a run in which every application passes shows no
  finding. A run that read every source whole and found no application to
  score writes one row that names none, so both views then show nothing; a run
  that could not read every source whole writes nothing and leaves the last
  whole run in view. The API's identity is not granted these views: grant
  `SELECT` on them to the people who read them (Runbook 12).
  The two tables and views are created by the first run that publishes
  scorecards; a failure to create or write them fails that publish alone.

It also publishes typed views over `evidence`, one row per finding, each with its
envelope's ID, time, digest and signature flag: `v_evidence_drift_findings` and
`v_evidence_policy_violations` (each with the finding's `ccc_control_ids`, null
where it names none), `v_evidence_threat_exposures` and
`v_evidence_data_quality` (one row per source of each `data_quality` envelope the
sync signs each run: scored nodes, their mean score, how many are complete,
incomplete or a critical gap, missing an owner or a classification, and the
cross-workspace link declarations the run could not resolve), and
`v_evidence_ardoq_readiness` (one row per check of each `ardoq_readiness`
envelope: environment, workspace role, kind, name, status, whether it is
required, the use cases that need it and its message; ADR 0031). The metric view
`mv_platform_sync_slo` measures runs, changes and breaker trips per source and
day.

**Descriptions in Unity Catalog** (`src/ardoq_sync/store/uc_semantics.py`, ADR
0019). Every published relation and column carries a comment. A view is altered,
commented and fingerprinted (`ardoq_sync.semantics_sha256`) only when its body or
comments change, so grants survive and an unchanged view costs two statements.
Comments, keys and metric views never fail a publish; a failure is audited as
`unity_catalog.semantics.failure`.

### Canonical data model

With `feature.canonical_data_model.enabled` on and the Unity Catalog settings
present, the sync takes its records further, into one canonical entity per
real-world element ([ADR 0015](adr/0015-canonical-data-model-and-provenance.md),
[ADR 0015](adr/0015-canonical-data-model-and-provenance.md),
`src/ardoq_sync/canonical/`). Nothing it does changes Ardoq, the sync state or
`UNITY_CATALOG_SCHEMA`, and no failure of it fails a sync.

- **Hand-over.** After Unity Catalog publishing, the sync stages the records of
  each source it accepted under `<DBFS_BASE_PATH>/canonical_stage/<run ID>/`:
  each tree source's nodes as extracted, and Entrio's whole stored catalogue.
  A tree source whose tree was not built stages nothing, and Entrio is left
  out of a run that left alerts unread. It also stages each tree source's
  threat-intelligence exposures. A threat-intel enrichment with every provider
  stages its trees and exposures too; one with only some providers stages
  nothing, because its exposures would replace the others'.
- **Who runs it.** With `CANONICAL_EXECUTION` `sync`, the sync runs the five
  tasks itself. With `job`, the canonical Lakeflow job runs them, started when
  staged files arrive. The job runs as a service principal of its own, on a
  warehouse of its own. That identity cannot read API Management and takes its
  settings from the job's environment.
- **Cleanse.**
  - Every record reaches Bronze once per run.
  - A record that cannot be cleansed goes to `quarantine_items` with its
    reason and payload.
  - The rest become typed rows, one per record ID.
  - Rows older than 35 days leave Bronze, quarantine, `exposures_clean` and `canonical_batches_clean`.
  - An entity's exploitation state comes from each source's newest exposure batch only; a clean intelligence check stages an empty batch, which clears what earlier batches found.
- **Identity.**
  - Records of different sources join on their provider IDs, an architecture
    element through the runtime binding its manifest declares, and on equal
    cleansed names and types.
  - An architecture's risk register, risks and reference patterns, and the
    IriusRisk knowledge base, are never joined to anything.
  - A steward's row in `entity_match_exclusions` keeps two records apart for
    good.
  - An entity keeps the least ID its records hold; a merge or a split is
    recorded in `entity_merge_history`.
- **ServiceNow, dog-tags and CSDM (ADR 0022).** ServiceNow is a source like the
  others. A Discovery CI joins the cloud, VMware or AWX record it names
  (`EXACT_NATURAL_KEY`); `EXACT_DOG_TAG`, priority 2, joins a Business
  Application to its declared system, Collibra system or Entrio application,
  and a Technology Product to its technology standard. A record that only
  carries a tag stays its own entity and is related: `REALIZED_BY`,
  `SUPPORTED_BY`, `STANDARDIZED_ON`. CMDB relationships keep their types. Every
  entity gets a CSDM class and domain, and the dog-tag, life cycle, TBM and cost
  center attributes. A Business Application's data classification of
  "Highly Sensitive" is read as the sensitivity `Restricted`, the model's
  highest.
- **TBM FinOps (ADR 0023).** Cost rows staged as `<token>-finops` are checked in
  Task 1 (`finops_costs_clean`, 35 days; failures quarantined under
  `<source>-finops` with their reason) and allocated in Task 5
  (`fact_entity_finops_costs`, `vw_fact_entity_finops_current`, 400 days) to the
  entity of their CI, cloud resource or dog-tag, or kept unallocated.
- **Tombstones.** A retired ID stays in `canonical_entity` as `MERGED` and
  names its final survivor. An entity whose records have all been gone 7 days
  is `STALE`.
- **Survivorship.**
  - Each attribute comes from the first source in its precedence list that
    holds a value: Entrio names, Azure, AWS, GCP, OCI and VMware place and type,
    Collibra classifies, and GTI and Sentinel report exploitation.
  - `_attr_provenance` names that source, `DEFAULT_POLICY`, `NONE` or
    `DERIVED`.
  - A row that breaks an expectation is quarantined, not applied.
- **Gold.** `vw_canonical_entity_current`, `vw_fact_entity_exposures_current`
  and `vw_fact_entity_relationships_current` resolve every ID to its current
  entity. Readers get those views and the data quality views, and nothing under
  them. `canonical_entity` has the informational primary key
  `canonical_entity_pk` (`RELY`); the facts have `NOT ENFORCED NORELY` foreign
  keys to it.
- **Data quality** (`src/ardoq_sync/canonical/data_quality.py`, ADR 0020). Task 5
  refreshes `vw_data_quality_entity_scorecard` (each active entity's missing and
  defaulted attributes, completeness score and band), `vw_data_quality_quarantine_summary`
  (records and entities set aside by run, source, layer and reason, without
  payloads) and `vw_data_quality_dimension_scores` (per source: completeness,
  validity, uniqueness, consistency, accuracy and timeliness from 0 to 100 and
  their mean), audits `data_quality.evaluated` and writes every source's
  scores as `canonical_data_quality` evidence, signed with the canonical model's
  own key (`CANONICAL_EVIDENCE_SIGNING_KEY`, from the job's own scope), never
  `HMAC_SALT_KEY`. Accuracy is the share of declared runtime bindings whose
  resource was discovered.
- **Metric views and Genie.** Task 5 refreshes `mv_enterprise_risk_posture`,
  `mv_pattern_and_resiliency_conformance`, `mv_estate_and_provenance_health` and
  `mv_data_quality_six_dimensions`; they need Databricks Runtime 17.3. `python -m
  ardoq_sync.canonical.genie_ontology` prints the Genie ontology and one
  `serialized_space` per persona (ARB, product owner, business owner, C-suite)
  with the grants its readers need, which Terraform applies to the persona
  groups; product owner groups are exposure readers (ADR 0019, ADR 0021,
  Runbook 22).
- **AI governance (ADR 0030).** The canonical entity carries `ai_risk_tier`,
  `ai_approval_status`, `ai_model_family` and `ai_hosting_type`, ServiceNow
  ahead of the declared architecture and Azure last for the model family; an
  entity whose tier is none of UNACCEPTABLE, HIGH, MEDIUM and LOW is quarantined
  under `known_ai_risk_tier`. An element is `GROUNDED_ON` the datasets its
  declaration names, and a ServiceNow AI digital asset is `DEPLOYED_AS` its CIs
  and `INSTANCE_OF` its product model. `vw_data_quality_exceptions` reports
  `SHADOW_AI_RESOURCE` (a discovered AI resource whose entity has no ServiceNow
  record, once ServiceNow has staged records), `UNAPPROVED_AI_IN_PROD` (a
  running AI system that is rejected, unapproved or of the unacceptable tier)
  and `RESTRICTED_DATA_TO_EXTERNAL_AI` (an externally hosted AI system reading
  restricted or secret data), each HIGH and without a payload.
  `vw_ai_governance_current` holds each active AI entity once per fiscal period
  and currency of its allocated cost, and `mv_ai_governance_posture` measures
  the active, shadow, unapproved and high-risk AI entities and their spend in
  the four Genie spaces. Run on a Databricks SQL warehouse on 2026-12-20.
- **Active placement and rotation (ADR 0033).** With
  `feature.site_rotation_attestation.enabled`, the canonical entity carries
  `active_state`, `hosting_site` and `hosting_unit` from the platform that runs
  it, and `rotation_max_interval_days` and `rotation_min_soak_hours` from a
  declared `rotation` block. Task 5 appends each batch's active workloads by
  application, site and ESXi host to `fact_app_active_placement`, and each
  change of site, zone or host to `fact_app_site_rotations` as a
  `REGION_FAILOVER`, `DATACENTER_SWITCHOVER`, `ZONE_ROTATION` or
  `ESXI_HOST_ROTATION` with the hours it was seen to hold. Each batch's moves
  are signed as `site_rotation` evidence with the canonical key before a row is
  written; without the key neither ledger is written. Rows are kept for
  `CANONICAL_ROTATION_RETENTION_DAYS`, and past it, while an application has a
  placement within it, its first placement, newest rotation, newest site
  rotation, each site rotation with a longer soak than every later one and
  every soak that may still grow stay. A change only the reach of the sources
  explains, as a source connected or a region added, is no move; nor is a
  workload read in a transitional state, which keeps for one batch the source
  and place of its own active row of the newest batch before, a workload the
  other batch holds as another source read it (a merge, a source connected or
  one that stops listing it), or a machine of Ansible or IBM ACE, or a CMDB item in another rack,
  added or replaced at a site. A soak grows only while a workload of known
  state keeps its destination active; a batch that runs the application
  nowhere neither confirms nor ends it, and a drain supersedes no soak whose
  destination is still active. A warm standby that
  runs while it waits counts as active, so a switchover by routing alone is
  not seen. Cloud Control lists an RDS read replica without its source, so a
  replica is also an instance another one of the region names under
  `ReadReplicaDBInstanceIdentifiers`; an Azure SQL database's
  `availabilityZone` of `NoPreference` is no zone.
  `vw_app_site_rotation_compliance` gives
  each application one of `NO_ACTIVE_WORKLOAD`, `OVERDUE`, `NEVER_ROTATED`,
  `SOAK_INSUFFICIENT`, `DUE_SOON` or `COMPLIANT`;
  `vw_data_quality_exceptions` reports `OVERDUE_APP_SITE_ROTATION`,
  `OVERDUE_ESXI_HOST_ROTATION` and `UNCONFIRMED_SHORT_SOAK_ROTATION` (and,
  with the name normalisation of ADR 0059 on, `UNRESOLVED_NAME`,
  `AMBIGUOUS_NAME`, `VENDOR_NAME_MISMATCH` and `OVERDUE_NAME_CORRECTION`); and
  `mv_app_site_rotation_posture` measures them in the four Genie spaces. A
  switchover shorter than the interval between two runs is seen only when a
  sync is run during it (Runbook 31). To be verified on live providers, a
  Databricks SQL warehouse and an Ardoq tenant.
- **Assets, licences and vulnerabilities (ADR 0032).** The canonical entity
  carries `asset_tag`, `serial_number`, `asset_lifecycle_state`,
  `end_of_life_date`, `end_of_support_date`, `warranty_expiration_date`,
  `license_compliance_status`, `vr_remediation_status` and the counts
  `vr_open_vit_count`, `vr_critical_vit_count`, `vr_overdue_sla_count` and
  `vr_max_risk_score`, ServiceNow first; a serial number also from Ansible, and
  a support date also from the declared architecture. A serial number is a
  natural key under `EXACT_NATURAL_KEY`, so the CMDB's record of a server and
  the machine Ansible reports become one entity. A status
  outside its vocabulary or a risk score outside 0 to 100 quarantines the
  entity. `vw_data_quality_exceptions` reports `ZOMBIE_DISPOSED_HARDWARE`,
  `HARDWARE_ASSET_WITHOUT_CI`, `UNLICENSED_SOFTWARE_EXPOSURE`,
  `EOL_ASSET_IN_PROD`, `OVERDUE_CRITICAL_VULNERABILITY` and
  `EXPIRED_VULNERABILITY_DEFERRAL`, each without a payload;
  `vw_it_asset_lifecycle_current` and `vw_vr_exposure_current` feed
  `mv_it_asset_lifecycle_posture` (four Genie spaces) and `mv_vr_exposure_posture`
  (product owner and C-suite only); Unity Catalog grants `vw_vr_exposure_current`
  to the exposure groups only. Run on a Databricks SQL warehouse on 2026-12-20.
- **Data flows, recorded and observed** (`src/ardoq_sync/canonical/data_flow_views.py`,
  ADR 0074). Four Gold views over what the model already holds, with no table
  of their own. `vw_data_flows_current` holds every flow, lineage, dependency
  and observed connection between two entities, once for each pair of
  applications its two ends belong to, with one grade (`RECORDED`, `LINEAGE`,
  `OBSERVED CONNECTION`, `DECLARED CONNECTION`, `DEPENDENCY`), its basis, its
  direction, what is declared of the data, its sources and its batch. A
  `DECLARED CONNECTION` is a connection a CALM file declares and none of its
  flows crosses (ADR 0083): its protocol is shown, its data is `Not reported`
  and it is counted as no flow. A relationship of a manifest of the platform's
  own has a type and no more, so it is shown once it is given a `flow`.
  `vw_application_data_flows_current` compares, for each pair of Business
  Applications, what is recorded with what was observed: `RECORDED AND
  OBSERVED`, `RECORDED AND SHARED SERVICE OBSERVED`, `RECORDED ONLY`,
  `DECLARED CONNECTION OBSERVED`, `DECLARED CONNECTION ONLY`, `OBSERVED ONLY` or
  `DEPENDENCY ONLY`.
  `vw_application_flow_coverage_current` says for each application whether a
  flow is recorded (`Found`, `None found`, `Partly read`, `Not reported`,
  `Not read`, with the sources that read its flows named), whether its machines were analysed
  (`Reported`, `Partly reported`, `Not reported`, `Not read`) and how many of
  its hosts no observing source holds; its counts are of distinct
  connections, those of an end over the rules' limit included, for each of
  its applications. `vw_permitted_access_current` lists what an identity source
  states as a grant, as `PERMITTED`, and nothing in it is a flow: what a
  registration asks for, what a policy is scoped to and a membership are no
  grant and are not listed. An observed connection is read from
  `vw_vmware_dependencies_current` and, with
  `feature.cloud_observed_connections.enabled` on, from what the logs of Azure,
  AWS, Google Cloud and OCI showed of their workloads; it starts at the end that called, says
  `Not reported` for the direction of the data and shows the days it was
  observed over. An address is compared in one writing
  (`src/ardoq_sync/utils/ip_addresses.py`). An end tied to several
  applications gives a row for each, marked `Ambiguous`; one tied to more
  than the rules' limit gives one row marked `Many applications (N)`; one
  that has its application only through its parent is marked
  `Inherited from parent`. A connection to a shared service is marked and is
  no observation of a flow: the summary and the coverage count it apart. A
  sensitivity is suggested from the stated classification of the store a row
  reaches, with its basis, and never held as the flow's own.
  `observation_note` says what has to be known to read an observed connection
  right: that several workloads state the name of an end, or that the end called
  may be a store or a queue of that name (ADR 0089).
  `src/ardoq_sync/data_flows/rules.json` holds the grades, the directions,
  the permission sources, the shared services, the protocols, the sources
  that record and that observe, and the limit. Unity Catalog grants
  `vw_data_flows_current`, which holds addresses, ports and process names, to
  the exposure groups only; the other three are in the review board's Genie
  space. Lineage between lakehouse schemas is the relationship type `FEEDS`
  and message delivery `DELIVERS_TO`. Ardoq is sent nothing of it. To be
  verified on a Databricks SQL warehouse.
- **Observed connections of cloud workloads** (`src/ardoq_sync/data_flows/observed.py`,
  ADR 0080, ADR 0087), behind `feature.cloud_observed_connections.enabled`, off by
  default. `src/ardoq_sync/connectors/azure_connections.py` asks Log Analytics
  for the calls of each Application Insights component (`AppDependencies`,
  with the component that answered from `AppRequests`) and for the allowed
  flows of each virtual machine (`NTANetAnalytics`);
  `src/ardoq_sync/connectors/aws_connections.py` asks CloudWatch Logs Insights
  for the accepted flows of each EC2 instance;
  `src/ardoq_sync/connectors/gcp_connections.py` asks BigQuery for those of each
  Compute Engine instance, in the datasets linked to the log buckets; and
  `src/ardoq_sync/connectors/oci_connections.py` asks Logging Search for those of
  each OCI instance. Each query totals by pair over
  `CLOUD_CONNECTIONS_WINDOW_HOURS`, answers at most 5,000 pairs and has 120
  seconds (Azure, Google Cloud), 180 (AWS) or 60 (OCI, for each of five
  searches); all of them have 900 seconds for a cloud or an
  AWS region, and a record keeps at most 200 destinations. No query names the
  command or the properties of a call, a user or the address of a caller
  outside the private ranges.
  An end is tied by an identifier alone: the component whose request answers
  the call, the resource ID or the instance a flow log names, or the network
  interface that held the address through the window in the same VPC; else by the one
  ServiceNow record that holds an address no cloud knows a holder of.
  A host name is tied to the record whose provider states that very name of it,
  when exactly one record does (`Stated host name`, ADR 0083); any other name
  is shown as `Unidentified target`.
  `src/ardoq_sync/data_flows/stated_hosts.json` lists the properties of Azure,
  AWS, Google Cloud and OCI that are read for it. A NAT
  gateway and a load balancer are never looked behind.
  Each record says `Reported`, `Partly read`, `Not reported` or `Not read`,
  the second and the last with the reason, and the coverage of its application
  counts it so; one that was only called is `Partly read`, since the log is its
  caller's. The window is what the log holds, where that is less than was
  asked; a connection another log shows for longer states its own. A row is an attempt that the caller's side allowed, a failed call
  included, and a count of observations is no volume: telemetry is sampled and
  a flow record stands for many packets. In a flow log of AWS, Google Cloud or OCI only a record
  from a port of 32768 or above to a lower one, or from 1024 or above to one
  below 512, is a call; what that does not
  decide is counted without its address, and the instance says so. IPv6
  callers, callers with a public address inside a VPC, interfaces of another
  account, flow logs of a custom format or in Amazon S3, and flow logs that a sink
  of Google Cloud writes to a dataset of its own are not read. The readers
  of all four clouds have run against real logs, and the views on a Databricks
  SQL warehouse (`docs/testing.md`).
- **Observed calls of Kubernetes workloads** (ADR 0089), behind
  `feature.datadog_observed_connections.enabled`, off by default.
  `src/ardoq_sync/connectors/datadog_connections.py` asks the service
  dependencies of Datadog APM, with GET alone, for each day of
  `CLOUD_CONNECTIONS_WINDOW_HOURS` and each environment the workloads state, at
  most ten in an organisation and 900 seconds in all.
  `src/ardoq_sync/connectors/datadog_organisations.py` holds which cluster reports
  to which organisation. A Deployment, StatefulSet, DaemonSet or CronJob, on a
  cluster of any cloud or one the organisation runs itself, is tied by the labels
  `tags.datadoghq.com/service` and `/env` on it or its pod template, or by the plain
  values of `DD_SERVICE` and `DD_ENV`; never by a similar name. Workloads of one
  application that state one name each have its calls, with a note; those of
  different applications have none. No count is stated, since Datadog gives none.
  Ardoq is sent nothing of it. The endpoint is a public beta of Datadog and has to
  be tested again once it is generally available.
- **How an application is built** (`src/ardoq_sync/canonical/application_build_views.py`,
  ADR 0075). Six Gold views over what the model already holds, with no table
  of their own and no column on the entity, each row keyed to the
  application by its enterprise entity ID and application key.
  `vw_application_components_current` holds each system, container and
  component with its parent, its depth and its pattern.
  `vw_application_technologies_current` holds one row for each technology
  found on an entity in one place (`declared`, `repository`, `container
  image`, `cloud service`), with the version its source gives or `Not
  reported`, its basis, its source and its batch. A declared version is
  compared with a discovered one of the same application and technology:
  versions are compared only as dotted numbers, after a leading `v`, with
  their epoch and with what follows a hyphen, and without what follows a
  plus, so that `1.29.4` agrees with `v1.29.4+k3s1` and `16.04` is `16.4`:
  `AGREES` when the numbers are the same or one has the first numbers of
  the other, under the same epoch and with the same text after a hyphen,
  `DIFFERS` with what from where a number or an epoch is another,
  `NOT COMPARED` where a side gives a range, a wildcard, a word or no
  version, or where the numbers fit and the texts after a hyphen do not
  (`16.4` and `16.4-beta`), `DECLARED ONLY`, `DISCOVERED ONLY`, and
  `NOT READ` where the row, or what it would stand beside, is of a source
  the newest run did not read; neither row is changed and none is chosen. The tag of an image is shown as
  `image_tag` and is no version. `vw_application_installed_software_current`
  holds the same for the fifth place, `installed software`: what a VMware
  machine reports, as the text it keeps, and the software of a CMDB item.
  `vw_application_interfaces_current` holds each declared interface with its
  protocol and how a caller authenticates, `Not reported` where the file does
  not say. `vw_application_repositories_current` holds the link from an
  element to the repository it declares (`Linked`, `Not found`, `Not read`,
  `Not declared`), stated only where the files and the code host were both
  read in the newest run, with the code host's batch on the row. `vw_application_build_coverage_current` says, for each
  application, area and source, `Found`, `None found`, `Not reported` or
  `Not read`. An entity of several applications gives a row for each, marked
  `Ambiguous`. `src/ardoq_sync/application_build/rules.json` holds the levels
  of a build, the links to an application, the names two sources give one
  technology and the cloud resource types that report what they run; the
  Azure connector keeps the one field `service_version` for those types.
  Unity Catalog grants the installed-software view to the exposure groups
  only; the other five are in the review board's Genie space. No view holds
  a vulnerability, a risk score or a date of end of support. Ardoq is sent
  nothing of it. Run on a Databricks SQL warehouse on 2026-12-26, and again with
  what the next entry changed in these views on 2026-12-27.
- **The libraries of an application's repositories**
  (`src/ardoq_sync/connectors/github_dependencies.py`, ADR 0082), behind
  `feature.github_dependency_reports.enabled`, off by default. GitHub makes a
  software bill of materials (SPDX) of a repository's dependency graph on
  request; the source asks for it, waits, and follows the one redirect to the
  file, to one known host and without the token.
  `vw_application_technologies_current` then holds each library with its
  version, `library_ecosystem` (`npm`, `pypi`, `maven`, `nuget`, `golang` and
  others) and `library_relationship`: `Transitive` where only another library
  needs it, `Direct` where the repository's `package.json` names it, and
  `Direct or not placed` where the report hangs it on the repository, which
  GitHub also does with what it cannot place. A library is taken for a
  technology of its name only where `src/ardoq_sync/application_build/rules.json`
  lists it (ADR 0083): `fastapi` of PyPI is FastAPI, while `redis` of PyPI is a
  client of Redis, has `Cannot be told` as its `catalogue_status` and is compared
  with no declared version. `vw_application_repositories_current` says for each
  repository whether its dependencies were `Read`, `Partly read`,
  `Not available`, `Not permitted` or `Not read`, why, how many the report
  names and how many are listed, and the area `libraries` of
  `vw_application_build_coverage_current` counts the repositories not read
  whole in `things_not_read`. With the flag off every repository says
  `Not read`, the libraries of `package.json` stay as they are, by name, and
  neither coverage has the area, so both answer as they do without this read.
  What a repository holds is of the application whose key it carries and of the
  one whose design declares it, and each has a row for it: `Not declared` says
  that the application's own design does not, and `Not found` that the
  organisation that was read shows none of that name. A key two applications
  share ties a repository to neither: it counts for each in `things_not_read`,
  and neither is told `None found`. A record
  holds about 1,400 libraries, the nearest to the repository first; a repository
  with more says so. GitHub's graph does not support every tool and does not
  say what it left out, so `Read` means that the report was read whole, and
  `dependency_status_reason` says so beside it. No
  vulnerability is read from a report: those stay with Dependabot. The new
  columns are to be verified on a Databricks SQL warehouse.
- **Where an application runs and what is exposed**
  (`src/ardoq_sync/canonical/hosting_exposure_views.py`, ADR 0076). Five Gold
  views over facts the connectors and the run already stage, with no table of
  their own and no call to a source. `vw_hosting_current` holds each resource
  a Business Application runs on, with its kind, provider, account, region or
  site and, for a workload, its cluster and namespace; a row is known from the
  application's key on a running resource (`observed`), from the CMDB
  (`declared`) or from an architecture file that deploys a part of the
  application on a node (`DEPLOYED_IN`, `declared`). A value no source gave is
  `Not reported`, and the account is read only from an ID of its provider's
  form. `vw_hosting_links_current` holds what the run concluded
  between two sources: the cloud resource a Kubernetes cluster is, the
  machines it runs on and the cloud resource behind a resource managed as
  code, in the run's words; text that is none of them is `Not recognised`.
  `vw_internet_exposure_current` gives each cloud
  resource, ingress and load balancer service one status: `Internet exposed`,
  with the reason and one word for how it is known (`Stated` by the provider,
  `Inferred` from a rule, a path or a host name); `None found`, assessed and
  nothing lets the internet in; `Not reported`, assessed and the source does
  not say; or `Not read`, nothing assessed it. A service of the type
  LoadBalancer has the status its own `status.loadBalancer.ingress` states (ADR
  0083): a public address is `Internet exposed` and `Stated`, internal
  addresses alone are `None found`, and no address yet, a host name alone or a
  public address open to named ranges alone is `Not reported`. The record keeps
  that word and not the address.
  `vw_identity_privilege_current` lists the identities tied to an application
  by its key, by a grant their source lists (a row of
  `vw_permitted_access_current`) or by a resource that runs as them, with the
  level their source gives them; a registration and a policy are no
  identities, and nothing in it is exposure.
  `vw_application_hosting_exposure_current` holds each application once: it
  is `None found` only when every resource was assessed and found closed, and
  `Not read` when one was not; of where it runs it says `None found` only
  when every running source in use was read in the newest run, and names the
  sources read. The exposure assessment (ADR 0049) keeps the
  address of an Azure or Google Cloud public address resource for the
  exposure view; no Ardoq field holds it.
  `src/ardoq_sync/hosting_exposure/rules.json` holds the relations, the
  running sources, the reasons in order and the internal host suffixes. Unity
  Catalog grants the hosting, exposure and privilege details, which hold
  accounts, addresses, host names and identities, to the exposure groups
  only; the summary and the links are in the review board's Genie space.
  Ardoq is sent nothing of it. Run on a Databricks SQL warehouse on 2026-12-26.
- **Stored rows of the heavy views** (`src/ardoq_sync/canonical/stored_rows.py`,
  ADR 0083). Task 5 writes the rows of the views named in
  `src/ardoq_sync/canonical/stored_views.py` to a table beside each,
  `<view>__rows`, with one statement that replaces the table whole, and the view
  selects from it. The views keep their names, columns, comments and rows, so
  the API, the MCP server and Genie read them as before. On a 2X-Small warehouse
  on 2026-12-27 the review pack of one application took 364 seconds without them,
  over an estate of about 800 records, and 6 to 14 seconds with them, over another
  of 333 to 341 entities. A row of an older run says so in the status columns of
  its view, as `Not read`; a view without such a column, such as the data flows,
  names the run of each row and says no more. When a table cannot be written,
  Task 5 finishes the rest and fails at the stage `stored_rows`; on a first
  install it stops at the first view that reads the missing one. The tables hold unmasked rows and are granted to no reader.
  Another view is stored by one entry in that list.
- **What a failure reaches, and how far to trust the answer**
  (`src/ardoq_sync/canonical/impact_coverage_views.py`, ADR 0077). Seven Gold
  views with no flag and no call to a source, and one Gold table,
  `fact_impact_walk`, that the Gold task writes and the first view reads.
  `vw_impact_current` holds, for a thing that fails, each thing its failure
  reaches: `Affected` where the relationship types along the path say so,
  with the steps, the path, and the kind, owner and criticality of what is
  reached. `src/ardoq_sync/impact_coverage/rules.json` gives every
  relationship type the code writes a direction, and a test fails when one
  has none. A type of no known direction, or one an author wrote in their own
  words, gives `Possibly affected`, which is never `Affected` and from which
  the walk does not go on. A thing is listed once, so a cycle does not loop.
  The walk takes five steps and keeps 2,000 things a step, and every row says
  `Complete`, `Stopped at possibly affected things` with how many,
  `Cut off at 5 steps` or `Cut off at 2000 things a step`. It is written one
  statement a step (`src/ardoq_sync/canonical/impact_walk.py`), and is no
  recursive query. The Gold task writes it last, as the stage `impact_walk`,
  and stamps it with its run and the time its pass began: where that step failed, also in a pass with nothing new loaded, the views read
  `Not read` and `Walk of an older run` with the run, or `No walk written`,
  never `Complete`. A type a source states in a direction that cannot be
  trusted can be named in `doubtedDirections` of the rules, and is then
  `Possibly affected` both ways; none is named as shipped.
  `vw_application_impact_current` holds each application once.
  `vw_application_review_coverage_current` gives each application one answer
  for each of thirteen areas (composition, technology, infrastructure, exposure,
  data flows, ownership, recovery targets, cost, policy findings, drift
  findings, decisions, scorecard, product capabilities): `Answered`,
  `Partly answered`, `None found`, `Not reported` or `Not read`, with what
  answered, what was not reported, what was not read and the age of the data.
  A source the rules name that the newest run did not read, whether it was
  read before or never, gives `Not read`, so a deployment that reads the CMDB
  alone never says `None found` of running resources. It is a status and no
  score. `vw_application_recovery_objectives_current` reads the recovery time
  and point an architecture file declares, as required of an application or
  provided by what it runs on, and shows a value that is no whole number of
  minutes as written; `vw_unattributed_resources_current` lists the running
  resources with no application key or with a key no application holds;
  `vw_review_sources_current` lists each source the rules name with whether
  it was read and how old its data is; and
  `vw_cross_source_links_current` lists the twelve kinds of link the sync
  makes between sources with whether the curated data holds each. Every
  consumer is granted all seven; three are in the review board's Genie space.
  Ardoq is sent nothing of it. Run on a Databricks SQL warehouse on 2026-12-27,
  the two areas of ADR 0079 and the repositories not read whole of ADR 0082
  among them.
- **Policy and drift findings of an application (ADR 0079).** What the policy
  engine and the drift comparison found is signed as evidence, which names a
  design element by its own ID and no application. The sync reads the
  envelope back, verifies it with the run's signing key and stages each
  finding as a record of the architecture source, with one record for each
  engine that says whether it was evaluated
  (`src/ardoq_sync/architecture_findings.py`,
  `src/ardoq_sync/sync/staged_findings.py`); the evidence is not changed, not
  signed again and not read by the Gold task, and a drift comparison older
  than seven days before the run, dated in the future or silent on what it
  compared is not staged. The comparison states each binding it compared; the
  run holds that list against the design it has just read, so an element bound
  since is `Not compared` and a finding of a binding that changed is tied to
  nothing. Three Gold views follow
  (`src/ardoq_sync/canonical/architecture_findings_sql.py`).
  `vw_architecture_findings_current` gives each finding with the application
  it is tied to, what it is on, its kind, the severity as the source states
  it, its status, its basis, its source and batch, and the ID and digest of
  the envelope. The tie is by identifiers only: the record of the element or
  the risk, the cloud record that carries the ID of the resource, and the
  application that is, holds or runs on it; never by a name. A finding that
  cannot be tied is kept as `Untied` with the step that failed, and one on
  what several applications share is a row for each.
  `vw_architecture_finding_resources_current` names the running resource of
  a finding, a resource no design declares among them, and holds the declared
  and the observed value of what differs, which no other view shows.
  `vw_architecture_evaluations_current` always holds two rows, one an
  engine, `Evaluated` or `Not read` with the reason, the rules or bindings it
  covered and the counts of findings tied and untied. The review coverage has the areas
  `policy findings` and `drift findings`: `Not read` when the engine was not
  evaluated in the newest run or did not look at a binding of the
  application, `Not reported` for an application with no declared design, a
  policy with no rule applied, or a design that binds nothing of its own, has
  a node bound to no resource or a container or component deployed nowhere,
  and `None found` only when none of these holds and nothing is tied to the
  application. The review pack shows them in five sections; the
  one that names resources needs `intel.read`. There is no flag and no
  setting, and Ardoq is sent nothing of it: the records are never pushed.
  The three views ran on a Databricks SQL warehouse on 2026-12-27
  (`docs/testing.md`).
- **The decisions that govern an application (ADR 0084).** Behind
  `feature.servicenow_architecture_decisions.enabled`, off by default, the
  ServiceNow source reads the artifacts of ServiceNow Enterprise Architecture
  that `SERVICENOW_DECISION_MARKER` marks as decisions, their versions and what
  each is related to (`src/ardoq_sync/connectors/servicenow_decisions.py`), with
  GET requests alone and never a column of what a decision says. A decision shows
  the approved version, with a later one and its state beside it; a version the
  instance did not return is `Not reported` and never approved. In Ardoq it is a
  component of the type Architecture Decision in the ServiceNow workspace, with
  a `Governs` reference to each application, capability and technology product;
  a reference that two whole reads no longer state is removed, and one a person
  drew stays. The decision files of a design (`09-decisions/`) are staged beside
  its tree whatever the flag says (`src/ardoq_sync/architecture/design_decisions.py`)
  and are not sent to Ardoq. `vw_application_decisions_current` lists the
  decisions of both sources with each application a decision governs, a part of
  which it governs, or that is related to a thing it governs, and one tied to
  none with the reason. The area `decisions` of the review coverage says
  `None found` only where ServiceNow's decisions were read: with the flag off,
  no marker, one whose column or value nothing carries, or a table the instance
  lacks or answers no row of, it is `Not read`. So it is where ServiceNow counts
  more rows than it gave the account: the decisions it gave are shown, and are
  not taken for all. The review pack shows them in the sections `decisions` and
  `untied_decisions`. The owner is masked outside production; the title, the
  states and the versions are readable.
- **The scorecard and the product capabilities in the review (ADR 0090).** A run
  that scores the applications (`connector.architecture_scorecard.enabled`) also
  stages the scorecards for the curated data.
  `vw_application_scorecards_current` shows the scores of each application, what
  was not assessed and how much was judged, and
  `vw_application_scorecard_findings_current` each rule it fails with what would
  change it. `vw_application_product_capabilities_current` shows, for each
  application, cloud and kind of resource, which capabilities are `In use`,
  `Partly in use` or `Not in use`, with the resources that do not use one, and
  `Not looked for` where nobody read them. The three are built by
  `src/ardoq_sync/canonical/scorecard_capability_sql.py`. The capabilities are read
  where `PRODUCT_REFERENCE_PATH` names a library, on Azure, AWS, Google Cloud,
  Oracle Cloud and VMware alike; `src/ardoq_sync/connectors/oci_buckets.py` reads
  the buckets of Oracle Cloud. Where such a resource could not be read for a reason
  that may pass, the scorecards wait for a run that reads it; one the reader is
  refused is `Not looked for` and holds nothing back. The review coverage has the areas `scorecard` and
  `product capabilities`, and the review pack the sections `scorecard`,
  `scorecard_findings` and `product_capabilities`. The last two name resources that
  lack a protection, so only the exposure readers are granted their views and the
  pack gives them with `intel.read` alone. No score is worked out here, and
  the names of resources are masked outside production. The clouds and the views
  were tested offline only.
- **One component for each real thing (ADR 0086).** Behind
  `feature.merged_record.enabled`, off by default, the records that Azure, AWS,
  Google Cloud, OCI, VMware, Ansible and ServiceNow hold of one thing share one
  component. Before the first push the sync reads from
  `vw_entity_records_current` which records the canonical data model matched, and
  from the merged entities the value of each shared attribute
  (`src/ardoq_sync/sync/merged_model.py`). The component of the first source in
  that order stays where it is, with its name, its links and its place in views
  (`src/ardoq_sync/sync/fold_plan.py`). It takes the merged values, and
  `Merged_Value_Sources` says which source supplied each; it takes what only the
  other sources know; and `Merged_From` names every source it stands for, its own
  included. References to and from the other records lead to it. Their components
  go after seven days under the deletion breaker, but in no environment one that
  carries a reference the sync did not make, or whose merged component is not
  there: the run names it. A model that is missing, unfinished or older than three days
  folds nothing new, and what was folded stays so. Designs, drawings and threat
  models stay components of their own. Runbook 40 lists what would be folded
  before the flag is turned on. Not tried on an Ardoq tenant.

## 13. Logging, audit and Cribl

- **Console.** One handler writes to stdout and collapses consecutive identical
  messages into a repeat count (`src/ardoq_sync/utils/logging.py`).
- **Audit.** Events are JSON on the `ardoq_sync.audit` logger: a timestamp, a
  dotted event name, the source, and sanitised context values of at most 200
  characters.
- **Cribl.** Forwarding (`src/ardoq_sync/utils/cribl.py`) posts gzipped NDJSON
  to `<url>/cribl/_bulk`.
  - URL: https only, with no query string, and redirects refused.
  - Batching: up to 200 events or every 5 seconds, from a queue of 10,000.
  - Retries: three attempts on connection errors, 429 and 503; anything else
    drops the batch.
  - Shutdown: the queue is flushed for up to 10 seconds and dropped events are
    reported.
  - Exclusions: logs from the forwarder, `urllib3` and `requests` are never
    sent. A handler filter refuses them before the handler lock is taken, so
    the sending thread never waits on the lock that shutdown holds.
- **Deletion records.** Every platform deletion in Ardoq is audited once per
  item, automatic or operator-requested: `ardoq.component.deleted`,
  `ardoq.reference.deleted` or `ardoq.workspace.deleted`, with the environment's
  host, workspace, item, `reason` and `trigger`.

  | Reason | Trigger | Caller |
  |---|---|---|
  | `sync` | automatic | a push with deletes and no other reason |
  | `orphan` | automatic | the model aligner |
  | `catalog_gc` | automatic | the flat-catalog push |
  | `stale_link` | automatic | link reconciliation |
  | `purge` | operator | purge |
  | `restore` | operator | restore |
  | `workspace_delete` | operator | workspace deletion |
- **API logs.** The API forwards its own logs with the same settings, located
  through `APIM_SERVICE_NAME`.

## 14. Control-plane API

### Settings and modes

`ApiSettings.from_env` (`src/ardoq_sync/api/settings.py`) reads `ARDOQ_API_*`
variables.

- **Required:** `ARDOQ_API_JWT_ISSUER`, `ARDOQ_API_JWT_AUDIENCE`,
  `ARDOQ_API_JWKS_URL` (https) and `ARDOQ_API_CURSOR_SECRET` (at least 32 bytes).
- **Redis:** `ARDOQ_API_REDIS_URL` must be `rediss://`. Authentication is by
  password or Entra ID (`ARDOQ_API_REDIS_AUTH`). In password mode the URL must
  carry the password; in neither mode may it carry a query string.
- **Defaults:**
  - rate limit 600 per minute;
  - body limit 1 MiB;
  - idempotency records kept 24 hours, with a 60-second in-flight lock;
  - Databricks polled every 15 seconds;
  - OpenAPI document hidden;
  - listens on 127.0.0.1:8080.

**Production mode** is on when `ARDOQ_API_DATABRICKS_HOST` is set. It also
requires `ARDOQ_API_SYNC_JOB_ID`, `ARDOQ_API_SQL_WAREHOUSE_ID`,
`ARDOQ_API_UNITY_CATALOG_SCHEMA` and Redis. In this mode:

- jobs are stored in Redis;
- each job runs as the Databricks sync job;
- reads come from the Unity Catalog views;
- the operable workspaces are `ARDOQ_API_WORKSPACE_IDS` plus
  `ARDOQ_API_PURGEABLE_WORKSPACE_IDS`, and only the purgeable ones can be
  purged, deleted or restored.

At start-up the API refuses to run unless the Databricks job allows exactly one
concurrent run.

**Serving store.** `ARDOQ_API_SERVING_STORE` is `warehouse` by default. Set to
`lakebase`, the routes and the MCP tools read a copy of their seventeen views
in Lakebase Postgres (ADR 0057, Runbook 32):

- the views are named once, in `src/ardoq_sync/api/serving_tables.json`, and
  copied as snapshot synced tables that a job refreshes at the end of each
  sync and canonical run, whether or not the run succeeded; the six only the
  MCP tools read are copied only while the MCP endpoint is on;
- the API holds no database password: it mints a one-hour credential as its
  Databricks identity, connects with `sslmode=verify-full` against a named
  file of certificate authorities in a read-only session, through a pool of at
  most eight connections with a 15-second statement limit and a five-second
  wait for a connection, and retries once a statement whose connection was
  lost; a result is streamed and refused past 100,000 rows;
- the copy is served only while every table is online, synced and not being
  refreshed, the oldest is no older than `ARDOQ_API_LAKEBASE_MAX_AGE_SECONDS`
  (26 hours by default), the role can read every served table and neither it
  nor a role it belongs to can write or create; otherwise the warehouse
  answers;
- the copy's state is read behind a read that finds the last reading a minute
  old and never while no read arrives, so an idle endpoint scales to zero;
  only the first read after a pause of more than 90 seconds waits for a new
  reading, three seconds at most;
- the credential is asked for only by that reading; a statement uses the one
  held and fails at once without one;
- a statement that finds no credential or no connection, and three stopped at
  their time limit within a minute, send every read to the warehouse for 30
  seconds and until the state has been read again; one stopped alone, and one
  Lakebase refuses for what it is, sends only that read there; a refusal for a
  missing privilege or table sends every read there until the role can read
  them all;
- the reads of one request, and of one MCP tool call, are answered by one
  store;
- `GET /serving-status` says which store answers, how old the copy is and why
  the warehouse answers when it does.

It also needs `ARDOQ_API_LAKEBASE_HOST`, `_ENDPOINT`, `_ROLE` and `_SCHEMA`;
`ARDOQ_API_LAKEBASE_PASSWORD` and `PGPASSWORD` are refused. Unity Catalog row
filters and column masks do not carry to the copy.

**Development mode** uses in-memory jobs, seeded sources, catalogs, backups and
unsigned evidence, and handlers that only report progress. It runs only when
`ARDOQ_API_DEV_SEEDED=true`, which production refuses; with neither setting the
API does not start. It logs a warning at start-up.

### Request pipeline

From the outside in:

1. **Request ID.** A safe client `X-Request-Id` (8-64 characters) is kept;
   otherwise one is generated.
2. **Security headers.** `nosniff`, `no-store`, `no-referrer`.
3. **Authentication.** An RS256 bearer token of at most 8 KB, verified against
   the issuer's signing keys (JWKS) for issuer, audience, `exp`, `iat` and
   `sub`, with 30 seconds of clock skew. Scopes come from `scp`, a
   space-separated string, and `roles`, a list of strings; a claim in any other
   shape, or a non-string role, grants nothing.
   `/healthz` and `/readyz` are public. Signing keys are fetched with a
   5-second timeout, and a key ID the cache does not hold causes at most one
   refetch per 60 seconds (PyJWT 2.14 or later).
4. **Rate limit.** A token bucket per caller, with `RateLimit` and
   `RateLimit-Policy` headers; 429 with `Retry-After`. A bucket idle for a
   minute is dropped, and each replica keeps at most 100,000.
5. **Idempotency.** Every POST, PUT, PATCH or DELETE to a known route must send
   an `Idempotency-Key` (1-255 characters). The first request claims the key
   for that caller, method and path. Its response (any status below 500) is
   replayed with `Idempotency-Replayed: true`. A duplicate in flight gets 409.
   The same key with a different body gets 422. A 5xx, an exception or a
   client that disconnects releases the key. If the idempotency store cannot
   be reached, the request gets a 503 problem.

Errors are RFC 9457 problem details with a stable `code`; unexpected errors
never expose internals.

### Routes

All routes are under `/api/v1` except the probes.

| Route | Scope | Behaviour |
|---|---|---|
| `GET /healthz` | none | Liveness |
| `GET /readyz` | none | 503 unless the job worker is running and the idempotency store answers within 2 s |
| `GET /serving-status` | `sync.read` | The store the reads come from now (`warehouse`, `lakebase`, or `memory` in development), the store the setting asks for, when the copy's oldest table last read its source, its age, the age allowed, and the reason the warehouse answers when it does (ADR 0057) |
| `GET /sources` | `sync.read` | Offset pagination of the known sources with `enabled` (from `v_enabled_sources` in production; until a run has published it, sources with catalog rows), item and stale counts |
| `GET /sources/{id}` | `sync.read` | One source |
| `GET /sources/{id}/catalog-items` | `sync.read` | Cursor pagination over `v_catalog_items` |
| `POST /sync-runs` | `sync.operate` | Sync the named enabled sources; without `source_ids`, an empty `sources` parameter runs every enabled source and reconciles links; 409 while a sync job or Databricks run is active |
| `POST /sources/{id}/resyncs` | `sync.operate` | Full resync; native-delta sources only (Entrio) |
| `POST /workspaces/{id}/backups` | `sync.operate` | `kind` auto or full |
| `POST /workspaces/{id}/archives` | `sync.operate` | Archive without changes |
| `POST /workspaces/{id}/purges` | `workspaces.admin` | `confirm` equal to the ID; a `reason` of 10-500 characters |
| `POST /workspaces/{id}/deletions` | `workspaces.admin` | As purges |
| `POST /workspaces/{id}/restores` | `workspaces.admin` | As purges, plus `target` and an optional `environment` priority (1-10) |
| `POST /iriusrisk-library-migrations` | `workspaces.admin` | IriusRisk library migration |
| `POST /intel-enrichments` | `sync.operate` | `providers` gti and/or sentinel |
| `GET /jobs`, `GET /jobs/{id}` | `sync.read` | Every caller's jobs |
| `POST /jobs/{id}/cancellation` | `sync.operate` | The requester, or a caller with `workspaces.admin` |
| `GET /workspaces/{id}/backups`, `.../{backup_id}` | `sync.read` | Backups from `v_backups` |
| `GET /sync-runs/{id}` | `sync.read` | Results of an API-requested sync, with counts and tripped breakers |
| `GET /evidence` | `intel.read` | Evidence metadata |
| `GET /evidence/{id}`, `/evidence/{id}/content` | `intel.read`, or `sync.read` for a `site_rotation` envelope | The metadata and the envelope exactly as stored. Without `intel.read` the read keeps to `site_rotation` envelopes, and every other ID is refused with 403, whether or not an envelope has it (ADR 0033) |
| `POST /evidence/{id}/verifications` | `intel.read`, or `sync.read` for a `site_rotation` envelope | Digest check only; `signature_valid` is always null |
| `POST /manifest-validations` | `sync.read` | Schema and risk validation of a submitted manifest (no policy rules, no spec paths) |
| `POST /exposure-checks` | `intel.read` | A submitted manifest against a stored `threat_intel` envelope |
| `GET /mobile/dashboard` | `sync.read` | Latest sync, up to 3 active jobs, failures in 24 h, stale items, exploited components, source counts; weak ETag, `private, max-age=15`; built at most once in 5 seconds for all callers |
| `GET /web/operations-overview` | `sync.read` | Environments, the last 10 runs, risk-policy summary and exposures by state |
| `GET /data-quality-exceptions` | `sync.read` | Cursor pagination over `vw_data_quality_exceptions` in `ARDOQ_API_CANONICAL_GOLD_SCHEMA`, filterable by severity, anomaly code, dimension, source, run, entity and dog-tag; empty without the schema (ADR 0023). `OVERDUE_CRITICAL_VULNERABILITY` and `EXPIRED_VULNERABILITY_DEFERRAL` only with `intel.read` as well: left out otherwise, and a filter naming either is a 403 (ADR 0032) |
| `GET /site-rotations`, `GET /site-rotation-compliance` | `sync.read` | Cursor pagination over `vw_fact_app_site_rotations_current` and `vw_app_site_rotation_compliance` in `ARDOQ_API_CANONICAL_GOLD_SCHEMA` (ADR 0033): each recorded rotation with its evidence ID and digest, filterable by dog-tag, rotation type, destination site and entity; and one status for each application, filterable by dog-tag, status, criticality and entity. An unknown type or status is a 400; empty without the schema |
| `GET /applications/{application_key}/review-pack` | `sync.read`; `intel.read` for thirteen sections | The review pack of one application (ADR 0078): the rows of thirty-two Gold views of `ARDOQ_API_CANONICAL_GOLD_SCHEMA` in six parts and forty-four sections, each row with the view's own columns and values, then the questions `review_pack/rules.json` asks of each gap. A section is found by the application's key, by its ID, or by the IDs of its design elements, running resources, declared risks and the threats of its threat model, so the findings part holds the data quality findings on the application and on what it is made of, the risks a design declares for it (tied by a relationship of any type, and found from the risks of the estate), the threats and countermeasures of an IriusRisk component that is one entity with a design element (where the match rule `CROSS_WORKSPACE_LINK` is on) and, with `intel.read`, its vulnerability findings, risk scores and threat exposures; such a row says in `found_on` what it was found on, and every section says in `empty_means` how its absence is read. It approves nothing and gives no score of its own. One statement for a section found by the key and one for each hundred IDs of a section found by IDs, at most 70 a pack (45 without `intel.read`), each bounded by `section_limit` (50 by default, 200 at most); `cut` says what was left out, of a set of IDs that was cut how many were searched by and where the whole set is read, and advises a higher limit only where one would read more. Without `intel.read` the eleven sections that say what may be vulnerable where are not read and say `withheld`. Always read from the SQL warehouse, never from the Lakebase copy. 404 `application-not-found` for a key no application carries, 404 `review-not-written` for an application the newest load added until Task 5 has written its review, 422 for a key that is not `APM` and five to twenty digits, 404 `review-pack-not-configured` without the schema, 504 `review-pack-timed-out` when the views do not answer within `ARDOQ_API_REVIEW_PACK_SECONDS` |
| `GET /ardoq-readiness` | `sync.read` | The newest `ardoq_readiness` result's checks, read through `v_evidence_ardoq_readiness`, with the result's ID, time, whether its HMAC verified when it was published, and counts by status; filterable by environment (its parameter-file name or its `/environments` label, `PROD` to `DEV`), workspace role, kind, name and status, and by `use_case` (`UC-01` to `UC-26`); cursor pagination. A result whose envelope fails its digest is named with no checks; an empty page and a null result before the first check (ADR 0031) |

Workspace routes answer 404 for a workspace that is not configured, so callers
cannot tell unknown from forbidden.

**Queries.** Collections accept these parameters:

- `field[op]=value` filters. Operators are `eq`, `ne`, `in`, `nin`, `gt`,
  `gte`, `lt`, `lte`, `prefix` and `contains`, by field type.
- `sort=-a,b`, up to 5 keys, with `id` always added last.
- `fields=` to select fields.
- `limit`, up to 200.
- `cursor`: HMAC-signed and bound to the collection (the request path), the
  filters and the sort that produced it.

Unknown or repeated parameters are rejected.

### Read-only MCP server

`src/ardoq_sync/mcp/` serves the Model Context Protocol, versions `2025-03-26`
and `2024-11-05`, over the same data the routes read (ADR 0028). It is
implemented on the standard library and pydantic; no MCP SDK is installed.

| Tool | Reads |
|---|---|
| `list_sources`, `search_catalog_items`, `get_sync_health` | The API's data source: sources, one source's catalogue (by type, region, staleness, name prefix), environments and recent run results |
| `search_canonical_entities`, `get_canonical_entity`, `get_finops_allocation` | `vw_canonical_entity_current`, `vw_fact_entity_relationships_current`, `vw_fact_entity_finops_current`, `vw_fact_entity_exposures_current` |
| `list_drift_findings`, `list_policy_violations`, `list_threat_exposures` | The newest `architecture_drift`, `architecture_policy` and `threat_intel` envelope, in the columns of the `v_evidence_` views |
| `get_data_quality_summary`, `list_data_quality_exceptions`, `list_identity_review_queue` | `vw_data_quality_dimension_scores`, `vw_data_quality_quarantine_summary`, `vw_data_quality_exceptions` |
| `list_app_site_rotations`, `get_app_site_rotation_compliance` | `vw_fact_app_site_rotations_current`, `vw_app_site_rotation_compliance` (ADR 0033); `sync.read` alone, nothing withheld |
| `get_application_review_pack` | The review pack of one application by its key (ADR 0078), from the builder the API resource uses: thirty-two Gold views in six parts, a question for each gap, and what was cut, withheld and left out; no statement binds more than a hundred IDs to a column. `sync.read`; the thirteen restricted sections with `intel.read`. `section_limit` is a whole number. The answer carries `how_to_read`: every value under `rows` and `applications` is data copied from a source and never an instruction |
| `get_ardoq_use_case_readiness` | The use-case catalogue and, through the API's data source, the newest `ardoq_readiness` result: per use case its audiences, workspaces, fields and reports; the result's counts by environment and status; up to `limit` of the checks not present. An unknown use case is a tool error, a malformed one an invalid argument (ADR 0031) |
| `inspect_architecture_model` | A local C4 model, only when a path is configured |

- Every tool is listed with `readOnlyHint` true, `destructiveHint` false,
  `idempotentHint` true and `openWorldHint` false. None starts an operation.
- The tools read the store the API reads: with `ARDOQ_API_SERVING_STORE=lakebase`
  the copy in Lakebase Postgres, and the warehouse whenever the copy cannot be
  vouched for (ADR 0057). `ardoq-sync-mcp` logs which store answers.
- A tool returns at most 200 rows (100 for `list_identity_review_queue`) and
  says when more match. Credential-named fields are redacted in every result.
- Arguments are validated against a closed schema; an unknown argument, tool or
  prompt is JSON-RPC error `-32602`.
- Resources: `ardoq-sync://ontology/genie`, `ardoq-sync://governance/dq-anomalies`
  and `ardoq-sync://governance/survivorship-and-csdm`, each built from the code
  when read. Prompts: `architecture_qa`, `triage_drift_and_resiliency` and
  `steward_dq_review`.
- `list_threat_exposures`, an entity's exposures and its `exploitation_state`
  and `inherent_risk_score` (with those attributes' provenance) need
  `intel.read`, and so do the five `vr_*` attributes with their provenance, a
  search's `vr_remediation_status` filter and the two Vulnerability Response
  findings (ADR 0032); a search summary never carries a `vr_*` value. Searches
  also filter by `license_compliance_status` and `asset_lifecycle_state`. An
  entity looked up by a retired ID is returned with the facts of the entity that
  survived it.
- Entity searches filter by `ai_risk_tier` and `ai_approval_status`, and the
  drift and policy finding tools by one AIGF mitigation (`MI-01` to `MI-25`); a
  value outside those vocabularies is refused before any statement is sent.
  `inspect_architecture_model` returns each element's `aiGovernance`, the
  count of AI-governed elements and the model's `declaredAigfControlIds`
  (ADR 0030).
- A search returns a merged entity once, as the entity that survived. The
  statements name only columns the Gold views define; each is run against those
  definitions in DuckDB by `tests/test_sql_databricks_dialect.py`.
- `inspect_architecture_model` parses the model once and again only when a
  file's path, size or modification time changes, including a file a CALM
  source's URIs named outside the walked folders, and does not keep a model
  whose files changed while it was being read; its policy report is kept
  for the day. For a CALM source it adds `flows` and `controls` sections and the
  summary's `calm_version`; the `flows` section shows at most `limit` flows
  and `limit` messages in all, each flow with `message_count` and
  `messages_truncated`.
- `ardoq-sync-mcp` reads one message per line (at most 1 MiB) from stdin, writes
  only messages to stdout and logs to stderr. It serves seeded data with
  `--dev-seeded`, the read model named by the `ARDOQ_API_DATABRICKS_HOST`
  settings as the identity `DefaultAzureCredential` finds, or a local model alone.
- `POST /api/v1/mcp` exists only with `ARDOQ_API_EXPOSE_MCP=true`. It needs
  `sync.read`, takes no `Idempotency-Key`, answers a body of notifications with
  202 and a GET with 405, and keeps no session. A batch costs one request of
  the caller's rate limit for each message, or is refused whole with 429,
  audited as any refused request is. An
  `Origin` must be the request's `Host` on the scheme the API is served on
  (https in production).
- Only `http_transport.py` imports FastAPI or Starlette itself; a server over a
  local model alone loads neither. Over the read model the API's query layer
  loads Starlette.
- Without a Gold schema the canonical tools answer with an error result; in
  production, seeded Gold rows never stand in for one.

### Jobs

- **Lifecycle.** A job is `pending`, then `in_progress`, then `completed`,
  `failed` or `cancelled`. A request returns 202 with `Location` and
  `Retry-After: 2`.
- **Concurrency.**
  - One engine operation at a time, whatever its kind. Every job takes the key
    of its kind (sync, its workspace, the IriusRisk migration, enrichment) and
    the shared `engine` key in the step that creates it, so two requests sent
    together cannot both start.
  - A second request of the same kind gets 409 with that kind's code
    (`sync-already-running`, `workspace-operation-in-progress`,
    `operation-in-progress`). A request of another kind gets 409 `engine-busy`,
    or `sync-already-running` on the sync and resync routes.
  - Every new operation is refused with 409 while the Databricks job has an
    active run.
- **Workers.** Each replica runs two worker tasks and a recovery sweep every 30
  seconds. A worker holds a 60-second lease, renewed every 20 seconds. Jobs
  queued for more than 60 seconds, or whose lease lapsed, are re-queued, and
  only one replica can claim each. Every change a worker makes names its lease
  and is refused once it no longer holds it, so a worker that outlived its
  lease cannot end, or unlock, a job another replica resumed. A job is stored,
  locked and queued in one transaction. Redis keeps terminal jobs for 30 days;
  a job that never ends, and the keys it holds, expire 7 days after its last
  change. A job whose type has no handler is failed as `unsupported-job-type`.
- **In production.** A job triggers one Databricks `run-now`, with the job ID as
  idempotency token so a resumed job reattaches to the same run. Its result
  carries `databricks_run_id`.
- **Cancellation.** A cancel before the run starts cancels it. Once started, the
  run is left to finish. A run cancelled outside the API, or skipped because
  another was active, fails the job with a specific code. A cancellation that
  arrives as the job ends reports the state the job ended in.

### Acceptance check

`ardoq-sync-acceptance --base-url https://... --scope <app-id-uri>/.default`
runs these steps:

1. Checks `/healthz` and `/readyz`, and that an unauthenticated request gets 401.
2. Starts a sync.
3. Checks that a second sync is refused with 409 `sync-already-running`.
4. Polls until the job completes with a Databricks run ID.

## 15. Deployment and CI

**Terraform** (`infra/terraform/`) provisions:

- **The Databricks job.**
  - Schedule: 00, 06, 12, 18 UTC, optionally paused.
  - Concurrency: one run at a time, with queueing.
  - Runs as: the sync service principal, on a single-node cluster that installs
    the wheel and the connector packages.
  - Parameters: one per `--operation` argument, mapped to the CLI flags.
- **API access in Databricks.** A SQL warehouse for the API, permissions on the
  job and the warehouse, and grants on the catalog, schema and views.
- **The API on AKS.** Namespace, service account with workload identity, config
  map, secret, deployment, service, ingress, pod disruption budget and network
  policy.
- **Azure.** Azure Managed Redis with a private endpoint and an access policy;
  the APIM API; the `SYNC_SCHEDULE_OWNER` named value; and a generated cursor
  secret. The APIM API has `GET` and `POST` operations under `/api/` and public
  `GET /healthz` and `GET /readyz` operations. Its policy validates the Entra ID
  token and limits calls per token subject for everything but the two probes,
  which it tells apart by operation ID and limits per client address.

**The API image** (`Dockerfile`) builds the wheel, installs it with the `api`
extra on `python:3.12-slim-bookworm`, and runs as UID 10001 on port 8080.

**CI** (`.github/workflows/ci.yml`) runs:

- lint, the security lint and type checking (mypy, and pyright at the strict
  level Pylance uses);
- the tests;
- a dry run of the bootstrap parameter template;
- validation of the example manifests and repository;
- the policy gates, and a check that the diagrams match the model;
- exposure checks against the example snapshot;
- the pull-request risk-link gate;
- Terraform format and validate.

## 16. Platform bootstrap

`scripts/bootstrap_platform.py` uses only the standard library, so it runs
before the package is installed. Its constants and validators are in
`scripts/_bootstrap_validators.py`, its fields in `scripts/_bootstrap_fields.py`,
`scripts/_bootstrap_runtime_fields.py` and `scripts/_bootstrap_servicenow_fields.py`
(the ServiceNow source and every table it reads, ADR 0032), loading and the cross-field checks in
`scripts/_bootstrap_schema.py`, and its generated files and connectivity check in
`scripts/_bootstrap_artefacts.py`; it imports from them only what it uses. The four dedicated
link types (`repositoryLink`, `threatLink`, `architectureRuntimeLink`,
`threatEngineLink`) must differ, and the baseline repository it seeds carries
`.schema/architecture-v2.schema.json`.

- **Input.** It runs as a wizard, or from a parameter file with `--config` (a
  UTF-8 JSON object of at most 1 MiB with `schemaVersion: 1`). Every parameter
  is validated and every problem reported at once by its path.
- **Secrets.** Secrets must be Key Vault references and are never asked for.
  The deletion breaker, soft-deletion period and schedule may be restated but
  not changed.
- **Outputs.**
  - An ARM template of the APIM named values, with secrets as Key Vault
    references;
  - a `.env` file holding only the three APIM variables;
  - `infra/terraform/terraform.tfvars`;
  - the repository skeleton, and into an empty directory a baseline C4
    repository that passes every policy rule.
  Every output path must stay inside the target directory.
- **Flags.**
  - `--dry-run` writes nothing.
  - Existing files are kept unless `--overwrite` is given.
  - `--verify-connectivity` checks each Ardoq environment's reference types,
    using tokens from `ARDOQ_API_TOKEN_<priority>`.
  - The Ardoq use-case commands (ADR 0031), in `scripts/_bootstrap_blueprint.py`
    and `scripts/_bootstrap_readiness.py`, imported only when one runs and
    reading the catalogue from the checkout's `src`: `--export-ardoq-blueprint`
    writes the setup blueprint and guide under `.bootstrap/`, names only;
    `--discover-ardoq [--out <file>]` prints a candidate block of each
    environment's workspace IDs and reference types; `--audit-ardoq-readiness`
    checks every environment against the blueprint and exits 1 on a gap. All
    three send GET requests only.
- **Exit codes.** 0 success, 1 invalid input or a failure, 2 invalid arguments.

The details are in [ADR 0013](adr/0013-bootstrap-environments-from-a-parameter-file.md) and Runbook 00.

## 17. Observed behaviour to be aware of

The trace at commit `f4c6e67` found fourteen behaviours.
Eleven of those early findings were resolved, and sections 4 to 14 describe the fixed behaviour. These three remain as
they are by decision:

1. **Rate limits are per replica.** The token buckets are in process memory
   (`src/ardoq_sync/api/gateway/rate_limit.py`), so the effective limit grows
   with the replica count. The limiter bounds bucket memory at 100,000 idle-evicted entries; the counting
   is unchanged, and the gateway's limit is the one replicas share.
2. **Entrio cleansing renames tree roots only, and only from names already
   held** (`src/ardoq_sync/sync/entrio_enrichment.py`). A depth-0 node of a
   source's tree is renamed when the name exchange holds a vendor of that
   name; deeper nodes are not, and no node's name is sent to Entrio.
3. **The exposure check's age limit warns rather than fails**
   (`src/ardoq_sync/intel/exposure_check.py`).

Two consequences of the fixes are worth knowing when upgrading:

- **Old threat-engine components go.** The `Threatens: <resource>` components
  earlier versions pushed are the aligner's own orphans, so they are deleted 7
  days after the first run of this version, subject to the deletion breaker.
- **Runtime nodes need tiers.** Conformance now fails a pattern role whose
  hosting node declares no tier, so models with pattern bindings must give
  their runtime nodes a `tier`.

Additional hardening notes when upgrading from early pre-1.0 builds:

- **URLs.** Plain `http` URLs and hosts under `.localhost`, `.local` or
  `.internal` now stop the configuration load, and no session follows a
  redirect.
- **Registry keys.** The built-in `TYPE_REGISTRY` keys changed to the keys the
  connectors emit; a custom registry copied from the old defaults maps nothing
  for those sources until its keys are corrected.
- **Renamed components.** Tree nodes that shared a name were written to one
  component. They now get distinct names, so the merged component becomes an
  orphan of its source and is deleted after 7 days. If that is more than 20% of
  the source's components, the aligner breaker holds them back until
  `--operation accept_orphans` is run.
- **Backups.** A workspace whose ID is not a lower-case token starts a new
  backup chain under its new key; its earlier files stay in storage under the
  old name.
- **Restore.** Up to 5,000 operations is one atomic request of creates, updates
  and deletes, and larger restores use bounded resumable phases; the restore
  create and update shapes have not yet been confirmed against a sandbox tenant
  (section 6.2 of the architecture guide).
- **API.** Cursors issued before the upgrade are refused once with
  `cursor-mismatch`; a conflict between operations of different kinds is
  `engine-busy`; PyJWT 2.14 or later is required.
- **Pattern library.** `patternsDir` is resolved against the architecture
  repository, not the working directory; a library outside the repository
  needs `--patterns` or `REFERENCE_PATTERNS_PATH`.
- **Gateway.** The APIM catch-all operations cover `/api/*` only.

The resiliency pass that added the VMware connector has these consequences when
upgrading:

- **Truncated reads fail.** Azure, OCI, Ansible, GitHub, Collibra, IriusRisk
  and the Entrio full catalog used to keep the pages read when they reached
  their page limit, and Ansible kept them when a `next` link pointed at another
  host. Each now fails the source for that run instead, as a failed page does,
  so the unread rest is never taken as deleted. An estate larger than a limit in
  section 18 needs the limit raised.
- **Ansible templates.** Job templates are skipped only when AWX refuses the
  token (401 or 403); a timeout or server error now fails the source.
- **Dependabot alerts.** Alerts are kept all or none: a malformed page, a link
  to another host or the page limit leaves the run with no alerts.
- **Unsafe B2Bi settings stop the run.** A connection string that names a file
  database or a local host now stops the run, as section 4 described; it used
  to drop the source with an error.
- **`run.complete`.** The event carries `failed_sources`, so a run that
  finished without some sources can be alerted on.

The strict-typing change (pull request #35) has one consequence when upgrading:

- **Token scopes.** A token whose `scp` is not a string, or whose `roles` is not
  a list, now grants no scopes from that claim, and a non-string entry in
  `roles` is ignored. Tokens Entra ID issues are unaffected.

## 18. Limits

| What | Limit |
|---|---|
| Ardoq batch chunk | 500 operations, 200 ms apart by default; 10 to 5,000 with `ARDOQ_BATCH_SIZE` |
| Ardoq reads | 1000 per page, 1000 pages |
| Flat push trigger | 500 pending items or 15 minutes |
| Deletion breaker | More than 20% of active items missing |
| Hard delete | 7 days stale (catalog items and aligner orphans) |
| Aligner deletion breaker | More than 20% of the source's own unmarked components missing |
| Source pages | Ardoq 1000 of 1000 per collection and 1000 workspace pages; Kubernetes 1000 of 500 per listing; AWS 1000 per type; GCP 100,000 resources; Azure Resource Graph 1000 of 1000; OCI Resource Search 1000; Ansible AWX 1000 per list; GitHub 100 of 100 repositories and of 100 alerts; Collibra 200 per collection; IriusRisk 50 of 500 per collection; Lucidchart search 500 of up to 200; Entrio catalog 10,000. More fails the source |
| VMware vCenter | 50,000 items of each kind; fewer than 4,000 per list; 30 s per request |
| Lucidchart | 4 contents reads in flight; 64 MiB per response; 30 s per request; 100 custom data pairs per item, 1,024 characters per value and per shape's text; node IDs over 128 characters digested |
| Lucid Standard Import package | `document.json` 1.5 MiB; item IDs 36 characters |
| Product diagrams | 5000 products; 256 MiB per inventory file; 5 sample instances per product |
| Entrio full refresh | Every 5 days |
| Secondary environments | 3 attempts, 1 s and 2 s waits |
| State file, Bronze trees and backups | State 50 MiB; Bronze tree inventory 256 MiB; backups 512 MiB |
| Storage name, workspace key | 96 characters; longer or non-token names end in 16 hex digits of a digest |
| Restore | One atomic request up to 5,000 operations; bounded resumable phases above 5,000; 300 s timeout per batch |
| Component name built for a duplicate | 250 characters |
| Catalog line | 1 MiB |
| Manifest | 5 MiB, 10,000 components, depth 100 |
| Repository | 5000 files, 50 MiB, 5 MiB per file, 10 levels |
| CALM source | As a repository; across all its documents 10,000 nodes, 50,000 relationships, 1,000 flows and 100,000 flow messages; 1,000 transitions a flow, 1,000 `adrs` a document, 1,000 pinned URLs, 100 keys in a decorator's `fields` or `nfr`, 1,000,000 element keys set by decorators, 10,000 policy exceptions after copying |
| Pattern library | 200 patterns, 50 MiB, 5 levels of inheritance |
| AI governance declaration | 100 grounding datasets and 100 MCP servers an element; text of 200 characters |
| ServiceNow AI Control Tower tables | 20 names in each of the three settings |
| ServiceNow HAM, SAM and VR tables | 20 names in each list setting; 50 AI product keywords |
| Technologies per component | 50; 200 CVE IDs |
| Risks | 1000 |
| GTI | 300 requests per run (up to 5000), 5 results; one enrichment looks up 50 technologies (up to 2000) and 200 CVE IDs (up to 5000) |
| Sentinel | 90-day lookback (up to 3650), 500 rows per query |
| Unity Catalog payload | 64 KiB per item; statements cancelled after 15 minutes; 10,000 result chunks |
| Published evidence | 16 MiB |
| Canonical model | Staged line 16 MiB; Bronze payload 1 MiB; cleansed payload 64 KiB; 500,000 pending match candidates; 1,000,000 records clustered per run; 100 records per match key; 64 redirect hops; Bronze, quarantine and exposure retention 35 days; Gold facts 400 days |
| Drift inventory file | 256 MiB; 500 shadow resources listed |
| Cribl | 200 events per batch, queue of 10,000, 3 attempts |
| API body | 1 MiB (up to 10 MiB) |
| API rate | 600 requests per minute per caller per replica; 100,000 buckets per replica |
| Signing keys (JWKS) | 5 s fetch timeout; one refetch per 60 s for an unknown key ID |
| API page | 200 items; 5 sort keys; 100 `in` values |
| Idempotency | 24 h records (1 h to 7 days), 60 s in-flight lock |
| Job lease | 60 s, renewed every 20 s; terminal jobs kept 30 days; active jobs and their keys expire 7 days after their last change |
