# What Is Proven, and How

This page says what has been shown of each source and of each major feature, on
which date and in which record, and what still needs an Ardoq tenant. Its three
tables are written by `python -m ardoq_sync.doc_tables` from
`src/ardoq_sync/evidence_records.py`
([ADR 0081](adr/0081-say-what-is-proven-and-on-which-record.md)).

## The three words

| Word | What it says | What it does not say |
| --- | --- | --- |
| Offline | The named test modules hold it on every pull request, against stand-ins: recorded or hand-written answers, an Ardoq stand-in, and the DuckDB model of the warehouse | That the real system answers as the stand-in does |
| Warehouse | Its statements ran on a real Databricks SQL warehouse or as a real Databricks job on that date | That the records it read came from a real source, unless the quoted words say so |
| Live source | The real system answered it on that date: the source was read, or the service was called. `(held no record)` after the date: the service answered and had no record to give | That a system of another size, version or licence answers the same |

Each date stands with words copied from the entry of that date in the
[table of live runs](testing.md#live-runs) of the test guide. The entry says
what was read, what was found and what the run did not cover. A record says what
was seen on its date and no more: code changed since has not been read again
unless a later entry says so. `None recorded` means that no entry of the log is
clearly about it, not that the thing fails.

Two rules hold for every row:

- **A service that answered and held no record was read.** The date stands under
  Live source, with `(held no record)` after it: the service accepted the
  request, and what a record looks like was not seen.
- **Rows written by hand are evidence of the views, not of the source.** Where a
  run on a warehouse read records somebody wrote in the shape of a source, the
  run stands with the feature whose views it ran and never with the source.
  Collibra and Lucidchart are such sources: their rows below name no warehouse
  run.

The two last columns are what is not proven. **Still to be proven** needs no
Ardoq. **Needs an Ardoq tenant** can be settled only by one, and no document may claim
anything of that column.

## The checks on an Ardoq tenant

These checks of November 2026 are the only ones against an Ardoq tenant whose
result this repository records. Everything else that is said of Ardoq is held
against the stand-in `tests/_fake_ardoq.py` and the assumptions it lists. A
check of 2026-11-07, of the shape in which a reference pattern is published, is
mentioned in the project's papers; its result was not kept, and it is therefore
not counted.

<!-- generated:tenant-checks by python -m ardoq_sync.doc_tables -->
| Date | What it showed | Recorded in |
| --- | --- | --- |
| 2026-11-01 | The shape of a batch of upserts, with a reference type given by its number | `docs/architecture_as_code.md` |
| 2026-11-22 | The writable fields a workspace context lists for each type, an upsert that changes only the custom fields it names, and a null that empties a field | `docs/adr/0024-ardoq-custom-fields-checked-against-the-workspace-model.md` |
<!-- /generated:tenant-checks -->

## The sources

<!-- generated:source-evidence by python -m ardoq_sync.doc_tables -->
| Source | Offline | Warehouse | Live source | Still to be proven | Needs an Ardoq tenant |
| --- | --- | --- | --- | --- | --- |
| Azure Resource Graph | `test_connectors_common.py`, `test_connectors_cloud.py` | 2026-12-15: "over what the Azure, AWS, GCP, OCI, GitHub and ServiceNow sources read that day" | 2026-12-15: "The Azure source, over a key vault, an API Management instance" | A subscription of production size | Its components, fields and references as a tenant stores them |
| AWS Cloud Control | `test_connectors_common.py`, `test_connectors_cloud.py` | 2026-12-15: "over what the Azure, AWS, GCP, OCI, GitHub and ServiceNow sources read that day" | 2026-12-15: "The AWS source, over an EC2 instance, an RDS instance" | More than one region or account | Its components, fields and references as a tenant stores them |
| GCP Cloud Asset | `test_connectors_common.py`, `test_connectors_cloud.py` | 2026-12-15: "over what the Azure, AWS, GCP, OCI, GitHub and ServiceNow sources read that day" | 2026-12-15: "The GCP source, over a Compute Engine instance, a bucket" | A project of production size | Its components, fields and references as a tenant stores them |
| OCI Resource Search | `test_connectors_common.py`, `test_connectors_cloud.py` | 2026-12-15: "over what the Azure, AWS, GCP, OCI, GitHub and ServiceNow sources read that day" | 2026-12-15: "The OCI source, over a compute instance and an Autonomous" | More than one region | Its components, fields and references as a tenant stores them |
| VMware vSphere | `test_connectors_common.py`, `test_connector_vmware.py` | None recorded | None recorded | Any read of a real vCenter | Its components, fields and references as a tenant stores them |
| GitHub | `test_connectors_common.py`, `test_connector_github.py` | 2026-12-15: "over what the Azure, AWS, GCP, OCI, GitHub and ServiceNow sources read that day" | 2026-12-15: "The GitHub source, over two private repositories" | An organisation of production size | Its components, fields and references as a tenant stores them |
| Entrio | `test_connector_entrio.py`, `test_entrio_client.py` | None recorded | None recorded | Any read of a real Entrio account: the client is written from its documentation | Its components, fields and references as a tenant stores them |
| Collibra (ADR 0073) | `test_connectors_http_misc.py`, `test_collibra_relations.py` | None recorded | None recorded | Any read of a real Collibra: the log records none | Its components, fields and references as a tenant stores them |
| IriusRisk | `test_connectors_common.py`, `test_connectors_data.py` | None recorded | None recorded | Any read of a real IriusRisk | Its components, fields and references as a tenant stores them |
| Ansible AWX | `test_connectors_common.py`, `test_connectors_http_misc.py` | None recorded | 2026-12-18: "AWX 24.6.1, installed by its operator" | Ansible Automation Platform: the read was of AWX | Its components, fields and references as a tenant stores them |
| IBM App Connect Enterprise | `test_connectors_common.py`, `test_connectors_http_misc.py` | None recorded | 2026-12-18: "IBM App Connect Enterprise for Developers 12.0.4.0" | An integration node outside the developer edition | Its components, fields and references as a tenant stores them |
| IBM Sterling B2Bi | `test_connectors_common.py`, `test_connectors_data.py` | None recorded | None recorded | Any read of a real Sterling B2B Integrator | Its components, fields and references as a tenant stores them |
| ServiceNow CMDB (ADR 0022) | `test_connectors_common.py`, `test_connector_servicenow.py` | 2026-12-15: "over what the Azure, AWS, GCP, OCI, GitHub and ServiceNow sources read that day" | 2026-12-15: "The ServiceNow source's core read"; 2026-12-27: "The shipped ServiceNow source with every feature on" | An instance that is not a developer instance | Its components, fields and references as a tenant stores them |
| Lucidchart (ADR 0026) | `test_connectors_common.py`, `test_connector_lucidchart.py` | None recorded | 2026-12-27: "Lucid answers custom data as `key` and" | A real architecture an architect drew, and an account of many documents | Its components, fields and references as a tenant stores them |
| Databricks (ADR 0035) | `test_connector_databricks.py` | None recorded | 2026-12-16: "The Databricks source through `DatabricksConnector.fetch_resource_tree`" | A workspace of production size | Its components, fields and references as a tenant stores them |
| Kubernetes (ADR 0036) | `test_connector_kubernetes.py` | None recorded | 2026-12-17: "A one-node AKS cluster (Kubernetes 1.36, eastus) holding"; 2026-12-18: "A zonal GKE cluster (Kubernetes 1.36, us-central1-a)"; 2026-12-18: "An EKS cluster (Kubernetes 1.37, us-east-2)" | A cluster on Oracle Cloud, and any cluster of production size | Its components, fields and references as a tenant stores them |
| Product Reference Architectures (ADR 0037) | `test_product_reference.py` | None recorded | 2026-12-17: "their trees classified and handed to `ProductReferenceConnector`" | Products of ServiceNow hardware models, and capabilities beyond the four read | Its components, fields and references as a tenant stores them |
| Architecture Scorecards (ADR 0050) | `test_architecture_scorecard.py` | None recorded | 2026-12-18: "Three scorecards, each named after its ServiceNow" | The rules that read VMware, Kubernetes, repository, rotation, cost, management-by-code and Terraform fields | Its components, fields and references as a tenant stores them |
| HCP Terraform (ADR 0041) | `test_declared_sources.py` | None recorded | 2026-12-18: "The reader of declared sources with `terraform_cloud.json`" | A listing of more than one page, and Terraform Enterprise | Its components, fields and references as a tenant stores them |
| Microsoft Entra ID (ADR 0047) | `test_connector_entra.py` | None recorded | 2026-12-19: "The source built by its own factory, `EntraIdConnector.create`" | A tenant with a premium licence and Conditional Access policies | Its components, fields and references as a tenant stores them |
| AWS IAM (ADR 0054) | `test_connector_aws_iam.py`, `test_aws_iam_links.py` | None recorded | 2026-12-19: "`AwsIamConnector.fetch_resource_tree` twice through the shipped" | More than one account | Its components, fields and references as a tenant stores them |
| Google Cloud identity (ADR 0055) | `test_connector_gcp_identity.py`, `test_gcp_identity_links.py` | None recorded | 2026-12-19: "The shipped Google Cloud identity source through" | A project under a folder or an organisation | Its components, fields and references as a tenant stores them |
| Oracle Cloud identity (ADR 0056) | `test_connector_oci_identity.py`, `test_oci_identity_links.py` | None recorded | 2026-12-19: "The Oracle Cloud identity source's `fetch_resource_tree`" | A tenancy with compartments | Its components, fields and references as a tenant stores them |
| Jira (ADR 0034) | `test_connector_jira.py` | None recorded | 2026-12-16: "The Jira source through `JiraConnector.create` and `fetch_resource_tree`" | A site of production size | Its components, fields and references as a tenant stores them |
| Architecture manifest (ADR 0017) | `test_connector_architecture_as_code.py`, `test_architecture_manifest_v2.py` | None recorded | None recorded | A repository other than the examples | Its components, fields and references as a tenant stores them |
<!-- /generated:source-evidence -->

## The major features

<!-- generated:feature-evidence by python -m ardoq_sync.doc_tables -->
| Feature | Offline | Warehouse | Live source | Still to be proven | Needs an Ardoq tenant |
| --- | --- | --- | --- | --- | --- |
| Settings from API Management and Key Vault, and the flag service (ADR 0027) | `test_config.py`, `test_feature_flags.py`, `test_key_vault_references.py` | None recorded | 2026-12-15: "The bootstrap's named-value template deployed"; 2026-12-15: "The flag client, with the SDK key read from the vault" | Other API Management tiers and a vault behind its firewall | Nothing: it adds nothing to what Ardoq is sent |
| The platform provisioned by Terraform (ADR 0010) | `test_infra_terraform.py` | None recorded | 2026-12-17: "`infra/terraform` applied whole; the sync job run as its" | The parts added to the module since: each names its own state in the test guide | Nothing: it adds nothing to what Ardoq is sent |
| The read model in Unity Catalog and the read API over it (ADR 0008) | `test_read_model.py`, `test_unity_catalog.py`, `test_api_unity_catalog_data.py` | 2026-12-20: "The API's Unity Catalog data source and the MCP server's tools read what was" | None recorded | An estate of production size | Nothing: it adds nothing to what Ardoq is sent |
| The API behind its gateway, with its jobs in Redis (ADR 0011) | `test_api_gateway.py`, `test_api_redis_jobs.py`, `test_api_operations.py` | None recorded | 2026-12-17: "Requests through the gateway with no token, a malformed token"; 2026-12-17: "A job was created, queued, claimed and completed through" | A request that passes the gateway and reaches the API | The outcome of an operation that writes to a tenant |
| The API served from a Lakebase copy (ADR 0057) | `test_api_lakebase.py`, `test_api_serving_store.py`, `test_infra_lakebase.py` | None recorded | 2026-12-20: "seventeen snapshot synced tables of the test catalogue's views"; 2026-12-28: "first on the SQL warehouse and then on the Lakebase copy" | The API's own deployment by Terraform | Nothing: it adds nothing to what Ardoq is sent |
| The read-only MCP server (ADR 0028) | `test_mcp_server.py`, `test_mcp_http.py` | 2026-12-20: "The API's Unity Catalog data source and the MCP server's tools read what was" | None recorded | The server deployed behind the gateway | Nothing: it adds nothing to what Ardoq is sent |
| The canonical model and its Gold views (ADR 0015) | `test_canonical_orchestrator.py`, `test_canonical_resolution_scenarios.py` | 2026-12-15: "over what the Azure, AWS, GCP, OCI, GitHub and ServiceNow sources read that day"; 2026-12-17: "The canonical job, started by hand as its service principal" | 2026-12-28: "the bootstrap's key, the sync, the canonical job" | An estate of production size, and records staged after a tenant took them | The staging that follows an accepted push |
| Masked data in DEV and QA (ADR 0061) | `test_masked_client.py`, `test_masking_agreement.py`, `test_masking_views.py` | 2026-12-22: "with the masked views of ADR 0061: the masking"; 2026-12-28: "A masked deployment run whole" | None recorded | A masked Ardoq environment | Masked names and fields, and a rename of a masked component |
| Deleting orphans and emptying fields no source supplies (ADR 0024) | `test_manager.py`, `test_aligner.py`, `test_aligner_switches.py`, `test_field_model.py` | None recorded | None recorded | Only a tenant can show the rest | Every deletion; that a null empties a field was shown in November 2026 |
| Backup, restore and migration (ADR 0014) | `test_backup.py`, `test_restore_phases.py`, `test_migration.py` | None recorded | None recorded | Only a tenant can show the rest | Every restore: the create and update shapes of its batches are assumptions |
| Links from the architecture repository (ADR 0017) | `test_repository_links.py`, `test_runtime_resources.py`, `test_link_reconciler.py` | None recorded | None recorded | A repository other than the examples | Its references as a tenant stores them |
| Reference architectures and conformance to them (ADR 0012) | `test_patterns.py`, `test_pattern_conformance.py`, `test_pattern_sync.py` | None recorded | None recorded | A pattern library other than the examples | Its components, its references and its reports |
| Links by dog-tag and from a configuration item to its cloud resource (ADR 0022) | `test_servicenow_links.py` | None recorded | 2026-12-15: "dog-tags from `u_dog_tag` and from key values" | The links planned over live trees: the read showed the dog-tags and the identifiers only, and no entry of the log shows a link planned from them | Its references as a tenant stores them |
| The CMDB as the system of record (ADR 0045) | `test_cmdb_first.py` | None recorded | 2026-12-18: "the shipped ServiceNow connector with `feature.cmdb_first.enabled` off and on" | An instance that is not a developer instance | Its fields, types and reports in a tenant |
| ServiceNow hardware assets, software assets and vulnerabilities (ADR 0032) | `test_connector_servicenow_ham.py`, `test_connector_servicenow_sam.py`, `test_connector_servicenow_vr.py` | None recorded | 2026-12-16: "with the hardware asset, software asset and vulnerability flags on" | Hardware Asset Management itself, which a developer instance cannot install | Its fields, types and reports in a tenant |
| ServiceNow AI Control Tower (ADR 0030) | `test_connector_servicenow_ai.py` | None recorded | 2026-12-16: "The ServiceNow source with the AI Control Tower flag on" | Its own governance fields, which a developer instance does not have | Its fields, types and reports in a tenant |
| ServiceNow business architecture (ADR 0046) | `test_connector_servicenow_business.py` | None recorded | 2026-12-18: "with `feature.servicenow_business_architecture.enabled` off and then on" | Value streams in ServiceNow's own tables: the read was of tables made for it | Its fields, types and reports in a tenant |
| AWS AI services in the inventory | `test_connectors_cloud.py` | None recorded | 2026-12-15: "two buckets, a function and a Bedrock guardrail" | An agent or a knowledge base: the account could create neither | Its fields, types and reports in a tenant |
| GitHub Dependabot alerts | `test_connector_github.py` | None recorded | 2026-12-15: "with dog-tag topics, with and without the Dependabot flag" | An organisation of production size | Its fields, types and reports in a tenant |
| The libraries of GitHub repositories, with their versions (ADR 0082) | `test_github_dependencies.py`, `test_canonical_repository_libraries.py`, `test_dependency_report_run.py` | 2026-12-27: "with the libraries of an application's repositories" | 2026-12-27: "the reader of dependency reports as shipped (ADR 0082)" | A token that is refused, and an organisation of hundreds of repositories | Nothing: it adds nothing to what Ardoq is sent |
| Threat intelligence from Google and Microsoft Sentinel (ADR 0003) | `test_intel_enricher.py`, `test_intel_gti.py`, `test_intel_sentinel.py` | None recorded | None recorded | Any answer of either service: the log records none | Its fields, types and reports in a tenant |
| Links from Terraform state (ADR 0042) | `test_terraform_state.py`, `test_terraform_links.py` | None recorded | 2026-12-18: "The declared source with `feature.terraform_state_links.enabled` on" | Resources of any provider but AWS, Azure and Google Cloud | Its references as a tenant stores them |
| Terraform workspace health (ADR 0043) | `test_terraform_governance.py` | None recorded | 2026-12-18: "The declared source with `feature.terraform_governance.enabled` on" | `Drifted` and `In sync`, which need health assessments | Its fields, types and reports in a tenant |
| Google Cloud Resource Manager tags (ADR 0038) | `test_connector_gcp_tags.py` | None recorded | 2026-12-17: "with `feature.gcp_resource_manager_tags.enabled` off and then on" | Tags inherited from a folder or an organisation | Its components, fields and references as a tenant stores them |
| Data stores, their residency and lineage (ADR 0051) | `test_data_architecture.py` | None recorded | 2026-12-18: "The Databricks source and the data store stamps with"; 2026-12-19: "The shipped AWS, Azure, Google Cloud and OCI sources through" | Stores of an estate that is in use | Its fields, types and reports in a tenant |
| Cloud security findings (ADR 0048) | `test_security_findings.py`, `test_canonical_security_findings_views.py` | 2026-12-19: "On the warehouse `vw_security_findings_current` and" | 2026-12-18 (held no record): "The four reads of ADR 0048" | A finding of any cloud: Azure answered and held no record, AWS refused, Google Cloud's service was not activated and Oracle's Cloud Guard was disabled | Its fields, types and reports in a tenant |
| Network exposure (ADR 0049) | `test_connector_network_exposure.py`, `test_network_exposure.py` | None recorded | 2026-12-18: "The four cloud connectors with `feature.network_exposure.enabled` off and then" | An exposed AWS instance or load balancer, and an exposed Oracle Cloud instance | Its fields, types and reports in a tenant |
| One network model for every cloud (ADR 0060) | `test_cloud_network.py`, `test_connector_cloud_network.py` | 2026-12-21: "the network model of ADR 0060 stamps them" | 2026-12-20: "each given two networks, two subnets, a route table or route" | Virtual WAN, firewalls, interconnects and VPN gateways | Its fields, types and reports in a tenant |
| Messaging and streaming services (ADR 0062) | `test_messaging.py`, `test_canonical_messaging_views.py` | 2026-12-21: "a region's messaging tree as ADR 0062 stamps it" | 2026-12-20: "Azure source and the messaging stamp with `feature.messaging"; 2026-12-20: "two SQS queues, one the dead-letter queue of the other"; 2026-12-20: "The shipped GCP source and the messaging stamp"; 2026-12-20: "The shipped OCI source and the messaging stamp"; 2026-12-28: "a Kinesis stream of one shard and its consumer"; 2026-12-28: "an Amazon MSK provisioned cluster of two brokers" | Google Cloud's Managed Service for Apache Kafka | Its fields, types and reports in a tenant |
| Kubernetes clusters linked to cloud resources (ADR 0052) | `test_kubernetes_links.py` | None recorded | 2026-12-18: "the cluster's node listing as recorded earlier that day"; 2026-12-18: "A GKE cluster made for this read"; 2026-12-18: "A third EKS cluster made for this read" | Leaving out what GKE lists of a cluster's contents, and Oracle Cloud | Its references as a tenant stores them |
| OpenShift platforms (ADR 0063) | `test_kubernetes_openshift.py`, `test_openshift_cluster_manager.py` | 2026-12-22: "so with the views of the OpenShift platforms and of Azure" | 2026-12-27: "An Azure Red Hat OpenShift 4.20 cluster made for this read"; 2026-12-27: "a service account of an organisation with no cluster"; 2026-12-28: "A Red Hat OpenShift Service on AWS 4.22 cluster"; 2026-12-28: "A self-run OpenShift 5.0.3 cluster on one machine" | A classic cluster on AWS, one with a hosted control plane on Azure, and one of several machines on an organisation's own servers | Its fields, types and reports in a tenant |
| VMware platform properties (ADR 0053) | `test_vmware_properties.py` | None recorded | None recorded | Any read of a real vCenter | Its fields, types and reports in a tenant |
| VMware as Azure Migrate discovered it (ADR 0064) | `test_azure_migrate_vmware.py`, `test_azure_migrate_dependencies.py` | 2026-12-21: "a VMware estate as Azure Migrate discovered it" | 2026-12-20 (held no record): "`GET` requests to `Microsoft.OffAzure` at `2023-06-06`" | A site with an appliance, and the shipped read: the service answered, held no record | Its fields, types and reports in a tenant |
| Lucidchart designs in a workspace of their own (ADR 0065) | `test_lucid_design_workspace.py`, `test_lucid_design_kit.py` | 2026-12-22: "the Lucidchart design workspace of ADR 0065 was merged" | None recorded | A run of the sync over designs of a real Lucid account, with the flag on | Its fields, types and reports in a tenant |
| When an identity was last used (ADR 0047) | `test_connector_entra.py`, `test_connector_gcp_identity.py` | None recorded | 2026-12-19 (held no record): "The beta sign-in report answered 200 with no rows"; 2026-12-19 (held no record): "Read once more with Policy Analyzer enabled and the role"; 2026-12-28: "nine days after Policy Analyzer was enabled there" | A date from Entra ID, which gives sign-ins only with a premium licence: its report held no record | Its fields, types and reports in a tenant |
| Identities shown without their names (ADR 0054) | `test_identity_rename.py`, `test_identity_name_cuts.py` | None recorded | 2026-12-19: "Read again with `feature.identity_hide_names.enabled` on"; 2026-12-20: "twice with `feature.identity_hide_names.enabled` off and twice" | The names of Entra ID and Google Cloud hidden on a live read | The rename in place of a component when the flag changes |
| Site and host rotation attestation (ADR 0033) | `test_rotation_posture.py`, `test_canonical_site_rotation.py` | 2026-12-20: "moved from one region to another with signed evidence and" | 2026-12-17: "the ledger recorded a `REGION_FAILOVER` each way" | A soak that runs its full minimum | Its fields, types and reports in a tenant |
| Names cleansed and corrected through Entrio (ADR 0059) | `test_run_wiring.py`, `test_entrio_enrichment.py`, `test_servicenow_names.py` | 2026-12-20: "each of the four name views of ADR 0059 held the rows" | None recorded | Any answer of Entrio, and a correction written to a real ServiceNow | Its fields, types and reports in a tenant |
| Data flows between applications (ADR 0074) | `test_connector_servicenow_flows.py`, `test_data_flow_rules.py`, `test_canonical_data_flow_views.py` | 2026-12-26: "with the views of data flows (ADR 0074)" | None recorded | A flow read from a live CMDB | Nothing: it adds nothing to what Ardoq is sent |
| The sensitivity of a system rolled up from its tables (ADR 0073) | `test_collibra_relations.py`, `test_canonical_survivorship.py` | 2026-12-26: "with the survivorship of a sensitivity rolled up from a system's tables" | None recorded | A sensitivity a real Collibra states: the rows of the run were written by hand | Its fields, types and reports in a tenant |
| Connections observed in logs already collected (ADR 0080) | `test_cloud_connection_sources.py`, `test_cloud_flow_log_sources.py`, `test_canonical_observed_connections.py` | 2026-12-27: "with the data flow views as they show a connection" | 2026-12-27: "The two Azure classes of `tests/test_live_connections.py`"; 2026-12-28: "The Google Cloud class of `tests/test_live_connections.py`"; 2026-12-28: "The Oracle Cloud class of `tests/test_live_connections.py`"; 2026-12-28: "The AWS class of `tests/test_live_connections.py`" | The Azure telemetry again, since rows of one call in two writings are added up: what was read is deleted | Nothing: it adds nothing to what Ardoq is sent |
| Calls of Kubernetes workloads from Datadog, a public beta (ADR 0089) | `test_datadog_organisations.py`, `test_datadog_connections.py`, `test_datadog_run.py` | None recorded | None recorded | Everything: no Datadog organisation was read. Again once Datadog ends the beta | Nothing: it adds nothing to what Ardoq is sent |
| How an application is built (ADR 0075) | `test_application_build_rules.py`, `test_canonical_application_build_views.py` | 2026-12-26: "with the views of how an application is built (ADR 0075)" | 2026-12-28: "One test application on real sources, read into Databricks" | The versions of an estate in use | Nothing: it adds nothing to what Ardoq is sent |
| Where an application runs and what is exposed (ADR 0076) | `test_hosting_exposure_rules.py`, `test_canonical_hosting_exposure_views.py` | 2026-12-26: "with the views of where an application runs and what is" | 2026-12-28: "One test application on real sources, read into Databricks" | The addresses and hosts of an estate in use | Nothing: it adds nothing to what Ardoq is sent |
| What a failure reaches, and what the data answers of a review (ADR 0077) | `test_impact_coverage_rules.py`, `test_canonical_impact_coverage_views.py` | 2026-12-27: "with the views of what a failure reaches and what the data"; 2026-12-28: "one statement of the walk of what a failure reaches cancelled" | None recorded | Two attempts of one run at once, and the walk over an estate in use | Nothing: it adds nothing to what Ardoq is sent |
| One review pack for an application (ADR 0078) | `test_review_pack.py`, `test_api_review_pack.py`, `test_mcp_review_pack.py` | 2026-12-27: "with the views the review pack reads (ADR 0078)" | 2026-12-28: "One test application on real sources, read into Databricks"; 2026-12-28: "the source list and a whole review pack from each store"; 2026-12-28: "multiplied to 7,933 records of 180 applications" | One over an estate in use | Nothing: it adds nothing to what Ardoq is sent |
| Policy and drift findings tied to an application (ADR 0079) | `test_architecture_findings.py`, `test_canonical_architecture_findings_views.py` | 2026-12-27: "with the three views of policy and drift findings" | 2026-12-28: "compared with an estate by the drift command itself" | Findings of a design other than the examples | Nothing: it adds nothing to what Ardoq is sent |
| The architecture decisions that govern an application (ADR 0084) | `test_servicenow_decisions.py`, `test_canonical_architecture_decisions.py` | 2026-12-27: "with the view of architecture decisions and the area" | 2026-12-28: "holding five sample documents made for this read" | How an instance in use marks a decision, and the address of its Enterprise Architecture Workspace | The component type, its fields and the reference to what a decision governs |
| The scorecards and the product capabilities in the review (ADR 0090) | `test_canonical_scorecards.py`, `test_cloud_capabilities.py`, `test_masked_scorecards.py` | None recorded | None recorded | The capabilities of Google Cloud, Oracle Cloud and the databases of AWS and Azure read from the clouds, the grant on Oracle buckets, and the views on a warehouse | The field `Product_Capabilities` filled for the two clouds |
| One component for the records several sources hold of one thing (ADR 0086) | `test_merged_records_run.py`, `test_merged_records.py`, `test_fold_plan.py` | 2026-12-28: "with what the engine reads of the curated data to fold" | None recorded | The matches of an estate that is in use | That a component keeps its links, views and reports while its duplicates go |
| Data quality in six dimensions (ADR 0020) | `test_data_quality.py`, `test_dq_exceptions.py` | 2026-12-17: "a data-quality score of 88.0 and a signed evidence record" | None recorded | The scores of an estate that is in use | The scores as fields of a tenant |
| Genie spaces over the governed views (ADR 0019) | `test_genie_ontology.py`, `test_uc_semantics.py` | None recorded | 2026-12-28: "Its twenty sample questions asked six times" | The spaces of the other personas | The space of the review board, asked its sample questions |
| The readiness of a tenant for the Ardoq use cases (ADR 0031) | `test_ardoq_readiness.py`, `test_ardoq_blueprint.py`, `test_api_ardoq_readiness.py` | None recorded | None recorded | Only a tenant can show the rest | The whole check: what it reads of a tenant, and how a report answers |
| A deployment that publishes to no Ardoq environment (ADR 0072) | `test_publish_target.py`, `test_publish_target_deployment.py` | None recorded | 2026-12-28: "workspace that publishes to no Ardoq environment" | Its move to a tenant | The first full push when such a deployment moves to a tenant |
| Logs forwarded to Cribl (ADR 0006) | `test_cribl.py` | None recorded | None recorded | Any request to a real Cribl | Nothing: it adds nothing to what Ardoq is sent |
<!-- /generated:feature-evidence -->

## Adding a record

1. Add the run to the table of live runs in `docs/testing.md`, with what it did
   not cover.
2. In `src/ardoq_sync/evidence_records.py`, add a `Record` with the date and a
   few words copied from that entry. The words must be found in one entry of
   that date and in no other.
3. Correct what the row still calls unproven, and run
   `python -m ardoq_sync.doc_tables`.

A new source, and a new feature flag, need a row before the tests pass. The
tests cannot tell that an entry of the log is missing from a row, nor that a
sentence of the two last columns is out of date. Whoever adds a run reads the row
again.
