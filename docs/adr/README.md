# Architecture Decision Records

Each record captures one significant decision: its context, the choice made,
and the consequences we accept. Records are immutable once accepted; a later
decision supersedes an earlier one rather than editing it.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-threat-intel-in-the-architecture-workspace.md) | Publish threat intelligence into the architecture workspace | Accepted; notes 2026-10-06, 2026-11-16 |
| [0003](0003-read-sentinel-stix-through-log-analytics.md) | Read Sentinel STIX intelligence through Log Analytics | Accepted; note 2026-11-01 |
| [0004](0004-self-hosted-ci-runner.md) | Run CI on a self-hosted macOS runner | Accepted; amended by 0025 |
| [0005](0005-unprotected-main-branch.md) | Accept an unprotected main branch | Accepted |
| [0006](0006-forward-logs-to-cribl.md) | Forward logs and audit events to Cribl Stream | Accepted; notes 2026-10-06, 2026-11-16, 2026-11-23 |
| [0007](0007-api-control-plane.md) | Expose the sync engine through a versioned control-plane API | Accepted; read scope amended by 0008, execution by 0009; notes 2026-10-06, 2026-11-02, 2026-11-16, 2026-11-19 |
| [0008](0008-unity-catalog-read-surface.md) | Serve reads from Unity Catalog; keep the API for operations and applications | Accepted; notes 2026-10-06, 2026-11-16, 2026-11-20 |
| [0009](0009-run-api-operations-as-a-databricks-job.md) | Run API operations as the Databricks sync job | Accepted; set-up amended by 0010, operations extended by 0011; notes 2026-11-02, 2026-11-16, 2026-11-20 |
| [0010](0010-provision-with-terraform-on-aks.md) | Provision the sync job and the API with Terraform, and run the API on AKS | Accepted; note 2026-11-16 |
| [0011](0011-complete-the-api-operations.md) | Complete the planned API operations without engine credentials | Accepted; note 2026-12-02 |
| [0012](0012-reference-architecture-patterns.md) | Govern solutions against a reference pattern library | Accepted; note 2026-11-16 |
| [0013](0013-bootstrap-environments-from-a-parameter-file.md) | Bootstrap environments from a parameter file with Key Vault references | Accepted; note 2026-11-08 |
| [0014](0014-destructive-operations-cover-every-environment.md) | Keep archives and apply destructive operations to every environment | Accepted; note 2026-11-16 |
| [0015](0015-canonical-data-model-and-provenance.md) | Model canonical entities with provenance in a five-schema medallion layout | Accepted; notes 2026-11-20, 2026-11-22 (0022, 0023), 2026-12-01 (0026), 2026-12-27 (0081) |
| [0016](0016-fail-a-source-on-a-truncated-read.md) | Fail a source on a truncated read | Accepted; note 2026-11-20 |
| [0017](0017-yaml-architecture-and-ardoq-c4-enrichment.md) | Accept strict YAML architecture files and enrich Ardoq with C4 and runtime data | Accepted |
| [0018](0018-ardoq-environments-own-workspace-ids-and-published-governance-data.md) | Let each Ardoq environment use its own workspace IDs, and publish the governance data Ardoq dashboards need | Accepted |
| [0019](0019-unity-catalog-semantics-and-the-genie-ontology.md) | Describe every published relation in Unity Catalog, and model a governed Genie ontology over it | Accepted; amended by 0021 |
| [0020](0020-six-dimension-data-quality-and-ardoq-remediation.md) | Automated six-dimension data quality scoring, Gold scorecards and Ardoq remediation broadcasts | Accepted; amended by 0021 and 0023 |
| [0021](0021-genie-persona-grants-and-the-canonical-signing-key.md) | Grant Genie persona groups in Terraform, make product owners exposure readers, and sign canonical evidence with the canonical job's own key | Accepted |
| [0022](0022-servicenow-cmdb-dog-tag-and-csdm-alignment.md) | Read the ServiceNow CMDB, align every connector on the dog-tag, and classify the estate in CSDM 5.0 | Accepted; note 2026-11-22 (0024) |
| [0023](0023-apptio-cloudability-tbm-finops-and-dq-exceptions.md) | Bring Apptio and Cloudability TBM costs into the canonical model, and report bad data as exceptions | Accepted; note 2026-11-23 |
| [0024](0024-ardoq-custom-fields-checked-against-the-workspace-model.md) | Send Ardoq custom fields in customFields, check them against the workspace model, and empty the ones a source stops supplying | Accepted; notes 2026-11-22, 2026-12-29 (not run against a tenant) |
| [0025](0025-pull-requests-on-ephemeral-runners-and-pinned-actions.md) | Run pull requests on ephemeral GitHub-hosted runners, pin every action to a commit, and fail on an exploited exposure | Accepted |
| [0026](0026-lucidchart-connector-and-standard-import-diagrams.md) | Read Lucidchart with a static API key, and write the C4 views as Lucid Standard Import packages | Accepted; notes 2026-12-01, 2026-12-02, 2026-12-20, 2026-12-22, 2026-12-27 (0081), 2026-12-28 (0088) |
| [0027](0027-immutable-engine-settings-and-composed-sync-manager.md) | Pass the sync engine its settings as one immutable value and compose the sync manager | Accepted; note 2026-12-02 |
| [0028](0028-read-only-mcp-server-over-governed-views.md) | Serve a read-only Model Context Protocol server over the read model and the Gold views | Accepted; notes 2026-12-02, 2026-12-26 (0078), 2026-12-27 (0081) |
| [0029](0029-finos-calm-decorators-and-ccc-alignment.md) | Read FINOS CALM through the manifest validator, carry enterprise data in decorators, and map controls to the CCC catalogue | Accepted; notes 2026-12-27 (0081), 2026-12-29 (0081) |
| [0030](0030-servicenow-ai-control-tower-and-finos-aigf-governance.md) | Read ServiceNow AI Control Tower behind a flag, recognise cloud AI services, and govern declared AI against a pinned FINOS AIGF catalogue | Accepted; note 2026-12-28 (0087) |
| [0031](0031-automated-ardoq-use-case-enablement-and-readiness-governance.md) | Fill the default registries, stamp posture on components, and govern Ardoq readiness by blueprint, audit and signed evidence | Accepted |
| [0032](0032-servicenow-ham-sam-and-vulnerability-response.md) | Read ServiceNow HAM, SAM and Vulnerability Response as facts folded onto the records the estate already has | Accepted |
| [0033](0033-active-site-and-host-rotation-attestation.md) | Record where each application is active and keep signed proof that it rotated | Accepted; notes 2026-12-07, 2026-12-08, 2026-12-28 (0088) |
| [0034](0034-jira-connector.md) | Read Jira projects and epics as work on the estate, tied to an application by a label | Accepted |
| [0035](0035-databricks-on-any-cloud.md) | Sign in to a Databricks workspace on any cloud, and read a workspace as a source | Accepted |
| [0036](0036-kubernetes-applications-as-a-source.md) | Read the applications of a Kubernetes cluster of any flavour as a source | Accepted |
| [0037](0037-product-reference-architectures-from-the-inventory.md) | Draw each technology product's reference architecture from the inventory, at two C4 levels | Accepted; note 2026-12-29 (0090) |
| [0038](0038-gcp-resource-manager-tags.md) | Read GCP Resource Manager tags, inherited ones included, from the search already made | Accepted |
| [0039](0039-vmware-product-capabilities.md) | Read VMware product capabilities from what the vCenter REST API returns, and make a cluster a product | Accepted; note 2026-12-29 (0090) |
| [0040](0040-one-description-of-every-source.md) | Describe every source once and build the lists from the description | Accepted |
| [0041](0041-sources-declared-in-a-mapping-file.md) | Declare a source of paged listings in a mapping file read by one reader, HCP Terraform first | Accepted |
| [0042](0042-read-only-resource-ids-from-terraform-state.md) | Read only resource IDs from Terraform state, and link managed resources to cloud resources | Accepted |
| [0043](0043-terraform-workspace-health-from-the-explorer.md) | Read each Terraform workspace's health, module versions and dependencies from HCP Terraform's listings | Accepted |
| [0044](0044-retire-a-flag-that-no-longer-protects.md) | Retire a flag that is on by default once turning it off protects nothing | Accepted; note 2026-12-28 (0088) |
| [0045](0045-the-cmdb-is-the-system-of-record.md) | Treat the ServiceNow CMDB as the system of record, with the discovery sources as enrichment, from one map of data elements | Accepted |
| [0046](0046-servicenow-business-architecture.md) | Read business capabilities, value streams and their stages from ServiceNow | Accepted |
| [0047](0047-entra-id-identity-and-access-as-metadata.md) | Read Microsoft Entra ID identity and access as metadata: app registrations, service principals, credential dates, permissions and Conditional Access coverage | Accepted |
| [0048](0048-cloud-security-findings-on-the-resources-they-name.md) | Read each cloud's security findings onto the resources they name | Accepted |
| [0049](0049-network-exposure-from-the-cloud-inventories.md) | Read whether the internet reaches a cloud resource from the inventories the connectors already read | Accepted; note 2026-12-26 (0076) |
| [0050](0050-architecture-scorecards-from-one-rules-file.md) | Score each application against the Well-Architected pillars and the cyber resiliency objectives from one rules file | Accepted; note 2026-12-29 (0090) |
| [0051](0051-data-stores-stamped-from-one-rules-file.md) | Say what a data architect acts on, on every data store, from one rules file | Accepted |
| [0052](0052-kubernetes-clusters-linked-to-cloud-resources.md) | Link a Kubernetes cluster to the cloud resources it runs on, from the node listing it already reads | Accepted; note 2026-12-28 (0087) |
| [0053](0053-vmware-platform-properties-from-the-vi-json-api.md) | Read VMware platform properties from vCenter's Virtual Infrastructure JSON API | Accepted; note 2026-12-20 |
| [0054](0054-aws-iam-identities-beside-entra-id.md) | Read AWS IAM identities beside Microsoft Entra ID, in fields every identity source shares: roles, users, credentials, privilege and trust | Accepted |
| [0055](0055-google-cloud-identity-from-cloud-asset-inventory.md) | Read Google Cloud identity from Cloud Asset Inventory: service accounts, their keys, what each may do, who may act as it and what runs as it, in the fields every identity source shares | Accepted |
| [0056](0056-oracle-cloud-identity-as-metadata.md) | Read Oracle Cloud identity and access as metadata | Accepted |
| [0057](0057-serve-the-api-from-a-lakebase-copy.md) | Serve the API from a copy of its views in Lakebase Postgres | Accepted; note 2026-12-26 (0078) |
| [0058](0058-sql-tests-on-duckdb-and-on-databricks.md) | Run the SQL tests on the embedded DuckDB model in CI and on a real SQL warehouse on request, from one test body, and retire DuckDB only under stated conditions | Accepted |
| [0059](0059-entrio-name-normalisation-and-vendor-enrichment.md) | Send the portfolio in Gold to Entrio, store its answers, and write them to ServiceNow only on request | Accepted |
| [0060](0060-one-network-model-for-every-cloud.md) | Build one network model for every cloud from what the connectors read | Accepted; note 2026-12-28 (0088) |
| [0061](0061-mask-sensitive-data-in-dev-and-qa.md) | Mask sensitive data in the DEV and QA Ardoq environments | Accepted; note 2026-12-27 (0083) |
| [0062](0062-messaging-internals-from-each-clouds-control-plane.md) | Read the internals of messaging services from each cloud's control plane | Accepted |
| [0063](0063-openshift-platforms-through-the-kubernetes-source.md) | Read OpenShift through the Kubernetes source, from documentation, and never a route's key | Accepted |
| [0064](0064-azure-migrate-as-the-recommended-vmware-reading.md) | Read the VMware estate from Azure Migrate's discovery, beside vCenter | Accepted |
| [0065](0065-lucidchart-designs-in-a-workspace-of-their-own.md) | Keep the architects' Lucidchart designs in an Ardoq workspace of their own, compare them with what runs, and leave Ardoq's native Lucidchart integration to the operator | Accepted; note 2026-12-28 (0088) |
| [0066](0066-simplify-without-changing-behaviour.md) | Simplify the pipeline's wiring without changing what it does, read a number in outside text as ASCII digits only, and name the design patterns in use | Accepted |
| [0067](0067-cut-a-fields-text-between-words.md) | Cut a field's text between words, so that no part of a value masking replaces whole is written | Accepted |
| [0068](0068-cut-a-name-between-words-and-rename-in-place.md) | Cut a name between words and rename the component in place, one source at a time, ServiceNow first | Accepted; note 2026-12-28 (0088) |
| [0069](0069-rename-in-place-when-a-namesake-comes-or-goes.md) | Rename a component in place when a node of the same name comes or goes, from a record of what the last push named each node, and cut the digest that tells two apart between words | Accepted; note 2026-12-28 (0088) |
| [0070](0070-mask-the-enterprise-entity-id-in-dev-and-qa.md) | Mask the enterprise entity ID in DEV and QA with a keyed pseudonym, and leave the real IDs as they are | Accepted |
| [0071](0071-ask-the-curated-data-the-review-questions-offline.md) | Ask the curated data the four review questions, offline, and list what it cannot answer | Accepted; notes 2026-12-26 (0073, 0074, 0075, 0076, 0077) |
| [0072](0072-publish-to-no-ardoq-environment.md) | Let a deployment publish to no Ardoq environment | Accepted |
| [0073](0073-match-a-collibra-relation-by-the-id-of-its-type.md) | Match a Collibra relation by the ID of its type, and read the types an operator names | Accepted |
| [0074](0074-grade-a-data-flow-by-how-it-is-known.md) | Grade a data flow by how it is known, and compare the recorded with the observed | Accepted; notes 2026-12-26 (warehouse run, 0080), 2026-12-27 (0083) |
| [0075](0075-publish-how-an-application-is-built.md) | Publish how an application is built, with what is declared beside what was discovered | Accepted; notes 2026-12-26, 2026-12-27 (0082, 0083) |
| [0076](0076-say-where-an-application-runs-and-what-is-exposed.md) | Say where an application runs and what is exposed, and never call unread closed | Accepted; notes 2026-12-26 (warehouse run), 2026-12-27 (0083) |
| [0077](0077-say-what-a-failure-reaches-and-what-the-data-answers.md) | Say what a failure reaches and what the data answers, and never call a guess a finding | Accepted; notes 2026-12-26 (0079), 2026-12-27 (warehouse run, 0082) |
| [0078](0078-give-a-reviewer-one-pack-for-an-application.md) | Give a reviewer one pack for an application, and add nothing to what the views say | Accepted; notes 2026-12-26 (0079), 2026-12-27 (warehouse run, 0082, 0083), 2026-12-28 (live run), 2026-12-29 (0090) |
| [0079](0079-tie-policy-and-drift-findings-to-an-application.md) | Tie policy and drift findings to an application by identifiers, and say when an engine was not read | Accepted |
| [0080](0080-read-observed-connections-from-logs-already-collected.md) | Read the connections of cloud workloads from logs already collected, as totals, and say what was not read | Accepted; notes 2026-12-27 (warehouse run, 0083), 2026-12-28 (0087, live run on AWS), 2026-12-29 (0089) |
| [0081](0081-say-what-is-proven-and-on-which-record.md) | Say what is proven of each source and feature, and on which record | Accepted; note 2026-12-29 (no check on a tenant) |
| [0082](0082-read-the-libraries-of-a-repository-from-the-report-github-makes.md) | Read the libraries of a repository from the report GitHub makes, and follow its one redirect | Accepted; note 2026-12-27 (0083) |
| [0083](0083-store-the-rows-of-the-heavy-gold-views-once-a-run.md) | Store the rows of the heavy Gold views once a run, and state only what a source states | Accepted; note 2026-12-28 (0087) |
| [0084](0084-show-the-decisions-that-govern-an-application.md) | Show the decisions that govern an application, and never what they say | Accepted |
| [0085](0085-keep-what-servicenow-holds-back.md) | Keep what ServiceNow holds back | Accepted |
| [0086](0086-one-component-for-each-real-thing.md) | One component for each real thing | Accepted |
| [0087](0087-read-every-cloud-for-the-same-facts.md) | Read every cloud for the same facts | Accepted; note 2026-12-29 (0090) |
| [0088](0088-keep-every-protection-while-deletion-is-off.md) | Keep every protection while deletion is off | Accepted |
| [0089](0089-read-the-calls-of-kubernetes-workloads-from-datadog.md) | Read the calls of Kubernetes workloads from Datadog, tied by what a workload states of itself | Accepted |
| [0090](0090-give-the-review-the-scorecards-and-the-product-capabilities.md) | Give the review the scorecards and the product capabilities, on every cloud | Accepted |

New records copy the structure of 0001 and take the next number. A correction
that does not change a decision is added as a dated note at the end of the
record; a changed decision gets a new record that amends or supersedes it.
