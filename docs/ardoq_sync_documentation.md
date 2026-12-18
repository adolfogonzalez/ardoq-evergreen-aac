# Ardoq Sync: Overview

## 1. Purpose
`ardoq-sync` is a Python integration service that synchronises cloud, virtualisation, SDLC, middleware, data-catalogue and governance inventories into Ardoq. It also reads opt-in, Git-authored architecture: a manifest or a modular C4 repository. Component and reference types come from the target Ardoq workspace and APIM registries; C4 levels are supported but optional, and ArchiMate, TOGAF and CSDM are not required.

## 2. Design
- **Registry-driven mapping.** Component types, attributes and threat rules come from `TYPE_REGISTRY`, `ATTRIBUTE_REGISTRY` and `THREAT_REGISTRY` in APIM, so mappings change without a code deployment.
- **Priority-ordered environments.** The primary environment must sync successfully before lower-priority environments are updated (`ArdoqMultiClient`, `sync/multi_client.py`). Secondary failures are retried and reported as drift warnings. Purges, deletions, archives and backups follow the same order across every environment.
- **Streaming diffs.** `LifecycleOrchestrator` streams previous catalogues line by line, so memory use does not grow with catalogue size.
- **Pre-flight validation.** The target workspace metamodel is fetched before a push; unknown types fall back to a configured type instead of failing the batch.

## 3. Security Controls
- **Secrets in APIM only.** Secrets are read from Azure API Management at runtime and never written to disk in plaintext. A lookup APIM cannot answer stops the run; only a value it does not hold uses a default.
- **Input validation.** Central URL and ID validators accept `https` URLs only and block internal hosts, embedded credentials, path traversal and log injection. HTTP sessions follow no redirect.
- **Content fingerprints.** Catalogue diffs compare an unkeyed SHA-256 digest of each item. This does not sign the local state file; `HMAC_SALT_KEY` signs evidence.
- **Credentials redacted.** Values of credential-named keys in source records are redacted before they are written to storage, Unity Catalog or the canonical model.
- **Deletion breakers.** If more than 20% of a source's active catalog items disappear in one run, an empty fetch included, that source's changes for the run are discarded and the breaker is audited. The model aligner applies the same 20% rule before deleting a source's orphaned components.
- **Recorded deletions.** Every component, reference and workspace the platform deletes is audited once per item, with the environment, the reason and whether an operator asked for it.
- **Kept, escaped archives.** Archived workspaces are written read-only to storage, never deleted, and render to static HTML with every value escaped. Backups and archives are filed under a key no other workspace ID can produce.
- **Signed evidence.** Threat-intelligence runs write HMAC-signed, write-once evidence files. The canonical model signs its data quality evidence with a key of its own, never the sync's ([ADR 0021](adr/0021-genie-persona-grants-and-the-canonical-signing-key.md)). With rotation attestation on, it signs with that key a record of each time an application moved to another region, datacenter, zone or host, and keeps it for years ([ADR 0033](adr/0033-active-site-and-host-rotation-attestation.md)). What of it is still to be verified on a live system is listed in Runbook 31 and ADR 0033.
- **Audit trail.** Security-relevant actions emit structured audit events, which can be forwarded to Cribl Stream.

## 4. Threats and Risk
- **ThreatEngine** matches discovered cloud resources to the knowledge-base threats `THREAT_REGISTRY` assigns to their types, for example S3 buckets to S3 misconfiguration. With `feature.threat_engine_links.enabled`, each match becomes a reference from the IriusRisk threat to the resource.
- **Inherent risk** combines application criticality from Entrio with data sensitivity from Collibra.
- **Owner fields** receive owner email values that pass a strict pattern check. Survey campaigns that use them are configured in Ardoq.
- **Threat intelligence** from Google Threat Intelligence and Microsoft Sentinel STIX feeds adds the vulnerabilities, actors, campaigns and ATT&CK techniques that apply to the technologies each component declares. IriusRisk covers design-time threats; this shows what is being exploited now.
- **Risk register.** Manifest risks are published to Ardoq; high and critical risks must cite controls or an unexpired exception.

## 5. Architecture as Code
The Architecture-as-Code connector reads a checked-in manifest or C4 repository from a path mounted in the sync runtime, validates it, and publishes it through the existing model-tree path. Declaration files may be JSON or YAML: YAML is read strictly, as JSON would be (no anchors, aliases, tags or duplicate keys), every object's keys are closed, and `examples/architecture-repository/.schema/architecture-v2.schema.json` lets editors flag an unknown key as it is typed. In Ardoq, each C4 level can have its own component type, elements carry their C4 level and technologies, every discovered node carries the technology product it is, and each runtime-bound deployment node carries its cloud or VMware resource's name, region and product and, with `feature.architecture_runtime_links.enabled`, a reference to that resource's component ([ADR 0017](adr/0017-yaml-architecture-and-ardoq-c4-enrichment.md)). On every pull request, CI validates it, runs the policy-as-code gates (C4 structure, approved technologies, interface security, resiliency), requires a risk link, checks that generated diagrams are current, and can flag exposure to exploited vulnerabilities; it does not publish on merge. `ardoq-sync --drift` compares the declared deployment layer with the discovered cloud inventory. The [control mapping matrix](control_mapping_matrix.md) tracks every item in the Architecture as Code - Syncing Requirements, the Practice Requirements and the C4 model structure.

## 6. Reading the Data
- **Curated architecture:** components, relationships, owners and risks are read in Ardoq.
- **Inventory for analysts and reports:** each run can publish the catalogs to Unity Catalog. People query three governed views (`v_catalog_items`, `v_sources`, `v_sync_runs`) through a SQL warehouse or Power BI. Access is membership of an Entra ID group with a named approver ([ADR 0008](adr/0008-unity-catalog-read-surface.md), Runbook 12).
- **Questions in plain words:** Databricks Genie spaces for the Architecture Review Board, product owners, business owners and the C-suite answer from certified views and governed metric views, every column of which is described in Unity Catalog; Terraform grants each persona's groups what its space reads ([ADR 0019](adr/0019-unity-catalog-semantics-and-the-genie-ontology.md), [ADR 0021](adr/0021-genie-persona-grants-and-the-canonical-signing-key.md), Runbook 22).
- **Data quality:** every node pushed to Ardoq carries how complete it is, its dog-tag included, for an Ardoq Broadcast to ask its owner for what is missing, and the canonical model scores each source on completeness, validity, uniqueness, consistency, accuracy and timeliness ([ADR 0020](adr/0020-six-dimension-data-quality-and-ardoq-remediation.md)) and lists every bad-data finding, with what to do about it, in `vw_data_quality_exceptions` and `GET /api/v1/data-quality-exceptions` ([ADR 0023](adr/0023-apptio-cloudability-tbm-finops-and-dq-exceptions.md)).
- **The CMDB and spend:** the ServiceNow connector brings Business Applications, Technology Products and Discovery CIs in, classified in CSDM 5.0 and tied to the estate by the dog-tag, and the canonical model allocates Apptio and Cloudability TBM costs to the entities that own them ([ADR 0022](adr/0022-servicenow-cmdb-dog-tag-and-csdm-alignment.md), Runbook 23).
- **Drawings:** the Lucidchart connector brings every document the integration's key can read into its own workspace, shapes nested and connected as drawn, and the generated C4 and product views are written as Lucid Standard Import packages to open in Lucidchart ([ADR 0026](adr/0026-lucidchart-connector-and-standard-import-diagrams.md), Runbook 25).
- **Delivery work:** the Jira connector brings every project of one Jira Cloud site and its epics into a workspace of their own, each tied to the application its labels name, so the work open against an application can be counted beside it ([ADR 0034](adr/0034-jira-connector.md)).
- **Data platforms:** the Databricks connector brings one workspace's layout into a workspace of its own: Unity Catalog catalogs and schemas with what they hold, and the warehouses, clusters, jobs, pipelines and serving endpoints. The workspace may be on Azure, AWS or Google Cloud, and so may the one the platform itself runs in ([ADR 0035](adr/0035-databricks-on-any-cloud.md)).
- **Container platforms:** the Kubernetes connector brings what runs inside one or more clusters of any flavour into a workspace of its own: each cluster's namespaces and their Deployments, StatefulSets, DaemonSets, CronJobs, Services and Ingresses, with the Service that fronts each workload and the Ingress that routes to each Service.
- **Applications and operations:** `ardoq-sync-api` exposes the engine over HTTP behind Azure API Management. Callers start syncs and single-source resyncs, back up, restore, archive, purge or delete a workspace, migrate the IriusRisk library, run threat-intel enrichment, follow and cancel the resulting jobs, read sources, catalog items, backups, sync runs and evidence, and check a manifest or its exposure. A single mobile dashboard call serves on-call staff. Every change is idempotent and authenticated by Microsoft Entra ID, with scopes read only from the claim shapes Entra ID issues; the [API guide](api/README.md) and the OpenAPI contract describe it.

## 7. Who Uses What
> **Architects start here:** the [Architect operating guide](architect_operating_guide.md) explains, discipline by discipline, how to model in Ardoq Scenarios, Git and the source systems so the synced workspaces stay evergreen, what each sync overwrites, preserves and deletes, and how the ARB and the C-suite read the result.

- **Enterprise architects:** application and infrastructure context mapped through the registries.
- **Application architects:** lineage from GitHub repositories through ACE flows to cloud resources.
- **Security architects:** risk scores, threat links, the risk register, and exposure to exploited vulnerabilities.
- **Infrastructure architects:** generated maps of cloud accounts, regions, VMware datacenters and clusters, and resources, and C4 diagrams of the technology products they are instances of.
- **Data architects:** Collibra assets linked to cloud storage.
- **Portfolio and FinOps managers:** ServiceNow Business Applications and Technology Products, the resources tagged with their keys, and TBM spend by tower, allocated or not.

## 8. Operations
- **Workspace migration wizard:** archives selected workspaces in every environment and requires typed confirmation before purge or deletion. Every step is audit-logged.
- **Orphaned components:** a source's own components that disappear from its tree are deleted after 7 days; Runbook 17 covers the breaker and accepting a deliberate bulk removal.
- **Restores:** a restore updates what the workspace still holds in place, by ID, re-creates what it lost and deletes what was added -- in one atomic request up to 5,000 operations, or in bounded resumable phases with topological subtree create slices above 5,000 operations -- and resets sync state only when restoring the primary environment (Runbook 3).
- **Upgrades:** Runbook 18 lists what to check before and after upgrading URL validation, registry keys and single-request restores.
- **Pending live validation:** the canonical data model's job runs as a dedicated service principal over its own landing volume (`CANONICAL_STAGE_PATH`) and passed `terraform fmt -check`, `terraform validate`, and end-to-end DuckDB SQL dialect and six-cycle pipeline simulations; Runbook 19, section F, covers applying and recording the first live dedicated-identity workspace run, alongside the live sandbox restore check in `tests/test_contract_ardoq.py`.
- **Troubleshooting:**
  - Check APIM registries for JSON errors; `RegistryValidator` reports them at load.
  - Watch for drift warnings when UAT or QA fail to match production after retries.
  - See the [runbooks](ardoq_sync_runbooks.md) for threat intelligence, evidence and log forwarding.
- **New environments:** Runbook 00 bootstraps one from a parameter file with `scripts/bootstrap_platform.py` (its schema in `scripts/_bootstrap_validators.py`, `scripts/_bootstrap_fields.py`, `scripts/_bootstrap_runtime_fields.py`, `scripts/_bootstrap_servicenow_fields.py` and `scripts/_bootstrap_schema.py`, its artefacts in `scripts/_bootstrap_artefacts.py`), and the [full-platform implementation guide](full_platform_implementation_guide.md) walks through every component in build order.
- **Tagging:** the [tagging strategy](tagging_strategy.md) says which tags a cloud resource, a repository and a CMDB record carry so the sync can tie them to an application.
- **What it does, exactly:** the [capability reference](ardoq_sync_capabilities.md) lists every entry point, setting, flag, connector, rule, API route and limit as the code implements them.
