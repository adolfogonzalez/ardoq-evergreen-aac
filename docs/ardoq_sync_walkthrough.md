# Ardoq Sync Module: Technical Walkthrough

## 1. Project Overview
The `ardoq_sync` module synchronizes cloud, virtualisation, code, middleware, data-catalog, and governance inventories into Ardoq. Component and reference types are selected by the target workspace metamodel and APIM registries; the code does not require CSDM 5.0 or another fixed enterprise metamodel.

## 2. Directory Structure
The project is organized into focused sub-packages:
- `connectors/`: Extraction logic for specific data sources (Azure, AWS, VMware vSphere, GitHub, etc.).
- `store/`: Persistence and state management on Databricks storage (a Unity Catalog volume or a DBFS mount), and the Databricks SQL warehouse client.
- `sync/`: The core engine, including diffing, mapping, Ardoq API communication, and publishing to Unity Catalog.
- `api/`: The control-plane HTTP API: gateway middleware, idempotency, querying, jobs and domain routers.
- `architecture/`: C4 repository loading from JSON or strict YAML (`yaml_loader.py`), technologies and CPE matching, risk-as-code, reference patterns, the policy engine, the pull-request gate, drift detection, and diagrams of the model and of the discovered technology products.
- `canonical/`: The opt-in canonical data model: Bronze and Silver cleansing, identity resolution, tombstones, survivorship and Gold reconciliation (section 3.9).
- `intel/`: Google Threat Intelligence and Sentinel clients, threat-intel enrichment, and the pull-request exposure check.
- `utils/`: Cross-cutting utilities for security, logging, Cribl log forwarding, feature flags, configuration validation and typed narrowing of decoded JSON.

---

## 3. Core Components Walkthrough

### 3.1 Data Modeling (`models.py`)
Every connector produces `ResourceNode` objects, the one model the rest of the pipeline consumes.
- **Hierarchy:** Uses a `depth` integer for nested resources, bounded to 0-100 (`MAX_HIERARCHY_DEPTH`) when a node is constructed. The Architecture-as-Code connector applies the same limit to manifest parent chains.
- **C4 level:** Architecture sources may set `c4_level` to a `C4Level` value (`Context`, `Container`, `Component`, `Code`, `DeploymentNode`, `InfrastructureNode`). Operational inventory leaves it unset. The value is stored as a plain string.
- **Governance inputs:** `nfr_requirements` and `security_interfaces` hold declared NFRs and interfaces for the policy engine. Like `technologies` and `known_vulnerabilities`, they are not published as Ardoq fields.
- **Agnostic Attributes:** Decouples source-specific fields into an `extra_fields` dictionary, which is later mapped to Ardoq via the `ATTRIBUTE_REGISTRY`.
- **Typed Relationships:** Architecture-as-Code records can carry an Ardoq reference type value; parent links use the configured containment reference. The manifest loader validates relationships and `parse_technologies` validates technologies against manifest schema v2 before a node is built with them.

### 3.2 Configuration Management (`settings_sources.py`, `config.py`)
- **Secrets in APIM:** All sync-engine secrets come from Azure API Management; no environment variable holds one. The API's cursor-signing key is the one documented exception.
- **Settings sources:** `settings_sources.py` holds `SecretsManager`, which reads API Management named values, and `EnvironmentSettings`, which reads the canonical job's environment.
- **Registry Managers:** `config.py` implements `RegistryManager` for component-type, attribute, and threat mappings.
- **Architecture-as-Code Settings:** `ARCHITECTURE_AS_CODE_MANIFEST_PATH` and optional `ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID` are read from APIM. The connector also requires LaunchDarkly flag `connector.architecture_as_code.enabled`.
- **Validation:** `validate_url` and `RegistryValidator` check every configured URL and registry before the sync starts; a value either refuses stops the run.

### 3.3 Extraction Layer (`connectors/`)
All connectors inherit from `SourceConnector` (in `base.py`).
- **Dynamic Discovery:** The `SyncManager` automatically loads all classes inheriting from `SourceConnector`.
- **Lazy Loading:** Connectors are initialized only if their specific feature flag is enabled and their SDK (e.g., `boto3` or `oci`) is available.
- **Uniform Output:** Regardless of the source (Azure, IBM ACE, Collibra), every tree a connector builds is a list of `ResourceNode` objects. A connector that cannot read its whole inventory raises, so a partial read never reaches Ardoq as deletions.
- **Git-Authored Input:** The Architecture-as-Code connector reads a checked-in manifest or C4 repository, in JSON or strict YAML with every object's keys closed, from the configured runtime path, and evaluates the policy rules on every sync without blocking ingestion. CI validates and policy-checks the examples, but a Git merge does not trigger an Ardoq publish.

### 3.4 Lifecycle & State (`sync/lifecycle.py`, `store/databricks.py`)
- **Streaming diffs:** `LifecycleOrchestrator` diffs with generators. It streams previous catalogs from JSONL files and uses a memory-efficient index of unkeyed SHA-256 digests, truncated to 64 bits, to detect changes.
- **Circuit Breaker:** The `GC_SAFETY_THRESHOLD_PERCENT` (20%) prevents mass deletions due to transient cloud outages.
- **Catalogue commit:** A diff stages its new catalogue; the catalogues are written only after the sync state is saved, so a run that stops in between repeats its changes instead of losing them.
- **Raw files and catalogs:** `DatabricksStore` writes each source's raw extraction (`<source>_raw.json`) and tree (`<source>_tree_raw.json`), and the stateful, hashed catalogs. The canonical model's Bronze and Silver layers are Unity Catalog tables of their own (section 3.9).

### 3.5 Mapping & Promotion (`sync/mapper.py`, `sync/client.py`, `sync/multi_client.py`)
- **Registry-Driven Mapping:** The `ArdoqModelMapper` converts the generic `ResourceNode` tree into Ardoq-specific operations using `TYPE_REGISTRY` and `ATTRIBUTE_REGISTRY`. A C4 element can take the type of its level (`<source>_<c4Level>_<depth>`, `<source>_<c4Level>`), and its C4 level and technologies, every node's technology product, and a runtime-bound node's resource name, region and product are registry sources too.
- **Data quality stamps:** `sync/node_quality.py` scores each node on the attributes it should have (owner, criticality, sensitivity, and a region or C4 level and technologies where they apply); `data_quality_score`, `data_quality_status` and `missing_required_fields` are registry sources, and each run's per-source summary is signed as `data_quality` evidence.
- **Pre-Flight Validation:** Fetches Ardoq metamodels to verify that type IDs and field names exist before attempting a push.
- **Distinct names and batch IDs:** Nodes of a tree that share a name are renamed after their parent before the push, because Ardoq matches a component on its name; node IDs longer than the batch ID limit keep a digest, so siblings never share one.
- **Cross-workspace links:** `CrossWorkspaceLinkReconciler` (`sync/link_reconciler.py`) reconciles repository, threat-model, runtime and threat-engine links per target workspace in every environment, deleting stale ones only when every declared link resolved.
- **Priority Promotion:** `ArdoqMultiClient` (`sync/multi_client.py`) pushes to Production first. If successful, it fans out to UAT, QA, and Dev concurrently with independent retry logic. Each environment maps the tree with its own mapper and metamodel.
- **Model alignment:** `ModelAligner` logs the components a tree no longer contains and deletes the source's own, identified by their `Source: <source> | Type:` line, in every environment 7 days after they go missing, unless more than 20% of the source's components went missing at once. Every deletion is audited with its reason and trigger.

### 3.6 Automated Threat Modeling (`sync/threat_engine.py`)
- **Rules Inference:** Matches infrastructure resources to the Security Knowledge Base threats `THREAT_REGISTRY` assigns to their types. With `feature.threat_engine_links.enabled` and `THREAT_ENGINE_REFERENCE_TYPE`, the sync reconciles each match as a `Threatens` reference from the threat to the resource.
- **Risk Engine:** Computes Inherent Risk scores in the mapper based on business criticality (from Entrio) and data sensitivity (from Collibra).

### 3.6.1 Threat-Intelligence Enrichment (`intel/enricher.py`)
- **Declared exposure:** Manifest components declare technologies (ideally with CPEs) and known CVEs.
- **Lookups:** When enabled, Google Threat Intelligence and Microsoft Sentinel's STIX tables are queried for those technologies and CVEs.
- **Publish:** A "Threat Intelligence" branch links vulnerabilities to the components they affect, and actors, campaigns, malware and ATT&CK techniques to those vulnerabilities.
- **Evidence:** Each run that checked components writes a signed, write-once evidence file; pull requests are checked against the latest one.
- **Risk register:** Version 2 manifests also publish a Risk Register. During a sync, a risk that breaks the mitigation policy is audited and recorded in the policy evidence while the model is still published; the pull-request gate fails on it.

### 3.7 Migration & Audit (`migration.py`)
- **Archive first:** Before any destructive operation, `MigrationManager` archives the workspace in each Ardoq environment to `archives/<priority>/` in storage. Archives are read-only and kept.
- **HTML Ledger:** Each archive has a standalone, searchable HTML ledger beside it, so architects can see what a workspace held after it is purged or deleted.
- **Workspace Migration:** Purges and deletions change Production first and alone, then the other environments concurrently with retries; a deletion that failed in a lower environment is finished by rerunning it. The wizard does not migrate content into a particular metamodel.

### 3.8 Governed Read Surface (`sync/unity_catalog.py`)
- **Publish:** When `feature.unity_catalog_publish.enabled` is on, each run writes every source's catalog to Unity Catalog Delta tables through a SQL warehouse, after Ardoq and the state file are saved.
- **Atomic per source:** One `INSERT ... REPLACE WHERE` statement replaces a source's rows, so readers never see a half-loaded source. A source that fails keeps its previous rows.
- **Views for people:** Consumers query `v_catalog_items`, `v_sources` and `v_sync_runs`; the tables and their raw payload stay private.
- **Described and typed:** Every view and column carries a Unity Catalog comment (`store/uc_semantics.py`), and the read model's `v_evidence_` views give each drift, policy, threat and data quality finding as a typed row.

### 3.9 Canonical Data Model (`canonical/`)
- **Opt-in:** With `feature.canonical_data_model.enabled`, each run hands the records it accepted to the canonical model. With `CANONICAL_EXECUTION` `sync` it runs the five tasks itself; with `job` it stages them for the canonical job, which runs as its own identity (ADR 0015, Runbook 19).
- **Layers:** Bronze keeps each staged record with its run; Silver cleanses it and gives it an entity class; identity resolution matches records across sources into one enterprise ID; survivorship picks each attribute from the most trusted source holding it and records which; Gold views resolve every retired ID to its survivor.
- **History:** Merges and splits are recorded, and a retired ID stays as a tombstone that names its final survivor.
- **Data quality and Genie:** Task 5 also refreshes the data quality views (`canonical/data_quality.py`) and the governed metric views, and signs each run's six dimensions with the canonical model's own key (`CANONICAL_EVIDENCE_SIGNING_KEY`, never `HMAC_SALT_KEY`). `canonical/genie_ontology.py` prints the Genie spaces built on them, and Terraform grants each persona's groups what its space reads (ADR 0021).

---

### 3.10 ServiceNow, Dog-Tags and FinOps (`connectors/servicenow.py`, `utils/dog_tag.py`, `canonical/finops.py`)
Every connector stamps the dog-tag: the `APMnnnnn` and `TRMPnnnnn` keys that tie a
resource to its Business Application and Technology Product. The ServiceNow
connector reads the CMDB whole or fails, classifies each record in CSDM 5.0, and
links Discovery CIs and portfolio records to what they name
(`sync/servicenow_links.py`). The canonical model merges a CI with the resource
it names, relates tagged records to their application or product, allocates
TBM costs (`canonical/finops.py`) and lists bad data as exceptions
(`canonical/dq_exceptions.py`), ADR 0022 and ADR 0023.

### 3.11 Lucidchart (`connectors/lucidchart.py`, `architecture/lucid_import.py`)
The Lucidchart connector reads every document a static Lucid API key can see,
whole or not at all: the search is followed page by page on Lucid's host only,
and each document's contents are read by four workers. A document deleted after
the search (404) is skipped; any other failure fails the source. Shapes nest
under the container or group that holds them, lines become connections, and
custom data supplies the dog-tag and the C4 level. The diagram generators also
write the C4 and product views as Lucid Standard Import packages, offline and
the same bytes on every run (ADR 0026).

## 4. Security Protections Summary
- **SSRF Protection:** `validate_url` accepts `https` only and blocks private IP ranges, loopback addresses and internal host names; sessions follow no redirect.
- **Content Fingerprints:** Catalog diffing compares an unkeyed SHA-256 digest of each item; this does not sign the local state file, and `HMAC_SALT_KEY` signs evidence only.
- **Masking:** `mask_sensitive_value` shows at most the last four characters of a value, and none of a short one.
- **Threat-Intel Safety:** Only validated technology names, CVE IDs and STIX IDs reach GTI filters or Sentinel KQL; TLP:RED objects are withheld; evidence is signed and write-once.
- **SQL Injection:** Databricks SQL binds every value as a parameter and every object name through `IDENTIFIER(:name)`.
- **XSS Prevention:** The HTML Ledger uses safe string templates and escaped content.
- **Access Control:** Atomic writes restrict file permissions to `0o600` where the storage supports POSIX permissions; on Unity Catalog volumes, Unity Catalog privileges govern access.

---

## 5. Deployment & Execution
- **Run Once:** `python -m ardoq_sync.main`
- **Selected sources:** `python -m ardoq_sync.main --sources Azure,AWS`
- **Continuous:** `python -m ardoq_sync.main --continuous` (Scheduled regional handovers). Where the control-plane API runs in production, the Databricks sync job runs the schedule instead (`--operation scheduled`, Runbook 15), so the API and the schedule share one lock; once Terraform sets `SYNC_SCHEDULE_OWNER=databricks`, `--continuous` stops before its next cycle.
- **Secrets Check:** `python -m ardoq_sync.main --verify-secrets`
- **Migration:** `python -m ardoq_sync.main --migrate`
