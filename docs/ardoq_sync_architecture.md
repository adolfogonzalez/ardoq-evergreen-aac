# Ardoq Sync Module: Developer & Architectural Reference Guide

This guide describes how `ardoq_sync` is built: its layers, data flow, design patterns, security controls and testing strategy.

---

## 1. Purpose

The `ardoq_sync` module synchronizes inventories and optional Git-authored architecture definitions into Ardoq. It is an integration service, not a fixed C4, ArchiMate, TOGAF, or CSDM implementation; the target model is configured through the Ardoq workspace metamodel and APIM registries.

### The problem
An architecture model drawn by hand goes out of date as the estate it describes changes. Three gaps follow:
1. **Drift:** what was designed and what runs differ, and nobody is told.
2. **Untracked risk:** vulnerabilities and trust boundaries exist in code and cloud accounts but not in the model.
3. **Unconnected records:** nothing links a repository, a database, a middleware flow and the machine they run on.

### What `ardoq_sync` does
`ardoq_sync` ingests operational inventory from Azure, AWS, GCP, OCI, VMware vSphere, IBM ACE, IBM B2Bi, Ansible, GitHub, Collibra, Entrio, IriusRisk and ServiceNow, and the drawings architects keep in Lucidchart. An opt-in Architecture-as-Code connector also reads the declared architecture, as a versioned JSON manifest or a modular C4 repository, from a path mounted in the sync runtime. Policy rules are evaluated on every sync and on every pull request. Both tree sources map through `ResourceNode` and the configured Ardoq metamodel. `architecture/drift.py` compares the declared deployment layer with the cloud inventory the sync has already written to Bronze; the service does not publish directly on a Git merge.

---

## 2. High-Level System Architecture

Data flows one way: from the source systems, through the sync, to the Ardoq workspaces.

```mermaid
graph TD
    %% Two ingestion paths: discovered operational inventory and declared architecture
    subgraph "Operational inventory (as-built, run concurrently)"
        A[Azure / AWS / GCP / OCI / VMware] --> |Resource Graph, Cloud Control, Asset Inventory, Search, vCenter REST| RN[ResourceNode trees]
        D[IBM ACE / B2Bi / Ansible] --> |Integration and automation| RN
        E[Collibra / GitHub / Entrio / IriusRisk] --> |Data, repos, alerts, vendors, threats| RN
    end
    subgraph "Declared architecture (target, from Git)"
        G[C4 repository<br/>01-context ... 10-standards, policies] --> |repository.py: one v2 manifest| AAC[ArchitectureAsCodeConnector]
        G2[Single JSON or YAML manifest] --> AAC
        AAC --> RN
    end

    %% Sync core
    subgraph "Core orchestration"
        SM[SyncManager<br/>run_id per run] -->|1. Invokes| RN
        SM -->|2. Bronze raw trees| DS[DatabricksStore]
        SM -->|3. Cleansing + ThreatEngine| LO[LifecycleOrchestrator<br/>diff, 20% breaker, 7-day soft delete]
    end

    %% Governance
    subgraph "Policy and drift engine"
        AAC -->|every sync, non-blocking| PE[policy_engine.py<br/>seven rules + exceptions]
        DS -->|Bronze cloud trees| DR[drift.py<br/>phantom, shadow, configuration]
        AAC --> DR
        PE --> DG[diagrams.py<br/>Mermaid + Structurizr + Lucid]
        DS -->|staged trees| PD[product_diagrams.py<br/>technology products]
    end

    %% Threat intelligence
    subgraph "Threat intelligence"
        RN -->|technologies, CVEs| EN[ThreatIntelEnricher]
        GTI[Google Threat Intelligence] --> EN
        SEN[Sentinel STIX via Log Analytics<br/>TLP:RED withheld] --> EN
    end

    %% Evidence and storage
    subgraph "State, evidence and storage"
        DS -->|Atomic JSONL| DBFS[(DBFS / UC volume)]
        LO --> DBFS
        EN -->|signed threat_intel evidence| EV[Write-once evidence<br/>SHA-256 + HMAC, run_id]
        PE -->|signed architecture_policy evidence| EV
        DR -->|signed architecture_drift evidence| EV
        EV --> DBFS
    end

    %% Delivery
    subgraph "Fail-safe delivery"
        LO -->|ops| AM[ArdoqModelMapper<br/>prunes dangling references]
        EN -->|Threat Intelligence branch| AM
        AM -->|documented batch body| AMC[ArdoqMultiClient]
        AMC -->|primary first| AP[Ardoq PROD]
        AP -->|then concurrently| AUQD[Ardoq UAT / QA / DEV]
    end

    %% Read surface and observability
    subgraph "Governed read surface and audit"
        DBFS -->|INSERT ... REPLACE WHERE| UCV[(Unity Catalog v_ views)]
        SM -.->|run.*, policy.violation, drift.report| CR[Cribl Stream]
    end

    classDef orange fill:#f96,stroke:#333,stroke-width:2px;
    classDef blue fill:#69c,stroke:#333,stroke-width:2px;
    classDef green fill:#9c6,stroke:#333,stroke-width:2px;
    class SM,LO,AM orange;
    class DS,DBFS,EV blue;
    class PE,DR,DG,PD green;
```

---

## 3. Components

### 3.1. Ingestion Layer (`ardoq_sync/connectors/`)
Every source system is a connector behind one provider-neutral interface.

- **Base Interface (`base.py`):** Defines the `SourceConnector` abstract contract (`fetch_data()`, `get_ardoq_workspace_id()`, `create()`), plus the optional `fetch_resource_tree()` for hierarchical sources and `close()`, which releases the connector's HTTP session or connection pool and which `SyncManager` calls when a run ends, however it ends. Entrio, the one source with a native change feed, also satisfies the `EntrioDeltaSource` protocol of `sync/native_delta.py`, which `SyncManager` checks before taking the alert-driven delta path. Each connector gates itself behind its own OpenFeature/LaunchDarkly flag.
- **One model (`models.py` - `ResourceNode`):** Every connector translates its inventory into `ResourceNode` objects, so the sync engine knows nothing of any one source.
  - `ResourceNode` uses a `depth` property instead of fixed level constants (`depth=0` for Root/Project/Subscription, `depth=1` for Regions/Groups, `depth=2+` for specific VMs, databases, or S3 buckets). A new source adds levels without a change to the mapper.
- **Connector discovery (`connector_discovery.discover_connectors`):** `SyncManager` finds the connectors by walking the `connectors` package with `pkgutil` and `inspect`, and keeps those whose factory returns one.
  - A new connector needs no change to `SyncManager` or `main.py`: add a module with a `SourceConnector` subclass under `connectors/`.
  - A factory that finds its settings missing leaves the source out of the run. A factory whose lookup API Management could not answer (section 5.3), or that refuses a setting as unsafe (`ConfigurationError`), stops the run instead, so an outage or a dangerous setting never looks like a source that was switched off.
- **Whole reads only:** a connector that cannot read its whole inventory raises, and the source fails for that run. A failed or malformed page, a pagination link to another host and a page limit reached all count, because the pages read would make the rest look deleted. `run.complete` names the sources that failed.
- **Azure (`azure.py`):** Queries Azure Resource Graph and pages by skip token, 1,000 records per page, until the result set is complete; more than 1,000 pages fails the source. The `kind` column is kept, so a Function App is told from a web app. Node IDs use a digest of the ARM resource ID because full IDs exceed the 128-character batch ID limit. The resource group is a field rather than a tree level, so node IDs stay stable; AWS VPCs, OCI compartments and Collibra domains follow the same rule.
- **GitHub (`github.py`):** Lists organisation repositories with their topics, primary language, `package.json` dependencies and contributors. With `feature.github_dependabot_alerts.enabled`, open Dependabot alerts add their CVE IDs to the repository's `known_vulnerabilities`, so threat-intel enrichment covers them, plus `dependabot_open_alerts` and `dependabot_highest_severity` fields; a severity is read whatever its case, and the highest is written only when the severity of every open alert of the repository is known. Alert paging follows the `Link` header only on the API host, skips an entry that is not an object, and stops at a next link that is not a string. Alerts are kept all or none: a failed or malformed page, a link to another host or the page limit leaves the run with no alerts, because some of them would understate every count. With `feature.github_dependency_reports.enabled`, `github_dependencies.py` asks for the dependency report of each repository last of all and `github_sbom.py` reads the libraries out of it; they are fields of the repository's record that have no name in Ardoq (ADR 0082).
- **ServiceNow (`servicenow.py`, `servicenow_records.py`):** Reads the Table API with OAuth client credentials, a token or basic authentication, never following a redirect: Business Applications, Technology Products, each configured CI class from its own table, `cmdb_key_value` dog-tags, `cmdb_rel_ci` relationships and, optionally, the Apptio or Cloudability TBM cost table. ServiceNow applies a page's limit before its access rules, so only an empty page ends a table; more than `MAX_PAGES` pages fails the source. The tree is the instance, a group per kind, then the records, each with its CSDM 5.0 class, life cycle, dog-tag, runtime bindings and typed relationships (ADR 0022). With `feature.servicenow_ai_control_tower.enabled`, `servicenow_ai.py` reads the AI Control Tower product model, digital asset and runtime AI CI tables through the same reader, whole or not at all, links an asset `DEPLOYED_AS` its CIs and `INSTANCE_OF` its product model, and gives a CI without a tier or status the most severe tier and least favourable status of its assets (ADR 0030). Three more readers follow the same rule, each behind its own flag and calling the connector's `read_table` (ADR 0032): `servicenow_ham.py` folds a hardware asset onto the CI it names and makes hardware models, and assets naming no CI read, nodes of their own; `servicenow_sam.py` rolls installs up onto their CI, reads software models as Technology Products and SaaS subscriptions as one node per product, and `servicenow_licensing.py` reads entitlements, compliance results and reclamation candidates and derives cost rows in the TBM shape, never requesting a licence key; `servicenow_vr.py` rolls active vulnerable items up into counts, a remediation status and CVE IDs on the CI or Business Application, creating no threat component. Before enrichment, `sync/runtime_resources.py` copies an item's technologies and CVE IDs onto the runtime and architecture nodes bound to it.
- **Lucidchart (`lucidchart.py`):** Reads every Lucidchart document a static Lucid API key (`DocumentReadonly` grant) can see: `POST /documents/search` paged through the `Link` header on the configured host only, then `GET /documents/{id}/contents` by four workers, each with its own session. A document that vanished after the search (404) is skipped; any other failure fails the source. The tree is document, page, then groups and shapes under the innermost container or group; lines become connections, and shape custom data supplies the dog-tag, C4 level, owner, criticality and sensitivity (ADR 0026). Separately, `architecture/lucid_import.py` writes the generated C4 and product views as reproducible Lucid Standard Import packages.
  With `feature.lucidchart_design_workspace.enabled` on (ADR 0065) the tree is the architects' C4 designs: `lucidchart_design.py` reads `design_kind`, `technology` and a binding from each shape's custom data and the text on each line, and names what does not follow the conventions; the connector is not built unless its workspace is shared with no other source. `sync/design_workspace.py` pushes the tree after the running sources, compares it with them through `architecture/design_consistency.py` and the drift engine, adds the differences to the tree and links each design element to what it designs.
- **The dog-tag (`utils/dog_tag.py`):** Every connector stamps the `APMnnnnn` and `TRMPnnnnn` keys a record's tag, label, topic, host variable or field names, and keeps a malformed token as `dog_tag_invalid` for data quality to report.
- **VMware (`vmware.py`):** Reads the vCenter REST API (vSphere 7.0 U2 and later) with a configured session token, or a session it opens with a user and password and ends in `close()`. Lists are scoped per datacenter, cluster and host, below the sizes at which vCenter refuses an unscoped list. The tree is datacenter, then cluster or the datacenter's standalone group, then hosts, virtual machines, datastores and networks; each virtual machine connects to its host and the datastores and networks it uses. More than 50,000 items of one kind fails the source.
- **Architecture-as-Code (`architecture_as_code.py`):** The opt-in connector reads schema-versioned JSON or strict YAML (`architecture/yaml_loader.py`: JSON's data model only, no anchors, aliases or tags, closed key lists at every level) from `ARCHITECTURE_AS_CODE_MANIFEST_PATH`, validates component IDs, links, parent cycles, payload size, and hierarchy depth, then emits `ResourceNode` objects. Schema version 2 adds declared `technologies` and `knownVulnerabilities` per component and a top-level `risks` register; the risk model and its mitigation policy live in `ardoq_sync/architecture/risk.py`, technology and CPE handling in `ardoq_sync/architecture/technology.py`. When the path is a directory, `ardoq_sync/architecture/repository.py` reads it as a modular C4 repository (`01-context/` to `10-standards/`, `policies/`) and folds it into one version 2 manifest for the same validation, and `ardoq_sync/architecture/c4.py` adds C4 parent rules, NFRs, deployment mappings and interface declarations. It uses the existing tree publisher; it does not add a separate Ardoq API client or CI deployment path.

---

### 3.2. Sync Orchestration Engine (`ardoq_sync/sync/`)
This is the central execution processor that coordinates operations across all systems.

`manager.py` holds `SyncManager`: extraction on worker threads, the run itself and the native-delta path. It is composed of two collaborators, not inherited from them: `manager.trees`, a `TreeSyncRunner` (`manager_trees.py`), builds each source's tree, adds threat intelligence, pushes it through the aligner and reconciles the links between trees, and `manager.handoff`, a `SyncHandoffPublisher` (`manager_handoff.py`), publishes the read model and the Unity Catalog catalogue, stages the canonical model's records and signs the evidence. The three work on one `SyncRunState` (`manager_handoff.py`, `manager.state`): the clients and publishers the manager builds, and what the run has read, pushed and failed at. Each collaborator is given that object and names what it reads and changes, where the mixins this replaced reached into the manager's private attributes. It finds its connectors with `connector_discovery.py`, builds Batch API operations with `catalog_ops.py`, reads Entrio's alerts with `native_delta.py` and builds the run's canonical records and evidence with `run_records.py`. Cross-workspace links, from architecture elements to repositories and threat models, from runtime-bound deployment and infrastructure nodes to the cloud and VMware components they are, and from IriusRisk threats to the cloud resources that matched them, are reconciled by `CrossWorkspaceLinkReconciler` (`link_reconciler.py`), which keeps no state: the manager builds one per call from its client, flags, connectors and logger. Trees are pushed with the architecture tree last: each pushed tree's nodes are stamped with their technology product (`technology_products.enrich_resource_nodes`), the cloud and VMware trees are indexed by resource ID (`runtime_resources.py`), and the architecture tree's runtime-bound nodes are hydrated from that index before it is pushed. Bronze holds every tree as read, before any of this. So does the canonical model: its copy of each tree is written to a temporary file as the tree is read and streamed from it when the run stages it (`canonical_handoff.SpilledRecords`), so a run holds one copy of each estate in memory, the tree it pushes; once pushed, a tree is kept only as the link views the reconcilers read (`run_records.link_view`), and each connector drops what it kept of the read (`SourceConnector.release_run_data`). `client.py` holds `ArdoqClient`, one environment's Batch API transport, and `multi_client.py` holds `ArdoqMultiClient`, the fan-out across environments (3.4.2), whose drift alerts are logged by `ardoq_sync.sync.multi_client.ArdoqMultiClient`.

#### 3.2.1. Concurrency Model (`SyncManager`)
- **Multithreading:** Extraction waits on the network, so `SyncManager` runs the connectors concurrently in a `concurrent.futures.ThreadPoolExecutor`, at most `MAX_PARALLEL_SOURCES` (6) at once: each source holds its estate in memory while it is read and pushed.
  - A run takes about as long as its slowest connector, not the sum of all of them.
- **Day Rollover & Deduplication:** `SyncManager` clears the alert deduplication cache (`processed_alert_ids`) at each calendar-day rollover, so the cache cannot grow without bound.
- **Source filter:** `SyncManager(flags, sources)` (`ardoq-sync --sources`) runs only the named connectors; a requested source that is not enabled stops the run. Entrio reads its alerts since `last_run_timestamp`, so a run that skips a native-delta source leaves that timestamp, `last_processed_date` and `processed_alert_ids` unchanged.
- **Alert window:** an alert is added to `processed_alert_ids` only once the company it names has been read and merged into the stored catalogue. If the source fails, or a company cannot be read, `last_run_timestamp` stays where it was, so the next run reads the same window again and the alerts already processed are skipped. An alert whose company ID cannot be sent in a request is logged and settled, because it could never be read.

#### 3.2.2. Generator-Based Diffing (`LifecycleOrchestrator`)
Catalogues can hold hundreds of thousands of items, so diffs stream them instead of loading them.
- **JSONL Streaming:** To avoid loading hundreds of thousands of historical components into memory, `LifecycleOrchestrator` streams the previous catalog line-by-line as a JSON Lines (`.jsonl`) stream from the Databricks Store.
- **Memory Optimization Hashing:** The engine computes custom SHA-256 hashes of the item payloads and truncates the hexadecimal digest to **16 characters** (64-bit entropy).
  - A 16-character digest is a quarter the length of a full SHA-256 hex digest, which shrinks the in-memory comparison maps.
- **Garbage Collection (GC) Mass Deletion Circuit Breaker:**
  > [!CAUTION]
  > If a cloud provider's API experiences an outage, a naive sync engine might interpret the lack of returned data as a deletion event and wipe out the entire target workspace in Ardoq.

  `LifecycleOrchestrator` implements a strict safety circuit breaker:
  $$\text{Drop Ratio} = \frac{\text{Newly Missing}}{\text{Previously Active}}$$
  Previously active items are those in the stored catalog that were not already stale; newly missing items are those among them absent from this fetch, without those of a type the read may lack records of altogether (ADR 0085). If the drop ratio exceeds **20%** (`GC_SAFETY_THRESHOLD_PERCENT = 0.20`), including an empty fetch (100%), the engine stops the sync for that connector, leaves the Ardoq workspace and catalog unchanged, and emits the `lifecycle.deletion_breaker.tripped` audit event.
- **Stale-Item Soft Deletion Grace Period:** Resources that disappear from the source are not immediately purged from Ardoq. Instead, they are logged in `sync_state.json` as `stale_items`. Only after remaining missing for **7 continuous days** (`GC_STALE_DAYS_LIMIT = 7`) will the orchestrator issue a hard delete command to Ardoq. This eliminates noise from transient cloud API failures. Stale items stay in the Silver catalog until they return or are deleted, which is what lets the next run find them, and what Unity Catalog's `stale` and `stale_since` columns show. An item of a type the read may lack records of, a listing that was refused or a ServiceNow table that held rows back, is not deleted however long it has been stale (ADR 0085).
- **Catalogue commit:** a diff stages its new catalogue in memory. `LifecycleOrchestrator.commit_catalogs` writes the staged catalogues only after `sync_state.json` has been saved with the run's buffered updates, deletes and stale markers. A run that stops between the two finds the same changes again; written the other way round, the next diff would see nothing to push and the changes would be lost. The Entrio alert path writes its catalogue as it merges, which is safe because its window does not move until the state is saved.

---

### 3.3. State & Persistence Layer (`ardoq_sync/store/`)
The persistence layer is where a run's data reaches storage.

- **Bronze Layer (Raw Archive):** `DatabricksStore.write_source_raw` archives the JSON payload returned by each external source as `<source>_raw.json`, with credential-named values redacted, and each tree as `<source>_tree_raw.json`, which drift and the product diagrams read. They are what an operator reads after a failed run. These files are not the canonical model's Bronze layer, which is a Unity Catalog schema of its own (section 3.9).
- **Silver Layer (Normalized Catalog):** One `.jsonl` file per source, one item per line, so a catalogue is streamed and never loaded whole.
- **Gold Layer (Governed Read Surface):** When enabled, each run publishes the catalogs to Unity Catalog Delta tables, which consumers read through views (section 3.8).
- **Atomic file writes:** A write to Databricks storage (a Unity Catalog volume or a DBFS mount) can be interrupted. `DatabricksStore` writes to a temporary file in the same directory (`tempfile.NamedTemporaryFile`, mode `0o600`) and then replaces the target with `os.replace`.
  - A crash, pod eviction or network interruption leaves either the old file or the new one, never a partial file.
- **File names:** `safe_name` files a source, an evidence category or a run ID under its lower-case form (`Azure` becomes `azure_catalog.jsonl`). A workspace ID is filed under `workspace_key`: an ID that is already a lower-case token of at most 96 characters is its own key, and any other ID gets a readable prefix plus 16 hex digits of the SHA-256 of the exact ID. Two IDs that differ only in case, or only after the length limit, therefore never share a backup chain or an archive, and backups are listed by their whole key, never by prefix.

---

### 3.4. Transformation & Delivery Layer (`ArdoqModelMapper` & `ArdoqMultiClient`)

#### 3.4.1. `ArdoqModelMapper` (Dynamic Schema-on-Read)
The mapper translates physical nodes to Ardoq's graph structure (Upsert Components and Upsert References).
- **Dynamic Configuration Registries:** `ArdoqModelMapper` reads component-type and attribute mappings (`TYPE_REGISTRY`, `ATTRIBUTE_REGISTRY`); `ThreatEngine` reads threat rules (`THREAT_REGISTRY`). These registries are loaded from APIM named values.
  - Type, attribute and threat mappings change through APIM without a code deployment.
- **Pre-Flight Metamodel Validation:** Before pushing batch requests, the client fetches Ardoq's target workspace metamodel. The mapper matches proposed type IDs against this schema. If a type is missing or altered, the mapper falls back to `Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID` instead of failing the batch. `componentTypes` is read as a list of type objects or as an object keyed by type ID whose values are type objects or names, and type names are indexed in both forms, so a registry that maps to a type name resolves either way.
- **Names within a workspace:** Ardoq matches an upserted component on its name within the workspace. Before a tree is pushed, and once for all environments, `qualify_duplicate_names` renames nodes that share a name to `<name> (<parent's name>)`, adding eight hex digits of a digest of the node ID when that is still not unique (two roots, two children of one parent). The result depends only on the tree, so it is the same on every run; a tree in which a namesake came or went names a node otherwise, and its component is then renamed in place, in the environment the run reads and in the primary, from the record of what the last push named it (`sync/pushed_names.py`, ADR 0069); every other environment is pushed by name, and the node makes a new component there. A name too long for its digest ends between two words.
- **Batch IDs:** a node ID is its own `batchId` when it has at most 128 characters and no space. A longer ID is sent as its first 115 characters and 12 hex digits of its SHA-256, so siblings whose IDs differ only at the end keep different batch IDs.
- **Calculated Inherent Risk Engine:** The mapper dynamically computes an `Inherent_Risk_Score` on a scale of 1 to 3 by combining business context (Application Criticality from Entrio) with compliance context (Data Sensitivity from Collibra):
  - *High Criticality* or *High Data Sensitivity* $\rightarrow$ **High Risk (Score 3)**
  - *Medium Criticality* or *Medium Data Sensitivity* $\rightarrow$ **Medium Risk (Score 2)**
  - Else $\rightarrow$ **Low Risk (Score 1)**
- **Owner Fields:** The mapper writes owner emails from cloud tags that pass a strict pattern check into configured Ardoq fields. Survey campaigns that use those fields are configured in Ardoq.
- **Typed Manifest Relationships:** Architecture-as-Code entries carry an Ardoq reference type value and are emitted as typed references. Component types and custom fields remain governed by `TYPE_REGISTRY` and `ATTRIBUTE_REGISTRY`; the manifest does not prescribe an enterprise metamodel.

#### 3.4.2. `ArdoqMultiClient` (Fail-Safe Multi-Tenancy / Priority Promotion, `sync/multi_client.py`)
To prevent inconsistencies across environments, the multi-client coordinates delivery based on environment priority: **Prod (4) > UAT (3) > QA (2) > Dev (1)**.

```
                  [Sync Event Triggered]
                            |
                            v
               +--------------------------+
               |   Sync to Primary PROD   |
               |      (Synchronous)       |
               +------------+-------------+
                            |
               +------------+------------+
               |    Did Prod Sync OK?    |
               +------------+------------+
                            +--------------------------+
                           Yes                         No
                            |                          |
                            v                          v
               +--------------------------+   +------------------+
               |   Launch Thread Pool    |   |  FATAL EXCEPTION |
               | (UAT, QA, DEV Secondary) |   | (Circuit Breaker |
               +------------+-------------+   |  Sync Aborted)   |
                            |                 +------------------+
                            v
               +--------------------------+
               |  3x Retries + Backoff    |
               |   on Minor Environments  |
               +------------+-------------+
                            |
                +-----------+-----------+
                |   Did Retry Succeed?  |
                +-----------+-----------+
                            +--------------------------+
                           Yes                         No
                            |                          |
                            v                          v
               +--------------------------+   +------------------+
               |      Sync Complete       |   |  DRIFT WARNING   |
               |       (No Drift)         |   |   (Alert Logged) |
               +--------------------------+   +------------------+
```

- **Fail-Safe Circuit Breaker:** The primary sync to Production must complete successfully. If it fails, a fatal exception prevents lower-priority Ardoq environments from updating in that sync run.
- **Asynchronous Fan-Out:** Secondary environments (UAT, QA, Dev) are processed concurrently in a thread pool.
- **Secondary failures:** A push to a secondary environment that fails is tried three times in all (`SECONDARY_SYNC_ATTEMPTS`), waiting 1 and then 2 seconds between attempts. If the third fails, a `DRIFT ALERT` is logged and the environment is recorded as drifted; the primary's sync is not failed.

---

### 3.5. Threat Modeling & Model Alignment

- **Threat Modeling as Code (`ThreatEngine`):** Cloud infrastructure nodes are scanned against the `THREAT_REGISTRY` mapping. Each match, a resource and a threat ID such as `iriusrisk_threat_s3_misconfiguration`, is returned rather than added to the tree. With `feature.threat_engine_links.enabled`, a numeric `THREAT_ENGINE_REFERENCE_TYPE` and the IriusRisk connector enabled, `SyncManager` resolves each threat ID against the knowledge-base nodes the IriusRisk library migration publishes and reconciles one cross-workspace reference from the threat to the resource. An unresolved threat blocks stale-link deletion in that workspace (NFR-REL-24). Only the cloud sources whose tree this run pushed are reconciled, and only the links to their own resources: a source with no matches left loses its last links, while a source that was filtered out, failed or was not pushed keeps its links, also in a workspace it shares with a reconciled source.
- **Model Alignment (`ModelAligner`):** Before pushing a tree, the aligner logs the source's own components the workspace holds that the tree lacks, and never one of another source that shares the workspace; of a source that hides people's names (`feature.identity_hide_names.enabled`) it logs how many, never which. A component is the source's own when the last `Source: <source> | Type: ...` line of its description names that source (or the retired `ThreatEngine`). Own orphans are marked in sync state (`aligner_orphans`) and deleted by ID in every environment once missing for `GC_STALE_DAYS_LIMIT` days; a returning component is unmarked. A component of a kind the source could not list, or of a type ServiceNow held rows back of, is neither marked nor deleted (ADR 0056, ADR 0085). If more than `GC_SAFETY_THRESHOLD_PERCENT` of the source's own unmarked components go missing in one run, nothing is deleted. Whether each source's last tree hid its names is kept in sync state (`aligner_names_hidden`), for a run in which the source returns no tree. What the last push named each source's nodes is kept there too (`pushed_names`): a component whose node the push names otherwise because a node of the same name came or went is renamed in place by its `_id`, never replaced, in the environment the run reads and in the primary; in any other environment it is replaced, as before, and the old one ages out (ADR 0069). The components it held back are kept in sync state (`aligner_withheld`); an operator who confirms the removal was deliberate runs `--operation accept_orphans`, which marks them so they are deleted after the grace period. Other sources' and hand-made components are never deleted. With `feature.aligner_orphan_deletion.enabled` or `feature.model_aligner.enabled` off nothing is newly marked or deleted, every tree is still pushed through the aligner, each run starts every mark over at its own time and `aligner.deletion.off` is audited; links between trees that are no longer stated are kept, and an environment that missed a deletion stays in `drifted_environments`. With the second off the records of the design comparison are not deleted either (ADR 0088). The IriusRisk knowledge base is published under the source `IriusRiskLibrary`, so the threat-model tree (`IriusRisk`) that shares its workspace never takes library components for its orphans; components an earlier release published as `IriusRisk` with a `Threat`, `Weakness` or `Countermeasure` type are recognised as the library's. Threat-intelligence components (`ThreatIntel`) are removed with a tree's orphans only when every enabled provider was asked and none reported an error, and no other connector pushes a tree to the same workspace.
- **Deletion records:** `ArdoqClient.push_batch`, the path every deletion takes, audits each successfully deleted component or reference with its environment, workspace, item, `reason` and `trigger`; `delete_workspace` audits the workspace (section 5.10).

---

### 3.5.1. Threat-Intelligence Enrichment (`ardoq_sync/intel/`)

After `ThreatEngine`, `SyncManager` passes each model tree to `ThreatIntelEnricher` when at least one provider is enabled. Design decisions are in ADR 0002 and ADR 0003.

- **Providers.** `GTIClient` reads Google Threat Intelligence (the VirusTotal v3 API) with a per-run request budget. `SentinelClient` reads the STIX 2.1 objects that Microsoft Sentinel's TAXII connector stored in the `ThreatIntelObjects` Log Analytics table. Both return provider-neutral `IntelObject` records named after STIX kinds (`intel/models.py`).
- **Matching.** Components that declare technologies or CVEs are looked up. A CPE match requires the same part, vendor and product; a name-only match is kept but labelled weaker.
- **Output.** A "Threat Intelligence" branch in the same workspace: vulnerabilities reference the components they affect; actors, intrusion sets, campaigns and malware reference the vulnerabilities they target; vulnerabilities reference the ATT&CK techniques used to exploit them. Records for the same CVE or named actor merge into one component.
- **Failure model.** Enrichment never fails a tree push. Provider errors, budget exhaustion and the lookup cap are logged, audit-logged and recorded in the evidence.
- **Evidence (`store/evidence.py`).** Each run that checked components writes a signed, write-once envelope under `evidence/threat_intel/` (section 5.9). An enrichment limited to some of the enabled providers (`--operation intel_enrich --providers`) writes under `evidence/threat_intel_partial/` instead, because readers take the newest `threat_intel` envelope as the whole picture.
- **Pull-request tooling.** `intel/exposure_check.py` compares a manifest with the last evidence snapshot; `architecture/pr_policy.py` requires manifest changes to cite risk IDs.

---

### 3.6. Decommissioning & Safe Migrations (`migration.py`)
To archive and purge or delete selected legacy workspaces in every configured Ardoq environment ([ADR 0014](adr/0014-destructive-operations-cover-every-environment.md)), `MigrationManager` exposes a command-line wizard (`--migrate`) and, for API-requested purges, `purge_workspace(workspace_id, confirm)` (`--operation purge`), which takes the typed confirmation as an argument instead of a prompt. It does not convert workspace content to a specific target metamodel; subsequent syncs use the configured registries and target workspace schema:

1. **Snapshot Ledger:** Before running any destructive action in an environment, the manager fetches that environment's components and references and writes them, with the environment's priority, label and host, to `archives/<priority>/<workspace>_<stamp>.json` in the Databricks Store. Archives are created exclusively, made read-only and kept. If the archive cannot be written, that environment is left unchanged and the step is audited as a `failure`.
   - **Order:** PROD goes first and alone; a PROD failure stops the operation. A deletion rerun after PROD succeeded skips PROD when PROD no longer holds the workspace and its PROD archive is on record, so the lower environments can be finished. The lower environments then run concurrently with three attempts each, and an environment that lacks the workspace is skipped. The operation fails, naming each failed environment, if any failed.
2. **HTML Legacy Ledger Generation:** Generates a standalone, static, self-contained HTML ledger beside the archive (same name, `.html`) using Python's `string.Template`.
   - The ledger stays readable after the workspace is deleted and is searchable in a browser without a server.
3. **Workspace Purging & Wiping:** Programmatically clears all components inside the workspace via batch deletion operations (`purge_workspace`), maintaining the workspace structure and metadata definitions.
4. **State Reset:** Resets `sync_state.json` and the stored catalogues, so the next run pushes every item again. Queued deletions, stale markers with the catalogue rows they refer to, orphan marks and the archive record are kept, so nothing that was leaving Ardoq is forgotten. The reset is audit-logged as `state.reset`.
5. **Audit Trail:** Archive, purge and delete steps emit `migration.<action>.start`, `.success`, `.failure` and `.cancelled` audit events.

### 3.7. Control-Plane API (`ardoq_sync/api/`)
An HTTP API over the engine ([ADR 0007](adr/0007-api-control-plane.md)). The contract is `docs/api/openapi.yaml`, and the [API guide](api/README.md) holds the conventions. It has three layers, and each depends only on the one beneath it:

- **`gateway/`**: ASGI middleware for request IDs, security headers, JWT authentication and per-caller rate limiting, counted per replica in a bounded number of buckets. Azure API Management enforces authentication and rate limiting first in production; the service repeats them. Handlers receive a verified `Principal` and nothing else from this layer.
- **`core/`**: mechanisms with no domain knowledge:
  - `IdempotencyMiddleware`, with in-memory and Redis stores; a store that fails is answered as a `503` problem, and a request cancelled by a disconnecting client releases its claim;
  - the declarative query parser, signed cursor codec (bound to the collection's path, the filters and the sort), and keyset and offset paginators over a `Repository` protocol;
  - the job state machine with `JobWorker`, cooperative cancellation, and a `JobStore` protocol with in-memory and Redis (`redis_jobs.py`) implementations. Redis changes are optimistic transactions; a worker owns a running job through a lease it renews in the background while the handler runs, and a recovery sweep re-queues jobs whose lease lapsed. Every change a worker makes names its lease token and is refused (`LeaseLost`) once that token no longer holds the lease, so a worker that was blocked past its lease cannot end, or unlock, a job another replica has resumed. A job is stored, locked and queued in one transaction; a job that never ends, and the keys it holds, expire seven days after its last change; the sweep reads a set of active jobs, not the 1,000-job index the list is served from.
- **`service/`**: routers and business rules, covering scope checks, the one-sync and one-operation-per-workspace guards, the `engine` key every operation also takes when its job is created (so only one engine operation of any kind is active), the engine lock, the destructive-operation confirmation, the workspace allowlists (`workspaces.py`, ADR 0011) and the mobile BFF aggregate.

`app.create_app` wires the layers together, with every dependency injectable for tests. `ARDOQ_API_DATABRICKS_HOST` selects production ([ADR 0009](adr/0009-run-api-operations-as-a-databricks-job.md)):

- **Jobs** live in Redis and run as the Databricks sync job (`store/databricks_jobs.py`): syncs, resyncs, backups, restores, purges, deletions, archives, the IriusRisk migration and enrichment, each as one `ardoq-sync --operation` ([ADR 0011](adr/0011-complete-the-api-operations.md)). Each API job calls `run-now` with its ID as the idempotency token and follows the run, so a replica that resumes the job reattaches to the same run. The job's `max_concurrent_runs` of 1 is the lock shared with the schedule; start-up refuses a job configured otherwise, and requests return `409` while the job has an active run.
- **Reads** come from `v_sources`, `v_enabled_sources` (the sources the engine's newest run enabled; until a run has published them, sources with catalog rows), `v_catalog_items`, the read-model views, `v_evidence` and the readiness checks' `v_evidence_ardoq_readiness` (`service/unity_catalog_data.py`), with every value a named parameter and the same null ordering and keyset pagination as the in-memory repository. `service/records.py` serves backups, sync runs and evidence; `service/assessments.py` validates manifests and checks exposures in-process; the dashboard and web overview derive exposure and risk figures from the newest evidence (`service/evidence_summary.py`).

Without that setting the API starts only when `ARDOQ_API_DEV_SEEDED=true` asks for development: the in-memory store, stand-in handlers and seeded data, with a warning at start-up.

**Deployment** ([ADR 0010](adr/0010-provision-with-terraform-on-aks.md)): `infra/terraform/` provisions the sync job, the API on AKS, Azure Managed Redis and the API's access. The API's workload identity reaches Databricks and Redis (`ARDOQ_API_REDIS_AUTH=entra`), so it holds no stored credential. Terraform also sets `SYNC_SCHEDULE_OWNER=databricks` in APIM, which stops `--continuous` before its next cycle. `api/acceptance.py` (`ardoq-sync-acceptance`) checks a deployed API end to end. In API Management the API has three kinds of operation: `GET` and `POST` under `/api/`, which need an Entra ID token, and `GET /healthz` and `GET /readyz`, which the policy admits without one and limits per client address.

### 3.8. Unity Catalog Read Surface (`read_surface.py`, `sync/unity_catalog.py`, `store/sql_warehouse.py`)
The organisation reads inventory from governed Unity Catalog views, not from the engine's files or the API ([ADR 0008](adr/0008-unity-catalog-read-surface.md)).

1. **Normalise.** After Ardoq and the state file are saved, `UnityCatalogPublisher` streams each source's catalog. Every item becomes one row with a fixed schema: `source_id`, `item_id`, `name`, `item_type`, `region`, `content_hash`, `stale`, `stale_since`, `payload`, `run_id` and `published_at`.
   - Identity and hash use the same rules as the diff (`catalog_item_id`, `catalog_content_hash`).
   - Stale items still inside the GC window become rows with `stale = true`.
   - Payloads over 64 KiB are dropped from the row.
2. **Load atomically.** The rows are written as JSONL under `publish/<run_id>/` on the volume. One `INSERT INTO catalog_items REPLACE WHERE source_id = :source_id SELECT ... FROM read_files(:path, ...)` statement swaps that source's rows, so readers never see a partial load. A source with no rows is cleared with `DELETE`. A `sync_runs` row records the counts and `ardoq_pending`, the source's items still buffered for Ardoq after this run's push.
3. **Run through the warehouse.** `SqlWarehouseClient` calls the Statement Execution API with an Entra ID token for the Azure Databricks resource. It polls until the statement is terminal and cancels it after 15 minutes, so Unity Catalog privileges apply to the sync identity. A result the warehouse split into chunks is read to its last chunk by index, and a truncated result is an error. Each calling thread has its own HTTP session, and the Entra ID token is refreshed by one thread at a time.
4. **Expose views, not tables.** `v_catalog_items` (no payload), `v_sources` (with the latest `ardoq_pending`) and `v_sync_runs` are the only objects granted to consumers. Definitions are refreshed with `ALTER VIEW ... AS`, which keeps grants. Setup never alters an existing table, so a column change needs a migration.
5. **Follow the schedule.** Publishing is the last step of every run.
   - In continuous mode the views refresh after each 00, 06, 12 and 18 UTC slot, so data is under 12 h old while runs stay within NFR-SLO-01. On-demand runs refresh them too.
   - A run that fails before publishing leaves the previous slot's rows in place.
   - A source whose Ardoq push failed is still published, with its lag visible in `ardoq_pending`.
6. **Isolate failures.** Each source is independent. A failure keeps that source's previous rows and is audited as `unity_catalog.publish.failure`; success is audited as `unity_catalog.publish.success`. A source's items are loaded first and its `sync_runs` row, a `MERGE` keyed by run and source, is written after them, so a run in `sync_runs` always has its items; a failure of the row alone is audited with `stage=run_record`. Publishing never fails the sync. Publish files are removed at the end of every run.
7. **Publish the API's read model** ([ADR 0011](adr/0011-complete-the-api-operations.md), `sync/read_model.py`). `ReadModelPublisher` writes six more tables, each read through a `v_` view:
   - `sync_run_results`: one row per source of each sync, with `request_id`, the items extracted, the upserts and deletes found, stale items and whether the deletion breaker tripped.
   - `environments`: each Ardoq environment the run pushed to, with its role, host, `drift_status` and last successful push.
   - `backups`: one row per backup file, keyed by the store's `workspace_key` for the workspace. It is reconciled with the volume after every backup, so expired backups disappear (100 IDs per `DELETE`) and missed ones are caught up.
   - `evidence`: every evidence envelope up to 16 MiB, stored as written (compact JSON), with its category, digest and whether it is signed: a `site_rotation` or `canonical_data_quality` envelope only when the canonical evidence key verifies it, any other only when the sync's key does. Envelopes are listed from the sync's volume and, when `CANONICAL_STAGE_PATH` names another, from the canonical stage. It is reconciled from the newest published envelope, less a day. An envelope that is not published (too large, unreadable, not an envelope, or a threat intelligence envelope in which two intel objects share a key) is audited as `read_model.evidence.skipped`, because the API then goes on serving the one before it.
   - `architecture_scorecards` and `architecture_scorecard_findings` ([ADR 0050](adr/0050-architecture-scorecards-from-one-rules-file.md)): one row for each application's scorecard and one for each rule it fails, appended by each run that pushed scorecards. The rows are taken from the pushed tree before the run lets its trees go. Both views show the newest run of the scorecards table, so findings never outlive the scorecards they belong to; a run that read every source whole and scored no application writes one row naming none, so the views show nothing, and a run that was not read whole publishes none and leaves the last in view. The tables and views are created by the first run that publishes scorecards, and a failure on them fails that publish alone. The curated data keeps the same scorecards apart, for the review ([ADR 0090](adr/0090-give-the-review-the-scorecards-and-the-product-capabilities.md)).

   Rows load with `MERGE ... USING read_files(...)`, so a repeated publish adds nothing. A failure is audited as `read_model.publish.failure` and never fails the operation; success as `read_model.publish.success`. Architecture-policy evidence also carries a risk summary (elevated risks and exceptions expiring within 30 days) for the web overview.

---

### 3.9. Canonical Data Model (`ardoq_sync/canonical/`)

Optional, behind `feature.canonical_data_model.enabled`
([ADR 0015](adr/0015-canonical-data-model-and-provenance.md)). It gives each
real-world element one enterprise ID across sources, and keeps every source's
record and key beside it. Five schemas in `UNITY_CATALOG_CATALOG` hold its
tables, apart from `UNITY_CATALOG_SCHEMA`, which it never reads or writes:

| Layer | Schema (default) | Tables |
| :--- | :--- | :--- |
| Bronze | `01_bronze_raw` | `<source>_raw`, append-only |
| Cleansed Silver | `02_silver_cleansed` | `<source>_clean`, `exposures_clean`, `canonical_batches_clean` (every exposure batch loaded, empty ones too, so each source's newest is known), `quarantine_items` |
| Identity Silver | `02b_silver_identity` | `entity_match_candidates`, `entity_match_exclusions`, `entity_match_keys`, and the work tables `entity_match_scope` and `entity_merge_event_scope`, written once a run so their pages read one table |
| Canonical Silver | `03_silver_canonical` | `entity_xref`, `entity_merge_history`, `canonical_entity`, `canonical_relationship`, the survivorship snapshot and its quarantine |
| Gold | `04_gold_architecture` | `dim_entity`, `fact_entity_exposures`, `fact_entity_relationships`, and the `vw_` redirect views |

After Unity Catalog publishing, `SyncManager` hands each accepted source's
records to `CanonicalPipelineOrchestrator` (`canonical/orchestrator.py`). Tree
nodes are copied before Entrio renames them; the hand-over also covers
Entrio's whole stored catalogue and threat-intelligence exposures. With `job`
execution the sync holds a `CanonicalStager`, which only stages files and
needs no SQL warehouse. The orchestrator stages
them under `<DBFS_BASE_PATH>/canonical_stage/`. `CANONICAL_EXECUTION` then
decides who runs the five tasks: `sync` runs them inside the sync, and `job`
leaves them to the canonical Lakeflow job (`infra/terraform/databricks.tf`).
That job's file-arrival trigger starts it, and each step is
`ardoq-sync --operation canonical_*`. The trigger starts a run for new files
only: a batch staged before the trigger is switched on, or within about a
minute of it, starts none, and is loaded by the run the next batch starts. The job and its pipeline run as a service
principal of their own, on a warehouse of their own. That identity owns the
five layers and cannot read API Management, so each step reads its settings
from the job cluster's environment (`canonical/settings.py`):

1. **Cleanse** (`bronze_silver.py`): Bronze once per run, typed and
   deduplicated cleansed rows, exposures, quarantine with a `failure_reason`,
   and 35-day retention.
2. **Identity** (`identity_resolution.py`, `identity_clustering.py`):
   - match rules from `CANONICAL_MATCH_REGISTRY`;
   - entity classes (`classification.py`) that keep risk, reference-pattern
     and knowledge-base records out of every match;
   - steward exclusions;
   - a union-find that keeps the least existing ID;
   - `MERGE` and `SPLIT` events;
   - one stateful `MERGE` into `entity_xref`.
3. **Tombstones** (`tombstone.py`): retired IDs `MERGED` with redirect chains
   collapsed, `STALE` after 7 days absent, never deleted.
4. **Survivorship** (`survivorship.py`, `dlt_pipeline.py`):
   - each attribute is won by the first source in `CANONICAL_SURVIVORSHIP_REGISTRY`
     order that holds a value, and `_attr_provenance` names that source;
   - the snapshot is computed on the SQL warehouse or by a Lakeflow pipeline;
   - expectations quarantine the rows they drop.
5. **Gold** (`gold_reconciliation.py`):
   - a type 2 `dim_entity`;
   - facts that keep the original enterprise ID and reconcile the current one
     through the merge history;
   - views that compute the same `COALESCE` on read;
   - comments on every relation and column, `canonical_entity_pk` and the facts'
     `NORELY` foreign keys, and the governed metric views (ADR 0019);
   - the data quality views of `data_quality.py`, `dq_dimensions.py` and
     `dq_exceptions.py`, read, audited as `data_quality.evaluated` and signed as
     `canonical_data_quality` evidence with the canonical model's own key (ADR 0020,
     ADR 0021), exception counts by anomaly code and dimension included (ADR 0023);
   - `fact_data_quality_exceptions`, rewritten once a run after the views with
     `INSERT OVERWRITE`; `vw_data_quality_exceptions` reads it, so an API page
     scans one table, not every cleansed table;
   - the TBM cost fact of `finops.py`, each cost row allocated to the entity of its
     CI, cloud resource or dog-tag, or kept unallocated (ADR 0023).

ServiceNow is a source like the others (ADR 0022). A Discovery CI and the
resource it names are one entity by `EXACT_NATURAL_KEY`; `EXACT_DOG_TAG` joins an
application or product only to the records whose own key it is, and every record
that merely carries a tag is related to it (`REALIZED_BY`, `SUPPORTED_BY`,
`STANDARDIZED_ON`, in `relationships.py`). Each entity's CSDM class and domain
come from `csdm.py`, the same in SQL and Python.

AI systems are entities like the others (ADR 0030). `canonical/ai_governance.py`
holds what makes a record or an entity an AI one, the vocabulary of the four
survived attributes (`ai_risk_tier`, `ai_approval_status`, `ai_model_family`,
`ai_hosting_type`), the predicates of the three AI findings and the Gold view
`vw_ai_governance_current`, which `mv_ai_governance_posture` reads. On the
architecture side, `architecture/aigf_controls.py` pins the FINOS AIGF release,
`architecture/ai_governance.py` validates an element's `aiGovernance`, and
`architecture/ai_policy.py` is the `ai-governance` rule; all three read only the
parsed model. The API and the MCP server see AI only through the Gold and
evidence views.

Assets, licences and vulnerabilities are attributes of the entity, not entities
of their own (ADR 0032). `canonical/exposure_and_assets.py` holds the twelve
attributes, added to an existing `canonical_entity` by `ALTER TABLE`, their
vocabularies and quarantine rules, the six findings' predicates and the Gold
views `vw_it_asset_lifecycle_current` and `vw_vr_exposure_current`, which the
two metric views read. `canonical/design_consistency_views.py` holds the Gold views
`vw_design_consistency_current` and `vw_design_comparison_current`
(ADR 0065): the differences between the architects' Lucidchart designs and
what runs, which the sync adds to the Lucidchart tree, and the record of the
comparison that found them, with its status and totals, both read from that
source's newest batch of the cleansed table.
`canonical/security_findings_views.py` holds the two
Gold views of cloud security findings (ADR 0048),
`vw_security_findings_current` and `vw_security_finding_counts_current`: they
read the four clouds' cleansed tables at each cloud's newest batch, because a
cleansed row outlives a finding that closed, and are empty while the findings
flag is off. Each finding's row carries its resource's findings status: only
under `Reported` is the list every open finding. `canonical/messaging_views.py` holds
`vw_messaging_current` (ADR 0062): each messaging and streaming resource of the
four clouds at its cloud's newest batch, with the fields the sync writes to
Ardoq, and empty while the messaging internals are off. `canonical/vmware_guest_views.py`
holds the three Gold views of the VMware guest inventory (ADR 0064),
`vw_vmware_machines_current`, `vw_vmware_installed_software_current` and
`vw_vmware_dependencies_current`: each virtual machine of the VMware source's
newest batch with what its guest says, each application installed on one, and
each machine or address one calls. Only the exposure readers are granted the
three: the first holds each machine's IP addresses, host name and vCenter.
`canonical/data_flow_views.py` holds the four Gold views of data flows (ADR
0074): `vw_data_flows_current`, every flow, lineage, dependency and observed
connection with the grade that says how it is known;
`vw_application_data_flows_current`, what is recorded between two
applications compared with what was observed;
`vw_application_flow_coverage_current`, what was looked for and found for
each application; and `vw_permitted_access_current`, the grants an identity
source states, apart. The grades, directions, shared services, protocols,
the sources that record and that observe and the limit of applications for
one end of a row are the rules of `data_flows/rules.json`. The summary and
the coverage read the first view once each, and a flow is at most the limit
squared rows of it. `utils/ip_addresses.py` gives the one writing an address
is compared in. Only the exposure readers are granted the first,
which holds addresses, host names, ports and process names.
`canonical/observed_connection_sql.py` gives the connections every source saw
one shape: the VMware dependencies from their view, and those of a cloud from
three fields of the calling record, defined once in `data_flows/observed.py`
(ADR 0080). Behind `feature.cloud_observed_connections.enabled`
`connectors/azure_connections.py` fills them from Log Analytics and
`connectors/aws_connections.py` from VPC flow logs in CloudWatch Logs,
`connectors/gcp_connections.py` from VPC Flow Logs through BigQuery and
`connectors/oci_connections.py` from VCN flow logs through Logging Search (ADR
0087), each by a query that totals by pair; no line of a log reaches the engine. A workload is
shown by its own traffic, never by being called, and what a log does not
settle is left out and said in its state. A source is
read from the fields because its `stateField` in the rules is theirs, so
another cloud needs a reader and its name in the rules and changes no view.
Behind `feature.datadog_observed_connections.enabled` the Kubernetes source fills
them through `connectors/datadog_connections.py`, from the service dependencies of
Datadog APM (ADR 0089). It asks once every cluster was read, only for the
environments the workloads state, and ties a service to a workload only by what
the workload states of itself. `connectors/datadog_organisations.py` says which
cluster reports to which organisation.
The flow log readers share two rules: `data_flows/port_rule.py` says which end
called, and `data_flows/interface_logs.py` which instance held an address.
The connectors of Azure, AWS, Google Cloud and OCI keep the host names a provider
states of a resource, by the properties `data_flows/stated_hosts.json` lists,
and a called name leads to the one record that states it (ADR 0083). The
connections a CALM file declares and none of its flows crosses are a field of
the record, too, and rows of a grade of their own.
Most of these views are read from stored rows. `canonical/stored_views.py` lists
them, and Task 5 writes each to a table beside it through
`canonical/stored_rows.py` before it refreshes the view over it (ADR 0083). The
table `stored_rows_newest` holds the pass that began last, by which a row of an
older one says so, where its view has a column for it, or names its run. The tables are granted to nobody: a view reads its own as its
owner, masked where the deployment is.
`canonical/application_build_views.py` holds the six Gold views of how an
application is built (ADR 0075), from the statements of
`canonical/application_build_sql.py` and the rules of
`application_build/rules.json`: the components of an application, its
technologies once for each place one was found, with a declared version
beside a discovered one and a disagreement reported, its interfaces, its
repositories and what each source was read for. Only the exposure readers
are granted `vw_application_installed_software_current`. The libraries of a
repository are lines of its own record in the shape
`application_build/libraries.py` defines, and the views take them apart
(ADR 0082). Which library is a technology itself, and no client of one, is a
list of the same rules (ADR 0083).
`canonical/hosting_exposure_views.py` holds the five Gold views of where an
application runs and what is exposed (ADR 0076), built from the statements of
`canonical/hosting_exposure_sql.py`: `vw_hosting_current`, each resource an
application runs on; `vw_hosting_links_current`, what the run concluded
between a cluster or a resource managed as code and the cloud;
`vw_internet_exposure_current`, each resource with whether the internet
reaches it, the reason and how it is known; `vw_identity_privilege_current`,
the identities tied to an application, apart; and
`vw_application_hosting_exposure_current`, each application once. They read
facts the connectors and the run already stage and call no source. The
relations, the reasons and the internal host suffixes are the rules of
`hosting_exposure/rules.json`. The exposure readers alone are granted the
first, the third and the fourth, which hold accounts, addresses, host names
and identities.
`canonical/impact_coverage_views.py` holds the seven Gold views of what a
failure reaches and what the data answers of a review (ADR 0077), built from
the statements of `canonical/impact_coverage_sql.py`: `vw_impact_current`,
each thing the failure of a thing reaches, to five steps, by the direction
each relationship type is given in `impact_coverage/rules.json`, read from
the Gold table `fact_impact_walk` that Task 5 writes a statement a step from
`canonical/impact_walk.py`, last of all and stamped with its run, so that a
walk of an older run reads `Not read` and names that run;
`vw_application_impact_current`, each application once;
`vw_application_recovery_objectives_current`;
`vw_unattributed_resources_current`; `vw_review_sources_current`;
`vw_application_review_coverage_current`, each application and review area
with one of five answers; and `vw_cross_source_links_current`. A type of no
known direction is `Possibly affected`, a walk that stopped short says so, and
an area a source of which was not read, in the newest run or ever, is
`Not read`. Every consumer reads them. The API and the MCP server read the
views of the four records above, and those of the findings, for one
application at a time as its review pack (ADR 0078):
`api/service/review_pack.py` reads each section of `review_pack/rules.json`
through the SQL warehouse, in one bounded statement or, for a section found
by more than a hundred IDs, one for each hundred, and repeats the rows, with a
question for each gap the rules name. A section is found by the
application's key, by its ID, or by the IDs an earlier section returned (its
design elements, running resources, declared risks and the threats of a
threat model whose component is one entity with an element), which is how the
findings and risks of what an application is made of reach its pack. It writes
nothing and adds no status of its own. What the policy engine and the drift
comparison found reaches the curated data as records of the architecture
source (ADR 0079): `sync/staged_findings.py` reads the signed envelopes back,
verifies them and hands the records of `architecture_findings.py` to the
canonical hand-off, and `canonical/architecture_findings_sql.py` gives
`vw_architecture_findings_current`,
`vw_architecture_finding_resources_current` and
`vw_architecture_evaluations_current`, which tie a finding to an application
by identifiers alone and keep one that cannot be tied. A drift comparison
states each binding it compared, and the staging holds that list against the
bindings the run read, so an element the comparison never saw is
`Not compared` and never clean. The records are never pushed to Ardoq. A hardware serial number (`utils/serial_numbers.py`, the
same rule in SQL through `identity_keys.py`) is a natural key, so the CMDB's
record of a server and the Ansible record of the same machine resolve to one
entity. The five `vr_*` columns are left out of `dim_entity`'s row hash, so a
count that moves with a scan opens no version.

Where a workload is active is an attribute too, and its history is a ledger
(ADR 0033). `canonical/site_rotation.py` appends to `fact_app_active_placement`
and `fact_app_site_rotations` in Task 5, after the entity table is settled:
it reads the newest batch's active workloads by application, compares each
application with the last earlier batch that held it
(`canonical/site_rotation_moves.py`), signs the moves and the soaks it froze as
`site_rotation` envelopes and only then writes rows. The batch's placement is
written first, and the next batch first finishes, oldest first, every placed
batch since the last one the reconciliation log holds, so a batch that fails
part-way loses no move. A change only the reach of the sources explains is no
move: each placement row holds the sources and sites that gave a state for the
application's workloads, the workload's own state and the entity it was
written for. One read in a transitional state is placed at the source and
place of its own active row of the newest batch before, for one batch; a
workload counts as active in both batches only as the same source read it, so a
merge or a change of source is no move; and the zone and host follow the source
of the unit. `canonical/site_rotation_upkeep.py` confirms and freezes the soaks,
re-points merged IDs and, as of the newest batch only, applies the retention. The canonical key signs the envelopes;
without it, or without an evidence store, neither ledger is written. The read
model lists the canonical stage's evidence too, when the stage is a directory
it can open, and calls a `site_rotation` or
`canonical_data_quality` envelope signed only when the canonical key verifies
it. What of this is still to be verified on a live system is listed in
Runbook 31 and ADR 0033.
`canonical/site_rotation_views.py` holds the three views and the findings'
predicates. `active_state`, `hosting_site` and `hosting_unit` are left out of
`dim_entity`'s row hash, so a failover opens no version. The sync reads
`vw_app_site_rotation_compliance` by name (`sync/rotation_posture.py`) and the
API names the two views it serves itself (`api/service/site_rotations.py`):
neither imports the canonical package.

`canonical/name_normalisation.py` holds the four Gold views of the name
normalisation (ADR 0059): `vw_name_normalisation`, `vw_entrio_portfolio`,
`vw_name_corrections` and `vw_vendor_concentration`. They read the newest
cleansed batch of ServiceNow, where each business application, technology
product and discovered software title carries the fields the sync stamped on it before the Bronze copy: its
names as ServiceNow holds them, how it was sourced, the names Entrio or an
override gives, how the match stands, how old the answer is, Entrio's dates
for its version, how it is hosted and classed, and whether a correction is
due. `canonical/name_quality.py` holds the predicates of the four findings on
names, which `canonical/dq_exceptions.py` reads from the same records. They are
created always and are empty while the flag is off. The sync reads
`vw_entrio_portfolio` by name (`sync/entrio_enrichment.py`) to write the file
an operator uploads to Entrio, so what leaves is what the view holds; it keeps
Entrio's answers and their bounded history, the vendor and solution profiles,
the version dates and the correction plan in its own store
and imports nothing of the canonical package.

Every statement takes table names through `IDENTIFIER(:name)` and values as
parameters. The tables that consumers follow incrementally have Change Data
Feed, and each task fails at setup when one of its own lacks it. Consumers
read only the four redirect views and the four data quality views; the API
identity reads `vw_data_quality_exceptions` alone. Stewards write only
`entity_match_exclusions`.

## 4. Design Principles

How the code is divided, and what each division buys:

- **Single Responsibility Principle (SRP):**
  - `settings_sources.py` only handles credential retrieval. `setting_parsers.py` names and parses the settings, `engine_settings.py` builds them into one immutable `EngineSettings` that the entry point passes to what it constructs, and `config.py` is the `Config` facade over the value in force, for code that is not handed any (ADR 0027).
  - `DatabricksStore` only manages file I/O under the configured storage path.
  - `LifecycleOrchestrator` only handles delta calculations.
  - `ArdoqModelMapper` only structures payloads into Ardoq Batch operations.
- **Open/Closed Principle (OCP):** The `SourceConnector` base class defines a standard interface, allowing developers to write new connectors (e.g., OCI, GCP, Ansible) without modifying the orchestrator core.
- **Liskov Substitution Principle (LSP):** Every class inheriting from `SourceConnector` can run in the `SyncManager` pool without changes to the orchestrator.
- **Dependency Inversion (DIP):** Major components depend on abstractions. `SyncManager` does not instantiate specific cloud APIs directly; it acts on list collections of the `SourceConnector` interface, and it is handed its configuration: the entry point builds one immutable `EngineSettings` per run and passes it to the manager, which passes it to the clients, the mapper, the publishers and the connectors (ADR 0027). The `Config` facade serves only code that is handed none. `SyncManager`, `ArdoqMultiClient` and the CLI read flags through the `FeatureFlags` protocol, which `FeatureFlagClient` implements for LaunchDarkly.
- **API layering:** the API's gateway middleware, core mechanisms and domain routers are separate packages. Routers depend on `Repository` and `OffsetRepository` protocols and on an injected `ServiceContainer`, not on concrete stores.
- **Static Typing:** The package passes mypy's strict flag set, and the whole repository passes pyright (the Pylance engine) at the strict level, both enforced in CI and pre-commit. Decoded JSON is narrowed through the type guards in `utils/json_types.py`, and dependencies that ship no type information get a stub under `typings/`.

### 4.1. Which way imports point

The package is a stack of layers. A module imports from its own layer and from the layers below it, never from one above. The API and the MCP server stand beside the stack, on the other side of the trust boundary (ADR 0066).

```mermaid
graph TD
    subgraph "The engine (Databricks job)"
        EP[Entry points<br/>main, migration, cli_arguments] --> SY[The sync<br/>sync/]
        SY --> PA[Engine parts<br/>connectors, store, masking, canonical, architecture,<br/>intel, entrio, the domain packages, settings and registries]
        PA --> DE[Descriptions<br/>source_descriptors, feature_manifest, default_registries,<br/>the field catalogues, doc_tables]
        DE --> MO[Models<br/>models.py]
        MO --> LE[Leaves<br/>utils/, read_surface, the attribute and vocabulary modules]
    end
    subgraph "The API's side (AKS)"
        AP[api/ and mcp/]
    end
    AP --> |"architecture, canonical, intel, store,<br/>registries, engine_settings, settings_sources"| PA
    AP --> DE
    AP --> MO
    AP --> LE
```

| Layer, bottom first | What is in it | May import |
| --- | --- | --- |
| Leaves | `utils/`, `read_surface.py`, `publish_target.py`, `catalog_identity.py`, `quality_bands.py`, `field_model.py`, `csdm.py`, `data_flows/` (the rules of flows, the contract of observed connections and the host names a provider states), `servicenow_vocabulary.py`, `architecture_decisions.py` (the words of an architecture decision), `architecture_findings.py` (the policy and drift findings as records of the canonical model, ADR 0079), `merged_attributes.py` (the two fields of a component that stands for several records, ADR 0086), `application_build/` (the rules of how an application is built, ADR 0075, and the shape of a repository's libraries, ADR 0082), `hosting_exposure/` (the rules the hosting and exposure views are built from), `impact_coverage/` (the rules the impact and review coverage views are built from), `review_pack/` (the rules of the review pack of one application, ADR 0078), and the attribute modules (`identity_attributes.py`, `aws_iam_attributes.py`, `azure_migrate_fields.py`, `entra_attributes.py`, `entrio_attributes.py`, `gcp_identity_attributes.py`, `kubernetes_attributes.py`, `lucid_design_attributes.py`, `oci_identity_attributes.py`, `openshift_attributes.py`, `vmware_property_fields.py`) | Each other only |
| Models | `models.py` | Leaves |
| Descriptions | `source_descriptors.py`, `feature_manifest.py`, `default_registries.py`, `evidence_records.py` (what is proven of each source and feature, ADR 0081), `doc_tables.py` (which writes the guides' tables from them), `collibra_relation_rules.py` (the rules of one setting and the states its read gives, ADR 0073), and the field catalogues they are built from: `architecture/cloud_network_catalogue.py`, `architecture/network_exposure_catalogue.py`, `architecture/scorecard_fields.py`, `cmdb_first/attributes.py`, `data_architecture/model.py`, `declared_sources/definition.py`, `messaging/model.py`, `security_findings/catalog.py` | Models and leaves |
| Engine parts | `connectors/`, `store/`, `masking/`, `canonical/`, `architecture/`, `intel/`, `entrio/`, `cmdb_first/`, `declared_sources/`, `messaging/`, `security_findings/`, `data_architecture/`, and `settings_sources.py`, `setting_parsers.py`, `engine_settings.py`, `config.py`, `registries.py`, `registry_validator.py` | Each other and everything below |
| The sync | `sync/` | Engine parts and everything below |
| Entry points | `main.py`, `migration.py`, `cli_arguments.py` | Everything of the engine |
| The API's side | `api/`, `mcp/` | Each other; leaves, models and descriptions; and of the engine parts only `architecture`, `canonical`, `intel`, `store`, `registries`, `engine_settings` and `settings_sources`. Never the sync, a connector, `config.py` or an entry point, and the engine never imports them |

A module that belongs lower than its package is placed by its own name: `messaging/model.py` is a description, the rest of `messaging/` an engine part. `tests/test_import_direction.py` holds this table as `LAYERS` and reads every import of every module, wherever it is made: at the top, inside a function, for the type checker alone, or by a name written as text and handed to `import_module`, `__import__` or `optional`. A name worked out at run time, as the sync's own lazy exports and the discovery of connectors do within their layer, is not read. The same test holds the table above to `LAYERS`, row for row. It has no list of exceptions. A failure names the two layers and what to do, which is always the same: move the name that is needed to a module of a lower layer and import it from there in both places. That is how the names of the read surface came to live in `read_surface.py`, the flag keys in `utils/flag_keys.py` and the ServiceNow words the canonical model shares with the connector in `servicenow_vocabulary.py`.

The engine parts the API's side may import hold no Ardoq token and no connector's client. Importing them loads no module of `sync/` or `connectors/`; `tests/test_api_server.py` and `tests/test_mcp_server.py` check that in a process of their own.

---

## 5. Security Controls

These controls apply across the service:

### 5.1. SSRF (Server-Side Request Forgery) Protection
> [!IMPORTANT]
> Because this sync module executes inside an enterprise boundary, an attacker with configuration access could manipulate URLs to perform internal port scans or metadata extraction attacks.

The `validate_url` utility in `utils/security.py` blocks SSRF attacks by:
1. Accepting `https` only, and parsing the target URL host.
2. Hard-blocking loopback entries: `localhost`, `127.0.0.1`, `::1`, and `0.0.0.0`, ignoring case and a trailing dot (`localhost.` resolves to the same host).
3. Validating the IP address using Python's `ipaddress` module and rejecting any private, link-local, loopback, reserved, multicast or unspecified address, including IPv4-mapped IPv6 forms.
4. Rejecting IPv4 literals in any notation other than dotted-quad. The system resolver accepts integer, hex, octal and short forms (`2130706433`, `0x7f000001`, `017700000001`, `127.1`) that all mean 127.0.0.1 but that `ipaddress` does not parse; any host `socket.inet_aton` accepts must therefore be in canonical form before it is range-checked.
5. Hard-blocking embedded credentials (e.g., `https://user:password@domain.com`) to prevent leakage of credentials in transit or logs.
6. Rejecting names under `.localhost`, `.local` and `.internal`, which resolve only inside a private network (loopback aliases, multicast DNS, private-use zones and Kubernetes services).

Address literals and those name suffixes are checked. Any other DNS name that
resolves to an internal address passes, because resolving at validation time
would not bind the later request (DNS rebinding); network egress rules are the
control for that case. A source that is reachable only over plain HTTP or by an
internal name needs a TLS endpoint with a public name in front of it.

### 5.2. Path Traversal
To prevent directory traversal attacks that try to read sensitive host files:
- **Storage Protection:** `VolumeFolder.resolve` (`store/volume_folder.py`), which every file of `DatabricksStore` goes through, resolves every path with `os.path.realpath` and requires it to equal the base directory or start with the base plus a path separator, so a sibling such as `<base>-evil` is also rejected:
  ```python
  resolved = os.path.realpath(path)
  if resolved != self._base_real and not resolved.startswith(self._base_real + os.sep):
      raise SecurityError(...)
  ```
- **URL Protection:** `validate_url` rejects any URL path containing parent directory markers (`..`), including percent-encoded and double-encoded forms such as `%2e%2e` and `%252e%252e`.

### 5.3. APIM Named Values and Secrets
- **APIM Integration:** All settings are read from **Azure API Management (APIM)** named values at runtime through `DefaultAzureCredential`. API Management returns a plain or secret named value and refuses the value of one that is a Key Vault reference, so the sync reads that secret from the vault the reference names, as the same identity. It accepts only `https://<vault>.vault.azure.net/secrets/<name>` with an optional version, or the same on the China and US Government vault domains.
- **Least privilege:** The identity needs only `Microsoft.ApiManagement/service/namedValues/read` and `.../namedValues/listValue/action` on API Management, and **Key Vault Secrets User** on the vault; the built-in reader role cannot read secret values (see the configuration guide).
- **Fail closed:** Errors are classified by Azure SDK exception type. Only a named value API Management does not hold (404) may fall back to a default. A credential failure or a 401/403 stops the run and is audited as `secrets.access.denied`; throttling, a server error or a timeout stops it too, because a default in place of a value that exists would change the schedule owner, the Ardoq environments, the registries or the evidence signing key. Connector factories and connector discovery let those failures through instead of dropping the source.
- **No plaintext on disk:** Credentials and tokens are never written to disk or configuration files.
- **File permissions:** Temporary and state files are restricted to `0o600`, and evidence to `0o400`, where the storage supports POSIX permissions. Unity Catalog volumes may not; there, access is governed by Unity Catalog privileges.
- **Bootstrapping a new environment:** `scripts/bootstrap_platform.py`, with its parameter schema in `_bootstrap_validators.py`, `_bootstrap_fields.py`, `_bootstrap_runtime_fields.py`, `_bootstrap_servicenow_fields.py` and `_bootstrap_schema.py` and its artefacts and connectivity checks in `_bootstrap_artefacts.py` beside it, generates the named values as an ARM template in which every secret is a Key Vault reference, so no secret value a person supplies passes through the script, its parameter file or its output. The one secret it makes itself, the masking key of a DEV or QA deployment (`_bootstrap_masking.py`, ADR 0061), goes from its memory to Key Vault and the Databricks secret scope and is never printed. It never asks for a secret value, resolves every output path with `os.path.realpath` inside the target directory, and checks Ardoq connectivity only with a token read from `ARDOQ_API_TOKEN_<priority>` for that call, with redirects refused (ADR 0013, Runbook 00).

### 5.4. Hashed State Integrity (HMAC-SHA256)
- **Content fingerprints:** Catalogue diffs compare a SHA-256 digest of each item, cut to 64 bits, with its identity keys left out; alert IDs fall back to a SHA-256 digest. Neither is keyed, and neither signs `sync_state.json`, so the state file is not tamper-evident. `HMAC_SALT_KEY` signs threat-intelligence and drift evidence (5.9).
- **Credentials redacted:** a value whose key names a credential (`password`, `secret`, `token`, `api_key`, `private_key`, `connection_string` and similar, or a name ending in one) is written as `***REDACTED***` to Bronze, quarantine, the cleansed tables, the Unity Catalog payload and the raw extraction files. Change detection still uses the value as read.

### 5.5. String Sanitization and Log Injection
- **Control Character Stripping:** The `sanitize_for_log` and `sanitize_dict_strings` functions remove control characters matching `[\x00-\x1f\x7f]` to prevent log injection or console manipulation.
- **String Capping:** String inputs are automatically truncated to standard maximum lengths (`MAX_STRING_LENGTH = 1024`) to guard against buffer or memory exhaustion vectors.
- **Owner email validation:** The mapper accepts an owner value only if it matches a pragmatic subset of RFC 5322, so free text never reaches an Ardoq owner field:
  ```python
  re.match(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$", owner_val)
  ```

### 5.6. HTTP Transport Protections
The HTTP session built by `create_session_with_retries` hardens the outbound transport:
- **TLS Verification Enforced:** `verify = True` keeps certificate validation active on every request.
- **HTTPS only:** the plain-HTTP adapter `requests` mounts by default is removed, so no request and no redirect can leave TLS.
- **No redirects:** `max_redirects = 0`, so a redirect raises `requests.TooManyRedirects`. A redirect target has not passed `validate_url`, and `requests` strips only the `Authorization` header on a cross-origin redirect, so the API keys connectors send as custom headers would follow one.
- **One session per thread:** `PerThreadSession` hands each calling thread its own session, because a `requests.Session` is not thread-safe; the SQL warehouse and Databricks Jobs clients use it.
- **Bounded Retries:** three attempts with exponential backoff on `429` and `5xx`, honouring
  `Retry-After`.
- **POST is retried only where that is safe** (`PostRetry`). By default it is not:
  retrying an Ardoq batch that contains delete operations could apply them twice against a
  response that in fact succeeded server-side. POSTs that only read or carry an idempotency
  key (Log Analytics queries, IriusRisk query endpoints, Databricks `run-now`) are retried as GET
  is (`IDEMPOTENT`). SQL statements are retried only on `429` and `503` and never after a
  read error, when the warehouse may have run them (`UNPROCESSED`). The VMware session
  request is not retried.

> **Note:** earlier revisions attached `X-Frame-Options`, `Strict-Transport-Security`,
> `X-Content-Type-Options` and `Cache-Control` to every outbound request. Those are HTTP
> *response* headers -- a server sends them to a browser. Sending them on a client request
> has no security effect, and they have been removed.

### 5.7. Query and Filter Injection
Threat-intel lookups embed values in provider queries, so only constrained values are embedded:
- **GTI search filters** contain only technology names matching a restricted character set (no quotes, colons, parentheses) or exact CVE IDs; both are re-validated in the client immediately before use. GTI collection and profile IDs pass `validate_id` and are URL-quoted before they enter a path.
- **Sentinel KQL** interpolates only validated CVE IDs, STIX IDs and integers, rendered as JSON string literals inside `dynamic([...])`. Feed content and configuration cannot alter the query.
- **The dependency report of a repository** (ADR 0082) is the one place a redirect is followed: once, by hand, over HTTPS, to one host named in the code, on a session that never held the GitHub token. Only the ID is taken from the address GitHub answers with, and no log line holds the signed address of the file.
- **Observed connections** (ADR 0080) interpolate nothing: the KQL and the CloudWatch Logs Insights queries are constants. A workspace is a GUID in the path of the request, and a log group and the window are parameters of `StartQuery`.
- **The Datadog reader** (ADR 0089) sends its token to a host of a closed list and to no other, follows no redirect, and passes the environment as a parameter of the request after checking that it has the form of a tag value. Of a container's variables only `DD_SERVICE` and `DD_ENV` are looked at.
- **Databricks SQL** binds every value, including source IDs and file paths, as a named parameter, and every table or view name through `IDENTIFIER(:name)`. View bodies cannot hold parameters, so the catalog and schema names they embed must match `^[a-z_][a-z0-9_]{0,254}$` and are backtick-quoted. The workspace URL must be HTTPS on `*.azuredatabricks.net`, and the warehouse and statement IDs are checked against strict patterns before they enter a URL.
- **GitHub workflow commands** emitted by the exposure check escape `%`, `\r` and `\n`, so feed text cannot inject a second annotation or command. The pull-request description reaches the risk-link policy through an environment variable, never through shell interpolation.

### 5.8. Threat-Intelligence Data Handling
- **TLP:** Sentinel objects marked TLP:RED are withheld before anything reaches Ardoq; the withheld count is audit-logged (`sentinel.tlp.withheld`).
- **Data minimisation:** raw indicators (IPs, domains, hashes) are never requested. Only the technology names and CVE IDs declared in manifests are sent to GTI.
- **Untrusted content:** provider text is stripped of control characters and length-capped when an `IntelObject` is built; malformed objects and rows are skipped with a warning.
- **Bounded consumption:** GTI requests per run are capped by `GTI_REQUEST_BUDGET`, the technologies and CVE IDs one enrichment looks up by `THREAT_INTEL_MAX_TECHNOLOGIES` and `THREAT_INTEL_MAX_CVES` and the exposure rows of one tree by 100,000 (the rest is reported as capped, and what was found is still staged), a ServiceNow table by 1,000 pages or, where it holds a row for each install or finding and is read a page at a time, 20,000, Sentinel rows by `take`, and the exposure-check snapshot by a 20 MiB read limit.
- **Vulnerability Response data:** what ServiceNow says about an entity's open vulnerabilities is threat information too. The `vr_*` attributes, their provenance and the two Vulnerability Response findings reach only a caller holding `intel.read`, on the API and through the MCP tools alike, and a search summary never carries them (ADR 0032).

### 5.9. Evidence Integrity
- Envelopes carry a SHA-256 digest of the canonical JSON content and an HMAC-SHA256 signature keyed with `HMAC_SALT_KEY`; verification uses constant-time comparison.
- Files are created with `O_EXCL` inside the DBFS base path, made read-only, and removed if a write fails part-way, so a partial file is never left to fail verification later.
- Pull-request jobs check the digest only and never receive the key; signature checks run in trusted jobs. WORM retention is a storage-account control (Jira EA-505).

### 5.10. Logging, Audit and Log Forwarding
- **Naming.** Every class logs through `logging.getLogger(f"{__name__}.ClassName")`; module-level functions use `logging.getLogger(__name__)`. The CLI names its logger `ardoq_sync.main` explicitly, because `python -m` sets `__name__` to `__main__`.
- **Messages.** Use %-style arguments, never f-strings, and pass external values through `sanitize_for_log`, including exception objects, whose text often comes from remote APIs. Log text is ASCII only. `tests/test_logging_conventions.py` enforces the logger names, the %-style arguments and sanitised exceptions, including in messages built before they are logged; other external values are sanitised by convention and checked in review.
- **Audit events.** Classes create `self._audit = AuditLogger("ClassName")` once and emit dotted lowercase events such as `migration.purge.start` or `evidence.written`. Every destructive or security-relevant action is audited: migrations, restores, backups, state resets, evidence writes, secrets verification, APIM access denials, threat-intel provider errors and TLP withholding. Each sync emits `run.start` and then `run.complete` or, if it raises, `run.failure`, all carrying one `run_id`. The same ID is the evidence envelope's `runId` and the `run_id` of the run's Unity Catalog `sync_runs` rows, so the three can be joined. Policy failures emit `policy.violation` with a `policy` field: `risk-mitigation` when a manifest's risk breaks the mitigation policy, `pr-risk-link` when a pull request fails the risk-link check, the rule name (for example `nfr-resiliency`) for a policy-engine error, `policy-config` for an invalid `policies/` file, and `architecture-load` when a changed source fails to load in the pull-request gate. Other events from this work: `lifecycle.deletion_breaker.tripped`, `drift.report` and `cross_workspace_links.reconciled`. Module functions create their audit logger once at module level.
- **Event catalogue.** Every event the code emits, checked against `src/` by `tests/test_logging_conventions.py`:

  | Event | Emitted by | When |
  |---|---|---|
  | `run.start`, `run.complete`, `run.failure` | `sync/manager.py` | A sync starts, finishes, or raises; all carry `run_id`, `run.start` also carries `request_id` and `sources` for an API-requested or filtered run, and `run.complete` carries `connectors` and `failed_sources` (comma-separated, or `none`); in a deployment that publishes to no Ardoq environment `run.start` and `run.complete`, and the two events of a threat-intelligence enrichment, carry `publish_target` (`none`), and where the target is Ardoq none carries the field (ADR 0072) |
  | `lifecycle.deletion_breaker.tripped` | `sync/lifecycle.py` | Newly missing items exceed 20% of a source's active items |
  | `cross_workspace_links.reconciled` | `sync/client.py` | Repository, threat-model, runtime or threat-engine links reconciled in one environment |
  | `ardoq.component.deleted`, `ardoq.reference.deleted`, `ardoq.workspace.deleted` | `sync/client.py` | Every deletion the platform makes, once per item and environment: `environment` (host), `workspace_id`, `item`, `reason` (`sync`, `orphan`, `catalog_gc`, `stale_link`, `purge`, `restore`, `workspace_delete`) and `trigger` (`automatic` or `operator`) |
  | `ardoq.readiness.completed`, `ardoq.readiness.failed` | `sync/ardoq_readiness.py` | A readiness check of the Ardoq environments against the use-case blueprint signed its result: `run_id`, `environments`, `checks`, `gaps` and the count of each status; or, run after a sync's pushes, failed and left the sync's result unchanged: `run_id`, `error` (the exception's type) (ADR 0031) |
  | `posture.failed` | `sync/posture.py`, `sync/rotation_posture.py` | A posture (dog-tag status, AI governance posture, AI declarations or drift status) could not be worked out for a source's tree, or the rotation compliance view could not be read for the run (`tree_source` is then `all` and `posture` is `rotation posture`); no node is given it, and the mapper keeps the values Ardoq holds for its fields rather than empty them: `tree_source`, `posture`, `error` (the exception's type) (ADR 0031, ADR 0033) |
  | `merged_model.not_used` | `sync/merged_model.py` | The curated data could not say which records are one thing (it could not be read, its last batch did not finish, or it is too old), so the run folded nothing new (ADR 0086): `error` |
  | `merged_records.applied` | `sync/merged_records.py` | What a run did with the records of several sources that are one thing (ADR 0086): `model_used` (whether the curated data could be relied on), `folded` (records that stand behind another source's component), `waiting` (new records the merged model has not settled), `overdue` (records it did not settle in time, pushed alone), `apart` (records of a thing with a home that stay components for now, because they hold others or the home is not in Ardoq yet), `homes_moved` and `kept_for_links` (duplicates kept because a person linked them) |
  | `aligner.orphans.marked`, `aligner.deletion_breaker.tripped` | `sync/aligner.py` | A source's orphans marked and due for deletion; orphan deletion withheld because more than 20% of the source's own components went missing in one run |
  | `sync.kind.unread` | `sync/unread_kinds.py` (`report_unread`, which `sync/tree_copy.py` calls once every tree has had its turn) | A source could not list one of the kinds it may go without, such as Entra ID's Conditional Access policies or Oracle Cloud's dynamic groups. One event a kind on every run while it stays unread. `state` says what became of it: `carried`, the nodes of its last whole read, kept in a file of their own beside the run's state, were put back in the tree, each with a line in its description that says since when it has not been read; `spared`, that read could not be used and the components are kept as Ardoq and Bronze last held them, saying the same line; `withheld`, Bronze and the canonical model also keep what they had of the whole source; `absent`, nothing is held of the kind. The rest of what the source read is pushed and published as usual, and the run's state holds the same under `unread_kinds` until the kind is read again: `workspace_id`, `source`, `kind`, `since`, `last_read`, `state`, `count` (ADR 0054) |
  | `sync.read.held` | `sync/unread_kinds.py` (`report_unread`, as above) | A source read resources it could name no type for, as an Azure Resource Graph row with neither an ID nor a type, so every type it holds is unread for the run: none of its components is newly marked or deleted, what the read lacks is kept and says it was not read, and none of its references or threat links is removed. One event a source on every run while it lasts, in place of a `sync.kind.unread` event for each type it holds for that alone: `workspace_id`, `source`, `untyped` (how many such resources the read held), `since` (the first run of the hold) and `count` (components the read lacks that are kept) (ADR 0062) |
  | `aligner.deletion.off` | `sync/tree_alignment.py` | A run in which `feature.model_aligner.enabled` or `feature.aligner_orphan_deletion.enabled` is off, so nothing a tree lacks is marked or deleted: `model_aligner`, `orphan_deletion` (whether each is on) and `marks`, the components marked as missing whose grace period starts over (ADR 0088) |
  | `aligner.orphans.spared` | `sync/aligner.py` | A source's components of a kind it could not list this run, and which the tree could not carry from the last read (none was kept, or what was kept is not the text the state knows), kept: not marked as orphans, not counted by the deletion breaker and not deleted, and each made to say in its description, in every environment, that its kind was not read. The count is in the run's state beside the unread kind. `workspace_id`, `source`, `count` (ADR 0054) |
  | `aligner.orphans.left` | `sync/aligner.py` | A source's orphans due for deletion that an environment left, as each holds a component that stays there (one marked later, one a person put under it, or one of the source's own that only that environment holds), or is a duplicate that carries a link a person made or whose merged component is not there (ADR 0086); they keep their mark and go on the first run after what they hold has gone: `workspace_id`, `source`, `count`, `environments` (the environments that left any), `names` (each orphan with the environments that left it, at most ten and how many more; empty when they are counted and not named: for a tree read with its names hidden, and for a source that returned no tree unless its last tree showed its names, the primary environment still holds every name left and none of the source's components there carries a person's key) (ADR 0060) |
  | `tree_references.reconciled`, `sync.tree_references.removed`, `sync.tree_references.by_hand` | `sync/client.py`, `sync/manager_tree_gaps.py` | References of the types a source owns between components of its own tree (the network model's five, ADR 0060) that the sync wrote and the tree, read whole and just pushed, does not state. The first is written for each environment that deleted, marked or left any for a later run, with how many were `deleted` (unstated for the second whole read in a row), `marked` (found unstated for the first time, and kept), `left` for a later run by the run's bound and left because they were drawn `by_hand`; the second once a source at the end of a push that removed any, with the `count` the primary environment lost; the third once a source at the end of a push that left any the sync did not write, with their `count`. None is written when it has nothing to say |
  | `ardoq.identity.renamed` | `sync/identity_rename.py` | Components of people renamed in place, each found by the key in its description and not by its name, because `feature.identity_hide_names.enabled` was switched or the cloud renamed the person. Nothing is deleted, no orphan is marked, and neither the old name nor the new one is logged: `environment` (host), `workspace_id`, `count` (ADR 0054) |
  | `ardoq.identity.key_conflict` | `sync/identity_rename.py` | An identity key is carried by more than one component of a source, so it names no one of them: none is renamed, none is treated as an orphan, and no name is logged, until one component carries each key: `environment` (host), `workspace_id`, `keys`, `components` (ADR 0054) |
  | `ardoq.cut_names.renamed` | `sync/cut_name_rename.py` | Lucidchart components, ServiceNow records, security findings, messaging resources, IriusRisk threat models, AWS IAM, Entra ID and OCI identities, Ansible inventories, discovered software titles and vendors (ADR 0068) an earlier release named by cutting a text inside a word, renamed in place by `_id` in one environment to the name cut between words, so that they keep their references and the fields set by hand: `environment` (host), `workspace_id`, `count`; never a name (ADR 0026) |
  | `ardoq.cut_names.kept` | `sync/cut_name_rename.py` | Components under such a former name that were not renamed, because another component of the source or another node has that name too, or the name it would take is held: each is left as it is for the run, neither marked as an orphan nor counted by the deletion breaker: `environment` (host), `workspace_id`, `count`; never a name (ADR 0026) |
  | `entrio.names.ambiguous` | `sync/entrio_enrichment.py` | Records of ServiceNow were given no answer because their name, as it is sent, is also the name of another record with another name: `records` (how many) and `names` (how many keys they share); never a name (ADR 0068) |
  | `entrio.names.overridden` | `sync/entrio_enrichment.py` | Records of ServiceNow whose name, as it is sent, is also the name of another record were given an override written for their own name or for their vendor's alone: `records` (how many); never a name (ADR 0068) |
  | `entrio.names.override_withheld` | `sync/entrio_enrichment.py` | Records of ServiceNow were not given an override written under the first 256 characters of their name or their vendor's, because those characters are the whole name of another record of the run, whose override it is: `records` (how many); never a name (ADR 0068) |
  | `ardoq.duplicate_names.renamed` | `sync/cut_name_rename.py` | Components renamed in place by `_id`, in the environment the run reads or in the primary, because a node of the same name came or went and the push names their node otherwise than the last push did (`sync/pushed_names.py`): they keep their references and the fields set by hand, and nothing is deleted there. Every other environment is pushed by name and sends no such event: `environment` (host), `workspace_id`, `count`; never a name (ADR 0069) |
  | `ardoq.duplicate_names.kept` | `sync/cut_name_rename.py` | Components left under the name the last push gave them although their node is pushed under another now, because another component of the source or another node has that name too, or the name it would take is held: each is left as it is for the run, neither marked as an orphan nor counted by the deletion breaker, and its node is pushed under the name it has: `environment` (host), `workspace_id`, `count`; never a name (ADR 0069) |
  | `ardoq.duplicate_names.let_go` | `sync/cut_name_rename.py` | Renames an earlier run wrote down as begun, in the environment the run reads or in the primary, by the `_id` of the component, that are acted on no more: the component is gone, is not the source's, or stands under a name that is neither the one it had nor the one the rename gave it. Each such node is found by its name instead: `environment` (host), `workspace_id`, `count`; never a name (ADR 0069) |
  | `aligner.pushed_names.dropped` | `sync/pushed_name_steps.py` | The record of what the last push named a tree's nodes was not read, and the run renames nothing in place for a namesake, as the first run of a tree; its push writes the record anew: `workspace_id`, `cause` (`places`: the run reads another environment, or has another primary, than the record was written for, as after the masking switch is turned; `form`: the record is not in the form this release writes), `count`; never a name (ADR 0069) |
  | `aligner.duplicate_names.kept_earlier` | `sync/aligner.py` | Nodes pushed under the name the last push gave them because the environment the run reads left their component under it, so that each stays on its own component until a run can rename it: `workspace_id`, `count`, `told_apart` (other nodes told apart by a digest for the run, as they would have been pushed under one of those names); never a name (ADR 0069) |
  | `aligner.pushed_names.not_kept` | `sync/aligner.py` | The record of what a push named a tree's nodes weighed more than a record may and was not kept: `workspace_id`, `whole` (whether none of it was kept, or only what it said of the nodes the read lacked), `count` (those nodes); never a name (ADR 0069) |
  | `entrio.names.refreshed` | `sync/entrio_enrichment.py` | The names of the portfolio were resolved at the end of a run: `names`, `matched`, `changed` (answers that differ from the one kept), `exported` (how many were in this run's file), `answers_read` (whether Entrio's answer was read) and `names_asked` (how many names the answer was read for: 0 when it was not read, fewer than `names` when the whole answer was too large to read); never a name (ADR 0059) |
  | `entrio.versions.refreshed` | `sync/entrio_enrichment.py` | The release, end-of-support and end-of-life dates Entrio states for the versions of the portfolio were read: `versions` (rows kept); never a product name (ADR 0059) |
  | `entrio.portfolio.exported` | `sync/entrio_enrichment.py` | A portfolio file was written for upload to Entrio: `file`, `rows`, `sha256`; never a name. An unchanged portfolio writes no file and logs no event (ADR 0059) |
  | `servicenow.write_back.planned` | `sync/entrio_enrichment.py` | The corrected names were planned and none was sent, in dry run or without a writer: `planned`, `written` (0), `refused` (0), `not_held` (0), `requests` (0). Not logged by a run that did not read ServiceNow's tree, which leaves the last plan (ADR 0059) |
  | `servicenow.write_back.account_refused` | `sync/entrio_enrichment.py` | ServiceNow refused the account that sends the corrected names, by a 401 or 403 on the run's first request or by the same 4xx status on three requests in a row: `status` (the HTTP status) and `requests` (requests that write made in this run). The run's sending ended, nothing of the streak was remembered as refused, and the next run tries again (ADR 0059) |
  | `servicenow.write_back.applied` | `sync/entrio_enrichment.py` | Corrected names were sent to the import set staging table: `planned` (rows of the plan), `written` (rows ServiceNow updated its record from in this run), `refused` (rows it did not take, in this run or remembered), `not_held` (rows sent in an earlier run whose record does not hold them) and `requests` (requests that write made in this run, at most 200, those ServiceNow gave no answer for among them); the rules are in `sync/name_corrections.py` (ADR 0059) |
  | `aligner.replaced.removed` | `sync/aligner.py` | Components of an owner the run read whole, and no longer reads, deleted in that run without an orphan window: the security findings of a cloud that have closed (ADR 0048), and the differences between the designs and what runs that a run no longer finds (ADR 0065) |
  | `design.workspace.shared` | `sync/design_workspace.py` | With the design workspace on, another connector of the run shares the Lucidchart workspace in an Ardoq environment, so the designs are not pushed, compared or linked this run: `source`, `shared_with` (ADR 0065) |
  | `design.comparison.failure` | `sync/design_workspace.py` | The designs could not be compared with what runs; they are pushed as read, without statuses, with one record that says `Comparison failed` and replaces the last run's differences: `source`, `reason` (the exception's type) |
  | `cross_workspace_links.spared` | `sync/client.py` | Design links kept in one environment because the component each reaches is of a kind its source could not list this run; each says so in its description, and goes only once a read that lists the kind whole no longer finds the component. `workspace_id`, `reference_type`, `count` (ADR 0065) |
  | `aligner.foreign_names.qualified` | `sync/aligner.py` | Tree nodes pushed under `<name> (<source>)` because a component of another source, or one made by hand, already held their name |
  | `ardoq.calm.renamed` | `sync/calm_identity.py` | A component of a FINOS CALM source renamed in place because its `unique-id` moved to a new name, once per component and environment: `environment` (host), `workspace_id`, `item` (the component ID) and `name` (the new name) (ADR 0029) |
  | `ardoq.calm.foreign_carrier` | `sync/calm_identity.py` | Components of another source, or made by hand, that carry a `unique-id` this source pushes; they are logged and left untouched: `environment`, `workspace_id`, `count` |
  | `ardoq.calm.name_taken_over` | `sync/calm_identity.py` | CALM elements whose name a component of the same source keeps while carrying another `unique-id` (one the model still declares, or one no exchange could free); the upsert by name takes that component over: `environment`, `workspace_id`, `count` |
  | `ardoq.masking.state_changed` | `sync/multi_client.py` | An Ardoq environment that is neither UAT nor production is seen in another state than the run before kept with the sync state (ADR 0061): `environment` (its label), `previous` (`masked`, `unmasked`, `reverting`, or `none` for one seen for the first time) and `state` (`masked`, `unmasked`, `reverting` while the feature is off and the environment is renamed back, or `off` once it has been). No name, value or key |
  | `ardoq.masking.renamed` | `sync/masked_client.py` | Components of such an environment renamed in place, by ID, from their real names to their pseudonyms or back, because its state changed or an earlier run left the change half done: `environment`, `workspace_id`, `state` (the one the names now have) and `count`. No name, real or masked |
  | `masking.agreement.refused` | `masking/agreement.py` | A run stopped before it pushed or published anything because the deployment's masking settings disagree (ADR 0061): `reason`, one of `read_model_unmasked`, `ardoq_unmasked`, `no_key`, `key`, `canonical_masked`, `canonical_key` and `no_record`. No key and no fingerprint. The canonical job refuses for itself with `canonical.masking.refused` |
  | `masking.environment.refused` | `masking/policy.py` | A run stopped before it built an Ardoq client because environment masking is on and cannot do what it says (ADR 0061): `reason`, `no_maskable_environment` where no configured environment is DEV or QA (a deployment's one tenant under the unnumbered `ARDOQ_BASE_URL` is priority 4 and is never masked), `public_domains` where one is and `ARDOQ_MASKING_PUBLIC_DOMAINS` holds a value masking cannot use, which the settings left out, or `no_key` where one is and `ARDOQ_MASKING_KEY` is not set |
  | `ardoq.masking.qualified` | `sync/masked_client.py` | Two or more names of one workspace had the same pseudonym and were pushed under a longer one each, or, in a flat catalogue, the later of them was, so that they stay apart in the masked environment: `environment`, `workspace_id` and `count`, how many names. No name and no pseudonym |
  | `ardoq.masking.withheld` | `sync/masked_departed.py`, `store/state_file.py` | A tree was not pushed to a masked environment because the record of the names of the masked trees could not be trusted with it (ADR 0061, Runbook 34): `environment`, `workspace_id` and `reason`, one of `full` (the record holds as many names as it may and too few of them left their tree unnamed), `unreadable` (its file could not be read at the start of the run) and `unsaved` (it could not be written before the push). Nothing of the tree was sent to that environment. From the store, with the reason `record_replaced` alone, at the end of a run whose last write of the record another process wrote over, or that finds the record gone: the sync state's count is stamped `unreadable`, and the next run pushes nothing masked until the operator acts. No name and no pseudonym |
  | `ardoq.masking.record_unreadable` | `sync/multi_client.py` | The record of the names of the masked trees is not provably whole when it is read before a push, so no tree is pushed masked (ADR 0061, Runbook 34): the file could not be read, is not wholly a record, is gone while the sync state says one was written, or is older than the one the state saw. `run_id`, which a push outside a sync run has none of |
  | `ardoq.masking.record_reset` | `main.py` | An operator removed the record of the names of the masked trees with `--reset-masking-names` and accepted that the names that left before are known to nothing (ADR 0061, Runbook 34): `generation` (the count of the record's writes that was removed) and `trigger` (`operator`) |
  | `ardoq.masking.record_reset_cancelled` | `main.py` | `--reset-masking-names` was given another word than its confirmation, or an empty one, and nothing was removed |
  | `tree.deletion_breaker.tripped` | `sync/unpublished_trees.py` | In a deployment that publishes to no Ardoq environment (ADR 0072), more than 20% of what the last Bronze copy of a source's tree held as read is missing from this read, so the copy and the canonical model keep what they had: `source`, `previously_active`, `newly_missing`, `threshold` |
  | `sync.publish_target.adopted` | `main.py` | An operator started the sync state over for the publishing target the deployment is now set to with `--adopt-publish-target` (ADR 0072, Runbook 36): `publish_target` and `trigger` (`operator`) |
  | `tree.last_copy.unreadable` | `sync/unpublished_trees.py` | In a deployment that publishes to no Ardoq environment (ADR 0072), the last Bronze copy of a source's tree is there and could not be read, or holds something other than a list of records, so the source was written nothing and is named in the sync state until an operator answers (Runbook 36): `source` and `error`, the kind of the failure and never its text |
  | `tree.last_copy.set_aside` | `main.py` | An operator answered an unreadable last copy with `--operation accept_orphans`: the file was kept under another name and the source's next read is taken as its first: `workspace_id`, `source` |
  | `sync.publish_target.disagreement` | `main.py` | The API asked the sync for an operation done in Ardoq and the sync publishes to no Ardoq environment, so the two settings name different targets (ADR 0072, Runbook 36); nothing was sent: `operation`, `request_id` |
  | `sync.publish_target.adoption_cancelled` | `main.py` | `--adopt-publish-target` was given another word than the target `PUBLISH_TARGET` is set to, and nothing was changed: `publish_target` (the target that is set) |
  | `canonical.masking.refused` | `canonical/masking_agreement.py` | A canonical job that runs on its own stopped before it refreshed a view because its masking does not agree with the sync's (ADR 0061): `reason`, one of `no_read_schema`, `no_sync_record`, `sync_unmasked` and `sync_key` for a job that masks, and `views_masked` for a job that does not mask, finds a Gold view masked and was not told with `READ_MODEL_MASKING_REMOVED` that the masking was taken away. No key and no fingerprint |
  | `read_model.evidence.unmaskable` | `sync/read_model.py` | Evidence envelopes that were to be given a masked form could not be read or verified, and were marked so that a masked reader is served none of their content and they are not read again until the masking rules change: `rows`, how many |
  | `unity_catalog.masked_rows.written` | `store/uc_semantics.py` | The masked rows of the published views were written again after a publication, so readers outside the unmasked group see it: `views`, how many |
  | `read_model.evidence.masked` | `sync/read_model.py` | Evidence envelopes with no masked form of the publisher's rules, published before the read model was masked or masked before the classification, the key or the masking changed (ADR 0070), were given one: `rows`, how many, at most 2,000 a publication and 6 MiB of their content |
  | `read_model.evidence.masking_pending` | `sync/read_model.py` | After a publication that gave envelopes their masked form, others still wait for theirs, and a masked reader is served no content for them until a later publication: `rows`, how many wait |
  | `aligner.calm_rename.failed` | `sync/aligner.py` | The in-place rename of a CALM tree's components failed in the primary environment, or a pending rename could not be planned because the workspace's field model could not be read; the tree is not pushed this run and its orphan marks are kept, so nothing is created or deleted by name in its place: `workspace_id` |
  | `aligner.orphans.accepted`, `aligner.orphans.acceptance_cancelled` | `main.py` | An operator accepted what a tripped deletion breaker held back (`--operation accept_orphans`): `workspace_id`, `source`, `accepted` (the aligner's components), `accepted_items` (the catalogue items of the lifecycle breaker), `trigger` (`operator`); or the acceptance was refused because its confirmation did not match |
  | `policy.violation` | `connectors/architecture_as_code.py`, `architecture/pr_policy.py` | A risk, policy-engine, policy-file, load or risk-link failure, or changed paths outside the working tree (`changed-paths`) |
  | `policy.pattern_conformance.evaluated` | `architecture/policy_engine.py` | A solution declaring `implementsPattern` was evaluated: `solution`, `pattern`, `status` (`Compliant`, `Non-Compliant` or `Exempt`), `violations`, `waived` |
  | `drift.report` | `architecture/drift.py` | Drift metrics published |
  | `evidence.written` | `store/kept_files.py` | A signed evidence envelope is written |
  | `state.reset` | `store/state_file.py` | Sync state and stored catalogues reset so the next run pushes every item again; queued deletions, stale markers, orphan marks and the archive record are kept |
  | `run.restore_pending` | `sync/manager.py` | Sources were left out of a run because a phased restore of their workspace started and has not finished: `run_id`, `sources` |
  | `run.native_catalog.failure` | `sync/manager.py` | A catalogue a connector keeps natively in Delta could not be written after the pushes; the alert ids of the run are not recorded, so the next run reads the same alerts again: `run_id`, `catalogs` |
  | `canonical.schema.unreadable` | `canonical/statements.py` | The information schema showed no column of a canonical table the task had just created, so the table's columns could not be checked against the release's: `catalog`, `schema`, `table` |
  | `state.merged` | `sync/manager.py` | The sync state changed on disk while a run was going (an `accept_orphans` or an archive record); the run saved its state joined with those changes: `run_id`, `keys` |
  | `state.pushed_names.dropped` | `sync/manager.py` | A restore of a workspace took the record of what the last push named its sources' nodes out of the sync state while a run was going, and the run did not write it back: `run_id`, `count` (ADR 0069) |
  | `state.tree_copies.dropped` | `sync/manager.py` | A restore of a workspace took the record of a tree's Bronze copy out of the sync state while a run was going, and the run did not write it back, so that the next run spares what the tree lacks until a push has left its copy: `run_id`, `count` (ADR 0069) |
  | `store.orphans.swept` | `store/databricks.py` | A sync run removed temporary files, publish folders or uncommitted staging folders a stopped process left on the volume more than a day earlier: `removed` |
  | `state.corrupt` | `store/state_file.py` | The sync state file is not valid JSON or not a JSON object; the run stops, a copy is kept as `sync_state.json.corrupt`, and a state reset starts over; carries the `problem` |
  | `threat_intel.enrich.complete`, `threat_intel.provider.error` | `intel/enricher.py` | Enrichment finished; a provider failed and was skipped |
  | `gti.threat_profile.read` | `intel/gti.py` | Recommendations read from a GTI threat profile |
  | `sentinel.tlp.withheld` | `intel/sentinel.py` | TLP:RED objects withheld from a query result |
  | `unity_catalog.publish.success`, `unity_catalog.publish.failure` | `sync/unity_catalog.py` | A Unity Catalog publish finished or failed |
  | `unity_catalog.publish.run_records_batch_failure` | `sync/unity_catalog.py` | The one `MERGE` that writes the `sync_runs` rows of every loaded source failed: `run_id`, `sources`, `reason` (the error's class) and `retried_each`, true when each source's row was then written on its own |
  | `unity_catalog.semantics.applied`, `unity_catalog.semantics.failure` | `store/uc_semantics.py` | A view, table or metric view was given its comments, informational keys or YAML because its `ardoq_sync.semantics_sha256` fingerprint changed, with the `relation` and its `kind` (`VIEW`, `TABLE` or `METRIC_VIEW`); or applying them failed, with `what` (`comments` or `metric view`) and the error type. Never fails the publish or task it describes |
  | `read_model.publish.success`, `read_model.publish.failure` | `sync/read_model.py` | The API's read model (backups, evidence, run results, environments) was published to Unity Catalog, or a table's publish failed; both carry `table` |
  | `read_model.evidence.skipped` | `sync/read_model.py` | An evidence envelope was left out of the read model, so the API keeps serving the one before it; carries the `file` and the `reason` (the error type, `NotAnEnvelope`, `DuplicateIntelKey`, `IntelKeyNotText` or `ExceedsInlineResult`) |
  | `canonical.ingest.success`, `canonical.ingest.failure` | `canonical/bronze_silver.py` | One source's records of one run reached the canonical Bronze, quarantine and cleansed Silver tables, with the counts and whether Bronze was appended; or the ingest failed, with the `stage` (`validate`, `prepare`, `setup`, `bronze`, `quarantine`, `silver`) and the error type |
  | `canonical.cleanse.quarantined` | `canonical/bronze_silver.py` | Records of a source's run were quarantined; carries the count per `failure_reason` |
  | `canonical.exposures.success`, `canonical.exposures.failure` | `canonical/bronze_silver.py` | One source's threat-intelligence exposures of one run replaced its rows in `exposures_clean`, with the count kept and the count skipped for naming no component, key or known provider; or the load failed, with its `stage` |
  | `canonical.finops.success`, `canonical.finops.failure` | `canonical/finops.py` | One source's TBM cost rows of one run replaced its rows in `finops_costs_clean`, with the counts cleansed and quarantined and the quarantine `reasons` (such as `INVALID_CURRENCY=2`); or the load failed, with its `stage` (ADR 0023) |
  | `canonical.cleanse.retention` | `canonical/bronze_silver.py`, `canonical/finops.py` | Rows of runs older than 35 days were deleted from a Bronze table, `quarantine_items`, a cleansed table, `exposures_clean` or `canonical_batches_clean`, or cost rows past their 400 days; carries the table, the cutoff and the rows deleted, which is null when the warehouse answered no count |
  | `canonical.cleanse.retention_failure` | `canonical/bronze_silver.py`, `canonical/orchestrator.py` | Retention failed: for one table (`table` and the error's `reason`), after which the other tables are still cleared, or as a whole after Task 1 (`reason`); the batches loaded stand and Tasks 2 to 5 run on them, and retention runs again next time |
  | `canonical.identity.success`, `canonical.identity.failure` | `canonical/identity_resolution.py` | A run's identity resolution wrote its candidates' outcomes, its `MERGE` and `SPLIT` events and the crosswalk, with the counts and the number of steward exclusions; or it failed, with the `stage` (`validate`, `setup`, `candidates`, `read`, `cluster`, `write`) and the error type |
  | `canonical.identity.bound_exceeded`, `canonical.identity.block_skipped`, `canonical.identity.id_collision` | `canonical/identity_resolution.py` | More candidates, exclusions or records than the bound (the run fails); match keys shared by too many records to join anything, per rule; minted IDs already held by another record, which were minted again |
  | `canonical.tombstone.success`, `canonical.tombstone.failure` | `canonical/tombstone.py` | Canonical statuses and collapsed redirects written, with the merged IDs and chains collapsed; or the sync failed, with its `stage`, before writing anything |
  | `canonical.survivorship.success`, `canonical.survivorship.failure` | `canonical/survivorship.py` | Survived attributes and `_attr_provenance` applied to `canonical_entity` and the canonical relationships refreshed, with the `mode` (`warehouse` or `pipeline`); or the publish failed, with the `stage` (`validate`, `setup`, `snapshot`, `quarantine`, `entities`, `relationships`) and the error type |
  | `canonical.gold.success`, `canonical.gold.failure` | `canonical/gold_reconciliation.py` | Task 5 kept `dim_entity` and the Gold facts in step with the canonical layer, reconciled their current enterprise IDs through the recent merge history and refreshed the three redirect views, with the history watermark it reached; or it failed, with the `stage` (`validate`, `setup`, `watermark`, `dimension`, `exposures`, `relationships`, `reconcile`, `retention`, `views`, `log`, `stored_rows`) and the error type |
  | `canonical.stored_rows.failure` | `canonical/stored_rows.py` | Task 5 could not write the rows of a heavy view, with the `relation` and the kind of the error. That view and the stored views after it keep the rows of an older pass, which say so; the rest of the task goes on, and the task then fails at the stage `stored_rows`; on a first install it stops at the first view that reads the missing one, at the same stage (ADR 0083) |
  | `canonical.survivorship.evolved`, `canonical.gold.evolved` | `canonical/survivorship.py`, `canonical/gold_reconciliation.py` | A table created by an earlier release lacked attributes added since, such as the dog-tag, CSDM and TBM columns, and `ALTER TABLE ... ADD COLUMNS` added them; with the `table` and the `columns` added (ADR 0022) |
  | `canonical.rotation.recorded`, `canonical.rotation.skipped` | `canonical/site_rotation.py` | Task 5 recorded a batch in the placement and rotation ledgers, or finished an earlier batch the reconciliation log does not hold before it (then logged under that batch's `run_id`): `run_id`, the `applications` placed, the `rotations` written, the `envelopes` signed, the soaks `frozen` and the rotations `confirmed`; or it left the ledgers as they were, with the `reason`: `unsigned` (no canonical signing key or evidence store is set, so no rotation could be proved) or `late` (a later batch was already placed, and placement is read from the entities as they are now) (ADR 0033) |
  | `data_quality.evaluated` | `canonical/data_quality.py` | Task 5 read its data quality views: `sources`, `overall_dq_score` and each of `completeness_pct`, `validity_pct`, `uniqueness_pct`, `consistency_pct`, `accuracy_pct` and `timeliness_pct` averaged over sources, the `active_entities`, `missing_owner_entities`, `unclassified_entities` and `incomplete_entities`, and the run's `quarantined` records with their `reasons`. A failed read is logged and never fails Task 5 |
  | `canonical.publish.success`, `canonical.publish.failure` | `canonical/orchestrator.py`, `sync/manager.py` | After Unity Catalog publishing, a sync staged its accepted sources' records for the canonical model and, in `sync` execution, ran Tasks 1 to 5, with the `execution`, files staged and tasks run; or staging or a task failed, with the `stage` (`stage`, the task, or `unexpected`) and the reason. Never fails the sync |
  | `canonical.findings.failure` | `sync/staged_findings.py` | The findings of one engine, the policy engine or the drift comparison, could not be staged as records of the architecture source's batch (ADR 0079), with the run, the engine and the kind of the error. The batch then says that the engine was not evaluated, which the views read as `Not read`; the other engine's findings are staged. Never fails the sync |
  | `canonical.findings.unverified` | `sync/staged_findings.py` | Signed evidence a run read back could not be read or did not verify (ADR 0079), with the run, the category of the evidence and the kind of the error: its digest or its signature is not the one it was written with, or it is of another category. No finding of it is staged. It may have been changed: compare the file with its storage history |
  | `canonical.stage.refused` | `canonical/orchestrator.py` | A source outside the canonical allowlist was not staged |
  | `canonical.stage.unmarked_batch` | `store/stage_batches.py` | A staged batch folder holds no commit marker, as one whose writer died does, so none of its files is loaded; the folder is removed once it is a day old: `batch_id` |
  | `canonical.task.start`, `canonical.task.success`, `canonical.task.failure` | `canonical/orchestrator.py` | One canonical task ran, from the sync or as a step of the canonical job (`--operation canonical_*`), with its `task` and run ID; Task 1 adds the staged files it `loaded` and those `left` for a later run; a failure carries the `stage` |
  | `backup.start`, `backup.workspaces_found`, `backup.workspace_success`, `backup.workspace_failure`, `backup.complete`, `backup.failure` | `sync/backup.py` | Workspace backup progress |
  | `cleanup.run`, `cleanup.complete` | `sync/backup.py` | Expired backup chains removed under the retention period |
  | `restore.start`, `restore.success`, `restore.failure`, `restore.phase` | `sync/backup.py` | A workspace restore; a restore too large for one request audits each phase it sent, with its name and operation count |
  | `restore.cancelled` | `main.py` | A non-interactive restore (`--operation restore`) whose confirmation does not match |
  | `migration.archive.complete`, `migration.archive.failure` | `migration.py` | A workspace archived before a destructive operation |
  | `migration.<action>.start`, `migration.<action>.success`, `migration.<action>.failure`, `migration.<action>.cancelled`, `migration.<action>.skipped` | `migration.py` | A purge or delete (`<action>` is `purge` or `delete`), per environment with an `environment` field; an archive failure is a `failure` and that environment is left unchanged; `skipped` is a lower environment that lacks the workspace |
  | `migration.purge.cancelled`, `migration.delete.cancelled` | `migration.py` | A non-interactive purge or delete (`--operation purge` or `delete`) whose confirmation does not match |
  | `iriusrisk.migrate.start`, `iriusrisk.migrate.complete` | `main.py` | The IriusRisk threat-library migration |
  | `connector.discovery.failure` | `sync/connector_discovery.py` | A connector module could not be imported or its factory raised an unexpected error; carries `module` or `connector` and `reason` |
  | `intel_enrichment.start`, `intel_enrichment.complete`, `intel_enrichment.failure` | `sync/manager.py` | A threat-intel enrichment run (`--operation intel_enrich`); all carry `run_id`, and `start` carries the providers and `request_id` |
  | `scheduler.continuous.refused` | `main.py` | `--continuous` stopped because `SYNC_SCHEDULE_OWNER` hands the schedule to the Databricks sync job |
  | `secrets.verify.start`, `secrets.verify.complete`, `secrets.verify.failure` | `main.py` | `--verify-secrets` |
  | `secrets.access.denied` | `settings_sources.py` | APIM refused the Azure identity (401 or 403) |
  | `gateway.auth.denied`, `gateway.rate_limit.exceeded` | `api/gateway/` | A token was refused; a caller exceeded its rate limit |
  | `api.authorization.denied` | `api/service/authorization.py` | A caller lacked a scope or the destructive-operation confirmation |
  | `idempotency.key.reused` | `api/core/idempotency.py` | An idempotency key was reused with a different payload |
  | `sync_run.requested`, `source_resync.requested`, `job.cancellation.requested` | `api/service/` | A sync, resync or cancellation requested through the API |
  | `workspace.<action>.requested` | `api/service/operations.py` | A workspace purge, deletion, restore, backup or archive requested through the API (`<action>` is `purge`, `deletion`, `restore`, `backup` or `archive`); carries `destructive` |
  | `iriusrisk_migration.requested`, `intel_enrichment.requested` | `api/service/operations.py` | An IriusRisk library migration or threat-intel enrichment requested through the API |
  | `job.completed`, `job.failed`, `job.cancelled` | `api/core/jobs.py` | An API job finished; `job.failed` carries `code`, `unsupported-job-type` when no handler exists for the job's type |

- **Forwarding.** `CriblLogHandler` (`utils/cribl.py`) ships records to a Cribl Stream HTTP/S (Bulk API) Source as gzipped NDJSON. It never blocks callers, retries only when Cribl cannot have accepted a batch, refuses redirects, does not forward its own or the HTTP stack's records (a handler filter, which runs before the handler lock is taken, so shutdown cannot deadlock with the sending thread), and sends exceptions as type and message without tracebacks. Audit events arrive as structured fields under sourcetype `ardoq-sync:audit` ([ADR 0006](adr/0006-forward-logs-to-cribl.md)). `ardoq-sync-api` attaches the same handler with `CRIBL_*` settings from its own environment, never from APIM, so API audit events are forwarded too without the API holding the sync's secrets.

### 5.11. Control-Plane API
- **Authentication.** `JwtVerifier` accepts RS256 only, so `none` and HS256 algorithm-confusion tokens fail. It requires `exp`, `iat`, `iss`, `aud` and `sub`, allows 30 s of clock skew, and resolves keys from the HTTPS JWKS endpoint off the event loop, with a 5 s fetch timeout. PyJWT 2.14 or later is required: it serialises key lookups and refetches the key set for an unknown key ID at most once per 60 s cooldown, so tokens naming made-up key IDs cannot drive fetches. Tokens over 8 KiB are refused before parsing, and tokens are never logged. Denials are audited as `gateway.auth.denied`.
- **Authorisation.** Scopes come only from the claim shapes Entra ID issues: `scp`, a space-separated string, for delegated tokens and `roles`, a list of strings, for application tokens. A claim in any other shape, or a role that is not a string, grants nothing. Handlers declare scopes through `require_scopes`. Destructive operations need `workspaces.admin` plus a `confirm` value equal to the workspace ID, and only the requester or an admin may cancel a job. Denials are audited as `api.authorization.denied`.
- **Abuse limits.** Per-caller token buckets (`429` with `Retry-After`, audited as `gateway.rate_limit.exceeded`; a bucket idle for a window is dropped and at most 100,000 are kept, least recently used first out), a 1 MiB body cap, `limit` at most 200, `offset` at most 10 000, at most 100 `in` values, at most five sort keys, and 2 KiB cursors.
- **Integrity.** Cursors are HMAC-SHA256 signed and bound to the collection, filters and sort that produced them. Idempotency claims and completions use token compare-and-set, so a lapsed request cannot overwrite a newer one. Reusing a key with a different payload is refused and audited (`idempotency.key.reused`).
- **Untrusted headers.** `X-Request-Id` is reused only if it matches a safe pattern. `X-Forwarded-*` is trusted only from `ARDOQ_API_TRUSTED_PROXIES`.
- **Error hygiene.** Every error is an RFC 9457 problem with `Cache-Control: no-store`. Unexpected exceptions are logged sanitised, with the request ID, and the client receives a generic `500`. Responses carry `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. The interactive docs are off, and the schema is served only when `ARDOQ_API_EXPOSE_DOCS=true`.
- **Least privilege.** In production the API's identity holds `CAN_MANAGE_RUN` on the sync job, `CAN_USE` on its own SQL warehouse, `SELECT` on the consumer views (`consumer_views` in `infra/terraform/main.tf`, `v_evidence_ardoq_readiness` among them) and data access to its Redis, and nothing else: no APIM, Ardoq or source credentials, and no stored secret except the cursor-signing key. It can back up and archive only workspaces listed in `ARDOQ_API_WORKSPACE_IDS` or `ARDOQ_API_PURGEABLE_WORKSPACE_IDS`, and purge, delete or restore only those in the second, and Databricks job parameters carry only validated source names, workspace IDs, backup kinds, restore targets, provider names and the job ID; the CLI validates them again. Run state messages and SQL errors are sanitised before they reach a job's `error.detail` or the logs.
- **Serving store.** With `ARDOQ_API_SERVING_STORE=lakebase` the reads come from a copy of the served views in Lakebase Postgres, refreshed at the end of each sync and canonical run, and from the SQL warehouse whenever the copy cannot be vouched for: a table not online, being refreshed or never synced, a copy older than the limit, a role that could write or cannot read a served table, or a statement that just failed for want of a connection (ADR 0057). The copy's state is read behind the reads and not while none arrives, so an idle endpoint scales to zero; only the first read after a pause waits for it, three seconds at most. The reads of one request are answered by one store. The API stores no database password; it mints a one-hour credential as its Databricks identity, in the reading of the copy's state and never under a read, and verifies the server's certificate against a named file of certificate authorities. One reader builds each statement through a dialect (`api/core/sql_dialect.py`), with every value a parameter and every table taken from an allow-list. `GET /api/v1/serving-status` says which store answers and how old the copy is.

---

### 5.12. Read-Only MCP Server

`src/ardoq_sync/mcp/` lets an assistant read the estate through the Model Context Protocol (ADR 0028). It sits on the API's side of the trust boundary and is read-only by construction:

- **What it reads.** Tools over the API's `DataSource` (the Unity Catalog read model, or seeded data in development) and over repositories on the canonical model's Gold views. Findings of drift, policy and exposure are read from the newest signed evidence envelope of each category, in the columns of the `v_evidence_` views.
- **What it cannot do.** No module of the package imports the sync manager, an Ardoq client, the secrets manager, the store or the Databricks jobs client, and no statement it sends writes; `tests/test_mcp_server.py` fails otherwise. Every tool is listed with `readOnlyHint` true.
- **Statements.** Gold reads go through `UnityCatalogRepository`: the view is named with `IDENTIFIER(:view)` and every value a caller sends is a bound parameter.
- **One server, two transports.** `McpServer` keeps no session. `ardoq-sync-mcp` serves it on stdin and stdout, one message per line, at most 1 MiB, with logs on stderr. `POST /api/v1/mcp` serves it on the API only when `ARDOQ_API_EXPOSE_MCP` is true, behind the gateway's authentication and rate limit, with the body bounded and `sync.read` required.
- **Scopes.** The caller's scopes travel into the tools. Threat exposures need `intel.read`, from the token over HTTP and from `ARDOQ_MCP_ALLOW_EXPOSURES=true` locally.
- **No dependency.** JSON-RPC 2.0 and the handshake are implemented on the standard library and pydantic.

## 6. Testing Strategy

The suite is the primary guard against regression in a codebase where most defects are
silent: a malformed batch, a dropped catalog, a restore that does not converge.

The suite covers the sync pipeline, connectors, security controls, backups, and live-contract assumptions. Run the current tests and coverage report rather than relying on a hardcoded test count.

```
tests/
|-- _testsupport.py               # Config sandbox, fakes, node builders
|-- _fake_ardoq.py                # Stateful in-memory Ardoq behind a requests adapter
|
|-- test_backup.py                # Chains, delta computation, restore ops, retention
|-- test_migration.py             # Archival, HTML ledger escaping, destructive-op guards
|-- test_manager.py               # Orchestration, buffering, push scheduling, model trees
|-- test_manager_reads.py         # Native-delta window, source filter, one read per provider
|-- test_manager_threats.py       # Threat links, threat intel, policy evidence, intel orphans
|-- test_client.py                # Batching, pagination, auth, multi-environment fan-out
|-- test_link_reconciler.py       # Cross-workspace links, delegated to by the manager
|-- test_runtime_resources.py     # Runtime index, hydration and runtime links
|-- test_yaml_loader.py           # Strict YAML: JSON's data model only
|-- test_architecture_yaml.py     # YAML repositories and manifests, as their JSON twins
|-- test_architecture_schema.py   # The published JSON Schema, held to the loader
|-- test_batch_chunking.py        # Self-contained request construction
|-- test_integration_pipeline.py  # End-to-end: mapper -> batch -> state -> backup -> restore
|-- test_contract_ardoq.py        # Live contract verification (skipped unless configured)
|-- test_contract_lucid.py        # Live Lucid contract verification (skipped unless configured)
|
|-- test_config.py                # APIM retrieval, registries, environment map
|-- test_engine_settings.py       # Immutable settings, the Config facade, two settings in one process
|-- test_mapper.py                # Type resolution, field mapping, risk scoring
|-- test_lifecycle.py             # Diffing, GC grace period, safety threshold
|-- test_aligner.py               # Drift reporting and reconciled push
|-- test_aligner_switches.py      # Every protection with a switch off
|-- test_threat_engine.py         # Automated threat association rules
|-- test_main.py                  # CLI dispatch and secret verification
|
|-- test_security_utils.py        # SSRF, masking, sanitisation, session hardening
|-- test_azure_auth.py            # Entra ID token cache shared between threads
|-- test_databricks_store.py      # Atomic writes, path containment, JSONL streaming
|-- test_store_guards.py          # Links, taken names and credentials the store refuses
|-- test_logging.py               # Deduplication and audit-record integrity
|-- test_feature_flags.py         # Fail-safe initialisation and evaluation
|-- test_registry_validator.py    # Registry schema enforcement
|-- test_connector_architecture_as_code.py # Manifest validation and tree mapping
|-- test_connector_lucidchart.py  # Lucid search and contents, fail-safe reads, the drawing tree
|-- test_architecture_manifest_v2.py      # Technologies, CVEs, risk register and policy
|-- test_intel_gti.py             # GTI requests, filter safety, budget, relationships
|-- test_intel_sentinel.py        # Log Analytics queries, KQL safety, TLP, STIX links
|-- test_intel_enricher.py        # Matching, merging, node building, failure handling
|-- test_evidence.py              # Envelope signing and write-once evidence files
|-- test_evidence_views.py        # Typed evidence views read what the platform writes
|-- test_data_quality.py          # Node stamps, the signed summary and the Gold dimensions
|-- test_genie_ontology.py        # Metric views, vocabulary and persona Genie spaces
|-- test_uc_semantics.py          # Comments, keys and metric views, by fingerprint
|-- test_exposure_check.py        # Snapshot verification and PR exposure findings
|-- test_pr_policy.py             # Risk-link policy for manifest pull requests
|-- test_product_diagrams.py      # Technology products: classification, roll-up, views, packages, --products
|-- test_control_matrix.py        # Control mapping matrix stays in step with the repo
|-- test_packaging.py             # requirements*.txt match pyproject.toml
|-- test_timeutils.py             # Timestamp normalisation
|-- test_cribl.py                 # Cribl batching, retries, drops, redirects refused
|-- test_unity_catalog.py         # SQL warehouse client, row normalisation, atomic per-source loads
|-- test_non_functional_requirements.py # NFR document cites only paths that exist
|-- test_source_hygiene.py        # Source, tests and build files are ASCII only
|-- test_logging_conventions.py   # Logger naming, %-style messages, sanitised exceptions
|
|-- _api_support.py               # Signed test tokens, API app and ASGI client
|-- test_api_gateway.py           # JWT rejection, scopes, request IDs, headers, rate limits
|-- test_api_idempotency.py       # Mandatory keys, replay, collisions, double-submit race
|-- test_api_pagination.py        # Filter grammar, signed cursors, keyset and offset paging
|-- test_api_jobs.py              # 202 and polling, conflicts, cancellation, purge guards
|-- test_api_bff.py               # Mobile dashboard size, ETag and 304
|-- test_api_settings.py          # ARDOQ_API_* parsing and rejection of unsafe values
|-- test_api_server.py            # API log forwarding to Cribl from the API's own environment
|-- test_api_redis_jobs.py        # Redis job store: leases, fenced changes, recovery, one run per job
|-- test_api_unity_catalog_data.py # Unity Catalog reads paged against the in-memory repository
|-- test_api_production.py        # Engine lock, start-up guard, production wiring, Redis auth
|-- test_api_acceptance.py        # DEV acceptance check against a scripted API
|-- test_api_operations.py        # Resync, backup, restore, delete, archive, migration, enrichment routes
|-- test_api_records.py           # Backups, sync runs, evidence, manifest and exposure checks, web overview
|-- test_read_model.py            # Read-model publishing: reconciliation, merges, failures
|-- test_infra_terraform.py       # Terraform job parameters, lock and hardening match the code
|-- test_databricks_jobs.py       # Databricks Jobs client and run-following handlers
|-- test_openapi_contract.py      # Contract validity, design rules, routes match contract
|-- test_mcp_server.py           # The read-only MCP server: protocol, tools, statements, boundaries
|-- test_mcp_http.py             # POST /api/v1/mcp and the stdio process
|
`-- test_connector*.py            # Per-connector extraction and tree building
```

### 6.1. What the layers prove

**Unit tests** pin individual behaviours, including the security guards: SSRF rejection of
loopback, private and link-local ranges, internal names, plain HTTP and redirects; path containment that also rejects a sibling
directory sharing the base prefix; secret masking that never reveals a short value; HTML
escaping in the migration ledger; log-forging resistance in the audit logger; and the
refusal to let a registry-mapped field overwrite `typeId`, `name` or `rootWorkspace`.

**Integration tests** (`test_integration_pipeline.py`) run mapper -> client -> chunked batch ->
server state -> backup -> restore as one system against `_fake_ardoq.py`, a stateful
in-memory Ardoq served through a real `requests` transport adapter. These prove properties
no unit test reaches:

- a tree larger than one batch lands intact, with no dangling references;
- repeated pushes converge rather than accumulate duplicates;
- a restore returns a corrupted workspace to the backed-up state, custom fields included,
  keeps components that share a name apart, and is idempotent;
- a full backup plus its deltas reconstructs to exactly the live state.

### 6.2. Assumptions, and the one test that can settle them

`_fake_ardoq.py` encodes our *assumptions* about the Ardoq v2 API -- batch shape, upsert
matching, create and update, and the request-scoped lifetime of a `batchId`. They are
listed as A1-A9 in that file's docstring. Tests against the fake prove the pipeline is **internally consistent**;
they cannot prove the assumptions match what Ardoq implements.

The batch shape follows the [Batch API guide](https://developer.ardoq.com/api-guides/batch/about/):
`{"components": {"create", "update", "upsert", "delete"}, "references": {...}}`, with
`uniqueBy` and `body` on upserts, `body` on creates, `id`, `ifVersionMatch` and `body` on
updates, and `{"id"}` or `{"match"}` on deletes. A sync sends upserts and deletes; a
restore sends creates, updates and deletes in one request, because Ardoq refuses a request
that mixes upserts with creates or updates. Internally the
mapper, chunker and restore diff still build `{"op", "type", "match", "data"}` operations;
`sync/client.py:to_batch_request` converts each chunk at the wire. Until November 2026 the
client posted `{"operations": [...]}`, which matches no documented version of the endpoint,
so production pushes made before then are unlikely to have been accepted.

`test_contract_ardoq.py` is the only module that can. It is skipped unless pointed at a real
instance, and it reports what it observes:

```bash
export ARDOQ_CONTRACT_URL=https://your-org.ardoq.com
export ARDOQ_CONTRACT_TOKEN=...
export ARDOQ_CONTRACT_WORKSPACE=<a scratch workspace id>
export ARDOQ_CONTRACT_ALLOW_WRITES=yes        # only for the write checks
pytest tests/test_contract_ardoq.py -v
```

It settles whether a reference `type` is a numeric model id or a named label, whether
upsert matching deduplicates, whether a `batchId` survives into a later request, and
whether one request may create components and update others by ID (A9, which a restore
depends on and which has not yet been run against a tenant). The
write checks create components prefixed `contract-test-`; **point them at a scratch
workspace, never production.**

### 6.3. Running the suite

```bash
pip install -e '.[dev]'

pytest                                   # whole suite
pytest tests/test_backup.py -v      # one module
pytest -k "restore or chunking"          # by name
pytest --cov=ardoq_sync --cov-report=term-missing # with coverage

python -m unittest discover -s tests   # also supported
```

`ruff check .`, `mypy` and `pyright` must all pass; configuration for all four lives in
`pyproject.toml`.

---

## 7. Operational Guidelines for Developers

When modifying or expanding the `ardoq_sync` Python module, strictly follow these implementation practices:

1. **Keep Connectors Thin:** Do not put transformation or Ardoq API logic inside individual connectors. Connectors should strictly handle data retrieval, credentials, and packaging raw records into uniform `ResourceNode` structures.
2. **Never Store Plaintext Credentials:** Do not add environment-variable fallback lookups that read from local files or unencrypted storage. Use the APIM-based static `Config.get()` wrapper.
3. **Validate All Dynamic Registries:** When adding new mappings or component visual types, register them in the corresponding APIM registry value. Each registry is a JSON object (the type, attribute and threat registries map string keys to string values); anything else makes `RegistryValidator` raise `RegistryValidationError` at start-up.
4. **Maintain Test Coverage:** Any change to core logic (such as `LifecycleOrchestrator`, `ArdoqModelMapper`, or `DatabricksStore`) **must** be accompanied by corresponding test coverage updates in `tests/`. Run the test suite before submitting any merge requests.
5. **Keep Both Type Checkers Clean:** narrow decoded JSON with `utils/json_types.py` instead of bare `isinstance` checks, annotate empty collections and helper parameters, and stub an untyped dependency under `typings/` rather than silencing it. mypy and pyright must report nothing.
