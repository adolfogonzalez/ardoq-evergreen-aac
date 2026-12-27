# 0015. Model canonical entities with provenance in a five-schema medallion layout

- **Status:** Accepted
- **Date:** 2026-11-20
- **Relates to:** [0008](0008-unity-catalog-read-surface.md), whose tables and views stay as they are; [0009](0009-run-api-operations-as-a-databricks-job.md), whose sync job stays the only lock the API uses; [0011](0011-complete-the-api-operations.md), whose read model stays as it is

## Context

Every source publishes its own picture of the same estate. An Azure resource,
the architecture node declared for it and the Ansible host that configures it
are three records in three catalogues. Nothing says they are one thing. Unity
Catalog holds one table of per-source rows (`catalog_items`, ADR 0008), keyed
by source and item. It has no cross-source identity, no record of which source
supplied a value, and no history of how records were joined or separated.

An enterprise blueprint for canonical data models on Databricks sets eight
checks: schema separation, a crosswalk that keeps natural keys, stable IDs,
attribute-level provenance, explicit survivorship, Change Data Feed,
merge and split tombstones, and quarantine. The platform meets none of them in
full. This record states
the requirements, and its research restates each check against the code.

Four facts about the code constrain the design:

- The architecture-as-code connector publishes no catalogue items; its elements
  travel only as model-tree nodes (`fetch_data` returns an empty list in
  `src/ardoq_sync/connectors/architecture_as_code.py`). The keys that join
  sources live there and in the cloud trees.
- The engine's raw tree files are overwritten each run, and its publish files
  are deleted after each load (NFR-DATA-11), so neither is an append-only raw
  layer.
- The existing name validators accept only names that start with a letter or
  an underscore (`src/ardoq_sync/sync/unity_catalog.py`,
  `src/ardoq_sync/store/sql_warehouse.py`). Databricks accepts names such as
  `01_bronze_raw` unquoted, because a name made only of digits is the only one
  it refuses.
- A table produced by a Lakeflow pipeline is the target of that pipeline alone,
  and a materialized view cannot be changed by DML.

## Decision

- **Five schemas in the configured catalog.** `UNITY_CATALOG_CATALOG` gains
  one schema per layer, named by optional settings that default to
  `01_bronze_raw`, `02_silver_cleansed`, `02b_silver_identity`,
  `03_silver_canonical` and `04_gold_architecture`. A validator accepts a
  leading digit and refuses a name made only of digits. The five must differ,
  and none may be `UNITY_CATALOG_SCHEMA`. Statements pass every table name
  through `IDENTIFIER(:name)` with each part backtick-quoted.
  - **Bronze** holds append-only, source-aligned raw rows with
    `_source_file_path`, `_ingest_batch_id` and `_ingested_at`.
  - **Cleansed Silver** holds one typed, deduplicated table per source and a
    `quarantine_items` table whose rows carry an explicit `failure_reason`.
  - **Identity Silver** holds `entity_match_candidates` and the
    steward-managed `entity_match_exclusions`.
  - **Canonical Silver** holds `canonical_entity`, `entity_xref`,
    `entity_merge_history`, `canonical_relationship` and the survivorship
    snapshot `canonical_entity_survivorship`, all with
    `delta.enableChangeDataFeed = true`, and the snapshot's quarantine. `canonical_entity` and
    `canonical_relationship` carry `_attr_provenance MAP<STRING, STRING>`;
    the crosswalk and the history carry provenance by row. The `MERGED` rows
    of `canonical_entity` hold one collapsed redirect per retired ID.
  - **Gold** holds `dim_entity`, `fact_entity_exposures`,
    `fact_entity_relationships` and the redirect views
    `vw_canonical_entity_current`, `vw_fact_entity_exposures_current` and
    `vw_fact_entity_relationships_current`.
- **The existing read surface does not change.** The tables of
  `UNITY_CATALOG_SCHEMA`, its eight `v_` views, their columns and grants, the
  publishers and the API contract stay as ADR 0008 and ADR 0011 left them. The
  canonical job neither reads nor writes that schema.
- **Records reach Bronze as they were extracted.** When
  `feature.canonical_data_model.enabled` is on, each accepted source's records
  of a run (tree nodes, or catalogue items for Entrio) go to
  `BronzeSilverIngestor` before Entrio cleansing and duplicate-name
  qualification. A failed source, or one the deletion breaker stopped, sends
  none. The ingestor writes JSONL batch files through `DatabricksStore`,
  appends them to Bronze with `read_files` at most once per run, quarantines
  what it cannot cleanse, merges the rest into Silver, and removes the files.
  A failed ingest never fails the sync.
- **Survivorship and matching are configurable.** `CANONICAL_SURVIVORSHIP_REGISTRY`
  orders the sources of each canonical attribute, and
  `CANONICAL_MATCH_REGISTRY` sets the match rules' priorities. Both are merged
  over defaults in code and checked by `RegistryValidator`. By default only
  exact-key rules apply; CPE, cross-workspace-link and fuzzy rules stay off
  until identity resolution defines where each applies.
- **Five tasks, run by the sync or by a Lakeflow Job.** After Unity Catalog
  publishing, the sync stages each accepted source's records as a file on the
  volume. `CANONICAL_EXECUTION` then decides who runs the tasks:
  - `sync`: the sync runs them itself, and never fails because of them.
  - `job`: a separate Lakeflow Job runs them. A file-arrival trigger on the
    staging folder starts it, it allows one active run, and it queues the
    next. Each step is `ardoq-sync --operation <task>`. The job and its
    pipeline run as a service principal of their own, which has no API
    Management access and reads its settings from the job's environment
    (see the notes below).

  The tasks:
  1. **Bronze & Silver Cleanse** loads every staged file, oldest run first,
     and removes each only once its records are in Bronze and Silver.
  2. **Identity Resolution & XREF Merge** generates candidates by the rules
     the match registry enables. It clusters them with a union-find that keeps
     excluded pairs apart, even through other records, and allows one record
     per source. It keeps the least existing ID, mints `ENT-` and 16
     hexadecimal digits for new entities, appends merge and split events, and
     applies one `MERGE` to `entity_xref`.
  3. **Canonical Tombstone Update** soft-deletes retired IDs in
     `canonical_entity` as `MERGED`, with their redirect chains collapsed. It
     marks the rest `ACTIVE`, or `STALE` when every record has aged 7 days
     behind its source.
  4. **Lakeflow DLT Canonical Survivorship** applies declared precedence per
     attribute and records `_attr_provenance`, including `DEFAULT_POLICY` and
     the `DERIVED` risk score. Its snapshot is computed by a Lakeflow Spark
     Declarative Pipeline (formerly Delta Live Tables) when
     `DATABRICKS_DLT_PIPELINE_ID` is set, and on the SQL warehouse otherwise.
     Both render one definition. One `MERGE` then applies the snapshot to the
     attributes of `canonical_entity`, and another refreshes
     `canonical_relationship`.
  5. **Gold Fact FK Reconciliation & Views** keeps `dim_entity` as a type 2
     dimension, appends exposures and upserts relationships. Their facts keep
     the original enterprise IDs. A `MERGE` over the recent
     `entity_merge_history` sets their current IDs to
     `COALESCE(m.surviving_enterprise_id, original)`, and the three views
     compute the same expression on read, so no reader meets a retired ID.
     Task 5 then refreshes the views.

  Each task depends on the one before it. A failed task stops the rest and
  leaves every table as it was.
- **One writer per column.** Tasks 1, 2, 3 and 5 own their tables and run
  their statements on a SQL warehouse through the existing client, with values
  bound as parameters. The pipeline owns only its datasets, the survivorship
  snapshot and its quarantine. Task 3 owns the status and redirect columns of
  `canonical_entity`, as the blueprint has it, so that table cannot also be a
  pipeline dataset: Task 4 writes only its attribute columns, never the status,
  and never a `MERGED` row.
- **No row is dropped without a record.** Malformed source rows are caught by
  Task 1 and quarantined with a reason. Each survivorship expectation is an
  `expect_or_drop`, and every row it drops is kept in the snapshot's
  quarantine with the rule's name. Nothing is removed with only an event-log
  count as its record.
- **Consumers read views.** Entra ID groups get `SELECT` on the three redirect
  views, as ADR 0008 decided for the `v_` views. The exposure view goes to a
  group of its own, because it says which systems are exposed to which
  vulnerabilities. Base tables stay private to the identity that runs the
  tasks, and the API's identity gets nothing.

## Consequences

- Each real-world element has one enterprise ID across sources. Every
  canonical attribute names the source that supplied it, and every merge and
  split is on record.
- One record may now be stored four times: Bronze, Silver, canonical and
  Gold. Bronze, quarantine and the Gold facts are kept for bounded windows,
  and batch files are removed after each load.
- By default, matching uses exact keys only: cloud resource IDs, plus exact
  names for infrastructure nodes declared in architecture-as-code and found by
  Ansible. Elements that no exact key joins stay separate until a reviewed
  registry change enables another rule. A repository or a threat model is related to an element, not merged
  with it.
- With `enable_canonical_medallion_dag`, the platform gains five schemas, a
  pipeline and a job. The job runs after each sync and costs warehouse and
  serverless pipeline time; the sync itself only stages files. With `sync`
  execution, the sync runs the tasks and takes their warehouse time.
- A full refresh of the pipeline recomputes only the snapshot and its
  quarantine. `canonical_entity` and `dim_entity` are job tables, so their
  history is kept.
- Stewards correct false matches by adding rows to `entity_match_exclusions`;
  the next run separates the records. No interface is provided for this.
- The pipeline module is in the package and typed through protocols, so the repository's strict pyright configuration already covers it. The control matrix gains a
  control when the job lands.
- Which identity writes Bronze and Silver follows from who calls the ingestor.
  If the sync calls it, the sync identity gains `MODIFY` on two schemas. If the
  canonical job calls it, the job reads the sync's records instead.
- ADR 0008 and ADR 0009 carry dated notes that point here.

## Notes

- **2026-11-20.** Terraform validates in CI, and a sync with the canonical model on (including the pipeline update) ran without error in a non-production workspace.
- **2026-11-20 (dedicated canonical identity).** Architecture records carry their runtime binding and links so `EXACT_NATURAL_KEY` and `CROSS_WORKSPACE_LINK` join them; risk, reference-pattern and knowledge-base records are excluded from identity matching; and the canonical job and pipeline run as a dedicated service principal on a warehouse and secret scope of their own (reading settings from the job environment rather than API Management, with Cribl forwarding reading its token from that dedicated scope). Moving an earlier job to the dedicated identity follows Runbook 19, sections E and F.
- **2026-11-20 (follow-up refinements).** Entrio's full catalogue is staged without requiring a sync warehouse when the canonical job executes the tasks; absent source records retain their entity without joining new records or overriding present records; blank values form no match key and win no attribute; owners must be valid e-mail addresses; and newly minted entity IDs never reuse an ID present in the crosswalk or merge history.

## Note, 2026-11-22

ADR 0022 adds ServiceNow as a source, the `EXACT_DOG_TAG` match rule and the CSDM
and TBM attributes; ADR 0023 adds the TBM cost fact and lets the API identity read
`vw_data_quality_exceptions`, and nothing else of the canonical layers.

## Note, 2026-12-01

ADR 0026 adds Lucidchart as a sixteenth source token, `lucidchart`, whose
documents, pages and undeclared shapes fall in the `DIAGRAM`, `DIAGRAM_PAGE` and
`DIAGRAM_ELEMENT` classes without a CSDM class, and whose shapes declared at a C4
level take that level's class. Lucidchart comes last in the precedence of every
attribute it supplies, and after the architecture repository for `c4_level`.

## Note, 2026-12-01, review remediation

A staged batch is visible to Task 1 only once its folder holds an empty
`_COMMITTED` file, written after the rename that commits it; a folder without
one is loaded once it is ten minutes old, so a batch staged by an earlier
release, or one whose commit stopped before the marker, is still loaded. Three
rules were added to identity and cleansing. A retired ID whose record stays in
one entity when another is split away gets a merge to the entity that holds its
record, so its redirect never leads to the side that split away. A record whose
update was quarantined keeps its cleansed row present, stamped with the run,
unless the run held two different records under its ID. A batch replayed after a
newer one runs Tasks 2 to 5 as of the newest batch the warehouse holds. The four
tables a task rewrites whole name their target columns and are evolved before
the rewrite.

## Note, 2026-12-04

- A staged batch folder without its commit marker is never loaded. An earlier
  release loaded one after ten minutes, which could load a batch whose files were
  still being renamed in. It is logged and audited as
  `canonical.stage.unmarked_batch` each time batches are listed and removed once
  it is a day old.
- The rows of a source are prepared into a temporary file, not lists, before they
  are written to the volume, and each canonical table is created once in a run.
- The cleansed-row retention is a `MERGE` of the table with itself, and inserts
  that replace a batch name their columns with `BY NAME`: Delta refuses the
  nested `DELETE` and the column list they replace. A retention failure is
  audited as `canonical.cleanse.retention_failure` and the later tasks still run.
  Both statements are to be verified on a warehouse.
- An AWS resource and an element bound to an ARN always share the whole ARN as a
  key. The short key cut from the end of an ARN is shared only when it names
  exactly one AWS record present; it used to join an element to any resource
  that ended in the same name.

## Note, 2026-12-17

The five-task job ran as its dedicated identity in a non-production Azure
Databricks workspace, with the serverless pipeline, on a batch of six sources:
every task audited `canonical.task.success`, the pipeline built the snapshot and
its quarantine, and the API read `vw_data_quality_exceptions` through its own
grants after the second apply (`docs/testing.md`). The run found three faults,
now fixed:

- The module registered the identity without the workspace, cluster-creation and
  SQL entitlements its run needs.
- The pipeline read its settings with `spark.conf.get(key)`, which raises for a
  key that is not set, so it started only with the optional survivorship
  registry present.
- The pipeline's datasets passed `args` to `spark.sql`, which a pipeline
  refuses. The table names, each checked to be a quoted name, are now written
  into the query text.

Production is still to be confirmed (Runbook 19, section F).

## Note, 2026-12-20

The note of 2026-12-04 left two statements "to be verified on a warehouse": the
cleansed-row retention as a `MERGE` of the table with itself, and the inserts
that replace a batch with `BY NAME`. Both have run on a serverless SQL
warehouse in every live run since 2026-12-17 (`docs/testing.md`).

The forms they replaced were tried on the same warehouse, version 2026.49, on
2026-12-20, and it took both: an `INSERT` with a column list before `REPLACE
WHERE`, and a `DELETE` whose condition holds a subquery inside a subquery. A
subquery in the condition of a `MERGE` it still refuses, with
`DELTA_UNSUPPORTED_SUBQUERY`. The product's statements stay as they are, since
they run on a warehouse that refuses the older forms and on one that takes
them, and the tests' DuckDB model keeps refusing the older forms (ADR 0058).

## Note, 2026-12-27: the run of 2026-11-20 is not counted

The entry "2026-11-20, later" above states a run of the sync and of the canonical
job in a workspace, and its output was not kept. It is therefore not counted as
evidence ([ADR 0081](0081-say-what-is-proven-and-on-which-record.md)). The first
recorded run of the canonical job's tasks is that of 2026-12-15, in the table of
live runs of [the test guide](../testing.md#live-runs).
