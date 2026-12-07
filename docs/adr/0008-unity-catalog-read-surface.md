# 0008. Serve reads from Unity Catalog; keep the API for operations and applications

- **Status:** Accepted
- **Date:** 2026-10-06
- **Amends:** [0007](0007-api-control-plane.md), which planned the API as the read path for everyone

## Context

Teams across the organisation want the inventory that ardoq-sync collects.
Today that data sits in JSONL catalogs, a JSON state file, backups and
evidence on a storage volume. Files like these cannot be queried, governed or
shared at organisational scale.

ADR 0007 planned twenty read operations over that data. Serving every consumer
through a custom API would make its owner the bottleneck. Each new question
would need a new endpoint, filter or field. Because the API would query as one
service principal, it would also have to re-implement the per-user permissions
Unity Catalog already enforces.

Curated architecture (components, relationships, owners and risks) already
lives in Ardoq, which has its own API and permissions.

## Decision

- **Publish to Delta tables.** After each run, the sync writes every source's
  catalog to Unity Catalog. It writes one normalised JSONL file per source to
  the volume, then replaces that source's rows with an atomic
  `INSERT ... REPLACE WHERE` on a SQL warehouse, through the Statement
  Execution API with its Entra ID identity. This is behind
  `feature.unity_catalog_publish.enabled`.
- **Share views, not tables.** Consumers get `SELECT` on three views:
  `v_catalog_items`, `v_sources` and `v_sync_runs`. The base tables, which
  hold the raw payload, stay private to the sync identity. View definitions
  change through `ALTER VIEW ... AS`, so grants survive upgrades.
- **Access is group membership.** Access is granted once, to Entra ID groups
  synced into Databricks. Owners approve membership; nobody grants access
  table by table. Delta Sharing serves consumers outside the workspace.
- **Narrow the API.** It keeps operations (syncs, purges, restores, jobs),
  application lookups with a stable contract (sources, catalog items, sync
  run results, evidence), and the client aggregates. Browse and reporting
  reads (environments, workspaces, manifests, risks, intel objects,
  exposures, drift reports, audit events, registries, pending changes, sync
  run lists, archive lists) are removed from the v1 contract.
- **Back the API's reads with the same views.** Its repositories will read
  the views through the SQL warehouse, not the files.

## Consequences

- **Prerequisites.** The storage base path must be a Unity Catalog volume, so
  the warehouse can read the publish files. The sync identity needs
  `USE CATALOG`, `USE SCHEMA`, `CREATE TABLE` and `MODIFY` on the schema,
  `READ VOLUME` and `WRITE VOLUME` on the volume, and `CAN USE` on the
  warehouse.
- **Failures.** Publishing never fails a sync. A failed source keeps its
  previous rows and is audited as `unity_catalog.publish.failure`.
- **Freshness.** The views refresh at the end of every run, so they follow the
  follow-the-sun schedule (00, 06, 12 and 18 UTC) plus any on-demand runs.
  Consumers who need fresher data must wait for the next run.
- **Cost.** Each published source runs two statements on the warehouse per
  run, and each run first runs eight idempotent setup statements. Consumers'
  queries cost warehouse time on top.
- **What is not published.** Evidence and threat intelligence stay out of
  Unity Catalog for now: evidence keeps its signed files, and intelligence
  lives in Ardoq.

## Notes

- **2026-10-06.** Alignment with follow-the-sun:
  - **Maximum age:** publishing is the last step of each scheduled run, so the
    views are at most one 6 h slot plus the next run's duration old. That is
    under 12 h while runs stay within NFR-SLO-01. A failed or skipped slot
    exceeds it, which NFR-SLO-08 alerts on.
  - **Ardoq lag:** a source whose Ardoq push failed keeps its items buffered
    for the next slot. The views still show what the source reported, so
    `sync_runs.ardoq_pending` and `v_sources.ardoq_pending` show how many items
    are still waiting for Ardoq.
  - **Schema changes:** setup creates missing tables but does not alter
    existing ones. A later column change needs an `ALTER TABLE` migration.
- **2026-11-16.** The SQL warehouse client reads a result the warehouse split
  into chunks to its last chunk, by index, and treats a truncated result as an
  error, so a caller never takes part of a result for all of it. Each calling
  thread has its own HTTP session, and the Entra ID token is refreshed by one
  thread at a time
 .
- **2026-11-20.** [ADR 0015](0015-canonical-data-model-and-provenance.md) adds a
  canonical data model in five schemas of its own beside
  `UNITY_CATALOG_SCHEMA`. It neither reads nor writes that schema, so these
  tables, views and grants are unchanged. Readers of canonical entities get
  that model's three `vw_` views, granted the same way, through Entra ID
  groups.
