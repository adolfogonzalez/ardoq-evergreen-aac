# 0009. Run API operations as the Databricks sync job

- **Status:** Accepted; set-up amended by [0010](0010-provision-with-terraform-on-aks.md), operations extended by [0011](0011-complete-the-api-operations.md)
- **Date:** 2026-11-02
- **Amends:** [0007](0007-api-control-plane.md), which had API workers call `SyncManager`, `BackupManager` and `MigrationManager` in threads

## Context

ADR 0007 left the control-plane API with in-memory jobs, stand-in handlers and
seeded data (EA-803, EA-804, EA-805). Its 2026-10-06 note requires a lock that
both the API and the follow-the-sun scheduler honour before real handlers ship.
The engine keeps unlocked state on the storage volume, so a scheduled run and an
API-requested run must never overlap. A purge resets that state, so it must
never overlap a sync either.

Running the engine inside the API, as ADR 0007 planned, has two costs. The API
host would need every sync credential: APIM, LaunchDarkly, the storage volume,
and through them Ardoq and every source. Both processes would also have to take
a shared lock in a service the scheduler does not otherwise use.

Databricks already runs the sync. A Databricks job allows one active run by
default (`max_concurrent_runs` = 1) and can queue further runs. A `run-now`
call with an idempotency token launches exactly one run per token.

## Decision

- **One job runs every engine operation.** The Databricks sync job calls
  `ardoq-sync --operation {scheduled,sync,purge}` with job parameters
  `operation`, `sources`, `workspace_id`, `confirm` and `request_id`. Its
  schedule (00, 06, 12 and 18 UTC) passes `scheduled`, which backs up and then
  syncs, as one `--continuous` cycle did. The job's single concurrent run is
  the lock. The API refuses to start unless the job is configured that way.
- **The API triggers and follows runs.** A sync or purge job calls `run-now`
  with the API job ID as the idempotency token and polls the run. Its
  identity needs only `CAN_MANAGE_RUN` on that job and `SELECT` on the
  consumer views; it holds no engine credentials. A request while the job has
  an active run gets `409`. Cancellation stops a run that has not started; a
  started run finishes.
- **Jobs live in Redis.** The job store and queue use the TLS Redis that
  multi-replica deployments already need for idempotency. Changes are
  optimistic transactions. A worker owns a running job through a lease it
  renews in the background, and a job whose lease lapses is resumed by another
  replica. Because the job ID is the idempotency token, the resumed handler
  reattaches to the same run.
- **Reads come from Unity Catalog,** as ADR 0008 decided. Sources and catalog
  items are read from `v_sources` and `v_catalog_items` with parameterised
  SQL. Purges are limited to an allowlist of workspace IDs, because the API
  cannot list Ardoq workspaces without an Ardoq credential.
- **Production mode is explicit.** `ARDOQ_API_DATABRICKS_HOST` turns it on,
  and the job ID, SQL warehouse, Unity Catalog schema and Redis URL are then
  required. Without it, the API runs the in-memory stand-ins and logs that it
  is in development mode.
- **`--sources` limits a sync.** `SyncManager` runs only the named connectors.
  A run that skips a native-delta source leaves that source's alert window
  and dedup cache unchanged, so the next run that includes it misses nothing.

## Consequences

- `ardoq-sync --continuous` is not covered by the lock. Where the API runs in
  production, the schedule must run as the Databricks job instead.
- A request that loses a race with a scheduled run, between the `409` check
  and `run-now`, is queued by Databricks, or skipped if queueing is off. A
  skipped run fails the API job with `engine-busy`.
- Sync and purge results report the Databricks run ID, not item counts. Counts
  are in `v_sync_runs`.
- The read model does not record when an item was first seen, so the catalog
  item `first_seen_at` is deprecated and never returned. It holds no exposure
  data either, so the dashboard's `exploited_exposures` is null until
  exposures are published to Unity Catalog.
- Backups, restores and the other `planned` operations remain EA-806.

## Notes

- **2026-11-02.** [ADR 0010](0010-provision-with-terraform-on-aks.md) provisions
  the job, the API's access and its hosting with Terraform. Its
  `SYNC_SCHEDULE_OWNER` named value stops `--continuous`, which settles the
  first consequence above.
- **2026-11-16.** The job's single concurrent run stays the lock shared with
  the schedule. Within the API, every operation now also takes one shared
  `engine` key in the step that creates its job, so two operations of different
  kinds, or two requests sent together, cannot both be active. Every change a
  worker makes to a job names its lease and is refused once it no longer holds
  it. A job is stored, locked and queued in one transaction, and a job that
  never ends expires, with its keys, seven days after its last change
 .
- **2026-11-20.** [ADR 0015](0015-canonical-data-model-and-provenance.md) adds a
  separate canonical job with its own one-run lock and a file-arrival trigger.
  This job stays the only lock the API uses: the API cannot request the
  canonical job's `--operation canonical_*` steps, and the canonical job
  never takes this one.
