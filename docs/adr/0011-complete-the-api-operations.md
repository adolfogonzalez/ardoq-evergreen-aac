# 0011. Complete the planned API operations without engine credentials

- **Status:** Accepted
- **Date:** 2026-11-02
- **Amends:** [0009](0009-run-api-operations-as-a-databricks-job.md), which ran only syncs and purges

## Context

EA-806 leaves the contract's `planned` operations to build: resyncs, backups,
restores, deletions, archives, the IriusRisk migration, threat-intel
enrichment, backup and sync-run reads, evidence, manifest validations, exposure
checks and the web overview. ADR 0009 keeps every engine credential out of the
API: engine work runs as the Databricks sync job, and reads come from Unity
Catalog. The API cannot list Ardoq workspaces, read the storage volume, or sign
evidence.

## Decision

- **Engine operations run as the sync job.** Each becomes an `ardoq-sync
  --operation`: `resync`, `backup`, `restore`, `delete`, `archive`,
  `iriusrisk_migrate` and `intel_enrich`. The job gains the parameters
  `backup_kind`, `target` and `providers`. They share the job's lock and the
  API's `409` rules: one sync or resync at a time, one operation per
  workspace, one migration and one enrichment at a time, and nothing while the
  job has an active run.
- **A resync is a full read of a native-delta source.** It re-reads the source
  from the start and clears its alert dedup cache; other sources are refused,
  because a sync already reads them in full.
- **An enrichment re-pushes the model trees.** It runs the same threat-intel
  step and evidence as a sync, with the requested providers, and syncs no
  catalog.
- **Two workspace allowlists.** `ARDOQ_API_WORKSPACE_IDS` names the workspaces
  the API may back up and archive; `ARDOQ_API_PURGEABLE_WORKSPACE_IDS` names
  those it may also purge, delete and restore. A purgeable workspace is
  operable too. Any other ID gets `404`.
- **Reads come from Unity Catalog.** The engine publishes backups, evidence,
  exposures, per-source run results and environment and risk-policy summaries
  to new tables, read through new views, as ADR 0008 does for catalogs.
- **Evidence verification checks the digest only.** The HMAC key stays with the
  engine; `signature_valid` is `null`, as the contract allows, and signatures
  are checked offline (Runbook 9). A compromised API cannot forge evidence.

## Consequences

- An operation's result reports the Databricks run ID and its request, not
  engine counts; counts are read from Unity Catalog.
- Deletions reset sync state, as purges do, so the next run is a full sync. A
  restore leaves it alone: the next sync pushes only source changes, so the
  restored state is not overwritten wholesale.
- Adding a workspace to either list is a configuration change reviewed like
  any other (`infra/terraform/`).
- Evidence over 5 MiB stays on the volume and is not listed by the API.
- Architecture-policy evidence carries a risk summary (elevated risks and
  exceptions expiring within 30 days), so the web overview needs no access to
  the architecture repository.
- The read-model views must exist before Terraform can grant them; the first
  run of the sync job creates them.

## Notes

- **2026-12-02.** The limit on a published envelope is 16 MiB, not 5 MiB, and
  evidence is written as compact JSON, smaller than the indented form it
  replaced. A large estate's policy and threat intelligence
  envelopes passed 5 MiB, and the API then went on serving the envelope before
  them with only a log line to show it. An envelope that is not published is
  now audited as `read_model.evidence.skipped` with its file and the reason.
  The API keeps the newest envelope of a category for 15 seconds, and the
  mobile dashboard it builds for 5, so readers that poll share one warehouse
  read.
