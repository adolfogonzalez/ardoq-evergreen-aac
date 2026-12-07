# 0014. Keep archives and apply destructive operations to every environment

- **Status:** Accepted
- **Date:** 2026-11-09

## Context

The capability trace (`docs/ardoq_sync_capabilities.md`, section 17) found two
gaps in how workspaces are decommissioned and protected:

- The archive and HTML ledger taken before a purge or deletion were deleted by
  the same run's cleanup, so a purge could not be recovered from its archive and
  an API-requested archive left nothing behind.
- Backups, restores, purges, deletions and archives used only the
  highest-priority Ardoq environment. Lower environments were never backed up,
  and a purge left their copies in place.


## Decision

- **Archives are permanent.** An archive and its ledger are written to
  `archives/<priority>/` in storage, created exclusively and made read-only. No
  step of the run removes them; they stay until an operator removes them.
- **Purge and delete follow promotion-order multi-environment delivery.**
  - Production is archived and changed first and alone; if that fails, no other
    environment is touched.
  - The other environments are then archived and changed concurrently, each
    retried three times with backoff.
  - An environment that cannot be archived is left unchanged, and one that
    lacks the workspace is skipped.
  - The operation fails, naming each failed environment, if any environment
    failed.
- **Backups are per environment.** Production keeps `backups/`, so existing
  backups and the published read model are unchanged; each lower environment
  uses `backups/env-<priority>/`. Retention runs per directory.
- **Restores name an environment.** `--environment`, the job's `environment`
  parameter and the API's restore request choose it; the default is the
  highest priority.

## Consequences

- An archive survives its run and can be used for recovery and audit.
- Every environment ends a purge or deletion in the same state, or the job
  names the environment that differs so it can be rerun.
- Production is never rolled back when a lower environment fails.
- Storage grows with every archive, because there is no automatic retention.
- Only production backups are published to the read model and listed by the
  API; lower-environment backups are restored by priority.

## Notes

- **2026-11-16.** Backups and archives are filed under a key that no other
  workspace ID can produce: an ID that is not a short lower-case token gets a
  digest of the exact ID. A restore updates the components and references the
  workspace still holds by ID, creates the ones it lost and deletes what was
  added, in one request that Ardoq applies as a whole, with every backed-up
  field. The create and update request shape still has to be confirmed against
  a sandbox tenant.
- **2026-11-23.** Restores exceeding 5,000 operations (`MAX_SINGLE_RESTORE_OPERATIONS`
  in `src/ardoq_sync/sync/restore_phases.py`) execute in bounded resumable
  `atomic=True` phases: reference deletes, updates, topological subtree create
  slices resolved via `GET /api/v2/components` (so no single subtree create
  exceeds 5,000 operations and Ardoq's undocumented batch response body is not
  needed), reference creates and deepest-first component deletes, followed by a
  post-restore parity check. Sync state and stored catalogues are reset only
  when restoring the highest-priority (primary) environment, so restoring a
  lower environment never wipes production state.
