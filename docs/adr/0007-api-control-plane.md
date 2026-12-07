# 0007. Expose the sync engine through a versioned control-plane API

- **Status:** Accepted; read scope amended by [0008](0008-unity-catalog-read-surface.md), execution by [0009](0009-run-api-operations-as-a-databricks-job.md)
- **Date:** 2026-10-05

## Context

Operators drive the engine through the CLI on the sync host. They cannot
start a sync, follow its progress, or check exposure from another system or
from a phone. Destructive workspace operations are protected only by shell
access. The engine keeps unlocked local state, so two concurrent syncs can
corrupt it.

## Decision

- Add an HTTP API (`ardoq_sync.api`, FastAPI) with the OpenAPI 3.1 contract
  in `docs/api/openapi.yaml` as the source of truth. A contract test keeps
  the contract and the implementation in step.
- Follow eight design patterns throughout: resource-oriented paths,
  cursor or offset pagination, declarative querying, mandatory
  `Idempotency-Key` on every unsafe method, BFF aggregates, gateway-ready
  middleware, `202` plus pollable jobs, and URI major versioning with
  additive evolution. `docs/api/README.md` holds the rules.
- Put Azure API Management in front, as for secrets today. It validates JWTs
  and rate-limits. The service repeats both, as defence in depth and for
  local parity.
- Authenticate with Microsoft Entra ID tokens (RS256 only) and authorise by
  scope. Destructive operations need `workspaces.admin` plus a typed
  confirmation.
- Allow one active sync and one operation per workspace, enforced by the
  job store's concurrency keys.
- Ship the implemented core first: sources, catalog items, jobs, sync runs,
  workspace purges and the mobile dashboard. The rest of the contract is
  marked `planned`.

## Consequences

- Multi-replica deployments need Redis (TLS) for idempotency. The in-memory
  store is correct only for a single process.
- The job store and queue are in-process and the job handlers are mocks.
  Running syncs for real needs a durable job store, a queue, and handlers
  that call `SyncManager`, `BackupManager` and `MigrationManager`.
- Data comes from seeded repositories until adapters over the Databricks
  store and the Ardoq client exist.
- Every breaking contract change needs `/api/v2/`, run beside v1 until v1's
  sunset.

## Notes

- **2026-10-06.** The one-active-sync guard lives in the API's job store, so it
  covers syncs started through the API only. The follow-the-sun scheduler
  (`ardoq-sync --continuous`) runs in its own process and is not covered. Today
  the API's job handlers are mocks, so the two cannot overlap. Before real
  handlers ship, EA-804 must add a lock both processes honour.
- **2026-10-06.** The data adapters in the consequences now read Unity Catalog
  views, not the Databricks store; see ADR 0008.
- **2026-11-02.** [ADR 0009](0009-run-api-operations-as-a-databricks-job.md)
  replaces the in-thread handlers with runs of the Databricks sync job. That
  job's single concurrent run is the lock both the API and the schedule honour,
  which settles the first note. Jobs now live in Redis.
- **2026-11-16.** Pagination cursors are bound to the collection's path as well
  as to the filters and the sort, so a cursor from one collection is refused on
  another. The idempotency middleware answers a failing store with a problem
  response and releases its claim when the client disconnects. Signing keys are
  fetched with a timeout and at most once per cooldown for an unknown key ID,
  which needs PyJWT 2.14 or later.
- **2026-11-19.** Scopes are read only from the claim shapes Entra ID issues:
  `scp` as a space-separated string and `roles` as a list of strings. A claim
  in any other shape, or a non-string role, grants nothing, so a mapping's keys
  or a string's characters can never become scopes. The decision is unchanged.
