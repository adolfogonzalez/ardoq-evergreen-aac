# ardoq-sync API

The control-plane API over the sync engine: start long-running operations, poll their jobs, look up sources and catalog items, and serve client aggregates. The decision records are [ADR 0007](../adr/0007-api-control-plane.md) and [ADR 0008](../adr/0008-unity-catalog-read-surface.md).

| File | Purpose |
|---|---|
| [openapi.yaml](openapi.yaml) | The OpenAPI 3.1 contract. It is the source of truth. |
| [swagger.html](swagger.html) | A Swagger UI viewer for the contract. Serve the folder over HTTP to use it; see [Viewing the contract](#viewing-the-contract). |
| `tests/test_openapi_contract.py` | Enforces every rule on this page, and checks that the implementation matches the contract. |

Each operation carries `x-implementation-status`. `implemented` operations live in `src/ardoq_sync/api/`. `planned` operations belong to the v1 contract but are not built yet. The contract test fails if a route exists without a matching `implemented` operation, or the other way round.

## Where reads belong

The API is not the organisation's read path ([ADR 0008](../adr/0008-unity-catalog-read-surface.md)). Each consumer reads from the system built for its need:

| Consumer | Reads through |
|---|---|
| Architects browsing components, relationships, owners and risks | Ardoq |
| Analysts, BI and data teams | The Unity Catalog views `v_catalog_items`, `v_sources` and `v_sync_runs`, via a SQL warehouse or Power BI |
| Other workspaces or partners | Delta Sharing of those views |
| Applications such as portals, ServiceNow, CI checks and the mobile app | This API |
| Operators starting syncs, purges and restores | This API |

The API keeps:
- operations, and the jobs they create
- lookups that applications depend on, with a contract that outlives table changes: sources, catalog items, sync run results, evidence, data quality exceptions, and the rotations of an application with their compliance ([ADR 0033](../adr/0033-active-site-and-host-rotation-attestation.md)). A rotation names the signed `site_rotation` envelope that proves it, and that envelope is read by its ID with `sync.read`; every other evidence ID still needs `intel.read`, and is refused alike whether or not it exists. The views behind these collections are still to be verified on a live warehouse (Runbook 31, ADR 0033)
- the client aggregates

It does not offer browse or reporting collections. A request for one is answered with a view or a Databricks SQL query, not a new endpoint.

## Design rules

The API follows eight design patterns. The contract test enforces each one.

| # | Pattern | Rule | Enforced by |
|---|---|---|---|
| 1 | Resource-oriented design | Paths are plural nouns under `/api/v1/`. No path segment starts with a verb. Actions are modelled as resources that get created: `POST /sync-runs`, `POST /jobs/{id}/cancellation`, `POST /workspaces/{id}/purges`. GET never takes a body. | `TestResourceOrientedDesign` |
| 2 | Predictable pagination | High-volume or frequently written collections use signed keyset cursors. Small, stable collections use `offset`/`limit`. A collection accepts one mode only, and the other mode's parameter is rejected. | `TestPaginationAndQuerying` |
| 3 | Advanced querying | Every collection accepts `limit`, `sort` and `fields`, plus `field[op]=value` filters. | `TestPaginationAndQuerying` |
| 4 | Idempotent operations | Every POST, PUT, PATCH and DELETE requires `Idempotency-Key`, with no opt-out. This covers pure computations (`manifest-validations`, `exposure-checks`) as well. | `TestIdempotency`, `TestMandatoryKeys` |
| 5 | Client-specific aggregation | `/mobile/dashboard` and `/web/operations-overview` are separate BFF resources. | `TestClientAggregation` |
| 6 | API gateway readiness | Authentication, rate limiting, request IDs and security headers run as middleware ahead of any handler. Handlers receive only a verified `Principal`. | `tests/test_api_gateway.py` |
| 7 | Asynchronous task processing | Heavy operations return `202` with `Location: /api/v1/jobs/{job_id}` and `Retry-After`. | `TestAsynchronousJobs` |
| 8 | Backward-compatible versioning | `/api/v1/` in the URI, the additive evolution rules below, and `Deprecation`/`Sunset` headers. | `TestVersioning` |

## Headers

| Header | Direction | Rule |
|---|---|---|
| `Authorization: Bearer <token>` | Request | Required everywhere except `/healthz` and `/readyz`. Takes a Microsoft Entra ID access token (RS256). |
| `Idempotency-Key` | Request | Required on every unsafe method. 1-255 characters from `[A-Za-z0-9_-]`; a UUID v4 is recommended. |
| `X-Request-Id` | Both | Optional on the request. It is echoed back only if it matches `^[A-Za-z0-9._-]{8,64}$`; otherwise a UUID replaces it. Quote it when reporting a problem. |
| `If-None-Match` | Request | Used by the BFF endpoints. A matching ETag returns `304`. |
| `Location` | Response | On every `202`. Points to the job to poll. |
| `Retry-After` | Response | On `202`, non-terminal job polls (2 s), in-flight duplicates (1 s) and `429`. |
| `Idempotency-Replayed: true` | Response | The response is a stored replay of an earlier request with the same key. |
| `RateLimit-Policy`, `RateLimit` | Response | Quota and remaining requests. Syntax follows draft-ietf-httpapi-ratelimit-headers: `"default";q=600;w=60` and `"default";r=599;t=60`. |
| `Deprecation`, `Sunset`, `Link; rel="deprecation"` | Response | Sent on deprecated operations (RFC 9745, RFC 8594). |
| `Cache-Control: no-store` | Response | The default. The mobile dashboard sends `private, max-age=15` instead. |

## Idempotency

The key is scoped to the caller (`client_id:subject`), the method, the path and the key itself. Two callers can therefore never see each other's responses. The request fingerprint is a SHA-256 over the method, path, query, content type and body. Records are kept for 24 hours (`ARDOQ_API_IDEMPOTENCY_TTL_SECONDS`).

| Situation | Response |
|---|---|
| No key on an unsafe method | `400 idempotency-key-missing` |
| Malformed key | `400 idempotency-key-invalid` |
| Body over the limit (1 MiB default) | `413 payload-too-large` |
| First use of the key | Executes. Any final status below 500 is stored. |
| Same key and payload while the first request is still running | `409 idempotency-request-in-progress` with `Retry-After: 1` |
| Same key and payload after the first request completed | The stored response, with `Idempotency-Replayed: true` |
| Same key with a different payload | `422 idempotency-key-reused`, plus the audit event `idempotency.key.reused` |
| First request ended in 5xx, raised, or was cancelled because the client disconnected | The claim is released, so a retry with the same key executes again. |
| The idempotency store is saturated or cannot be reached | `503 idempotency-store-full` or `idempotency-store-unavailable` as a problem response; nothing executes. |

Store a `4xx` and replay it: a `409 sync-already-running` replays as a 409 until the key expires. A client that wants to try again after a conflict sends a new key, because it is a new logical operation.

Each replica must share one store, so multi-replica deployments set `ARDOQ_API_REDIS_URL` (TLS `rediss://` only). Without it the service uses an in-memory store and logs a warning at start-up. That store is correct only for a single process.

## Querying

```
GET /api/v1/sources/azure/catalog-items
    ?region[in]=westeurope,northeurope
    &last_seen_at[gte]=2026-10-01T00:00:00Z
    &stale[eq]=false
    &sort=-last_seen_at,name
    &fields=id,name,region
    &limit=100
```

| Element | Grammar |
|---|---|
| Filter | `field[op]=value`. Filters combine with AND. Each parameter may appear once. Unknown fields or operators return `400 invalid-query`. |
| Operators | Strings: `eq ne in nin prefix contains`. Integers and date-times: `eq ne in nin gt gte lt lte`. Booleans: `eq`. `in` and `nin` take 1-100 comma-separated values. |
| Values | Date-times must be RFC 3339 with an offset. A value may be at most 256 characters. |
| `sort` | Comma-separated sortable fields, with `-` for descending, at most five. `id` is always appended as a tiebreaker, so the order is total. |
| `fields` | Comma-separated fields. `id` is always returned. |
| `limit` | Cursor collections: 1-200, default 50. Offset collections: 1-100, default 50. |
| `offset` | Offset collections only, 0-10 000. |
| `cursor` | Cursor collections only. Use `pagination.next_cursor` exactly as returned. |

**Cursors.** A cursor is `base64url(payload).base64url(HMAC-SHA256)`. The payload holds the last row's sort values and a fingerprint of the collection's path, the filters and the sort. The server rejects a cursor that has been edited (`400 invalid-cursor`) or that is replayed against a different query or a different collection (`400 cursor-mismatch`). Keyset pagination translates to `WHERE (k1, k2, id) > (:a1, :a2, :a3)`, so pages stay stable when rows are inserted mid-walk. Its cost does not grow with depth.

**Choosing a mode.** Catalog items, jobs, backups and evidence use cursors: they are large or written continuously. Sources use offsets: they hold tens of rows, change rarely, and a `total` is useful there.

## Envelopes and errors

Successful responses use one shape:

```json
{
  "data": [{"id": "azure-item-00017", "name": "vm-payments-01"}],
  "meta": {"request_id": "9b2e1d77-0c4f-4a8e-8d31-6f1e2d3c4b5a", "api_version": "v1"},
  "pagination": {"limit": 50, "has_more": true, "next_cursor": "eyJ2Ijox...Qm9n"}
}
```

Errors are RFC 9457 problem details, served as `application/problem+json`. RFC 9457 obsoletes RFC 7807 and keeps its format. Clients should switch on `code`, which is stable, never on `title`. A `500` never contains exception text; the `request_id` ties it to the server log.

```json
{
  "type": "urn:problem:ardoq-sync:sync-already-running",
  "title": "A conflicting operation is already running",
  "status": 409,
  "detail": "Poll the running job; retry after it finishes.",
  "instance": "/api/v1/sync-runs",
  "code": "sync-already-running",
  "request_id": "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
  "links": {"running_job": "/api/v1/jobs/job_7d3f0c2a9b8e4f1a0c2d3e4f5a6b7c8d"}
}
```

| Code | Status | Meaning |
|---|---|---|
| `unauthenticated` | 401 | Missing, malformed, expired or otherwise invalid token. Comes with `WWW-Authenticate`. |
| `insufficient-scope` | 403 | The token lacks the operation's scope. Scopes are read from `scp`, a space-separated string, and `roles`, a list of strings; a claim in any other shape, or a non-string role, grants nothing. |
| `forbidden` | 403 | A resource rule, such as cancelling someone else's job. |
| `not-found` | 404 | No such resource. |
| `method-not-allowed` | 405 | The path exists but not with that method. |
| `invalid-query`, `invalid-cursor`, `cursor-mismatch` | 400 | The query grammar or cursor was rejected. |
| `idempotency-key-missing`, `idempotency-key-invalid` | 400 | See [Idempotency](#idempotency). |
| `idempotency-request-in-progress` | 409 | See [Idempotency](#idempotency). |
| `idempotency-key-reused` | 422 | See [Idempotency](#idempotency). |
| `sync-already-running`, `workspace-operation-in-progress`, `operation-in-progress`, `engine-busy` | 409 | A conflicting job is running: the first three name a job of the same kind, `engine-busy` an operation of another kind or an active run of the sync job. `links.running_job` points to it when it is an API job. |
| `job-not-cancellable` | 409 | The job has already finished. |
| `ardoq-publishing-off` | 409 | The deployment publishes to no Ardoq environment (`ARDOQ_API_PUBLISH_TARGET` is `none`, ADR 0072), and the request is for something done in Ardoq. Nothing was read from or written to Ardoq; a retry answers the same. |
| `validation-failed` | 422 | The body failed validation. `errors[]` lists each field. |
| `unknown-source`, `confirmation-mismatch` | 422 | A business rule rejected the request. |
| `payload-too-large` | 413 | The body is over the limit. |
| `rate-limited` | 429 | Wait the number of seconds in `Retry-After`. |
| `idempotency-store-full`, `idempotency-store-unavailable` | 503 | The store is saturated or unreachable. Retry with the same key. |
| `internal-error` | 500 | Unexpected. Quote the `request_id`. |

## Jobs

```
POST /api/v1/sync-runs            -> 202, Location: /api/v1/jobs/job_7d3f...
GET  /api/v1/jobs/job_7d3f...     -> 200 {"status": "in_progress", "progress": {"percent": 49}}, Retry-After: 2
GET  /api/v1/jobs/job_7d3f...     -> 200 {"status": "completed", "result": {...}}
```

| Status | Terminal | Next states |
|---|---|---|
| `pending` | No | `in_progress`, `cancelled` |
| `in_progress` | No | `completed`, `failed`, `cancelled` |
| `completed`, `failed`, `cancelled` | Yes | None |

- **Polling.** Poll no faster than `Retry-After`. Terminal responses carry no `Retry-After`.
- **Failures.** A failed job carries `error.code` and a sanitised `detail`.
- **Cancellation.** `POST /jobs/{id}/cancellation` cancels a `pending` job at once. In production an `in_progress` job cancels its Databricks run only while that run is still queued; a run that has started finishes, because stopping a purge or a push midway is worse than completing it. A run cancelled in Databricks after a cancellation was requested ends the job `cancelled`, even when another replica resumed it; one cancelled with no request fails it with `databricks-run-cancelled`.
- **Who may cancel.** Only the requester or a `workspaces.admin` caller.
- **Concurrency.** Only one engine operation is active at a time, whatever its kind, because every operation runs as the same Databricks job over the same state. A job takes the key of its kind (sync, its workspace, the IriusRisk migration, enrichment) and the shared `engine` key in the step that creates it, so two requests sent together cannot both start. A request of the same kind as the active job returns 409 `sync-already-running`, `workspace-operation-in-progress` or `operation-in-progress`; a request of another kind returns 409 `engine-busy`, or `sync-already-running` on the sync and resync routes. In production no operation starts while the Databricks sync job has an active run, scheduled or requested, with the same codes and a link when the running job is an API job.
- **Durability.** In production jobs live in Redis. A worker holds a running job under a 60-second lease that it renews every 20 seconds, whatever the poll interval; if the replica dies, another replica claims the job and reattaches to the same Databricks run, because the job ID is the run's idempotency token. Every change a worker makes carries its lease token and is refused once that token no longer holds the lease, so a worker that outlived its lease cannot end the job another replica resumed. A job is stored and queued in one transaction, and a job that never ends expires, with the keys it holds, 7 days after its last change.
- **Results.** A completed operation reports `databricks_run_id` and echoes its request (`sources`, `workspace_id`, `kind`, `target`, `environment` or `providers`); per-source counts are in the `v_sync_runs` view.
- **Default sync.** `POST /sync-runs` without `source_ids` sends an empty `sources` parameter, so the engine runs every source it has enabled, tree-only sources included, and reconciles links. With `source_ids`, each must be enabled.
- **Enabled sources.** In production a source is `enabled` when the engine's newest run listed it in `v_enabled_sources`; item and stale counts still come from `v_sources`. Until a run has published its enabled sources (the first run after an upgrade), a source with catalog rows counts as enabled.
- **Environments.** Purges, deletions and archives cover every configured Ardoq environment, PROD first and alone. A restore acts on one environment: the optional `environment` (1-10) in the request, or PROD. A priority the engine has not configured fails the job with `databricks-run-failed`.
- **Job types.** Each runs one `ardoq-sync --operation` of the sync job ([ADR 0011](../adr/0011-complete-the-api-operations.md)):

  | Job type | Route | Operation |
  |---|---|---|
  | `sync_run` | `POST /sync-runs` | `sync` |
  | `source_resync` | `POST /sources/{id}/resyncs` (native-delta sources only) | `resync` |
  | `workspace_backup` | `POST /workspaces/{id}/backups` | `backup` |
  | `workspace_archive` | `POST /workspaces/{id}/archives` | `archive` |
  | `workspace_restore` | `POST /workspaces/{id}/restores` (purgeable workspaces) | `restore` |
  | `workspace_purge` | `POST /workspaces/{id}/purges` (purgeable workspaces) | `purge` |
  | `workspace_deletion` | `POST /workspaces/{id}/deletions` (purgeable workspaces) | `delete` |
  | `iriusrisk_migration` | `POST /iriusrisk-library-migrations` | `iriusrisk_migrate` |
  | `intel_enrichment` | `POST /intel-enrichments` | `intel_enrich` |
- **Audit.** The worker emits `job.completed`, `job.failed` and `job.cancelled`.

## Backend-for-frontend

`GET /api/v1/mobile/dashboard` returns, in one call of under 2 KiB, what an on-call phone screen shows:

- the latest sync
- up to three active jobs
- failures in the last 24 hours
- stale items
- exploited exposures
- the source count

Without it, the phone would need five round trips. The response sends a weak `ETag`. Clients revalidate with `If-None-Match`, and an unchanged dashboard costs a `304` with no body. The response also sends `Cache-Control: private, max-age=15` and `Vary: Authorization`. Exploited exposures are the components the newest threat-intel evidence links to an exploited vulnerability, or `null` before any is published.

`GET /api/v1/web/operations-overview` is the desktop counterpart. It returns more detail per call, because a wide screen shows more at once: each Ardoq environment with its drift status and last push, the last ten sync runs (scheduled ones have no `job`), the risk-policy summary, and exposures by exploitation state. The last two are omitted until the evidence they come from has been published. The overview is built at most once every 15 seconds and shared by the requests that arrive meanwhile; when a build fails, the same error is answered for 5 seconds before another build is tried.

## Gateway and service responsibilities

| Concern | Azure API Management (production) | Service middleware (`api/gateway/`) | Domain handlers (`api/service/`) |
|---|---|---|---|
| TLS termination, routing, `/api/v1` to backend revision | Yes | No | No |
| JWT validation (signature, `iss`, `aud`, `exp`) | `validate-azure-ad-token` on every operation except the two probes | Repeated as defence in depth (`GatewayAuthMiddleware`); signing keys fetched with a 5 s timeout and at most one refetch per 60 s for an unknown key ID | Receive a `Principal` only |
| Rate limiting | `rate-limit-by-key`, per token subject | `RateLimitMiddleware` (local and test parity; per-caller buckets counted per replica, at most 100,000) | No |
| Health probes | `GET /healthz` and `GET /readyz` are operations of their own, served without a token and limited per client address | Public paths | `api/service/health.py` |
| Request ID | Forwards `X-Request-Id` | `RequestIdMiddleware` validates or generates it | Read from state |
| Security headers | Optional | `SecurityHeadersMiddleware` | Override only `Cache-Control` where documented |
| Idempotency | No | `IdempotencyMiddleware` | Never see duplicates |
| Scope and resource authorisation | No | No | `require_scopes`, plus ownership rules |
| Business rules, jobs, data access | No | No | Yes |

The middleware order, outermost first, is request ID, security headers, authentication, rate limit, idempotency. Authentication runs before idempotency, so the key is always scoped to a verified caller. Rate limiting runs before idempotency, so replays count against the quota.

## Versioning and evolution

The URI carries the major version (`/api/v1/`). Everything else evolves additively inside v1.

**Changes allowed in v1:**
- new resources, operations, or optional query parameters with defaults
- new optional request fields
- new response fields
- new filter operators or sortable fields
- new problem `code` values
- new values of open enums such as `JobType`
- new links

**What clients must do:**
- ignore unknown response fields and unknown values of open enums
- follow `links` and `Location` instead of building URLs
- treat cursors and IDs as opaque
- switch on problem `code`

### Three future changes, made additively

**1. Changing a data type: `CatalogItem.region` becomes structured.** Multi-cloud placement needs a cloud, a region and a zone, not a single string.

- Add `location: {cloud, region, zone}` as a new field next to `region`, and add filters `location_region` and `location_zone`.
- `region` keeps its type and is still populated from `location.region`.
- Clients that use `fields=` only receive `location` if they ask for it.
- Mark `region` with `deprecated: true` in the schema. It keeps working for the life of v1.
- **Not allowed:** changing `region` from a string to an object, which breaks every existing parser.

**2. Splitting a resource: per-source results move out of the sync-run job.** A sync over many sources produces per-source counts that are too large for `Job.result`.

- Add the cursor collection `GET /api/v1/sync-runs/{id}/source-results`, and the link `links.source_results` on the sync run and its job.
- `Job.result` keeps its existing summary fields (`sources`, `items_extracted`, `upserts`, `deletes`) with the same meaning.
- **Not allowed:** removing fields from `Job.result` or changing its shape.

**3. Deprecating a field: `Source.feature_flag`.** It exposes an internal LaunchDarkly key that clients should not depend on.

- Add `enablement: {enabled, reason}` and mark `feature_flag` `deprecated: true`.
- Responses from `/sources` send `Deprecation: @<unix-time>` (RFC 9745) and `Link: <https://.../docs/api#deprecations>; rel="deprecation"`.
- The field keeps its value until v1 itself is retired. `Sunset` (RFC 8594) is sent only once a v2 replacement exists and the retirement date is fixed.
- **Not allowed:** returning `null` or removing the field in v1.

### When `/api/v2/` is unavoidable

A change needs v2 when a request that a v1 client already sends, and that conforms to the v1 contract, would get a different, incompatible result. Specifically:

1. Removing or renaming a path, method, field, query parameter, header, or problem `code`.
2. Changing a field's type, format, units, meaning, or nullability: a response field becoming nullable, or a request field becoming required.
3. Adding a required request field, parameter or header, or tightening validation of input that v1 accepts today. Examples are a shorter `maxLength`, a narrower pattern, or a lower `limit` maximum.
4. Adding a value to a closed enum the client must handle. `JobStatus` is closed, so a new `paused` status needs v2. `JobType` is open, so a new job type does not.
5. Changing the status code, pagination mode, default sort, or cursor format of an existing operation, in a way that invalidates cursors clients hold.
6. Weakening a guarantee clients rely on: idempotency retention below 24 hours, a synchronous result becoming asynchronous, or a stricter scope for an existing operation.

Security fixes are the one exception: they may tighten validation in v1, with a changelog entry.

When v2 ships, v1 and v2 run side by side as separate APIM revisions. v1 responses then send `Deprecation` and a `Sunset` at least 12 months out. v1 is retired only after its traffic, as observed in APIM analytics, reaches zero or the sunset date passes.

## Failure-mode review

### 1. Double submit: two identical requests 10 ms apart

A mobile client on a flaky network retries `POST /api/v1/sync-runs`. Both requests carry `Idempotency-Key: 3f0e8a52-...` and the body `{}`. `TestDoubleSubmitRace` in `tests/test_api_idempotency.py` reproduces this with the first handler held open.

| t (ms) | Request A | Request B |
|---|---|---|
| 0 | Authenticated, rate-limited. Body read, fingerprint `F` computed. Store key `K = sha256(caller, POST, /api/v1/sync-runs, key)`. | No request yet. |
| 0.3 | `acquire(K, F, 60 s)`. Redis: `SET K {fingerprint: F, token: T1, response: null} NX PX 60000` succeeds. The handler starts and creates the job. | No request yet. |
| 10 | Still running. | The same gateway steps give the same `F` and `K`. |
| 10.3 | Still running. | `SET ... NX` fails, because A holds the claim. `GET K` returns `response: null` with fingerprint `F`, so the outcome is in flight. |
| 10.4 | Still running. | The fingerprints match, so B gets `409 idempotency-request-in-progress` with `Retry-After: 1`. Nothing has executed. |
| ~12 | The handler returns `202` with job `job_7d3f...`. A Lua compare-and-set replaces the claim with the stored response, but only if `token == T1`. The TTL becomes 24 h. | Waiting. |
| ~1010 | Done. | B retries with the same key. `SET NX` fails, and `GET` returns a stored response. B gets the same `202` and job ID, with `Idempotency-Replayed: true`, plus a fresh `X-Request-Id` and fresh `RateLimit` headers. |

The guarantees come from these properties of the implementation:

- **Exactly one winner.** The claim is atomic: Redis executes `SET NX` as a single command, and the in-memory store holds an `asyncio.Lock`. `test_concurrent_acquires_have_exactly_one_winner` fires 50 concurrent acquires and asserts one winner.
- **Why 409 instead of waiting.** Making B wait would hold a connection and a worker for as long as A runs. The idempotency-key draft gives 409 for concurrent use, and `Retry-After` tells the client when to come back.
- **A different body.** If B's body differs from A's, the fingerprint differs and B gets `422`, whether A is still running or finished. A key can never be reused for a different operation.

The edge cases behave as follows:

| Case | Outcome |
|---|---|
| A fails with 5xx, raises, or is cancelled because its client disconnected | A compare-and-set delete releases the claim. B's retry executes as if it were first. If A had already created the job before failing, the domain guard (one active sync) returns `409 sync-already-running` with a link to the job, so no second sync starts. |
| A runs longer than the 60 s lock | The claim expires and B can acquire it and execute. A's later `complete` fails the token check (`T1` is no longer the owner), so A cannot overwrite B's record. Handlers here only enqueue a job and return within milliseconds, so the lock (`ARDOQ_API_IDEMPOTENCY_LOCK_SECONDS`, 5-3600) has a wide margin. The sync guard still prevents a second run. |
| The same key from two different callers | The keys are partitioned per caller, so each request executes on its own (`test_keys_are_scoped_per_caller`). The business rule decides whether the second one conflicts. |
| Two replicas with the in-memory store | No shared state, so both would execute. This is why multi-replica deployments need `ARDOQ_API_REDIS_URL`, and why the in-memory store logs a warning. |
| The claim expires between `SET NX` and `GET` | The store retries the claim up to three times, then returns `503 idempotency-store-unavailable` with `Retry-After: 1`. |
| The response is larger than 1 MiB | It is not stored, and the claim is released. Only small job-acceptance responses go through this path. |

### 2. Breaking changes

The three examples and the exact v2 threshold are in [Versioning and evolution](#versioning-and-evolution). The contract test pins the parts that most often drift:

- the job status set
- the meta version
- the URI version
- the mandatory idempotency key
- the problem media type

## Configuration

| Variable | Default | Rule |
|---|---|---|
| `ARDOQ_API_JWT_ISSUER` | Required | The expected `iss`, e.g. `https://login.microsoftonline.com/<tenant>/v2.0`. |
| `ARDOQ_API_JWT_AUDIENCE` | Required | The expected `aud`. Entra ID puts the API's application (client) ID in a v2.0 token, which is what an issuer ending `/v2.0` gives; only a v1.0 token can carry the application ID URI. |
| `ARDOQ_API_JWKS_URL` | Required | Must be https and pass the URL validator. |
| `ARDOQ_API_CURSOR_SECRET` | Required | At least 32 bytes. Read from the platform's secret store; never commit it. |
| `ARDOQ_API_REDIS_URL` | Unset (in-memory) | `rediss://` only, without a query string; with `ARDOQ_API_REDIS_AUTH=password` it must carry the password. Required for more than one replica. |
| `ARDOQ_API_REDIS_AUTH` | `password` | `password`: any credentials are in the URL. `entra`: the API's Entra ID identity authenticates (Azure Managed Redis), and the URL must carry no password. |
| `ARDOQ_API_IDEMPOTENCY_TTL_SECONDS` | 86400 | 3600-604800. |
| `ARDOQ_API_IDEMPOTENCY_LOCK_SECONDS` | 60 | 5-3600. |
| `ARDOQ_API_RATE_LIMIT_PER_MINUTE` | 600 | 1-100000, per caller and per replica. API Management's limit is the one replicas share. |
| `ARDOQ_API_ENFORCE_RATE_LIMIT` | `true` | Set `false` only when APIM is the sole limiter. |
| `ARDOQ_API_MAX_BODY_BYTES` | 1048576 | 1024-10485760. |
| `ARDOQ_API_EXPOSE_DOCS` | `false` | Serves the generated schema at `/api/v1/openapi.json`. |
| `ARDOQ_API_EXPOSE_MCP` | `false` | Mounts the read-only Model Context Protocol endpoint, `POST /api/v1/mcp` (ADR 0028). Without it the path answers 404. It needs `sync.read`, and `intel.read` for exposures; it is the one POST that takes no `Idempotency-Key`, because it only reads. |
| `ARDOQ_API_HOST`, `ARDOQ_API_PORT` | `127.0.0.1`, `8080` | The bind address. The port must be 1-65535. |
| `ARDOQ_API_TRUSTED_PROXIES` | `127.0.0.1` | Comma-separated addresses or networks (CIDR) allowed to set `X-Forwarded-*`. |
| `CRIBL_INGEST_URL`, `CRIBL_AUTH_TOKEN`, `CRIBL_LOG_LEVEL` | Unset, `INFO` | Forward logs and audit events to Cribl (ADR 0006). The API reads them from its own environment and never from API Management; Terraform sets them with `forward_api_logs`, the token from a Kubernetes Secret. Without the URL, logs stay local and start-up logs a warning. |
| `ARDOQ_API_DEV_SEEDED` | `false` | `true` serves seeded data and stand-in jobs for development. Without it and without `ARDOQ_API_DATABRICKS_HOST` start-up fails, so a pod that lost its settings never serves fabricated data. Refused with `ARDOQ_API_DATABRICKS_HOST`. |
| `ARDOQ_API_DATABRICKS_HOST` | Unset (development) | The `https://` URL of a Databricks workspace on Azure, AWS or Google Cloud. Turns production mode on; the four settings below and `ARDOQ_API_REDIS_URL` are then required. |
| `ARDOQ_API_DATABRICKS_CLIENT_ID`, `ARDOQ_API_DATABRICKS_CLIENT_SECRET` | Unset | The OAuth client ID and secret of a service principal of the workspace. Set together or not at all. Unset, an Azure workspace takes the pod's own identity; a workspace outside Azure needs both, and start-up fails without them. |
| `ARDOQ_API_SYNC_JOB_ID` | Production only | The Databricks job that runs `ardoq-sync --operation`. Start-up fails unless its `max_concurrent_runs` is 1. |
| `ARDOQ_API_SQL_WAREHOUSE_ID` | Production only | The SQL warehouse used to read the consumer views. |
| `ARDOQ_API_UNITY_CATALOG_SCHEMA` | Production only | `<catalog>.<schema>` holding `v_sources`, `v_enabled_sources` and `v_catalog_items`. |
| `ARDOQ_API_CANONICAL_GOLD_SCHEMA` | Optional, production only | `<catalog>.<schema>` of the canonical Gold layer holding `vw_data_quality_exceptions`; the schema may begin with digits, as `04_gold_architecture` does. Unset, `GET /api/v1/data-quality-exceptions` lists nothing (ADR 0023), and neither do `GET /api/v1/site-rotations` and `GET /api/v1/site-rotation-compliance`, which read `vw_fact_app_site_rotations_current` and `vw_app_site_rotation_compliance` there (ADR 0033). `GET /api/v1/applications/{application_key}/review-pack` reads twenty-eight views there and answers 404 `review-pack-not-configured` without it (ADR 0078). |
| `ARDOQ_API_SERVING_STORE` | `warehouse` | Production only. `warehouse` reads the views through the SQL warehouse. `lakebase` reads their copy in Lakebase Postgres and the warehouse whenever the copy cannot be vouched for (ADR 0057, Runbook 32); it needs the `ARDOQ_API_LAKEBASE_*` settings below and the SQL warehouse settings above. Any other value stops the start. The MCP server follows the same setting. |
| `ARDOQ_API_LAKEBASE_HOST`, `ARDOQ_API_LAKEBASE_ENDPOINT` | Required with `lakebase` | The host of the Lakebase endpoint, and its resource name, `projects/<project>/branches/<branch>/endpoints/<endpoint>`, which the hourly database credential is minted for. |
| `ARDOQ_API_LAKEBASE_ROLE` | Required with `lakebase` | The Postgres role the API connects as: the application ID of its service principal. It must hold `USAGE` on the copy's schema and `SELECT` on each served table, and must not be able to write, itself or through a role it is a member of; the API checks both and reads the warehouse otherwise. |
| `ARDOQ_API_LAKEBASE_SCHEMA` | Required with `lakebase` | `<catalog>.<schema>` the synced tables are registered in. The schema is also the Postgres schema that holds the copy. |
| `ARDOQ_API_LAKEBASE_DATABASE` | `databricks_postgres` | The Postgres database that holds the copy. |
| `ARDOQ_API_LAKEBASE_MAX_AGE_SECONDS` | 93600 | 60-2592000. A copy whose oldest table last read its source longer ago than this is not served. |
| `ARDOQ_API_WORKSPACE_IDS` | Empty | Comma-separated Ardoq workspace IDs the API may back up and archive; at most 100. Purgeable workspaces are included. Any other ID returns 404. |
| `ARDOQ_API_PURGEABLE_WORKSPACE_IDS` | Empty (no destructive operations) | Comma-separated Ardoq workspace IDs the API may also purge, delete and restore; at most 100. Any other ID returns 404. |
| `ARDOQ_API_PUBLISH_TARGET` | `ardoq` | `ardoq` or `none`; any other text stops the start. `none` is a deployment that publishes to no Ardoq environment (ADR 0072): a workspace purge, deletion, restore, backup or archive, the IriusRisk library migration and `GET /api/v1/ardoq-readiness` answer `409 ardoq-publishing-off` with the reason, and no job is created. A sync and every other read go on. Terraform sets it from `publish_target`, the value the engine's `PUBLISH_TARGET` is written from. |
| `ARDOQ_API_JOB_POLL_SECONDS` | 15 | 5-300. How often a running job polls its Databricks run. |
| `ARDOQ_API_REVIEW_PACK_SECONDS` | 60 | 5-300. How long the views are given to answer one review pack (ADR 0078); past it the reads are stopped and the answer is a 504 `review-pack-timed-out`. |

With `ARDOQ_API_SERVING_STORE=lakebase` the API holds no database password: it asks the workspace for a one-hour credential as the same Databricks identity, in the reading of the copy's state and never under a request, keeps it in memory and connects with `sslmode=verify-full`, against a named file of certificate authorities (`SSL_CERT_FILE`, or the operating system's), as a role that can only read. Its pods must reach port 5432 of the endpoint. `ARDOQ_API_LAKEBASE_PASSWORD` and `PGPASSWORD` are refused at start-up.

Production authenticates to Databricks, and with `ARDOQ_API_REDIS_AUTH=entra` to Redis, with `DefaultAzureCredential`; on AKS that is the pod's workload identity. The identity needs `CAN_MANAGE_RUN` on the sync job, `CAN_USE` on the SQL warehouse, and `USE CATALOG`, `USE SCHEMA` and `SELECT` on the consumer views. It needs no APIM, Ardoq or source credentials.

## Deployment

`infra/terraform/` deploys the API to AKS, publishes it in API Management with Entra ID token validation and a per-caller rate limit on everything under `/api/` (the two probes are public and limited per client address), and sets every setting above ([ADR 0010](../adr/0010-provision-with-terraform-on-aks.md), Runbook 15). The image is built from the repository's `Dockerfile` and deployed by digest. Pods run as UID 10001 with a read-only root filesystem in a namespace that enforces the `restricted` Pod Security Standard, and accept traffic only from the ingress controller's namespace. `ardoq-sync-acceptance` checks a deployment end to end.

## Viewing the contract

```bash
python -m http.server 8000 --bind 127.0.0.1 --directory docs/api
# open http://127.0.0.1:8000/swagger.html
```

The page loads Swagger UI 5.33.1 from jsdelivr, pinned with Subresource Integrity hashes, and renders `openapi.yaml`. "Try it out" is disabled, because the viewer is documentation, not a client.

## Development and production modes

`ARDOQ_API_DATABRICKS_HOST` selects the mode ([ADR 0009](../adr/0009-run-api-operations-as-a-databricks-job.md)). Development must be asked for with `ARDOQ_API_DEV_SEEDED=true`; without either setting the API does not start. Development start-up logs a warning so the mode is never mistaken for production.

| Part | Development | Production |
|---|---|---|
| Job store and queue | In-process (`InMemoryJobStore`, `InMemoryJobQueue`) | Redis (`RedisJobStore`, `RedisJobQueue`): optimistic transactions, leases and a recovery sweep. |
| Job handlers | Stand-ins with progress and cancellation points that call nothing | Trigger and follow the Databricks sync job (`build_databricks_handlers`). |
| Data | Seeded in-memory repositories | `UnityCatalogData`: `v_sources`, `v_enabled_sources` and `v_catalog_items` through `SqlWarehouseClient`, every value a named parameter (ADR 0008). |
| Workspaces | `ws-cloud-inventory` and `ws-architecture`, both purgeable | `ARDOQ_API_WORKSPACE_IDS`; `ARDOQ_API_PURGEABLE_WORKSPACE_IDS` for purges, deletions and restores ([ADR 0011](../adr/0011-complete-the-api-operations.md)) |
| Backups, sync-run counts, evidence, environments | Seeded | The read-model views the engine publishes (`v_backups`, `v_sync_run_results`, `v_evidence`, `v_environments`; ADR 0011) |
| Exposure figures and risk policy | Seeded evidence | Derived from the newest threat-intel and architecture-policy evidence; `null` or omitted until some is published |
| Data quality exceptions | Seeded | `vw_data_quality_exceptions` in the canonical Gold schema, one row per bad-data finding without payload (ADR 0023) |
| Store the reads come from | In-memory; `GET /api/v1/serving-status` says `memory` | The SQL warehouse, or with `ARDOQ_API_SERVING_STORE=lakebase` a copy of the views in Lakebase Postgres with the warehouse behind it. `GET /api/v1/serving-status` says which answers, how old the copy is and why the warehouse answers when it does ([ADR 0057](../adr/0057-serve-the-api-from-a-lakebase-copy.md)). |
| Idempotency store | In-memory unless `ARDOQ_API_REDIS_URL` is set | Redis (TLS); Azure Managed Redis with Entra ID when deployed by Terraform. |

## References

- RFC 9457, Problem Details for HTTP APIs (obsoletes RFC 7807).
- RFC 9745, The Deprecation HTTP Response Header Field.
- RFC 8594, The Sunset HTTP Header Field.
- draft-ietf-httpapi-idempotency-key-header-07, The Idempotency-Key HTTP Header Field.
- draft-ietf-httpapi-ratelimit-headers-10, RateLimit header fields for HTTP.
- OpenAPI Specification 3.1.0.
