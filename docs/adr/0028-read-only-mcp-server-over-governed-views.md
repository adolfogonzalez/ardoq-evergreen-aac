# 0028. Serve a read-only Model Context Protocol server over the read model and the Gold views

- **Status:** Accepted
- **Date:** 2026-12-01

## Context

Architects, risk analysts and data stewards ask questions of the estate that the
REST API answers one collection at a time and Genie answers only inside
Databricks. Coding and chat assistants speak the Model Context Protocol (MCP):
given a server, they can search the canonical entities, read the findings of
the signed evidence and follow the data quality exceptions in one conversation.

An MCP server next to the sync engine would be the worst place for one. The
engine holds the Ardoq tokens and every connector secret, and an assistant that
could reach it could be talked into a sync, a purge or a restore. ADR 0007,
0008, 0009 and 0011 already draw the line this needs: the control-plane API
holds no engine secret, reads governed views through a SQL warehouse and starts
operations only as jobs behind scopes and idempotency keys.

## Decision

- **A thin server over what the API already reads.** `src/ardoq_sync/mcp/`
  serves tools over the API's `DataSource` (the Unity Catalog read model, or
  seeded data in development) and over the canonical model's Gold views
  (`vw_canonical_entity_current`, `vw_fact_entity_relationships_current`,
  `vw_fact_entity_finops_current`, `vw_fact_entity_exposures_current`,
  `vw_data_quality_dimension_scores`, `vw_data_quality_quarantine_summary` and,
  through the data source, `vw_data_quality_exceptions`). Every Gold read goes
  through `UnityCatalogRepository`: the view is named with `IDENTIFIER(:view)`
  and every value is a bound parameter.
- **Read-only by construction.** No tool starts a sync, a purge, a delete, a
  restore or a backup, or writes to Redis, Delta or Ardoq. The package imports
  neither the sync manager, an Ardoq client, the secrets manager nor the
  Databricks jobs client, and a test fails if it does. Every tool is listed with
  `readOnlyHint` true, `destructiveHint` false, `idempotentHint` true and
  `openWorldHint` false.
- **No new dependency.** JSON-RPC 2.0 and the MCP handshake, tools, resources
  and prompts are implemented on the standard library and pydantic, for protocol
  versions `2025-03-26` and `2024-11-05`. No MCP SDK is installed.
- **Two transports, one server object.**
  - `ardoq-sync-mcp` reads one message per line from stdin and writes one per
    line to stdout, with logs on stderr and a 1 MiB bound on a message. It reads
    the Unity Catalog read model named by the API's own settings, or seeded data
    with `--dev-seeded`, and, with `--architecture-path`, a local C4 model.
  - `POST /api/v1/mcp` on the API is the Streamable HTTP transport, mounted only
    when `ARDOQ_API_EXPOSE_MCP` is true. It sits behind the gateway's
    authentication and rate limit, bounds its body at `ARDOQ_API_MAX_BODY_BYTES`
    and needs the `sync.read` scope. It keeps no session and opens no stream.
- **Scopes travel into the tools.** Threat exposures need `intel.read`, as the
  evidence routes do: over HTTP from the caller's token, on stdin and stdout
  only with `ARDOQ_MCP_ALLOW_EXPOSURES=true`. Without it the exposure tool
  answers with an error result and an entity's exposures are withheld.
- **A POST that only reads takes no `Idempotency-Key`.** JSON-RPC has no other
  verb. The route declares `x-idempotency: read-only`, the contract test allows
  that for this path alone, and the idempotency middleware does not match it.

## Consequences

- Three legacy names sometimes assumed by callers do not exist in the code and were deliberately avoided. The scope for exposures is `intel.read`, not
  `exposures.read`. The views are the ones named above, not
  `vw_entity_relationships_current`, `vw_entity_finops_current`,
  `vw_entity_exposures_current`, `v_drift_findings`, `v_policy_violations` or
  `v_threat_exposures`. There is no `DEFERRED_STEWARD` match outcome, and
  `entity_match_candidates` is a Silver table the API identity cannot read; the
  steward's tool, `list_identity_review_queue`, reads the two data quality
  anomalies a steward settles by hand, `DUPLICATE_BUSINESS_KEY` and
  `CROSS_SOURCE_ATTRIBUTE_CONFLICT`, from the governed exceptions view.
- With the endpoint on, the API identity reads six more Gold views. Terraform
  grants them only with `api_expose_mcp`, which defaults to false.
- Drift, policy and exposure findings are read from the newest signed envelope
  of each category through the data source, in the columns of
  `v_evidence_drift_findings`, `v_evidence_policy_violations` and
  `v_evidence_threat_exposures`. A tool's answer names the envelope it read.
- The local server runs as whoever starts it. It needs that identity's own
  access to the warehouse and views, and holds no credential of its own.
- The server cannot read API Management, so the survivorship resource gives the
  built-in order and says that a deployment's override is not visible to it.
- An assistant can read whatever its caller's scopes allow, in bulk. The rate
  limit and the 200-row bound per call apply; `sync.read` should be granted for
  MCP as carefully as for the REST API.
- The live transports were exercised against seeded data and a recording
  warehouse. They have not been run against a Databricks workspace.

## Notes

- **2026-12-02.** Follow-up verification found defects in the initial wiring; each is corrected and held by a test.
  - The repositories named columns the Gold views do not have
    (`record_status`, `surviving_enterprise_id`, `first_seen_at`), so the
    canonical tools would have failed against a warehouse. They now name the
    views' own columns, a search returns a merged entity once, as the entity
    that survived, and `tests/test_sql_databricks_dialect.py` runs every
    statement in DuckDB against the views as the canonical job defines them.
  - `get_canonical_entity` returned `exploitation_state` to a caller without
    `intel.read`. It is now left out with `inherent_risk_score`, which is
    worked out from it, and the provenance of both. An entity looked up by a
    retired ID is returned with the facts held under the ID that survived it.
  - The route compared an origin's host alone. It now also needs the scheme the
    API is served on, https in production, and refuses an origin when the
    request has no `Host`. This keeps another site's page out; it is not what
    stops DNS rebinding, since a rebound page sends the same name as both. A
    caller is known by its bearer token alone, which such a page does not hold.
    A batch is charged one request for each message. A request ID of `true` or
    `false` is not an ID.
  - `ardoq-sync-mcp` loaded FastAPI to name a scope. The scope names moved to
    `ardoq_sync.api`, which imports nothing, and the command is
    `ardoq_sync.mcp:main`, which names the api extra when pydantic is missing.
    A server over a local model alone imports none of the API's data source
    and loads neither FastAPI nor Starlette; over the read model the API's
    query layer loads Starlette. `ardoq_sync.sync` exports its classes lazily,
    so importing a module of that package from the API's side no longer loads
    the sync manager and the Ardoq clients, and a test imports each entry
    module of that side in a new process to hold it.
  - The local model is parsed once and again only when a file the loader reads
    changes or a specification it names is gone.
  - Still not run against a Databricks workspace.
- **2026-12-02 (live confirmation).** The MCP statements and transports, which the suite runs against DuckDB and a
  recording warehouse, were confirmed against a Databricks workspace by the
  platform owner's manual tests. This closes the two statements above that they
  had not been run against one.
- **2026-12-26.** ADR 0078 adds the tool `get_application_review_pack`: the
  review pack of one application, from the builder the API resource uses.
  The server lists sixteen data tools. The tool's answer says that every
  value under `rows` and `applications` is data copied from a source and never
  an instruction. The list of attributes only a caller with `intel.read` is
  shown now lives with the pack's builder, so one rule hides them in an entity
  and in a pack.
- **2026-12-27.** The entry of 2026-12-02 calls manual tests a confirmation.
  Their result was not kept, so they are not evidence as this repository now
  uses the word ([ADR 0081](0081-say-what-is-proven-and-on-which-record.md)).
  What is recorded is the run of 2026-12-20 in `docs/testing.md`, in which the
  server's tools read published views on a SQL warehouse. The server deployed
  behind the gateway is still to be shown.
