# 0031. Fill the default registries, stamp posture on components, and govern Ardoq readiness by blueprint, audit and signed evidence

- **Status:** Accepted
- **Date:** 2026-12-05

## Context

The platform reads fifteen sources and pushes their trees to fifteen Ardoq
workspaces in up to four environments (ADR 0018). What it reads covers the
fourteen use cases an enterprise architecture practice runs in Ardoq:
application and technology portfolio, capability realisation, C4 traceability,
pattern conformance, cloud hosting and drift, integration, data lineage, risk,
vulnerability exposure, resiliency, cost, AI governance and owner attestation.
Five things still needed a person:

- The built-in registries were small. A handful of node types and 21 attributes
  had a default; everything else fell back to one component type or was not
  published until an operator wrote a registry. A published registry is an API
  Management named value of at most 4,096 characters, too small for fifteen
  workspaces.
- Drift, dog-tag hygiene and AI governance posture were reported elsewhere (the
  drift report, Unity Catalog, the API). An Ardoq dashboard or Broadcast can
  only filter on a component's own fields.
- The connectivity check read the reference types of up to four workspaces. It
  did not check component types, fields, survey fields or reports, and nothing
  found the workspace IDs an Ardoq organisation generated.
- The platform could not read an Ardoq report, so nothing confirmed that a
  stakeholder report exists or returns rows.
- The backlog still counted thirteen workspaces and ten reference types.

Three properties of the platform constrain the answer:

- A field is sent only where the workspace's model has it on the component's
  type, and a field that survey answers fill is never written (ADR 0024).
- The API and the MCP server hold no Ardoq token (ADR 0011, ADR 0028).
- Ardoq's developer guide, read on 2026-12-05, documents reading workspaces,
  workspace context, models and reports through REST API v2. No Ardoq tenant
  was available to this work.

## Decision

- **Ardoq is read, and written only through the batch endpoint.** The platform
  does not create workspaces, custom fields, surveys, broadcasts, viewpoints or
  dashboards through the API. A workspace owner sets those up once, from a
  blueprint the platform generates, and an audit confirms the result. No
  undocumented v2 endpoint and no v1 write endpoint is called.
- **The defaults are complete, and they are names.**
  `src/ardoq_sync/default_registries.py` holds a component type name for every
  node type with a closed vocabulary that a connector emits, a depth default
  for each source whose resource types are open, and a field name for every
  attribute the sources carry. `RegistryManager.DEFAULT_TYPE_REGISTRY` and
  `DEFAULT_ATTRIBUTE_REGISTRY` are those tables. The mapper's rules are
  unchanged: a published entry wins; a name the workspace's model lacks falls
  back to `ARDOQ_FALLBACK_COMPONENT_TYPE_ID` with a warning; a default field is
  withheld while the workspace's fields are unknown. A default type is a name,
  so without a model that lists the workspace's types the component takes
  `ARDOQ_COMPONENT_TYPE_ID`, with one warning naming the unresolved names. A
  field only a default maps to is the sync's own only on the components of a
  source that carries it: there it is emptied once the source stops supplying
  it, and a field of the same common name (`Location`, `Vendor`) kept by hand
  on any other component is left alone. The sources of a field are the ones
  whose connectors or enrichers can write it: the technology product fields on
  every source the product catalogue classifies, and the portfolio and cost
  keys (business unit, department, environment, criticality, sensitivity, cost
  center and the TBM placement) on the six sources whose resources carry a
  free-form tag or label map, so a tag that is removed empties its field. A tag
  named for any other key is written while it is there and left alone when it
  goes; publishing a registry entry for it makes the field the sync's on every
  component. Tests derive these sources from the connectors and the catalogue.
  A test builds the list of emitted types
  from the connectors' own constants, the helpers they pass a type to and the
  tables they loop over, and fails when one has no default.
- **Posture is a registry source.** `src/ardoq_sync/sync/posture.py` gives a
  runtime-bound architecture node a `drift_status` (`In Sync`, `Phantom`,
  `Configuration Drift`, `Resiliency Drift`, `Not Observable`) and a
  `drift_summary`, from the same comparison the drift report makes, run on the
  trees the sync itself read. It gives each taggable node a `dog_tag_status`
  (`Valid`, `Missing`, `Malformed`) and each AI component an
  `ai_governance_posture` (`Shadow AI Candidate`, `Unapproved AI`,
  `High Risk Review`, `Governed`). A cloud AI product is a shadow candidate
  only in a run whose ServiceNow tree holds AI records and none of them names
  it among its runtime bindings; the ServiceNow tree is therefore pushed before
  the other sources. In a run whose ServiceNow tree was not pushed or holds no
  AI record, no resource is a candidate, so a `Shadow AI Candidate` an earlier
  run set is emptied, and set again by the next run that pushes the inventory:
  shadow AI is never reported from what this run did not read. An element's AI
  governance declaration also offers
  `ai_guardrails_required` and `ai_human_in_the_loop` as booleans (Checkbox
  fields) and `declared_aigf_controls` as text. Each posture is stamped after
  the Bronze copy and never over a field the node already carries. Each is offered to the registry
  like any other attribute, so it reaches a component only where the workspace
  owner created the field, and is cleared under ADR 0024 when it no longer
  applies. No flag gates it. A manifest may not set a posture field itself. A
  posture that cannot be worked out is given to no node of the tree, is logged
  and audited as `posture.failed`, and its fields keep the values Ardoq holds
  rather than being emptied; the source is still pushed. Only the posture step
  marks a field so: a manifest may not set the mark, the step drops one a node
  arrives with, and the mapper keeps no field through it but a posture field.
- **Reports are read through three documented requests.**
  `src/ardoq_sync/sync/ardoq_reports.py` lists report definitions, reads one and
  runs one with `keyFormat=key`, which every page of the run carries. A next link
  is followed only on the environment's own host; a page that is not a 200 of the
  documented shape, or a read past the page limit, raises `ArdoqReportError` and
  returns nothing. The readiness audit lists the reports and checks that each
  expected one exists once. It does not run them: a report with nothing to show
  for a period is not a gap, so whether one returns rows is not judged.
- **One pure catalogue.** `src/ardoq_sync/architecture/ardoq_use_cases.py` holds
  the fourteen use cases with their surveys, broadcasts, viewpoints, dashboards
  and reports; `src/ardoq_sync/architecture/ardoq_blueprint.py` derives what
  each workspace needs from the default registries, with each reference type's
  expected name, and builds the blueprint;
  `src/ardoq_sync/architecture/ardoq_judgement.py` judges a workspace context
  and a report list against it. None imports the sync manager, a client or the
  settings: beyond the standard library and the default registries, the
  judgement shares only the mapper's field model,
  `src/ardoq_sync/sync/field_model.py`, which imports nothing but the JSON type
  guards. So the bootstrap script, the engine, the API and the MCP server use
  the same requirements, and a field is judged writable as the mapper judges it.
  The catalogue names no backlog story: the backlog lists the use cases.
- **Three bootstrap commands, all read-only.** `--discover-ardoq` matches the
  workspace roles and reference types by exact name and prints a block for the
  parameter file; a role with no match or several is left unmapped.
  `--export-ardoq-blueprint` writes a deterministic JSON blueprint and a setup
  guide that hold no secret. `--audit-ardoq-readiness` checks every configured
  environment under its own workspace IDs and exits non-zero on a gap or an
  environment it could not verify. A role with no workspace configured is
  `not_configured`, which is reported and is not a gap; a field no use case
  names is checked but not required. The parameter file gains
  `ardoq.readiness.workspaceNames` and `ardoq.readiness.expectedReports`, the
  latter deployed as the named value `ARDOQ_EXPECTED_REPORTS` so the engine
  looks for the same reports. `bootstrap_platform.py` imports the two modules
  that hold these commands only when one runs, and they read the catalogue from
  the checkout's `src` first, so every other command stays standard library
  only. `--verify-connectivity` checks, in each workspace it reads, the
  reference types the blueprint expects there, an unset one under the name
  the engine falls back to; the threat-intelligence types are checked in the
  GitHub and ServiceNow workspaces when threat intelligence and those sources
  are configured, since the enricher adds them to every tree it enriches.
- **Readiness is signed evidence.** `--operation ardoq_readiness` runs the same
  judgement in the engine and writes one HMAC-signed envelope of category
  `ardoq_readiness`; `v_evidence_ardoq_readiness` exposes one row per check.
  Each check carries whether it is required and the use cases that need it; a
  result keeps every check, about 400 per environment. Each environment is
  read by a worker of its own, and after its first failed request, or past the
  check's 300-second deadline, the rest of it is recorded as unreachable
  rather than retried workspace by workspace; the deadline is checked before
  each page of the report list too. What only the threat intelligence
  enrichment sends (its component types and fields, and the Affects, Targets
  and Uses reference types) is required only where a provider is enabled and
  configured, in the engine as in the bootstrap audit, so a tenant without
  threat intelligence shows no gap for it. The blueprint lists it either way.
  `feature.ardoq_readiness_audit.enabled`, default off, runs it after a sync's
  pushes, where its failure is logged, audited as `ardoq.readiness.failed` and
  cannot change the sync's result. The flag is set in LaunchDarkly, like every
  flag, and has no bootstrap parameter.
- **The read-only surfaces read the view.** `GET /api/v1/ardoq-readiness` (scope
  `sync.read`) and the MCP tool `get_ardoq_use_case_readiness` find the newest
  `ardoq_readiness` envelope from the `v_evidence` metadata and read its checks
  only through the view, with the catalogue's constants. A use case filters on
  the view's `use_cases` array as a bound parameter. The tool's counts per
  environment come from one grouped query rather than paging every check, and
  it reads through the API's data source, so both give the same answer. They
  import nothing of the engine and never call Ardoq. An envelope's `signed` is
  the read model's verdict, recorded when the envelope is first published: true
  only when its HMAC verified with a key the engine signs with. The data source
  drops an HMAC that did not, so the MCP server's evidence references agree
  with the API.

## Consequences

- A tenant built from the standard names needs no published registry; a tenant
  whose names differ publishes only the keys that differ.
- A larger default table cannot write a type or field a workspace owner did not
  create: every default goes through the checks ADR 0024 put in place.
- A workspace owner still creates fields, surveys, broadcasts and dashboards by
  hand, once per environment, from the guide. The audit finds what was missed.
- The audit checks that a field exists and is writable on its types. It does
  not check a field's type, which the workspace context was not confirmed to
  give.
- The drift status of a sync uses the inventories that run read. It can differ
  from a drift report made from an inventory folder read at another time.
- Not verified against a tenant: that the report requests answer as the guide
  describes, that the standard names match Ardoq's templates, and that the
  workspace context lists survey fields as the audit reads them. The contract
  checks in `tests/test_contract_ardoq.py` run when a tenant is configured.
