# 0029. Read FINOS CALM through the manifest validator, carry enterprise data in decorators, and map controls to the CCC catalogue

- **Status:** Accepted
- **Date:** 2026-12-03

## Context

The Architecture-as-Code source read a schema version 1 or 2 manifest or a
modular C4 repository (ADR 0017), and refused every other key. Teams
that author in FINOS CALM, the Common Architecture Language Model, could not use
it: their files carry `$schema`, `nodes`, `unique-id`, `relationships`, `flows`
and `controls`. The banks that adopt CALM also adopt the FINOS Common Cloud
Controls (CCC) catalogue for the controls those files cite.

Three properties of the platform constrain how CALM can be read:

- Ardoq upserts a component by its name in the workspace. CALM names an element by its
  `unique-id` and treats the name as display text, so a rename would make a new
  component and leave the old one, with its survey answers and scenarios, to
  age out over the 7-day grace period.
- Reading an architecture is offline: a pull-request job runs unmerged input
  and makes no network request (ADR 0025). CALM documents are full of URLs.
- Policies are plain values. CALM's own policy
  tooling uses Rego.

## Decision

- **One validator.** A CALM document or bundle is projected onto the same
  schema version 2 manifest a modular repository is folded into, then validated
  by `ArchitectureAsCodeConnector.parse_manifest`. Every consumer of
  `ParsedManifest` (policy engine, drift, diagrams, canonical staging, exposure
  check, MCP inspection) works on CALM with no path of its own. What the
  manifest cannot hold (the CALM release, flows, controls by element, the files
  URIs resolved to) travels beside it on `ParsedManifest.calm`.
- **Detection.** A file whose document carries `$schema` is CALM and passes
  only with `https://calm.finos.org/release/1.2/meta/calm.json` or
  `https://calm.finos.org/release/1.3/meta/calm.json`. A schema version 2
  manifest never carries `$schema`, so no existing file reads differently. A
  directory holding `architectures/` is a CALM bundle; one that also holds a C4
  element section is refused as ambiguous.
- **CALM's keys, closed.** The loader accepts the keys CALM defines and refuses
  every other, also on nodes and relationships, which CALM leaves open.
  Structure is checked in code: no meta-schema is vendored and no JSON Schema
  library is added.
- **Offline URIs.** Every `$schema`, `requirement-url`, `config-url`,
  `definition-url`, `detailed-architecture`, `required-pattern` and decorator
  `target` resolves by string matching or path containment: a pinned
  identifier, a CCC control URI of the pinned release, a URL listed in
  `controls/pinned-urls.json` with the local document that stands for it, or a
  relative path to a file inside the source's root with no symlink on the way.
  Anything else fails, and nothing is fetched. A document's `$id` and its `adrs`
  are labels: each must be an `https` URI or a relative path, and none is
  resolved.
- **A fixed C4 table.** `network` is an InfrastructureNode; a node others are
  `deployed-in` is a DeploymentNode, as is a custom-typed node holding runtime
  nodes; `actor`, `system` and `ecosystem` are Context; any other node is a
  Container, Component or Code by its `composed-of` parent. An `actor` is a
  `Person` and is not external unless a decorator says so. `connects` and
  `interacts` become `Uses` references, flows add `Flows To` references between
  the containers their transitions connect, and interfaces stay declarations on
  their node. A flow is drawn as a Mermaid sequence diagram beside the C4 views.
- **Decorators carry enterprise data.** Four decorator types are read, each
  with a closed `data` key list that maps onto schema version 2 keys:
  `ardoq-sync/governance`, `ardoq-sync/runtime`, `ardoq-sync/security` and
  `ardoq-sync/pattern-binding`. A decorator of any other type is skipped and
  logged once per type: only its `unique-id`, its `type` and any `$schema`
  (under a pinned CALM release) are checked, and it fails the source only when
  its `unique-id` is malformed or names another element, or its `$schema` lies
  outside the pinned releases. Two decorators setting one key on one element fail; a
  reference type applies only to `connects` and `interacts` relationships. The
  architecture files stay plain CALM for FINOS tooling.
- **A static CCC catalogue.** `src/ardoq_sync/architecture/calm_controls.py`
  pins the CCC core release v2025.10 (`CCC.Core.CN01` to `CN11` and `CN13` to
  `CN16`; the release has no CN12). Node controls imply NFRs: CN01 encryption
  in transit, CN02 encryption at rest, CN04 monitoring, CN08 multi-zone and
  CN14 backup retention from its configuration. A contradiction with a declared
  NFR fails on any node. On a runtime node the implied NFRs are declarations
  that `nfr-resiliency` trusts, and only CN02, CN08 and CN14 are compared with
  what a provider reports, by the drift check; on any other node they are
  published and no rule reads them. A control is therefore declared, not
  enforced, unless a check compares the capability it maps to.
- **Evidence names what was compared.** Each capability a check compares maps
  to one CCC control (authentication to CN05 as well as the five above). A
  violation's `cccControlIds` are the controls of the capabilities it found
  missing; the report's are those of every capability compared, passed or
  failed; `declaredCccControlIds` lists every control the CALM model declares,
  checked or not. A resiliency drift finding carries its capability's control,
  and the `v_evidence_drift_findings` and `v_evidence_policy_violations` views
  gain a `ccc_control_ids` column. No Rego is evaluated.
- **Renames by component ID.** Each element carries its `unique-id` in the field
  `calm_unique_id`, published as `CALM_Unique_ID`. Before the name-matched
  upsert, each Ardoq environment renames in place, by its own component ID, a
  component whose `unique-id` moved to a new name, only when the workspace's
  field model is readable and lists the field as writable on the component's
  type, exactly one component from this source carries the ID, and the new name
  is free once the plan's other renames are made. The renames of a plan go in
  one batch, so chains and swaps keep every component; a component of the
  source whose `unique-id` the model no longer declares gives up the name in
  exchange for the renamed element's old one, and ages out under it. A
  component of the source that carries another `unique-id` and keeps a node's
  name is left to the upsert, which takes it over, and that is audited as
  `ardoq.calm.name_taken_over`. Otherwise the upsert and the
  grace period apply as before. A component of another publisher carrying the
  ID is logged, audited as `ardoq.calm.foreign_carrier` and left alone.
- **A failed rename holds the push.** When the primary environment's rename
  request fails, or a rename is pending that cannot be planned because the
  workspace's field model cannot be read, the tree is not pushed that run and
  its orphan marks are kept, since the rename may still have been made and a push by name would then
  make a second component; the next run plans the rename again. The
  secondaries are left alone and recorded as drifted. A name renamed away is
  marked as an orphan even when the run's push then fails or its deletion
  breaker trips, so an environment that could not rename still deletes it
  after the grace period.
- **Bounded reading.** At most 5 MiB a file, 50 MiB and 5,000 files a bundle, 10
  directory levels; across all the documents of a source, 10,000 nodes, 50,000
  relationships, 1,000 flows and 100,000 flow messages; 1,000 transitions a
  flow and 1,000 `adrs` a document. A decorator's `fields` and `nfr` hold at
  most 100 keys each, and the decorators of a source set at most 1,000,000
  element keys. A policy exception without an element is copied to each node a
  decorator names only while the source holds at most 10,000 exceptions. A `composed-of` cycle fails in the model, before
  any walk up the parents.

## Consequences

- The modules are `calm_controls.py`, `calm_model.py`, `calm_decorators.py`,
  `calm_projection.py` and `calm_loader.py` under `src/ardoq_sync/architecture/`,
  in that dependency order, and `src/ardoq_sync/sync/calm_identity.py` for the
  rename. The connector's dispatch grew by under 25 lines.
- `CALM_Unique_ID` exists in a workspace only once its owner adds the field.
  Until then no rename runs and renames behave as before.
- The rename fails closed. The update by component ID is the request the
  contract tests confirm for `description` and `parent`; that it also changes a
  `name` has not been confirmed against a live tenant. If Ardoq refused it, the
  workspace's tree would not be pushed while the refusal lasts, and
  `aligner.calm_rename.failed` would say so each run; removing
  `CALM_Unique_ID` from the component types turns renaming off. Removing
  `calm_unique_id` from the published attribute registry does not, since the
  default mapping is merged back in. A duplicate component is judged worse than a held push.
- A CALM pattern (a JSON Schema with `prefixItems` and `const`) is not read; the
  role-bound reference patterns of ADR 0012 stay the pattern mechanism, bound
  through the pattern-binding decorator.
- A CCC control the platform cannot verify against a provider field is recorded
  and implies nothing; a mapped capability with no verified field is listed as
  not observable, never as compliant.
- The pull-request gate treats `examples/calm-architecture` as a repository
  root and asks for a `Policy change:` line when a security decorator changes,
  or when any decorator is deleted or cannot be read, since either may drop a
  risk or an exception.
- FINOS publishes its own CALM MCP server, `@finos/calm-mcp`, for authoring and
  validating CALM against the meta-schemas. `ardoq-sync-mcp` stays the read-only
  view of what this platform reads and publishes; the two answer different
  questions and neither replaces the other.

## Note, 2026-12-03: confirmed against a non-production Ardoq tenant

The in-place component rename by ID and `CALM_Unique_ID` custom-field round-trip
were confirmed by manual test against a non-production Ardoq tenant by the
platform owner. This closes the statement above that changing a component's
`name` by ID had not yet been confirmed against a live tenant.
`tests/test_contract_ardoq.py` (`TestCalmRenameContract`) remains skipped in CI
unless sandbox credentials are configured.

## Note, 2026-12-04: what changed after the decision, and what is not yet shown

Two edits of 2026-12-03 rewrote the Decision and the Consequences in place. They
are undone above, so the record reads as it was decided, and what they meant to
say is here.

- The published CALM 1.2 and 1.3 meta-schemas are now kept, byte for byte, under
  `schemas/calm/` with their SHA-256 sums.
  `tests/test_calm_example.py` checks the sums and validates the example against
  them. The decision that structure is checked in code, with no JSON Schema
  library at run time, is unchanged: the copies are test material.
- A decorator's `$schema` may be
  `https://ardoq-sync.internal/calm/decorator/v1/<type>.json` or the published
  `https://calm.finos.org/release/1.3/meta/decorators.json`, with or without the
  pointer to its decorator definition. The address the edit of 2026-12-03 gave,
  under `/schemas/calm/1.2/decorator/`, was never in the code.
- A decorator file may hold an array of decorators. That is this platform's
  extension; the published schema defines one object.
- Renames go as atomic batches of at most 5,000 updates, target first, and a
  swap or cycle that does not fit one batch fails the workspace before a request
  is sent.
- The note of 2026-12-03 records the platform owner's manual test. The
  repository holds no output of that test, and `TestCalmRenameContract` is
  skipped without sandbox credentials, so the confirmation is still to be
  repeated where its result is kept. The Consequences' account of a refused
  rename stays as the behaviour if Ardoq ever refuses one.

## Note, 2026-12-27: the rename is not proven

The note of 2026-12-03 is not evidence as this repository now uses the word
([ADR 0081](0081-say-what-is-proven-and-on-which-record.md)): it names a manual
test whose result was not kept. A rename in place by `_id` and the round trip of
`CALM_Unique_ID` are therefore still to be shown on an Ardoq tenant, by
`TestCalmRenameContract` in `tests/test_contract_ardoq.py`, and no document may
call them proven before that. The checks this repository does record are those
of November 2026 ([the list](../evidence.md#the-checks-on-an-ardoq-tenant)).

## Note, 2026-12-29: no check has run on an Ardoq tenant

Nothing in this repository has been run against an Ardoq tenant. The note of
2026-12-03 is withdrawn, and so is the last sentence of the note above: the
checks of November 2026 it points at were not run against one either and are
taken off the list
([ADR 0081](0081-say-what-is-proven-and-on-which-record.md)).
