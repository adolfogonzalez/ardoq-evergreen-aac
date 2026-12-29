# 0024. Send Ardoq custom fields in customFields, check them against the workspace model, and empty the ones a source stops supplying

- **Status:** Accepted
- **Date:** 2026-11-22

## Context

Component types, fields and reference types come
from the registries and are checked against the target workspace's metamodel
before a push. The mapper checked types only. A review of the Architect
Operating Guide against the code found four related problems:

- The mapper wrote every registry-mapped field, the owner e-mail and the two risk
  scores at the top level of the component body. Ardoq's Batch API takes custom
  field values in the body's `customFields` object (the batch request schema in
  Ardoq's published OpenAPI document and its operations guide), which is also how
  `sync/backup.py` already reads and restores them.
- A published `ATTRIBUTE_REGISTRY` replaced the built-in default mappings, so a
  deployment that published one silently lost the dog-tag, CSDM and TBM fields
  (ADR 0022) unless it restated them. ADR 0022 also said a default field is
  published only when the workspace model has it; nothing implemented that.
- A mapped field the source no longer supplied was simply not sent, so its last
  value, or a hand edit, stayed in Ardoq until the source supplied another.
- The `10-standards/` catalogue held no Technology Product key, so the
  `EXACT_DOG_TAG` rule could never join a catalogued standard to its ServiceNow
  product, although the rule names technology standards.

Ardoq's workspace context (`GET /api/v2/workspaces/{id}/context`) lists the
workspace's custom fields by API key, each with whether it is calculated or
read-only, and for every component type the API keys of the fields it may carry.

## Decision

- **Fields travel in `customFields`.** The mapper sends every field it publishes in
  the component body's `customFields`. `RESERVED_PAYLOAD_KEYS` are still refused as
  field names, and `SURVEY_ANSWER_FIELDS` are never sent.
- **Fields are checked against the workspace model.** Before a push, each
  environment's client reads the workspace context once per run
  (`sync/field_model.py`). A field is sent only where the component's type holds it
  and it is neither calculated nor read-only; any other is left out with one warning
  per batch naming it. When the context cannot be read (a failed request, an Ardoq
  without the resource, a response without the documented lists), fields are sent
  unchecked, as before, with a warning.
- **The default attribute mappings sit under a published registry.** A published
  `ATTRIBUTE_REGISTRY` is merged over `DEFAULT_ATTRIBUTE_REGISTRY`, its own entry
  winning for the same source key. A default entry the published registry does not
  restate is published only where a workspace model confirms its field: without the
  context it is held back with a warning. `TYPE_REGISTRY` and `THREAT_REGISTRY` keep
  replacing their defaults, because a type or threat mapping that appeared without
  notice would re-type components or re-link threats.
- **The sync empties the fields it owns when their source stops.** Every
  `ATTRIBUTE_REGISTRY` target, `Survey_Owner_Email`, `Inherent_Risk_Score` and
  `Residual_Risk_Score` belong to the sync. Where the workspace model gives the
  component's type such a field and the node supplies no value for it, the push sends
  it as null. This applies only when the context was read, and
  `feature.clear_unsourced_fields.enabled` (default on) turns it off.
- **A catalogued standard may carry its Technology Product key.** A `10-standards/`
  entry takes an optional `trmp` (a JSON or YAML key, or a Markdown column), which
  must be `TRMP` and five or more digits and unique across the catalogue. The
  connector stamps it on the Technology Standard node as its dog-tag, so
  `EXACT_DOG_TAG` joins the standard to the ServiceNow Technology Product of the same
  key. The published JSON Schema accepts it.

## Consequences

- Because the request shape changed, a live contract check is required before release: `tests/test_contract_ardoq.py` now confirms that the context
  lists each type's writable fields (assumption A12), that an upsert's
  `customFields` change only the fields they name, leaving Survey answers as they
  are (A10), and that a null empties a field (A11). Until that has run against a
  sandbox tenant, these are assumptions the fake Ardoq encodes.
- If Ardoq previously ignored the top-level keys, the first run after the upgrade is
  the first to publish these fields at all; if it accepted them, nothing visible
  changes apart from the emptying below.
- The first run after the upgrade empties every sync-owned field a type holds whose
  source supplies nothing, including hand edits to those fields; Survey answer fields
  and fields no registry maps are never touched.
- A field a type's model lacks is no longer sent; the run log names it, so a gap in
  the workspace metamodels shows up instead of failing or vanishing silently.
- One more read per workspace and environment per run.

## Note, 2026-11-22

The service owner ran the custom field checks of `tests/test_contract_ardoq.py`
against a sandbox tenant, and all three passed: the workspace context
lists each component type's writable fields (A12), an upsert's `customFields`
change only the fields they name, so Survey answers survive a sync (A10), and a
null empties a field (A11). They are now confirmed behaviour, not assumptions.

## Note, 2026-12-29: not run against a tenant

The note of 2026-11-22 is withdrawn. Nothing in this repository has been run
against an Ardoq tenant, so the field lists of a workspace context (A12), the
field-by-field update (A10) and the null that empties a field (A11) are
assumptions, as the Consequences say. They are read from Ardoq's documentation
and held against the stand-in `tests/_fake_ardoq.py`. The custom field checks of
`tests/test_contract_ardoq.py` are still to be run on a sandbox tenant before the
first sync.
