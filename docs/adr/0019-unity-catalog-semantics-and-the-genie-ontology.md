# 0019. Describe every published relation in Unity Catalog, and model a governed Genie ontology over it

- **Status:** Accepted
- **Date:** 2026-11-22

## Context

The platform publishes three Unity Catalog surfaces: the catalog and run views
of `UNITY_CATALOG_SCHEMA` (`sync/unity_catalog.py`), the API's read model in the
same schema (`sync/read_model.py`), and the canonical model's Gold tables and
redirect views (`canonical/gold_reconciliation.py`). None of their columns
carried a comment, no relation declared a key, and the evidence envelopes were
one JSON string per row in `v_evidence`. Databricks Genie writes SQL from what
Unity Catalog says about a relation, so over these surfaces it had to guess what
a column means, how tables join, how to count an entity that merges retired, and
where a drift or policy finding lives inside an envelope. The stakeholder
dashboards in Ardoq need the same answers in plain words for four audiences:
the Architecture Review Board, product owners, business owners and the C-suite.

## Decision

- **One glossary per surface, applied as comments.** Every column the platform
  publishes is described once: `COLUMN_COMMENTS` for the canonical and Gold
  relations, `READ_SURFACE_COLUMN_COMMENTS` for the catalog, run and read-model
  views, `EVIDENCE_VIEW_COLUMN_COMMENTS` for the typed evidence views. A relation
  whose column has no entry fails when its module loads, and comment text is a
  SQL literal checked when declared (no quote, backslash or control character,
  at most 1,000 characters), so no runtime value reaches statement text.
- **Refresh by fingerprint.** `ALTER VIEW ... AS` keeps a view's grants, which is
  why the platform never uses `CREATE OR REPLACE`, but it also drops the view's
  comments. `store/uc_semantics.py` therefore keeps a SHA-256 of a relation's
  body and comments in the table property `ardoq_sync.semantics_sha256`: a view is
  created with `CREATE VIEW IF NOT EXISTS`, and only when the fingerprint differs
  is it altered, commented with `COMMENT ON` and fingerprinted last. A run in the
  steady state costs one `CREATE VIEW IF NOT EXISTS` and one `SHOW TBLPROPERTIES`
  per view, and a view whose comments failed is refreshed again on the next run.
- **Informational keys, with the foreign keys `NORELY`.** `canonical_entity` gets
  `canonical_entity_pk (enterprise_entity_id) RELY`: the platform mints each ID
  once. The facts get `NOT ENFORCED NORELY` foreign keys on their entity IDs to
  it. `RELY` would let the optimizer drop a join on the assumption that every
  fact's entity exists, and Task 4 quarantines entities whose facts Task 5 still
  keeps, so a query could return rows naming an entity the parent does not hold.
  A key `information_schema.table_constraints` already lists is not added again.
- **Typed evidence views.** `v_evidence_drift_findings`,
  `v_evidence_policy_violations` and `v_evidence_threat_exposures` explode the
  arrays of the `architecture_drift`, `architecture_policy`, `threat_intel` and
  `threat_intel_partial` envelopes into one typed row per finding, each row
  carrying its envelope's ID, time, digest and signature flag, so a finding can
  always be traced to the signed evidence it came from. Tests build each envelope
  with the code that writes it and fail if a view reads a field no producer
  writes, or a category its writer does not file under.
- **Governed metric views.** Task 5 refreshes `mv_enterprise_risk_posture`,
  `mv_pattern_and_resiliency_conformance` and `mv_estate_and_provenance_health`
  over `vw_canonical_entity_current`; the read model publisher refreshes
  `mv_platform_sync_slo` over `v_sync_run_results`. Each counts what its comment
  says it counts (one row per current entity, active ones unless stated), and
  composes ratios with `MEASURE()` of declared measures. The YAML is version 1.1,
  which needs Databricks Runtime 17.2 or later; synonyms and display names need
  17.3. A warehouse that refuses metric views is logged and audited, and the data
  is published as before.
- **Describing never fails publishing.** Comments, keys and metric views describe
  published data rather than being it: a failure to apply them is audited as
  `unity_catalog.semantics.failure` and never fails a publish or Task 5. Refreshing
  a view's body still raises as it did.
- **The ontology is code, and runs nothing.** `canonical/genie_ontology.py` holds
  the four metric views, the vocabulary (C4 levels, the canonical model's entity
  classes from `CLASS_RULES`, drift kinds and exploitation states, each with
  synonyms and the condition it means), the guardrails, and one Genie space per
  persona as the `serialized_space` (version 2) that `databricks genie
  create-space` takes. `python -m ardoq_sync.canonical.genie_ontology` prints the
  specification, a space or a metric view's YAML; an operator creates the spaces.
  Each filter is one condition and each word names one condition, so C4 `Context`
  and the `SOFTWARE_SYSTEM` class are one filter, and "infrastructure node" means
  the class, which includes AWX hosts, not only the C4 level.
- **Grants are stated, not assumed.** Genie runs every query with the asking
  user's own Unity Catalog permissions, so each space states the grants its
  readers need (`USE CATALOG`, `USE SCHEMA` and `SELECT` on each source) and names
  as restricted the two exposure objects, which ADR 0015 keeps for
  exposure reader groups.
- **One exception to ADR 0015's separation.** Canonical modules never
  name the read surface, so the canonical job cannot change it. The ontology is
  the one canonical module that does, because the persona spaces span both
  surfaces; it runs no statement, and the canonical job takes only its Gold
  metric views. `tests/test_canonical_compatibility.py` enforces both.

## Consequences

- The first publish after the upgrade alters every view once and comments it;
  later runs alter only views whose body or comments changed.
- The read schema gains three typed views and one metric view, and the Gold
  schema three metric views. Terraform grants none of them to a reader group:
  each persona group needs the grants its space states, and a product owner group
  sees exposures only if it is also an exposure reader group.
- A warehouse that refuses the YAML (version 1.1 needs Runtime 17.2, synonyms and
  display names 17.3) has no metric views and audits one
  `unity_catalog.semantics.failure` per metric view per publish; the views,
  comments and keys are unaffected.
- `MAX_SPACE_TABLES` is 30, the `serialized_space` limit, below the 50 objects a
  space can hold through the UI.

## Notes

- 2026-11-22: Terraform now grants each persona group what its space reads, and product owner groups are exposure readers ([ADR 0021](0021-genie-persona-grants-and-the-canonical-signing-key.md)).
- 2026-12-28: the review board's space was created in a workspace and asked its twenty sample questions. Two answers were wrong as stated: it found no shadow drift, because it asked for the element of each finding and a shadow finding has none, and it gave the evidence behind an impact as how sure the impact is. One query named a column that is not there, and others left out what the view says beside its rows. The space now holds an example query for each of these questions, tested on the views, the drift view says that a shadow finding names no element, and every space is told that an answer without rows is no finding that there is none. Asked again over a larger estate, it left out the applications the internet reaches by one resource while others were not read, and called connections that were never looked for looked for; both questions have an example that says it. A generated answer can still be wrong, the sentence beside right rows more often than the rows: the views are the record, and an answer shows the query it came from.
