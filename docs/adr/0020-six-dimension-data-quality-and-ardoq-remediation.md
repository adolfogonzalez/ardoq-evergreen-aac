# 0020. Automated six-dimension data quality scoring, Gold scorecards and Ardoq remediation broadcasts

- **Status:** Accepted
- **Date:** 2026-11-22

## Context

Sources arrive without attributes: no owner address, an unclassified
sensitivity, an unspecified criticality, no region, no C4 level. The platform
already holds the signals (`_attr_provenance`, `quarantine_items`, the
survivorship quarantine, the crosswalk, unresolved cross-workspace links,
`STALE` tombstones) but no one figure says how good a source's data is, and
nothing in Ardoq tells an owner what to fill in. The stakeholder backlog wants
an Ardoq scorecard and a Broadcast that asks owners for what is missing
(ARDOQ-918), and a governed measure Genie can answer from.

Two boundaries shape where the work can run. The canonical job runs as its own
identity with grants only on the five canonical schemas and a secret scope that
holds none of the sync's secrets (ADR 0015), so it can neither read the read
schema, where drift findings are, nor sign evidence with the sync's
`HMAC_SALT_KEY`. And `sync/__init__.py` imports the mapper, so the mapper cannot
import the canonical model's Gold modules without an import cycle.

## Decision

- **Node stamps in the sync.** `sync/node_quality.py` scores each node the sync
  pushes on the attributes it should have: an owner address, a criticality and a
  sensitivity; a region for a cloud or VMware node and for a deployment or
  infrastructure node; a C4 level and technologies for an architecture element.
  An UNSPECIFIED criticality or UNCLASSIFIED sensitivity is a default, not an
  answer, and counts as missing. `data_quality_score` (0 to 100),
  `data_quality_status` (`Complete`, `Incomplete` from 50, `Critical Gap` below)
  and `missing_required_fields` are `ATTRIBUTE_REGISTRY` sources, behind an
  extra field of the same name. An architecture repository's risks, patterns and
  technology catalogue are not scored: they describe other things and have no
  estate owner to ask. The record keys both the sync and the canonical model read
  (`REGION_KEYS`, `CRITICALITY_KEYS`, `SENSITIVITY_KEYS`) move to `models.py`, so
  the two agree and the duplicate in `sync/unity_catalog.py` goes.
- **The sync signs what it observed.** Each run, the sync writes a signed
  `data_quality` envelope: per source, the scored nodes, their mean score, how
  many are complete, incomplete or a critical gap, how many lack an owner or a
  classification, and the cross-workspace link declarations the run could not
  resolve, which each link reconciliation now returns. `v_evidence_data_quality`
  gives one typed row per source.
- **Six dimensions in Gold.** Task 5 refreshes, after the redirect views,
  `vw_data_quality_entity_scorecard`, `vw_data_quality_quarantine_summary` and
  `vw_data_quality_dimension_scores`, and `mv_data_quality_six_dimensions` over
  the last; consumer groups are granted the three views. Per source:
  - completeness: the mean completeness score of the active entities it
    contributes to, a defaulted attribute counting against it;
  - validity and uniqueness: of the records of its latest batch, the share that
    passed cleansing against those set aside as malformed, too large, without
    identity, with an invalid ID or failing the schema, and against conflicting
    duplicates. The latest batch is the latest run that cleansed or set aside one
    of its records, so a batch set aside whole scores 0, not the batch before it.
    An entity Task 4 set aside takes its records out of the valid ones and counts
    among the source's quarantined records;
  - consistency: the share of its active multi-source entities whose records
    agree on region, owner, criticality and sensitivity, each read with
    survivorship's own extraction from the records survivorship reads: a record
    gone from its source's latest batch counts only while none of its entity's
    records is still there;
  - accuracy: the share of its entities bound to a runtime resource by a declared
    architecture element whose resource was discovered, so the entity also holds
    a runtime source's record; the binding is read from the records survivorship
    reads, so one removed from the manifest no longer counts;
  - timeliness: the share of its entities that are active, not stale;
  - the overall score: the mean of the dimensions that apply, with equal weights
    named in `DIMENSION_WEIGHTS`.
  Task 5 then reads the views and audits `data_quality.evaluated`; a failed read
  is logged and never fails the task.
- **Genie.** The ontology certifies the three views, `v_evidence_data_quality` and
  the metric view, adds them to the ARB and business owner spaces and the
  metric view to the C-suite's, and adds filters for incomplete data, a missing
  owner, unclassified data and defaulted attributes.

## Design notes and trade-offs

- Accuracy is measured from declared runtime bindings, not from
  `v_evidence_drift_findings`: a Gold view the canonical job creates cannot read
  the read schema. Configuration and resiliency drift stay in the drift evidence.
- The signed envelope carries what the sync observed, not the six Gold
  dimensions: only the sync holds the signing key, and in the default `job`
  execution Task 5 runs after the sync, as another identity. The dimensions are
  audited by Task 5 instead, so neither identity's secrets widen.
- `MISSING_IDENTITY` records count against validity, not completeness: they are
  records, not entities, so they cannot lower an entity mean.
- Survivorship rule failures are reported in the quarantine summary, not mixed
  into the record ratios: they count entities, not records.
- "Skipped source-conflict candidates" and a `SKIPPED_EXCLUSION` outcome do not
  exist; uniqueness counts conflicting duplicates, and consistency compares
  attribute values without reading steward exclusions, which keep entities apart
  by design.

## Consequences

- No field reaches Ardoq until `ATTRIBUTE_REGISTRY` maps it; mapped, every scored
  node carries its score and the Broadcast of ARDOQ-918 can select on it.
- Most discovered cloud resources score below 100 until they are tagged with an
  owner and classification: that is the remediation the scores are for.
- The first Task 5 after the upgrade creates the views; the Terraform grants on
  them fail on an apply before that run, as the redirect views' do.

## Notes

- 2026-11-22: The canonical job now holds a signing key of its own, and Task 5 signs the six dimensions as `canonical_data_quality` evidence ([ADR 0021](0021-genie-persona-grants-and-the-canonical-signing-key.md)).

## Note, 2026-11-22

ADR 0023 extends the six dimensions with the dog-tag, CSDM life cycle, TBM and
CMDB checks, and adds `vw_data_quality_exceptions`, one row per finding.
