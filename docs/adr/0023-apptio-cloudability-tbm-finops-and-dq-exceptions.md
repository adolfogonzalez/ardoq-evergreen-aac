# 0023. Bring Apptio and Cloudability TBM costs into the canonical model, and report bad data as exceptions

- **Status:** Accepted
- **Date:** 2026-11-22

## Context

Apptio and Cloudability allocate IT spend on the Technology Business Management
(TBM) taxonomy: cost pools, IT towers and sub-towers, against cost centers and
business units. The enterprise feeds those allocations into a ServiceNow table
whose rows name, besides the amounts, the CI, cloud resource or dog-tag the cost
belongs to. Spend no one owns is the finding FinOps cares about most, so a cost
row the platform cannot allocate must be kept, not dropped.

The six data quality dimensions (ADR 0020) scored sources but said nothing about
the dog-tag, the CSDM life cycle or the CMDB, and a score tells an owner that
something is wrong without telling them what to fix.

## Decision

- **TBM costs through ServiceNow.** With `SERVICENOW_TBM_COST_TABLE` set, the
  ServiceNow connector reads the cost rows (each column from its name or its
  `u_` name; amounts, keys and the CI by their stored value, names as
  displayed) and the sync stages them as `<token>-finops`. They are derived
  data, as exposures are, so they skip Bronze.
- **Task 1 checks every row.** `canonical/finops.py` replaces the run's rows of
  the source in `finops_costs_clean`, kept 35 days. A row with a malformed
  fiscal period (`YYYY-MM`, `YYYY-Qn` or `FYYYYY-Pnn`), currency (ISO 4217),
  amount, commitment coverage (0 to 100), TBM taxonomy or dog-tag is quarantined
  in `quarantine_items` under the source name with `-finops` appended, with one
  of `FINOPS_FAILURE_REASONS`. TBM names differ between taxonomy versions, so
  only their structure is checked: a sub-tower needs a tower, a sub-pool a pool,
  and no name holds a control character.
- **Task 5 allocates every row or keeps it unallocated.**
  `fact_entity_finops_costs` holds one row per cost record of each source's
  latest batch, allocated to the entity of its CI, else of the cloud resource it
  names, else of the Business Application or Technology Product its dog-tag
  names. A row none finds keeps a null entity and `is_unallocated`. The current
  entity is reconciled through the merge redirects as the other facts are, rows
  are kept 400 days after a run last reported them, and a NORELY foreign key
  names `canonical_entity`. `vw_fact_entity_finops_current` resolves the entity
  when queried in plain ANSI SQL, and `mv_finops_tbm_posture` governs spend,
  budget, variance, unallocated spend and share, rightsizing savings and
  commitment coverage, with the currency a dimension: amounts are summed per
  currency. Both are certified in all four Genie spaces, with CSDM and TBM
  vocabulary, and granted in Terraform.
- **Six dimensions, extended.** Completeness expects what an entity's CSDM class
  needs (a Business Application its `APMnnnnn`, life cycle and TBM tower; a
  Technology Product Model its `TRMPnnnnn`, life cycle stage and tower; an
  Infrastructure CI the `APMnnnnn` it supports). Validity counts malformed
  dog-tags, invalid life cycle pairs and the source's cost rows. Uniqueness
  counts business keys two records hold. Consistency adds the dog-tags and the
  TBM tower to the agreement check, and referential consistency: a dog-tag must
  name an active application or product, and a CI's `APMnnnnn` must name an
  application its CMDB relationships reach, when they reach one. Accuracy scores
  Discovery CIs naming a resource of a provider whose connector has records.
  Timeliness adds Discovery CIs seen within `CANONICAL_STALE_DISCOVERY_DAYS`
  (default 14) and cost rows reported by the latest run of a recent month.
- **One exception per finding.** `vw_data_quality_exceptions` lists, without any
  payload, one row per finding under fifteen anomaly codes, each with its DAMA
  dimension, severity, source, record, entity, dog-tag, field, a summary and a
  remediation. Untracked cloud resources are reported only once ServiceNow has
  records. Task 5 audits and signs the counts by code and dimension, and
  `v_evidence_data_quality` shows them. Task 5 writes the findings once a run to
  `fact_data_quality_exceptions`, and the view reads that table: a page of the
  API scans one table instead of re-running the fifteen-code union over every
  cleansed table. The view's owner reads the table, so the grant below is
  unchanged.
- **An API for the findings.** `GET /api/v1/data-quality-exceptions` lists them,
  through `ARDOQ_API_CANONICAL_GOLD_SCHEMA`. This narrows the rule of
  ADR 0015 that the canonical model grants the API identity nothing:
  the identity gets `USE SCHEMA` on Gold and `SELECT` on this one view, which
  holds no payload, and nothing else in the canonical layers.

## Consequences

- A run whose cost table returned no rows stages nothing, so Task 5 keeps the
  last batch's rows until Task 1's retention removes them, and they stop counting
  as timely.
- The dimension SQL moves to `canonical/dq_dimensions.py` and the typed evidence
  views to `sync/evidence_views.py`, keeping every module below 1,000 lines.
- Data quality scores fall for sources whose resources carry no dog-tag. That is
  the intent: the remediation broadcasts (ADR 0020) ask the owners to tag them.

## Note, 2026-11-23

A cost now follows the record it was allocated through. Each fact keeps that
record (`allocated_source_system`, `allocated_source_record_id`), and Task 5 and
`vw_fact_entity_finops_current` resolve the entity from that record's crosswalk
row first, then through the merge redirects. So when a steward splits the record
away, its past costs move to the split-off entity, including costs no batch
delivers again. Facts written before the record was kept get it from their
batch's cleansed cost row while Task 1 still holds it; older ones keep resolving
through the redirects alone. The service owner chose this over leaving past costs
where they were booked.

## Note, 2026-12-04

A cost row is kept 400 days after a run last reported it, as decided. For a
time the retention statement also deleted every cost row of a source whose read
returned nothing; that clause is removed, so an empty read deletes nothing and
the rows age out. The statement no longer nests a subquery in a `DELETE`, which
Delta refuses; that it runs on a warehouse is to be verified there.
