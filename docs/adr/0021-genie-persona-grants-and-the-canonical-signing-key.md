# 0021. Grant Genie persona groups in Terraform, make product owners exposure readers, and sign canonical evidence with the canonical job's own key

- **Status:** Accepted
- **Date:** 2026-11-22

## Context

ADR 0019 had each Genie space state the grants its readers need and left them to
an operator, naming the two exposure objects restricted, because specification
006 keeps exposures for exposure reader groups and the product owner space reads
them. ADR 0020 had Task 5 audit the six data quality dimensions without signing
them, because only the sync held a signing key and the canonical job runs as
another identity. The platform owner decided both: product owner groups may read
exposures, every persona grant belongs in Terraform, and the canonical job gets a
signing key of its own.

## Decision

- **Persona groups are Terraform variables.** `genie_arb_groups`,
  `genie_product_owner_groups`, `genie_business_owner_groups` and
  `genie_c_suite_groups`. Terraform's `genie_spaces` names what each persona's
  space reads, by schema, and a test holds it equal to the ontology's
  `space_grants`. Each group gets `USE CATALOG`, `USE SCHEMA` on the schemas its
  space reads and `SELECT` on exactly those objects. `databricks_grant` is
  authoritative for one principal on one object, so the Gold grants merge into the
  canonical reader grants and every group and object pair is granted once.
- **Product owner groups are exposure readers.** `canonical_exposure_groups` is
  `canonical_exposure_reader_groups` and `genie_product_owner_groups` together, so
  ADR 0015's rule that only exposure readers read the exposure view still
  holds, with product owners among them. The ontology still names the two exposure
  objects restricted, so a reader of the specification sees which grants carry
  that decision.
- **The canonical model signs with its own key.** `CANONICAL_EVIDENCE_SIGNING_KEY`
  is a key in the canonical job's own secret scope (`canonical_signing_key_key`,
  required with the job and different from its client secret and Cribl token),
  and, when the sync runs the tasks itself, an optional API Management named
  value. It is never `HMAC_SALT_KEY`. After it audits `data_quality.evaluated`,
  Task 5 writes a `canonical_data_quality` envelope signed with it: every source's
  six dimensions, entity counts and quarantine counts, the run's entity gaps and
  its quarantined records by reason. The key is kept out of the settings' `repr`.
  Without it the envelope is written unsigned, with a warning.
- **The key follows the category.** HMAC verification needs the key that signed,
  and an envelope names its category, not its key, so a verifier checks
  `canonical_data_quality` with the canonical key and every other category with
  `HMAC_SALT_KEY`. A holder of the canonical key can sign only canonical
  envelopes a verifier would accept; it signs no sync category.
- **One addition to the read surface.** The job writes the envelope under the
  sync's `DBFS_BASE_PATH`, which it may already write, so the read model publishes
  it with the other envelopes and `v_evidence_data_quality` gives one row per
  source per envelope, with the six dimensions. This is the one way the canonical
  model changes the existing read surface;
  `tests/test_canonical_compatibility.py` holds it to Task 5's category and key.

## Consequences

- Grants on Gold objects fail on an apply before Task 5 has created them, as the
  redirect views' do; grants on the read schema's typed views and metric view fail
  before the read model's first publish; metric views need Databricks Runtime 17.3.
  Apply again afterwards.
- An existing canonical job deployment must add the signing key to its scope and
  set `canonical_signing_key_key` before the next apply (Runbook 19).
- An auditor who checks HMACs holds two keys and picks by category.
- ADR 0019's statement that Terraform grants persona groups nothing, and ADR
  0020's that Task 5 signs nothing, no longer hold.
