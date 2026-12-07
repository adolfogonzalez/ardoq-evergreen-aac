# 0012. Govern solutions against a reference pattern library

- **Status:** Accepted
- **Date:** 2026-11-07

## Context

The policy engine checks each element on its own merits. It cannot express the
expected shape of a solution (its roles, the relationships between them and a
resiliency baseline), and drift could compare only hand-written resource
properties, so a model could pass CI while the running estate was single-zone.

## Decision

- **A pattern library.** Reference patterns are one-file JSON documents in a
  reviewed directory, `--patterns` on the policy engine, the pull-request gate
  and the drift CLI, and the `REFERENCE_PATTERNS_PATH` named value at run
  time. APIM holds the path, not the patterns. A change to the library re-checks
  every architecture source in the gate.
- **Explicit role bindings.** A `Context` element declares `implementsPattern`
  with `roleBindings` (element to role). Conformance is a set of lookups over
  those bindings, linear in their size; the engine never searches the model for
  a matching subgraph, which is NP-complete and gives errors that cannot name
  the intended element.
- **Fail closed.** A solution whose pattern is missing, or a run without a
  library, fails `pattern-conformance`; drift in the sync runtime stops when the
  configured library cannot be read.
- **No relaxing critical elements.** For pattern-bound elements that are tier 1
  or named by a critical-impact risk, `nfr-resiliency` checks multi-zone and
  encryption whatever its configuration, and only an exception naming the
  element waives a failure.
- **Verified telemetry only.** Drift reads resiliency from provider fields
  checked against the provider's documentation (`resiliency_evidence.py`).
  Connectors keep those fields only, bounded, never key material. A declared
  capability the inventory cannot show is listed as not observable, never as
  compliant.
- **Severity decides failure.** A resiliency finding on a node hosting a
  tier 1 element, an element named by a critical-impact risk, or a tier 1
  pattern role is high and counts for `--fail-on-drift`; others are medium and
  reported only.

## Consequences

- Patterns are governed once and shared by every repository that uses them.
- Cloud Control may omit RDS properties, Cosmos DB continuous backup has no
  retention field read here, GCP default disk encryption is not a field, and
  OCI reports one availability domain per resource: these stay not observable
  until a connector records verified evidence.
- Patterns extend one parent and may only tighten it, so conformance to a
  child implies conformance to every ancestor; a parent cannot be tightened
  past its children without raising them too.
- Each result carries a resiliency score and an effective RTO, published to
  Ardoq with the conformance status. A minimum-score gate was not added: every
  failed resiliency check is already an error unless waived.

## Notes

- **2026-11-16.** A policy's `patternsDir` is resolved against its architecture
  repository's root, not the working directory, must stay inside the
  repository and may pass through no symlink. A library shared by several
  repositories is passed with `--patterns` or `REFERENCE_PATTERNS_PATH`, which
  an operator sets, not a policy file.
