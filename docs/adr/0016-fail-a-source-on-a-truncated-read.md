# 0016. Fail a source on a truncated read

- **Status:** Accepted
- **Date:** 2026-11-20

## Context

Earlier hardening made connectors raise when a page of its inventory could not
be read, because a partial inventory reads as resources deleted: the catalog
diff ages the missing items out and the model aligner removes the missing
components after seven days. The deletion breaker catches a drop of more than
20% in one run, not a smaller one.

A review found reads that still returned part of the inventory as the whole of
it:

- Azure, OCI, Ansible, GitHub, Collibra, IriusRisk and the Entrio full catalog
  stopped at their page limit and kept the pages read, with a warning at most.
- Ansible stopped at a `next` link to another host, and kept what it had.
- Collibra and Ansible took a page that was not the expected JSON shape as
  empty, or failed outside the connector's error handling.
- AWS dropped a resource whose `Properties` could not be parsed.
- Ansible skipped its job templates on any failure, not only on a refused
  token.

## Decision

- **A read is whole or it fails.** A failed or malformed page, a pagination link
  to another host and a page limit reached raise `APIError`, so the source fails
  for that run: it pushes, deletes and stages nothing.
- **A record is never dropped for a field.** A resource with an unreadable field
  is kept without it.
- **Optional parts degrade only on a refusal.** Ansible job templates are
  skipped when AWX answers 401 or 403. Dependabot alerts, which only enrich
  repositories, are kept all or none.
- **A run says what it lost.** `run.complete` carries `failed_sources`, so
  monitoring can alert on a run that finished without some of its sources.

## Consequences

- An estate larger than a connector's page limit fails its source on every run
  until the limit is raised, instead of syncing part of it and deleting the
  rest. The limits are in section 18 of the capability reference.
- A source whose token loses access to job templates still syncs its hosts; one
  whose AWX is down for part of a run syncs nothing that run.
- New connectors follow the same rule: the VMware connector bounds each kind of
  item at 50,000 and fails beyond it.

## Notes

- **2026-11-20.** A second review applied the rule to the reads it had missed:
  Ardoq's own collections and workspace list, GitHub contributors and
  `package.json`, VMware lists of 4,000 items or more, AWS and GCP listings
  without a bound, Entrio responses of another shape and the IriusRisk
  libraries. A record without its identifier is skipped and counted rather
  than kept: it cannot be told from any other such record, whereas a record
  with an unreadable field still is one, and is kept without the field.
- **2026-12-01, a tree that did not reach Ardoq.** A source whose read was whole
  but whose tree Ardoq refused, or whose tree could not be built, was still
  committed: its catalogue became the next run's baseline, its stale markers
  aged, and it was published to Unity Catalog and the canonical model as
  synced. It is now treated as a source that did not finish: the markers are
  restored, the catalogue is not committed and nothing of it is published that
  run. A source a deletion breaker held back is, for the same reason, left out
  of Bronze, the canonical model and cross-workspace link reconciliation, since
  the read that tripped the breaker may be partial.
