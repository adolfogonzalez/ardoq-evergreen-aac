# 0002. Publish threat intelligence into the architecture workspace

- **Status:** Accepted
- **Date:** 2026-10-05

## Context

Architecture reviews need to see which components run technologies that are
being exploited, and by whom. Google Threat Intelligence (GTI) and Microsoft
Sentinel hold that intelligence; IriusRisk holds design-time threat models.

The Ardoq batch client identifies reference endpoints by batch ID, and batch
IDs only resolve within the batch that defines them. A reference from a
component in one workspace to intel in a separate workspace would need the
target's Ardoq ID, which this service does not track.

## Decision

- Enrich each model tree after the existing threat engine. Components declare
  `technologies` (optionally CPE 2.3) and `knownVulnerabilities` in manifest
  schema version 2.
- Publish intel as a "Threat Intelligence" branch inside the same workspace,
  linked by configurable reference types: Vulnerability affects Component,
  Actor/Campaign/Malware targets Vulnerability, Vulnerability uses Technique.
- Merge records for the same CVE, or the same named actor, from both providers
  into one Ardoq node.
- Accept a technology match only when CPE part, vendor and product agree; label
  name-only matches as weaker.
- Never request raw indicators (IPs, domains, hashes); they belong in the SIEM.
- Fail soft: a provider error, budget exhaustion or lookup cap is logged,
  audit-logged and recorded in the evidence, and the sync continues.
- Write a signed, write-once evidence envelope for every run that checked
  components.

## Consequences

- Intel is duplicated per architecture workspace that uses it; today that is
  one workspace.
- Name-only matches can be noisy; teams should add CPEs to reduce them.
- GTI usage is bounded per run by `GTI_REQUEST_BUDGET`; runs happen only at the
  scheduled regional hours.
- Querying GTI by technology name discloses the technology stack to Google.
  This was accepted with the GTI contract and should be re-confirmed by
  security when the technology list changes materially.

## Notes

- **2026-10-06.** Runs are not limited to the scheduled regional hours. A sync
  also runs whenever `ardoq-sync` is started on demand, and will run when the
  control-plane API starts one (EA-804). Size the GTI quota for four scheduled
  runs a day plus the expected on-demand runs, each capped by
  `GTI_REQUEST_BUDGET`.
- **2026-11-16.** Threat-intelligence components that a tree no longer carries
  are now removed with the tree's orphans, but only when every enabled provider
  was asked and none reported an error, and no other connector pushes a tree to
  the same workspace: the components do not record which tree they came with.
  An enrichment limited to some of the enabled providers writes its evidence
  under `threat_intel_partial`, so the newest `threat_intel` envelope is always
  the whole picture.
