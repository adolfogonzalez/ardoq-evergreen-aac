# 0044. Retire a flag that is on by default once turning it off protects nothing

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

The sync read 47 feature flags. Thirty-nine were off by default: opt-ins to a
source, or to behaviour that needs a licence, a credential or a table a
deployment may lack. Eight were on by default, which makes each a kill switch.

A kill switch costs a second code path. The path is tested and documented,
and with the default no run takes it. Two of the eight had off states that no
longer protected anything:

- `feature.model_tree.enabled`. Off, a source that builds a tree reached Ardoq
  as flat catalogue components instead. No report, viewpoint, link or readiness
  check works on those. A tree push is already held back by the deletion
  breakers and can be made without alignment through the aligner's own flag.
- `feature.multi_url_sync.enabled`. Off, only the primary Ardoq environment was
  delivered to. The lower environments went stale without being recorded as
  drifted, and the catch-up of the deletes they missed was off as well. Which
  environments exist is already configuration.

## Decision

1. A flag is retired when it is on by default and turning it off no longer
   protects anything. Off protects when it stops requests to an outside
   service, stops a destructive change in Ardoq (a delete, an emptied field, an
   alignment), or stops a source being read.
2. Retiring a flag removes its constant, the branch it guarded and its rows in
   the guides, and keeps the enabled behaviour. The changelog names the flag
   and says what a deployment that had it off now gets.
3. `feature.model_tree.enabled` and `feature.multi_url_sync.enabled` are
   retired. Model trees and their links are pushed in every run. Every
   configured environment is delivered to after the primary, and a drifted one
   is caught up.
4. Six flags stay on by default, each because off still protects:
   `connector.azure.enabled` and `connector.entrio.enabled` (a source),
   `feature.entrio_cleansing.enabled` (calls to an outside service),
   `feature.model_aligner.enabled` (the aligner reading and changing a
   workspace), `feature.aligner_orphan_deletion.enabled` (deletes) and
   `feature.clear_unsourced_fields.enabled` (emptied fields).
5. A flag that is off by default is not retired by this rule. The feature that
   makes its behaviour the default decides.
6. `tests/test_feature_flags.py` lists the on-by-default flags with their
   reasons and fails when the configuration guide names another, and fails
   when a retired key is defined or named in the package.

## Consequences

- Two fewer branches in the run, in `src/ardoq_sync/sync/manager.py`,
  `src/ardoq_sync/sync/manager_handoff.py` and
  `src/ardoq_sync/sync/multi_client.py`, and two fewer rows to read.
- A deployment that had either flag off gets the default behaviour from the
  release that carries this record. A key left in LaunchDarkly is not read and
  can be archived.
- To stop delivery to a lower environment, its URL and token are removed from
  the configuration.
- A new flag that is on by default must be added to the test with the reason
  it is kept.

## Alternatives considered

- **Retire every flag that is on by default.** Rejected: four stop a
  destructive change or an outside call, and two switch a source.
- **Keep both as emergency brakes.** Rejected: neither off state was safe to
  use in an emergency. One filled workspaces with flat components; the other
  let environments drift unrecorded.
- **Retire the aligner's flag too.** Rejected: off still stops the aligner, and
  is the way to push a tree while an alignment fault is looked into.
