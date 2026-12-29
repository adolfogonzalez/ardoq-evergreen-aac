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

## Note, 2026-12-20

`connector.entrio.enabled` and `feature.entrio_cleansing.enabled` stay on by
default, and neither is now enough to reach Entrio. A setting,
`ENTRIO_ANSWERS`, decides whether any request goes there, and its default is
`none` (ADR 0059): until an operator sets it to `api` no Entrio connector is
built, so the catalogue and the alerts are not read and no root name is
posted to be cleansed. The two flags keep their reasons, a source and calls
to an outside service, for a deployment that has set it. A deployment whose
tenant was read before that record sets `ENTRIO_ANSWERS=api` to keep what it
had. A cleansing that fails no longer fails its tree: the names the source
gave are pushed and a warning says so.

## Note, 2026-12-20: cleansing sends no name

A changed behaviour. The cleansing behind `feature.entrio_cleansing.enabled`
posted the name of every tree's root to Entrio's clean-names call. A root's
name is whatever its source gives it: an AWS account's number, a tenant's
name with a person's address in it, a vCenter host. `ENTRIO_NAMES_SENT` did
not govern that call, so with `ENTRIO_ANSWERS=api` those names left the
estate. They no longer do: the call is removed, and nothing in the engine
posts a name to Entrio. A root is now renamed only from the names the name
exchange already holds (ADR 0059), when an override or a fresh, single answer
of Entrio's says the root is named as a vendor, and only while `vendor` is
among the kinds `ENTRIO_NAMES_SENT` lets leave; with
`feature.entrio_name_normalisation.enabled` off nothing is renamed. A
deployment that relied on its roots being cleansed turns that flag on and
loads the portfolio.

The flag therefore no longer stops a call to an outside service. Off, it
still stops a root being renamed in Ardoq, which is why it is left as it is
here; whether that is reason enough to keep it is for a record of its own.

## Note, 2026-12-28: what off means for the aligner

`feature.model_aligner.enabled` is kept for good. Its reason in item 4, that off
stops the aligner reading and changing a workspace, is replaced: off, nothing is
removed, and a tree is still pushed through the aligner with every protection
(ADR 0088).
