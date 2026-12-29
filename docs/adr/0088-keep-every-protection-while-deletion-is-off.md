# 0088. Keep every protection while deletion is off

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

Before a model tree is pushed, the model aligner compares it with what the
workspace holds. Most of what it does protects a component: another owner's name
is qualified and not taken over, a renamed node keeps its component, an owner's
missing components wait seven days, and more than 20% missing in one run deletes
nothing.

Two flags, both on by default, stop it: `feature.model_aligner.enabled` and
`feature.aligner_orphan_deletion.enabled` (ADR 0044 gives the reason each is
kept). They were written as ways to stop deletion. Tests that ran several days
with a switch off for some of them showed these faults:

1. **The grace period ran on.** A component marked as missing before a switch went
   off kept its date. Once the switch was on again, a component missing that day
   was deleted in that same run, though no run had looked for it for weeks.
2. **Nothing said deletion was off.** No line of the log and no audit event told a
   run that deletes nothing by choice from one that found nothing to delete.
3. **With the aligner off, a tree was pushed without it.** A component of the same
   name that another source or a person had made was taken over: its fields and its
   description were replaced, and with them the line that says whose it is.
4. **A duplicate was forgotten.** The run remembers the component a merged record
   leaves behind (ADR 0086), so that a link a person drew to it is kept. When the
   merging began while a switch was off, that memory was lost, and the component
   and the link went a week after both were on.
5. **Links between trees were still removed**, whatever the switches said, though
   they are what a deletion takes with it.
6. **An environment that had missed a deletion was struck off the list** of those
   to catch up by a run that deletes nothing, and kept the component for good.

The IriusRisk library migration pushed past the aligner as in the third, whatever
the switches said.

## Decision

Both switches are kept for good. Off, each means one thing: **nothing is removed.**
It never means that a protection is skipped.

- **One way to push.** Every tree goes through the aligner, whatever the switches
  say, and so does the library migration. Names are qualified, renames are made in
  place and what each push named is recorded as with both switches on.
- **With either switch off, nothing a tree lacks is newly marked or deleted.** The
  marks that exist are kept true: a component that is back loses its mark.
- **A link between two trees that is no longer stated is kept** too, and the run
  logs how many. Links have no seven days: the first run with both switches on
  removes them, as any run does.
- **What the run remembers of merged records stays**, so a duplicate keeps its name
  and the links drawn to it.
- **An environment that missed a deletion stays listed** as one to catch up until a
  whole run with both switches on has done it, one in which no source was held
  back, by a breaker or for a read that may be partial. That holds with the switches always on too.
- **The seven days start over.** Each run with a switch off gives every mark the
  time of that run, and saves it as soon as it has read them, so that a run stopped
  half way leaves no mark that aged. What is still missing once both switches are
  on is then missing for the whole grace period before it goes.
- **Each such run says so**, in one warning and in one audit event,
  `aligner.deletion.off`, with the two switches and the number of marks.
- **What the breaker held back waits.** An unanswered word of the breaker (Runbook
  17) is not answered by a run that judges nothing.
- **A run reads both switches once**, when it starts. One changed while a run goes
  on counts from the next.

The two switches differ in one thing: the records of the differences between the
designs and what runs, which each run writes anew (ADR 0065). With orphan deletion
alone off, those are still replaced. With the aligner off they are not deleted
either. Closed security findings (ADR 0048) stay with either switch off.

The rule stands in the push that all sources share. It holds for Azure, AWS, Google
Cloud, Oracle Cloud and VMware as for every other source of a tree. A test runs the
trees of every source of the registry through both switches, and fails when a source
is added without one.

## Consequences

- Once both switches are on, what is gone leaves Ardoq after seven days of runs. An
  environment that missed a deletion follows in its next whole run.
- A paused job starts nothing over: no run is there to do it. A mark made before the
  pause is as old as it says when the runs resume. To be sure, let one run start with
  a switch off before the first with both on.
- While a switch is off, links that are no longer stated pile up in Ardoq beside the
  current ones.
- With the aligner off a run reads the workspace, as it does with it on. If the
  workspace cannot be read, the tree is not pushed; before, it was pushed blind.
- `feature.model_aligner.enabled` no longer stops the aligner renaming a component.
  To stop every change to a source's components, switch the source off.
- The items of a flat catalogue have a clean-up of their own, with the same period
  and breaker. Neither switch governs it, as before.
- A mark that is started over loses the day the component was first missed. The log
  of the earlier run has it.
- Proven on the Ardoq stand-in. An Ardoq tenant has not been tried.

## Alternatives considered

- **Retire `feature.model_aligner.enabled`.** ADR 0044 retires a flag whose off
  state protects nothing. This one stops everything the aligner removes, the run's
  own records included, which the other does not.
- **Drop the marks while a switch is off.** Simpler, and a name marked because its
  component was renamed away would be forgotten: nothing else says that component is
  left over.
- **Leave the dates and wait a week after the switch.** The period would need a
  record of when the switch went on, which a run that did not happen cannot write.
