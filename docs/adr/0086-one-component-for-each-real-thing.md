# 0086. One component for each real thing

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

The sync sends each source's records to that source's workspace. A virtual
machine that a cloud, Ansible and ServiceNow all hold is three components in
Ardoq. The count of servers is too high, and two components of one machine can
name different owners.

The canonical model (ADR 0015) already matches the three and keeps one merged
record, with the source that supplied each value. Ardoq was not given it, so
Ardoq and the curated data could answer one question differently.

Ardoq finds a component by its workspace and its name. A component made again in
another workspace is a new one: the links people drew, their views and their
reports stay with the old one.

## Decision

Behind `feature.merged_record.enabled`, off by default, the records several
sources hold of one thing share one component. The flag needs the canonical data
model.

### One of the components that exist is the home

No workspace of merged records is made. The component of the source that
discovers the thing becomes its home, and the records of the others stand behind
it. The order is fixed: Azure, AWS, GCP, OCI, VMware, Ansible, ServiceNow. A
machine's network, disks and cluster are its neighbours in its cloud's tree,
while a configuration item is flat. The order says where the component is, not
whose values win: those are the merged record's, in which ServiceNow comes first
for what the CMDB owns.

Of two records of one source the one that has a component is the home. A home
stays one while its source holds the record. One its source no longer holds keeps
its place for the seven days a missing component is given, so an outage moves
nothing; only another record of that same source takes the place at once, as a
machine does that replaced one. One the model says is another thing gives its
place up at once. When a source that comes earlier in the order begins to hold
the thing, its record is pushed first and becomes the home in the run after, once
it has its component. The run says so.

Architecture repositories, Lucidchart and threat models are not folded. What they
hold is a statement about a thing, not a record of it. Kubernetes, Databricks and
the IBM integration sources are not either: what they hold runs inside what
another source lists, and its components stay as they are.

### What the home shows

An attribute the merged record decides takes its value, and the field
`Merged_Value_Sources` says which source supplied each. A value no source
supplied, such as a policy default, is not taken. Every other attribute is the
home's own, and where the home has none, that of the records behind it in the
order above. A judgement that follows from such values, as whether the tag is
valid, is made again on what the home shows. `Merged_From` names every source the
component stands for, its own included. The sync remembers which fields it gave
and empties those alone: what a person typed into another field stays. A field it
gives no more it empties in three runs, and leaves to people from then on.

The home's name, type and place in its tree stay its own. Its fields are changed
on a copy of the record after the copy for the raw layer is written, so no merged
value is read back as something a source said.

### References follow

A reference to or from a record behind a home is made to or from the home, by the
last link step. Its description names the source and says that it is made for a
merged record, which tells it from every other: the step removes its own alone,
and no other step removes one of them. A type is found by its name in the home's
workspace. Where the workspace has none of that name, the reference is not made
and the run names the type. One between two records of the same thing is dropped.

The place a folded record had under its parent is not made into a reference. It
says how its source files the record, not how two things relate.

### Every doubt leaves Ardoq as it is

The model is read once before the first push. It is used only when the canonical
tasks finished its newest batch, that batch is at most three days old and nothing
replaced it while it was read. Otherwise nothing is newly folded, what was folded
stays so, and the fields the merged record decides are not sent.

- A record that has a component is not folded before its home has one, so a push
  that fails for the home's source deletes no other source's component. Where no
  record of the thing has one, those behind a home whose push failed are pushed
  from the next run until the home has its component.
- A record that holds others in its source's tree is not folded, because they
  would lose their place.
- A new record the model has not settled waits, for at most three runs, and is
  then pushed as a component of its own. It waits only where its source has a
  folded record of the same kind.
- When a source was not read whole, the fields it supplied keep the values Ardoq
  holds.

### How a duplicate leaves

The component of a folded record leaves as an orphan does: after seven days, and
not while more than a fifth of its source's components are missing. Before it is
deleted, every reference it has is read. One that says something the sync does not
write, or that another user made than the one who made the component, keeps the
component. So does a home that is not there. Each environment is judged by what it
holds itself, one that was out of reach and catches up later too. The run names
the component until a person has moved the reference, and pushes no other record
under its name while an environment still holds it.

On the first run the duplicates are usually more than a fifth of ServiceNow's or
Ansible's components, so the breaker holds them until an operator accepts them.
Until then that source's links to other workspaces and its batch for the canonical
model stay as they were, as after any trip of the breaker.

When a component stops being a home, or the flag is turned off, the fields it was
given are emptied for three runs, and each source's component is pushed again.

## Consequences

- One count of servers, and one owner for each. An entity can still have a design
  element beside its home.
- With the flag off the requests to Ardoq are the same, byte for byte.
- The record of what is folded is kept in the sync state. Losing the state loses
  the record of the homes; the next run chooses them again by the same rule. Where
  that part of the state is damaged, every component of the seven sources that is
  due to go is judged as a duplicate until it is gone.
- The trees of the seven sources are read before any is pushed and are held in
  memory until their turn.
- Field values and tags a person added to a duplicate go with it. A reference a
  person drew keeps it, field values do not.
- A reference somebody made by hand in the very words of the sync is told apart
  only where Ardoq says who made it.
- In the run in which a folded reference takes the place of an ordinary one of the
  same two components and type, the reference can be missing until the next run.
  So it is where two sources state the reference and the one it is marked with
  stops.
- With `feature.clear_unsourced_fields.enabled` off, nothing a home was given is
  emptied.
- A wrong match shows in Ardoq as it does in the curated data. A steward's
  exclusion ends it in both.
- Nothing of it was tried on an Ardoq tenant.

## Alternatives considered

- **A workspace of merged records.** Every link, view and report made so far would
  stay with components that go.
- **A merged component beside each source's own.** One more component for each
  thing, where fewer were wanted.
- **ServiceNow as every home.** Machines would leave their networks.
- **Let the canonical job push.** It would need an Ardoq token (ADR 0015).
- **Fold on a model of any age.** A match that was taken back would come back.

## Note, 2026-12-28

The query that tells the engine which records are one thing, and their merged
values, was run on a Databricks SQL warehouse over the test estate and answered
as it does on DuckDB. Nothing was sent to Ardoq.
