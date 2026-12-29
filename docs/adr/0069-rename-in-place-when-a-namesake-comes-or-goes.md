# 0069. Rename a component in place when a namesake comes or goes

- **Status:** Accepted
- **Date:** 2026-12-22
- **Narrowed:** 2026-12-23, before any release held it

## Context

Ardoq finds the component an upsert addresses by its workspace and its name.
Two nodes of one tree that share a name would be one component, so the push
tells them apart (`qualify_duplicate_names` of `src/ardoq_sync/models.py`):

- `<name> (<parent's name>)`, and
- `<name> [<8 digits of a digest of the node's ID>]` where that is taken too,
  or longer than 250 characters.

A node whose name a component of another source, or one made by hand, holds
is pushed as `<name> (<source>)`.

Each of these names depends on what else there is. An example:

| Day | What is read | The first node is pushed as | What happened in Ardoq |
|---|---|---|---|
| 1 | One `Payments`, under `Retail` | `Payments` | A component is made |
| 2 | A second `Payments`, under `Wholesale`, is added | `Payments (Retail)` | A second component is made for the first node. The first, with its references, its history and what architects attached to it, is marked as an orphan and later deleted |
| 3 | The second is removed | `Payments` | The same, the other way round |

Nobody renamed anything. A resource that has nothing to do with the first
one was added, and the first one's component was replaced.

ADR 0026 (its note of 2026-12-22) and ADR 0068 built a rename in place for
names an earlier release cut inside a word
(`src/ardoq_sync/sync/cut_name_rename.py`): the run is told, by node ID, the
name a component stands under, and renames it by its `_id`, in every Ardoq
environment, before it pushes.

The digest form had a second fault: a name too long for it was cut at 239
characters wherever that fell, which in a masked environment can leave half
of a host name or an address readable (ADR 0061, ADR 0067).

## Decision

1. **The component is renamed in place, in two environments.** When the
   push names a node otherwise than the last push did, and the node's ID
   and the name its source gives it are both as they were, its component is
   renamed by its `_id` before the push, in the environment the run reads
   and in the primary. It is never deleted and made again there.
2. **Every other environment is pushed by name, as before this record.**
   There the node makes a new component, and the one under the earlier name
   ages out as an orphan. See "Where, and why not everywhere".
3. **The run keeps what the last push named each node**, in its sync state,
   because nothing else can say it (see "Why state"). The record changes
   only when a push or a rename succeeded.
4. **A resource its source renamed is not renamed in place.** That is as
   before this record: a new component, and the old one ages out.
5. **The digest form is cut between two words**, as ADR 0067 and ADR 0068
   cut. A name that fits before its digest is not changed by one character.
   A component under the old form is renamed in place, in every
   environment, by the rename of ADR 0068.
6. **No node ID and no key other than the displayed name changes.**
7. **No flag, no setting, no SQL.** The rename runs whenever the model
   aligner is on, which is the default.

### Where, and why not everywhere

The environment the run reads is the primary, or production where the
primary is masked and production holds real names. A run cannot go on
without either of the two: a failure of either stops the run. So neither
is ever a run behind the record, and one record can say what both hold.

Any other environment can fail for a run and be pushed again in the next.
It then holds the names of an earlier tree, and which tree differs from
one such environment to another. A first form of this decision renamed in
place there too and kept, for each such environment, the names it was
behind with. Sequences of failures, arrivals and departures were found in
which that put a node onto another node's component, and no bound was
found on the forms such sequences take. The decision was narrowed on
2026-12-23, before any release held the first form: what cannot be a run
behind is renamed in place, and what can is pushed as it always was.

In an environment pushed by name:

- the run hands it the nodes without the name the record gives
  (`cut_name_rename.without_namesake_names`) and writes nothing down for
  it. It is asked no rename for a namesake's coming or going, so it has
  none to refuse;
- a node whose pushed name changed is a new component there, as before
  this record. The component under the earlier name is marked, since the
  environment the run reads renamed its own away from that name, and is
  deleted after the days of grace, as ADR 0029 marks a renamed element's
  former name;
- a name an earlier release cut inside a word (ADR 0026, ADR 0068, and the
  digest form below) is renamed from there as before. That rename is a
  pure function of the tree and needs no record, which is where the two
  decisions meet: ADR 0068's rename runs in every environment, this one's
  in two.

One thing reaches such an environment that it was not sent before: see
"A rename that is not made".

### How it works

`src/ardoq_sync/sync/pushed_names.py` holds the rule.

1. After a push that succeeded, the run keeps for the source's tree, under
   `pushed_names` in the sync state:
   - `seen`: for every node, a mark, twelve hex digits of a digest of the
     node's ID and of the name its source gave it. Neither can be read from
     it;
   - `names`: by node ID, the name a node was pushed under, only for a node
     pushed under another name than its source gave it. In most trees there
     is none;
   - `places`: the environments the record was written for: the one the
     run read, then the primary where that is another. An environment is
     named by the host of its address, with the port and the path where the
     address has them, and twelve hex digits of a digest of its
     organisation's label where it has one, never the label
     (`ArdoqClient.place`). Two environments of one deployment never share
     that name, also two organisations at one host;
   - `renaming`: by place, and by the `_id` of a component there, what a
     rename was begun for: the ID of the node; two marks, twelve hex digits
     each of a digest of that `_id` with the name the component had, and
     with the name the rename gives it, as the environment holds them
     (`held_mark`); the node's mark for `seen`; the name the node is pushed
     under (`name`); and the name the record gave it then (`was`). In a
     masked environment the marks are of the masked forms. In most runs
     there is none;
   - `renamed_from`: by node ID, the name the last push that ended gave a
     node whose rename a run that did not end made. It is kept for one
     purpose: the environments pushed by name still hold the node under
     that name, and the run that did not end marked nothing. The next push
     that succeeds marks it and takes it away. It is never read to rename
     anything. In most runs there is none.
2. Before the next push, for each node: is its mark, of its ID with the
   name its source gives it now, in `seen`? If not, the node is new or its
   source renamed it, and it is pushed as always. If so, it was pushed under
   the name in `names`, or under its source name. A node the last push that
   ended did not hold is in neither: one that left and returns is new to the
   record, whatever it was called before.
3. Where that differs from the name it is pushed under now, the rename of
   ADR 0068 is handed it as the node's former name, in the two environments
   above. Everything after that is that rename: the environment renames the
   one component of the source under that name, a masked environment under
   the masked form of it.
4. Before an environment's renames are sent, the run writes down which
   component is renamed for which node (`renaming`), into the saved state at
   once. If that cannot be written the renames are not sent, and the tree is
   not pushed in that run.
5. Where the environment the run reads is not the primary, its renames are
   planned and written down first, the primary's are then planned, written
   down and sent, and its own are sent last. A primary that fails leaves
   the other unsent.
6. After the renames the record is updated for the renamed nodes and written
   into the saved state at once, so that neither a push that then fails nor
   a run that is stopped makes the next run rename again. After the push it
   is written whole, and `renaming` and `renamed_from` are taken away.
7. A run that fails before that leaves the record as the last push that
   succeeded left it, and the next run plans from it.
8. A run that finds `renaming` written down does one thing before all of
   these: it makes the record what Ardoq holds ("A run that is stopped").

### Why state

- A component carries no node ID: only its name, type, parent, fields and a
  description that ends in its source and type. A field for the ID would be
  a new field on every component in every workspace and every environment.
- The copy of the tree in Bronze holds the names as read, not as pushed, and
  lacks what a run adds to a tree after it is written.
- Today's tree cannot say what yesterday's was.

The key is kept as the state's other keys are
(`src/ardoq_sync/store/state_file.py`): checked for shape when read, kept by a
state reset because Ardoq keeps its names whatever the state forgets, and
dropped for a source that is no longer read. A restore of a workspace from a
backup drops the record of that workspace's sources: the workspace holds the
names of the backup again, so their next run renames nothing by a record and
writes one anew.

### A record that is not read

A record says what two environments hold, and names them (`places`). It is
dropped whole, and the run behaves as the first run of a tree, where:

- **the run reads another environment, or has another primary, than the
  record names**: the masking switch was turned, an environment was added
  above the primary, or an address or an organisation's label changed. The
  record says nothing of the environments the run has now. The run of the
  change renames nothing in place: a namesake that comes or goes in that
  one run makes a new component, as before this record. Its push writes
  the record anew for the places it has, and the next run renames in place
  again. No run of plain pushing is needed in between: a push that
  succeeded has put every node under its pushed name in both places, which
  is all the record says;
- **the record is not, in every part, in the form above**: a key this
  release does not write, an entry that lacks a part, a value of another
  type, renames written down for a place the record does not name. Builds
  of this change that were never released wrote other forms (names an
  environment was behind with, entries by node ID alone or under a host
  alone); no release did. Nothing is raised for such a record.

Either is said once, by a warning and the audit event
`aligner.pushed_names.dropped` with its cause (`places` or `form`). From a
record dropped for its places one thing is still read: the names in
`renamed_from` and in the entries of `renaming`, so that what an environment
pushed by name holds under them is still marked.

### Names handed on

Day 1: node A is pushed as `Payments`. Day 2: node B is pushed as `Payments`
and A under another name. Both components are renamed in one atomic request,
A's first (`calm_identity.settle`). The same holds where B is a node no push
has seen, or one its source renamed to that name: A's component is renamed
away first, and B gets a component of its own.

Two nodes that exchange their names are renamed in one request too: two
updates, each by `_id`, with no step through a third name, as a renamed CALM
element's are (ADR 0029). Ardoq's developer guide says that the operations
of a batch are executed within a transaction and that the whole request
fails when one of them does. It does not say whether component names must
differ, nor in what order the updates of a batch are judged. **No live
tenant was asked.** If a tenant refused an exchange, nothing would be
renamed, the tree would not be pushed, and each run would log
`aligner.calm_rename.failed` until the names differ otherwise; no component
would be lost. `tests/test_contract_ardoq.py` holds the question for a run
against a tenant.

### A run that is stopped

A name cannot say whether an exchange was made: after it, each component
stands under the name the other had. So step 4 above writes the `_id` of
each component beside the ID of its node, with the marks of the two names
and what the record would say of the node after the rename, before the
request is sent.

A run stopped after its renames and before the record was written leaves a
record that is no longer true: it holds the names of before, and the
components hold the new ones. Every step of a push reads the record, so the
next run does not plan from it. Before anything is made of the tree, where
`renaming` holds an entry, the primary and then the environment the run
reads each read their components, and the record is settled from them,
never from the names it held:

- A component that is the source's by its description and stands under the
  name the entry's rename gave it was renamed. For the environment the run
  reads, the record takes the node's name and its mark from the entry:
  exactly what the write the stopped run did not reach would have written.
  The name the node had (`was`) goes into `renamed_from`.
- A component of the source that stands under the name it had then was not
  renamed. The record stays as it is for that node.
- **Between the two.** The primary is renamed first. A run stopped after
  the primary's renames and before those of the environment it reads
  leaves a node renamed in one and not in the other. The entry of the
  environment the run reads is then made there now, from what was written
  down, in the same atomic request a run would have sent, and counted as
  made. Nothing is ever redone in the primary from an entry: where the two
  are two the primary is masked, and the entry's name is a real one. No
  list of names an environment is behind with is kept for this; the entry
  is the whole of it, and it is gone when the run has settled.
- An entry whose component is no more, is another source's, or stands
  under a name neither mark is of, is let go, with a warning and the audit
  event `ardoq.duplicate_names.let_go`, which give the count. Nothing is
  taken on the entry's word alone: a component under any other name may be
  what a node that left has left.

The settled record is written into the saved state at once and the entries
are taken away. If either environment cannot be read, or the record cannot
be written, the tree is not pushed in that run and nothing is changed;
either sends the audit event `aligner.calm_rename.failed`. Settling costs
one read of the workspace's components for each of the two environments,
and nothing in a run that finds no entry. After it the run goes on as one
that follows a run that was not stopped: the names are told apart, the
renames planned, kept or made, and the tree pushed, all from a record that
is true of Ardoq. The plan of a rename reads no entry.

So a run stopped at any point, and a second stopped while it recovers, are
followed by one that leaves every node that stayed on its own component in
the environment the run reads and in the primary, whatever tree it reads:
the one the stopped run read, an earlier one, one in which a node of the
group is gone and the rest have moved, or two different ones in a row.
That holds where the two are one environment and where they are two, for a
stop at each write ahead and for one between the renames of the two.
`docs/testing.md` gives the matrices that were run and their counts; the
suite runs a sample of each, drawn the same way in every run. They hold it
for the stop points, trees and deployments listed there, not for every
sequence there is.

An entry is written whole, with every part above, or it is not a record
("A record that is not read").

The check holds the names against the entry; it cannot tell an entry that
was changed so that it still agrees with every name. Two entries that each
give a node the other's component, where each component already stands
under the name the entry's node has now, read exactly as two renames an
earlier run made, and are taken for that. An entry whose marks were forged
to agree with a component's names is believed for the same reason. The sync
state is the run's own, and a state someone has written into is outside
what the record defends against. Such a state makes no run delete anything
or rename a component of another source or one made by hand.

### A rename that is not made

Where the environment the run reads leaves a component under the name the
last push gave it, the node is pushed under that earlier name once more.
The record is true of Ardoq when this is decided, also after a run that was
stopped, so the earlier name is the one the node's own component holds. It
stays on its own component, the record keeps the earlier name, and the
first run that finds the way clear renames it in place. A node that would
be pushed under that same name beside it, and has no component of its own
under it, is told apart by a digest for that run. This happens where:

- the name the node would take is held by a component no node moves away
  from, such as what a node that left has left, until that ages out as an
  orphan;
- two components of the source hold the name the node has. Ardoq refuses a
  push by a name two components hold, as it did before the namesake came,
  so the tree is not pushed until one of the two is removed. A warning names
  the two by their `_id`, which names no one, and never by their name
  (Runbook 17).

A run pushes one tree to every environment, so **an environment pushed by
name is pushed under that earlier name too**. This is the one thing it is
sent that it was not sent before this record. The node is written onto the
component that holds the earlier name there, which is the node's own
wherever the push that gave the name reached it, and the name the node would
have taken stays with whatever holds it. That is not what the release before
sent, and it can be worse there than the release before was: such an
environment can be sent a delete the release before does not send and can
lose, after the days of grace, a component the release before would have
kept, with its references and the fields set on it by hand. An example,
with production and a DEV pushed by name: three nodes of one name change
parents in turn, one leaves for a day, and the first tree returns. The
release before returns every node of DEV to its component. Here DEV keeps
two of them under earlier names, the third gets a new component, the
original component of one of the two is deleted on the ninth day and that
node gets a new one on the tenth. With no run stopped and no rename refused,
a name is kept in 27 of 500 ordinary sequences (namesakes come, go and
return, no parent changes) and in 320 of 500 sequences that shuffle parents
heavily; by environment pushed by name the outcome was better than the
release before in 7, equal in 493 and worse in none of the ordinary ones,
and better in 194, equal in 274, mixed in 18 and worse in 14 of the
shuffles (`docs/testing.md`). Trees in which a node leaves and
another later takes its name within the days of grace do it, so it is not
rare where namesakes come and go often (`docs/testing.md` has the counts).
The name a node is pushed under once more is held by this push like any
other, and a mark it carried from an earlier run goes.

### An environment whose rename fails

The environment the run reads or the primary: the tree is not pushed in
that run, to any environment, as for any rename that fails (ADR 0029). The
next run settles what was written down and renames what is left. Where the
primary was renamed and the other refused, the next run's rename there is
the one written down ("Between the two").

Any other environment is asked no rename for a namesake's coming or going.

### Two names a masked environment shows alike

Two names that differ only in what masking replaces are one name in a masked
environment, which tells them apart by a longer form (ADR 0061). Three
things keep a component its node's in a masked primary:

- a former name is shown as it would be shown alone, which may be the name
  another node is held under, or what another node's former name is shown
  as: two names shown alike that each gain a namesake in one run. Where a
  component carries the mark of the former name, the component is found by
  that mark and not by the name, so each of the two is renamed in place;
- a rename there writes the mark of the new name in the same update, so a
  mark always says the name its component was last given;
- a name that would be shown as the name a component of another name still
  holds, such as what a node that left is held as until it ages out, is
  shown under the longer form until that component is gone.

A component whose mark was taken off or changed by hand is found by no
mark: its node is given a new component there, and the old one ages out as
an orphan. Nothing but a person changes a mark.

### Beside the renames by key

A person's component and a CALM element's are renamed by the key each
carries (ADR 0056, ADR 0029), and the plan by former name passes over what
such a plan renamed (ADR 0068). In one environment the renames by key are
sent first and the plan is told their components. Where the environment a
run reads is another than the primary, its plan is made and written down
before anything is sent, so what its plans by key will rename is worked out
for it from the same components, with nothing sent, and passed over alike.

A masked environment may show a former name as it shows the name now, as
when the two differ by a space at the end (ADR 0068): no rename is needed
there, and the component still carries the mark of the former name until
the push writes the new one. That mark is taken for the node's own, so the
node is not told apart from its own component (see the section above).

### When nothing is renamed

- Two components of the source hold the former name, two nodes carry it, the
  record gives a name to one node that another has had all along, or the new
  name is held by a component no node moves away from: nothing is renamed,
  marked or deleted for that node in that run. One warning and the audit
  event `ardoq.duplicate_names.kept` give the count, never a name, and
  `aligner.duplicate_names.kept_earlier` how many nodes are pushed under
  their earlier name. A rename made is counted by
  `ardoq.duplicate_names.renamed`.
- A new name that a component of another source, or one made by hand, holds
  is no such case: the node is pushed as `<name> (<source>)`, as always, and
  its own component is renamed to that.

### The digest form

| Qualified name | Before | Now |
|---|---|---|
| Fits in 239 characters | `<name> [1a2b3c4d]` | The same |
| Longer | The first 239 characters and the digest | The words that fit in 239 characters and the digest |
| A first word longer than 239 characters | The first 239 characters and the digest | The same: there is no place between two words to cut at |

The old form is a pure function of the tree, so it needs no record: where a
pushed name ends in a digest, the run names the tree once more as an earlier
release named it (`digest_cut_inside_a_word`) and renames what it finds
under those names. These are counted with the other names cut inside a word,
by `ardoq.cut_names.renamed` and `ardoq.cut_names.kept`.

### A connector that tells namesakes apart itself

VMware names a virtual machine apart from a namesake in its connector. A
connector that does so states the names as it read them, by node ID, through
`names_as_read` of its `ReadReport`, so that the mark is of the name the
source gave and a namesake that comes or goes is not taken for a rename by
the source. `docs/adding_a_source.md` says how.

## Consequences

- A component keeps its `_id`, its references and its fields when a namesake
  comes or goes, in the environment the run reads and in the primary: an
  environment of real names, a masked primary, and production beside a
  masked primary, also where two names a masked environment shows alike
  each gain one in the same run. `tests/test_duplicate_name_renames.py` and
  `tests/test_duplicate_name_recovery.py` hold it.
- **In every other environment a namesake's coming or going still makes a
  new component**, and what people attached to the old one there ages out
  with it, as before this record. Those are the lower environments of a
  deployment whose primary is production, and the ones below a masked
  primary and production. Such an environment is sent what the release
  before sends it when that release is told the same names. It is not
  always sent the same names: a name kept from an earlier push ("A rename
  that is not made") reaches every environment, since there is one tree,
  and there an environment pushed by name can differ from the release
  before, mostly for the better and sometimes for the worse, to the loss of
  a component after the days of grace that the release before would have
  kept (the example and the counts are in that section).
- **Rename in place makes a takeover by name permanent in the environment
  the run reads.** A node is alone; it leaves, and another arrives and is
  written onto its component by name, as the release before does; the first
  returns. Its old component stays the second node's for good, where the
  release before gives both new components and deletes the old one. With
  no stop and no refusal, 23 of 500 ordinary sequences and 5 of 500
  shuffles end with a node on the first component of a node that is still
  present; the release before ends so in 276 of 500 shuffles.
- **A node that leaves and returns is forgotten by the record.** The push
  that ends without it takes its mark and its name out. When it returns it
  is a new node to the record: under the name it had it is written onto
  its component by name, and under another telling apart it gets a new
  component, and the one it held, however long, ages out.
- **What such an environment is sent was compared with the release
  before**, request by request and by what it holds at the end, for eight
  deployments and sequences of trees with runs stopped and renames refused
  (`docs/testing.md`). It is the same wherever no node is pushed under an
  earlier name. Where one is ("A rename that is not made"), it is what the
  release before sends when it is told the same names. The orphan marks,
  which every environment shares, were compared as well, and once more
  when every mark was old enough to delete by: the same components are
  deleted. Until then the marks can hold a name more than before, one
  under which the environment the run reads, or the primary, holds what a
  node that left has left after a rename; and where the environment the
  run reads is masked, a name renamed away is marked as the name itself
  where the release before marked the pseudonym it read.
- **After the masking switch is turned off**, an environment that was
  pushed by name under pseudonyms can keep one component the release
  before deleted: what it holds under the earlier pseudonym of a node that
  was renamed in place within the days of grace before the switch. The
  release before deleted it because its primary held the same orphan and
  listed it under that pseudonym. The primary now holds none, and the mark
  is of the real name, which nothing in that environment has. The
  component stays until someone removes it (Runbook 17). Found in one of
  36 named sequences in each of three deployments; not repaired, since the
  repair is a mark in two forms for every rename in place.
- A run in which no telling apart changed sends the requests it sent before.
- **The first run after the upgrade has no record**, and so has the first
  run after the masking switch is turned or the primary changes. A namesake
  that comes or goes in that one run is handled as before. The old digest
  form is renamed in that run.
- **The size of the record.** Twelve bytes for each node of each tree, and
  for each node pushed under another name than its source gave it, its ID
  and that name. Measured with node IDs of some eighty characters: 1.36 MiB
  for a tree of 100,000 nodes of which 2,000 are told apart, and 6.63 MiB
  where 50,000 are. The sync state is one file that is refused above 50 MiB.
  A record above 8 MiB, or one that would take the records of all trees
  above 24 MiB, is not kept: first without what it says of the nodes a read
  lacked, then not at all, with a warning and the audit event
  `aligner.pushed_names.not_kept`. A tree without a record is pushed as
  before this decision. The places, the entries of `renaming` and
  `renamed_from` are weighed with it.
- A run that renames loads and saves the sync state once for each
  environment it renames in, and once more.
- A name too long for its digest is a few characters shorter. One whose
  first word is longer than 239 characters is cut inside that word, as
  before, and a masked environment does not replace a value so cut.
- A read that could not list a part of a source keeps what the record says
  of the nodes it lacks, however many, within the size above.
- A restore of a workspace made while a run is going is not undone by that
  run's save: the record a restore took away is not written back
  (`state.pushed_names.dropped`). Nor is the record of the tree's Bronze
  copy (`tree_copies`), which the restore takes away so that the next run
  spares everything until a push has left its copy
  (`state.tree_copies.dropped`); before this decision a run that ended after
  the restore wrote its own back. A workspace restored by the ID its
  environment knows it by is the workspace of the configured ID, and the
  record kept under that one is dropped.
- A restore of a lower environment resets no sync state, as before, and
  needs none: nothing is written down for an environment pushed by name.
- **A component renamed by hand between a run that was stopped and the
  next**, to a name that is neither the one the stopped run's rename gave
  it nor the one it had before that rename. What was written down for it
  is then let go and the node is found by its name: where no component has
  that name, a new one is made and the one renamed by hand ages out as an
  orphan. The limit is not withdrawn: the marks say which names the rename
  dealt in and nothing of any other, and taking a component under any
  other name by its `_id` alone would also take what a node that left has
  left.
- With the model aligner switched off nothing is renamed and nothing
  recorded.
- One name built with a digest is not a pushed name but the name of a node
  as read: an entity of a messaging service
  (`src/ardoq_sync/messaging/azure_reader.py`). That reader cuts it between
  two words itself and states the name an earlier release gave it, as ADR 0068
  and its notes decide; nothing here changes it.
- That a live Ardoq tenant applies a batch in which two components exchange
  names was not verified; the test double does (see "Names handed on").
- `digest_cut_inside_a_word` and the naming of a tree as an earlier release
  named it can be removed with the former names of ADR 0068, once no
  deployment logs `ardoq.cut_names.renamed` or `ardoq.cut_names.kept` in a
  full run. The record of pushed names stays.

## Alternatives considered

- **Tell every name apart always**, so that none depends on another. Every
  component of every workspace would be renamed once, and every name would
  carry its parent's for good.
- **Only document it.** The loss of what architects attached would stay.
- **Find the component by a field that holds the node's ID.** A new field on
  every component, in every environment's metamodel, and a rule for masking
  it.
- **Rename in place whenever a node's ID is the same and its name is not.**
  It would also cover a rename by the source. Many connectors form a node's
  ID from its name, so it would not help them, and for the others nothing
  says that the same ID under another name is the same thing. It was not
  asked for and is left as it is.
- **Rename in place in every environment, and keep for each the names it
  is behind with.** The first form of this decision. An environment that
  fails for a run holds the names of an earlier tree; kept apart for each,
  those names must follow every arrival, departure and rename by the
  source that happens meanwhile. Sequences were found in which a node was
  written onto another node's component, each fix found others, and no
  argument bounded them. Withdrawn on 2026-12-23.
- **Push an environment that is pushed by name under the name the tree
  gives a node, also where the environment the run reads keeps the earlier
  one.** It would make what such an environment is sent the same as before
  in every case. A run pushes one tree to every environment and keeps one
  set of orphan marks by name for all of them; a tree and marks for each
  environment would be a change to the push itself.
- **Free the name by exchanging it with the component that holds it**, so
  that no node is pushed under an earlier name. A further rename, of a
  component that belongs to a node that left, with marks to move in a
  masked environment. Not built.

## Note, 2026-12-28: with the aligner switched off

The consequence above that nothing is renamed and nothing recorded with the model
aligner switched off no longer holds. Every tree is pushed through the aligner,
which renames in place and records what it pushed whatever its switches say
(ADR 0088).
