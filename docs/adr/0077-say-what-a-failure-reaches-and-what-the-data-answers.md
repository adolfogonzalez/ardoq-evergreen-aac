# 0077. Say what a failure reaches and what the data answers, and never call a guess a finding

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

An architecture review asks what is affected if an application goes down. It
also has to know how far to trust each of its answers.

The curated data held relationships and no direction. A relationship said that
two things were related and by which type. Nothing said which way a failure
travels along it, nothing followed a dependency past one step, and a thing that
was drawn next to another looked the same as one that needs it. The offline
review (ADR 0071) answered the question with three single relationships and
listed the declared recovery objectives as a gap.

Three earlier decisions each gave one area of a review a view of what was read:
the data flows (ADR 0074), the build (ADR 0075), hosting and exposure
(ADR 0076). No one place said, for an application, which areas the data
answers. An area whose source was switched off looked the same as one where the
source had looked and found nothing.

The sync also makes eleven kinds of link between two sources in Ardoq, after it
has published them. Some rest on facts that are staged, and some on a
comparison the run keeps to itself.

## Decision

### Seven Gold views and the table of the walk, and no flag

| View | Holds |
|---|---|
| `vw_impact_current` | Each thing the failure of a thing reaches, with how sure that is, the steps and the path |
| `vw_application_impact_current` | Each application once, with how much its failure reaches |
| `vw_application_recovery_objectives_current` | The recovery objectives an architecture file declares |
| `vw_unattributed_resources_current` | The running resources that carry no application key |
| `vw_review_sources_current` | Each source, whether the newest run read it and how old its data is |
| `vw_application_review_coverage_current` | Each application and review area with one of five answers |
| `vw_cross_source_links_current` | Each kind of link the sync makes between two sources, and whether the curated data holds it |

They are views of the Gold schema, built with the others from
`canonical/impact_coverage_views.py` and the statements of
`canonical/impact_coverage_sql.py`. Six read the model as it is and own no
table. `vw_impact_current` reads `fact_impact_walk`, a Gold table the Gold task
writes from the statements of `canonical/impact_walk.py` (see "A bounded walk"
below). They call no source and are behind no flag. Nothing is written to a
source.

### One rules file

`src/ardoq_sync/impact_coverage/rules.json` holds the depth and the row bound
of the walk, the direction of failure of every relationship type, the review
areas with the sources of each, and the links. `impact_coverage/rules.py`
checks it when it is read and refuses a file by naming what is wrong. A word
with a quote or a backslash is refused, so no word of the file can change a
statement.

### The direction of a failure is one entry a type

Each relationship type has one entry: what the failure of its source does to
its target, and of its target to its source. The effect is `affected`,
`possibly` or `none`.

| Type | Source fails | Target fails |
|---|---|---|
| `DEPENDS_ON`, `CONSUMES`, `Uses`, `RUNS_ON`, `SUPPORTED_BY`, `REALIZED_BY`, `STANDARDIZED_ON`, `GROUNDED_ON`, `Located In`, `Routes Through` | none | affected |
| `Depends On` (a call one server was seen to make) | none | possibly |
| `CONTAINS`, `Contains`, `Flows To`, `FEEDS`, `DELIVERS_TO` | affected | possibly |
| `RECEIVES_DATA_FROM` | possibly | affected |
| `EXCHANGES_DATA_WITH`, `CLUSTER_IS_CLOUD_RESOURCE` | affected | affected |
| `CLUSTER_RUNS_ON_INSTANCE` | none | possibly |
| `CONNECTS`, `Connects`, `CONNECTS_TO`, `CONNECTED_BY`, `REFERENCE`, `REALIZES`, `DEPLOYED_AS`, `INSTANCE_OF`, `Peers With`, `Attached To` | possibly | possibly |
| `Governed By`, `MANAGED_AS_CODE`, `ConformsTo`, `Affects`, `Targets` | none | none |

The table holds every type the code itself writes. A test gathers them from the
constants that write them and fails when one has no entry, and when the table
names a type nothing writes. A type an architecture file writes in its own
words has no entry.

### A direction a source leaves in doubt

The CMDB connector writes `CONTAINS`, with the parent record as its source,
for two relationship types of ServiceNow: `Rack::Racked in` and
`In Rack::Rack contains`. ServiceNow names a relationship type by its parent
descriptor, then its child descriptor ("CI relationships in the CMDB",
ServiceNow product documentation, read 2026-12-26: the parent of
`Depends on::Used by` depends on the child). So the parent of
`In Rack::Rack contains` is the thing in the rack, and the connector's
`CONTAINS` then reads the wrong way round: the server contains the rack. The
parent of `Rack::Racked in` is the rack, and reads the right way. Neither type
is among the key types that page lists; the connector reads both by the rule
of their names. The staged record keeps `CONTAINS` and not the name it came from, so
the two cannot be told apart afterwards. The connector's mapping is not changed
here.

The rules therefore hold `doubtedDirections`: a type, and the sources whose
statement of it does not settle its direction. As shipped, `CONTAINS` of
`ServiceNow`. A relationship of the type that such a source states in its list
of typed relationships, and that no other source states, is
`Possibly affected` both ways. Three things keep that narrow:

- What the CMDB states by its tree, a record and its parent, is not in the
  typed list and stays `Affected` from the parent down.
- A relationship another source states as well is not in doubt: the cloud or
  the virtual estate stated the containment from what it read.
- Only the typed list of the source's newest batch is read.

The limit: the same `CONTAINS` is written for `Members::Member of`, a cluster
and its members, whose direction is not in doubt. It is read as
`Possibly affected` too, since the staged record does not say which name it
came from. That errs to the side this decision takes everywhere. It ends when
the connector stages the name of the type, or maps the two rack types apart.

### Possibly affected is never affected

The other end of a relationship is `Possibly affected` when the entry says
`possibly` for the end that failed, or when the type has no entry. It is never
listed as `Affected`.

The walk follows one such relationship, from the thing that failed or from a
thing reached for sure, and does not go on from what it reaches. Two guesses in
a row would list everything connected to anything.

A thing reached for sure is `Affected` whatever else reaches it possibly.

### A bounded walk, written a step at a time

The walk is `maxSteps` deep: five as shipped, at most eight. It is not a
recursive query, and it is not one statement.

A recursive query was checked first. It runs on the DuckDB model. On a SQL
warehouse the Azure Databricks page "Common table expression (CTE)" (read
2026-12-26) says that a recursive query needs Databricks SQL or Runtime 17.0,
stops with an error past 100 levels, and stops with an error past 1,000,000
rows unless the query that reads it sets a limit. A walk that passes a limit
fails; it is not cut off. A reader of a view cannot set that limit, and all
pairs of a large estate can pass a million rows. The requirement is the
opposite: a walk that stops short says so.

One statement with an expression for each step was built next, and was
dropped for its cost. Each step reads the step before it, everything reached
so far and the relationships. Spark writes a common table expression out
again at every place it is named when the expression is deterministic
(`InlineCTE` in the optimizer of Apache Spark, branch 3.5: a definition is
inlined when it is referenced once, or is deterministic). The Databricks page
on common table expressions promises no other behaviour. Written out, the
statement of five steps read the relationships 2,222 times, and of eight
40,006 times. The cost must not rest on what an optimizer may do.

So the Gold task writes the walk, with the statements of
`canonical/impact_walk.py`:

1. One statement empties the working table `fact_impact_walk_build` and
   writes the first step, with one row of no thing that carries the run and
   the time its pass of the Gold task began.
2. One statement for each further step adds the things that step reaches for
   sure, reading the rows the earlier statements wrote.
3. One statement adds what is possibly affected.
4. One statement adds a mark for each walk with more past its last step.
5. One statement puts the finished walk in place of the served one,
   `fact_impact_walk`.

Before the fifth, one read of the working table checks that every row of it
is of this pass and that it holds the row that carries the pass once. A table
that another writer wrote into, emptied or began again fails that check,
whether the writer is another run or an earlier try of this one; the run then
stops there and the served walk is left as it was. The fifth statement takes
only the rows of its own pass, so a row written between the check and it is
not served either.

That is `maxSteps` and three statements that write, and the one read: eight
and one as shipped. Each reads the
relationships once, and the one for what is possibly affected twice, however
deep the walk. No statement names a common table expression. A deeper walk is
more statements and no longer one: the longest is 11,366 characters at any
depth, where the single statement was 15,167 at five steps and 20,057 at
eight. The view is 2,043 characters and reads the relationships not at all.

The served table changes in the last statement only. A run that fails before
it leaves the walk of the run before, and the run reports the failure.

Every row of both tables carries the run of the canonical model that wrote
it, in `canonical_run_id`, and a walk that reached nothing still holds the
one row that carries its run. The six other views are read from the model
when they are queried, so after a run whose walk failed they are of that run
and the walk is not. The two views that read the walk therefore compare its
run with the newest run, the later of the newest that loaded a batch and the
newest in the Gold log (a run ID starts with the time the run began, so the
later is the greater).

The Gold task runs as of the newest batch. A pass of it with nothing new
loaded, after an exclusion a steward made or under other rules, therefore
carries the run ID of the pass before it, and a comparison of run IDs cannot
tell the two apart. So every row of both tables also carries, in
`gold_reconciled_at`, when its pass began, the same value the task writes to
its log before it writes the walk; and a walk whose pass began before the
newest pass logged is of an older run too. A run that reads costs alone, and
one of a deployment that publishes to no Ardoq environment, run the Gold task
like any other and their walk is their own.

Three limits. A pass that stops before it is logged leaves the walk before it
called current: every other view is then half of that pass, and the task says
that it failed. A run ID given by hand with a time still to come makes every
walk until that time read as of an older run, which errs only towards
`Not read`. And a second try of one run that begins while a statement of the
first still runs on the warehouse is told from it by the time its pass began,
in the check and in the last statement; that was tried offline only, with
rows written between the statements, and never with two statements running
at once.

Where the walk is of an earlier run or pass, every row of `vw_impact_current` says `Walk of an older run:` and the
run, and `vw_application_impact_current` says the same with an
`impact_status` of `Not read`, whatever the older walk holds: its counts are
then those of that walk and of no other. Where no run wrote a walk, it says
`No walk written`. Neither view says `Complete` or `None found` of a walk
that is not of the newest run.

The walk is the last thing the Gold task does. The views are refreshed, data
quality is read, the masked rows of every view are written and the run is
logged first; then the walk is written, under a stage of its own,
`impact_walk`, and the masked rows of the two views that read it are written
again. A walk that fails stops nothing else, and the task still fails, at
that stage and under that name.

Each step keeps at most `maxEntitiesPerStep` things for one thing that
fails, 2,000 as shipped, and every row of that thing says how its walk ended:

- `Complete`, only when every relationship of a known direction was followed
  to its end and the walk met nothing that is possibly affected;
- `Stopped at possibly affected things: 3`, with the number met: nothing is
  followed from such a thing, so what lies past it is in no row and in no
  count of `vw_application_impact_current`. The answer is to ask of each of
  them by itself;
- `Cut off at 5 steps`, when a further step would have reached a thing not yet
  reached, or would have reached for sure a thing listed as possibly affected;
- `Cut off at 2000 things a step`, when a step found more than it kept;
- `Walk of an older run:` with the run, or `No walk written`, as above.

Where two hold, the row says the one lower in this list.

One more word is said of an application alone: `Walked without a source of
dependencies`, where nothing reaches it and a source that can state a
dependency was not read. Its `impact_status` is then `Not read`, and
`Complete` beside that would contradict it.

### A cycle neither loops nor repeats

For one thing that fails, a thing reached is one row, by its fewest sure steps.
A thing already reached is not reached again, and neither is the thing that
failed. Of several paths of one length the one that sorts first by its
identifiers is kept, so the same data gives the same rows. Of two
relationships between one pair of things with one effect, one is shown: the
first by type, then by basis, by its sources in order and by the newest batch,
whatever order the rows are read in.

### What the walk reads

The current relationships of the model, and the links the run stated between
two sources where both ends are named (ADR 0076): a cluster and the cloud
resource it is, and a cluster and its machines. Nothing else, and nothing
matched by name.

Each row names the basis of the last relationship of its path: `lineage`,
`observed` where a source that reads what runs states it, or `declared`.

### Five answers for each of eight areas

The areas are composition, technology, infrastructure, exposure, data flows,
ownership, recovery targets and cost. Each asks a small number of things, and
each of those is read from the status word of the view that owns it: the
coverage of the build, of the flows and of hosting and exposure, the owner of
the application, the recovery objectives and the cost records.

| Answer | Says |
|---|---|
| `Answered` | What the area asks was found, and nothing of it is open |
| `Partly answered` | Something was found, and a part was not read or not reported |
| `Not read` | Nothing was found, and a part or a source of the area was not read |
| `Not reported` | Nothing was found, all was read, and a source that holds the application is silent |
| `None found` | All was read and nothing is there |

It is a status and three lists that say why: what answered, what was not
reported and what was not read. No number rates an application.

### Read means read in the newest run, and a silent source is not read

A source is read when its newest batch is the newest batch any source of its
kind gave. A source the rules name for an area that gave a batch only before
the newest run, or never gave one, is not read. It is named in
`sources_not_read` of every area that names it, and of the impact of an
application where it can state a dependency, and it has a row in
`vw_review_sources_current` that says `Not read`.

"A source the deployment uses" has one meaning here: a source the rules name.
The Gold task cannot see which sources a deployment has switched on. The
flags are the sync's, and they say what a run may read, not what it read. The
three views this one rests on each met the same question. The build
(ADR 0075) says `Not read` of a source of an area that gave no batch in the
newest run, "because it is switched off, failed or was never read". Hosting
(ADR 0076) counts a source as in use by what its newest batch holds, which
says nothing of a source that has no batch. The flows (ADR 0074) answer
application by application from what each source says it read. No new
meaning is made here: this decision takes the build's, the only one of the
three that gives a source with no batch a word, for every area.
`None found` and `Answered` are said only where every source the rules name
for the area was read in the newest run, and `impact_status` says
`None found` only where every source that can state a dependency was. What
hosting and the flows say of their own areas is read as they say it and
then held to the same rule. Whatever the views it rests on say was `Not read` or
`Partly read` is carried into the lists; none of it is left out.

The cost of that choice is stated, not hidden: a deployment that does not use
a source the rules name reads `Not read` or `Partly answered` for the areas
that name it, with the source named. The rules file ships inside the package
and a site has no setting that changes it: which sources a deployment uses is
not something these views can be told today, and it is left as a marked gap
for a later decision across all the views that need it. A gap that is marked
is not a failure; an absence stated of a source nobody read is.

So a source that is switched off gives `Not read`, never `None found`. A
deployment that reads the CMDB alone says `Not read` of infrastructure,
exposure, recovery targets and cost. Cost is held to the newest batch of any
kind, because a run that reads no cost writes no cost batch.

The age of a reading is counted in days with both days taken in UTC, so it
does not move with the time zone of the session that reads the view.

### A running resource and its key

`vw_unattributed_resources_current` lists the running resources no
application can be named for. One with no key says `No application`, or
`Linked without a key` where a design ties it to an application. One that
carries a key no application of the model holds says
`Key of no known application`: the key is there and it answers nothing.

### Whether the deployment publishes to Ardoq

The coverage rows say `Publishes to Ardoq`, `Publishes to no Ardoq environment`
or `Not reported`. The word is the deployment's publishing target (ADR 0072)
and has one source, the setting `PUBLISH_TARGET`. The sync hands the target it
runs with to the tasks it runs (`publishes_to_ardoq` of the canonical
settings); the canonical job run on its own reads the same name from its
environment, where the Terraform module sets it from `publish_target`, the
variable that also sets the named value the sync reads. The job reads the
word and nothing of Ardoq: no address, no token. No staged record states the
target, so where the job is given none (a job deployed another way, or a
blank value), the view says `Not reported` and does not guess. A value that
is neither `ardoq` nor `none` fails the job as it fails the sync.

### Recovery objectives

The recovery time, the recovery point and the tier an architecture file
declares are staged on the element. The view reads them as whole minutes.

Whose an objective is decides what it says. `Required` is what an application
or a part of it is to meet. `Provided` is what a thing the application runs on
states, whatever that thing is: a node, a resource, or a part of another
application on which the design deploys a part of this one (`declared_on`
then says so). What is provided is never counted as a target of the
application: one whose only objectives are those of the place it runs on
reads `Not reported`. The tie is any relation of `vw_hosting_current`, not
the deployment of a design alone.

The architecture parser already refuses a deployment on an element that is no
node (`architecture/c4.py`, `parse_deployments`), so a design that passes the
checks cannot deploy a part on a part of another application. A staged record
is not held to the parser, and the view does not rely on it.

A value that is no whole number of minutes, such as `5 min`, is not read as a
number and is not dropped either: `objective_reading` says
`Declared and not read`, the first 64 characters of what was declared are
shown, and the coverage lists the objective as declared with no whole number
of minutes. The form of the text is tested inside the expression that reads
the number, so no order of two conditions decides whether it is read.

### The links the sync makes in Ardoq only

| Link | In the curated data | Held in, or the gap |
|---|---|---|
| `repository` | Carried | `vw_application_repositories_current` |
| `runtime` | Carried | The node and the resource are one entity |
| `terraform` | Carried | `vw_hosting_links_current` |
| `kubernetes` | Carried | `vw_hosting_links_current` |
| `servicenow` | Partly | The links by key are relationships. The link of a discovered item to its cloud resource rests on a comparison the run keeps to itself |
| `aws_iam`, `oci_identity` | Partly | `vw_identity_privilege_current` names the applications, not the resources |
| `gcp_identity` | Partly | The record names the resources by name, and a name is matched to no resource |
| `design` | Partly | `vw_design_consistency_current` holds the differences, not the link of each element |
| `threat_model` | Partly | The element and the component are one entity (`vw_canonical_entity_current`) only where the match rule `CROSS_WORKSPACE_LINK` is on, and it is off unless a registry turns it on |
| `threat_engine` | Not carried | The matches are held by the run that made them and are on no staged record |

The row `threat_model` first said the link was not carried, on the ground
that the declaration is on no staged record. It is: an element's
`threatModelComponents` is staged with its record, and the identity rule
`CROSS_WORKSPACE_LINK` joins the element and the component by it. The row was
corrected on 2026-12-26, when ADR 0078 established it by running the pipeline
with the rule on and off.

The table is data and a view, and a test holds it to the link steps of the
sync. Nothing is added for what is not carried: that needs the run to stage
what it matched, and a match by name here would be a guess.

### Who reads what

All seven views are for every consumer: none holds an account, an address or a
host name. The identifiers and the path are masked as identifiers, the owner
as an address of a person, and what a file declared of a recovery objective
in words as free text. The two tables of the walk are base tables with the
real identifiers, private as every base table is (ADR 0061): a reader is
granted the view, never the table.

`vw_review_sources_current` shows no identifier, so it is served to every
reader as its own query. It counts the running resources against the table of
entities and not the view of them: that view answers a reader outside the
unmasked group with masked identifiers (ADR 0070), which match no crosswalk,
and the counts would be empty for exactly the readers the masking is for.

Three are objects of the review board's Genie space: the impact rows, the
recovery objectives and the coverage. The space then holds thirty objects, the
most a space takes. Its instruction gains one sentence.

### Ardoq is sent nothing

No component, reference, field, report or type is added. The requests of the
offline review equal the recorded ones.

## Consequences

- A reviewer reads what a failure reaches, with a path for each row, and can
  tell a dependency from a drawing.
- A reviewer reads, before the answers, which of them the data can give.
- The walk is eight short statements of the Gold task and a table. Its cost
  on a full estate is not measured; it no longer grows with the depth of the
  walk in any one statement.
- The walk is as old as the newest Gold run.
- A deployment that does not use a source the rules name reads `Not read`
  for it. The rules file ships with the package, so no setting of a site
  changes that: it is a marked gap, left for a later decision.
- A cluster's members, as the CMDB states them, are `Possibly affected` when
  the cluster fails, until the connector stages the name of the type.
- A direction, the depth or the sources of an area change in one file, which
  ships with the package: a change to it is a change to the release.
- The offline review answers 31 facts, 2 partly and 1 missing of 34, where it
  answered 27, 2 and 2 of 31. Its fourth question has no gap left.
- A type written in an author's own words is `Possibly affected` until the
  rules file gives it an entry.
- Two links and parts of five stay outside the curated data, and the view says
  which.

### Verified, and not

- **Verified offline**: everything, on the DuckDB model and against the Ardoq
  stand-in.
- **Not verified**: the views and the statements of the walk on a SQL
  warehouse (`INSERT OVERWRITE`, an insert that reads the table it writes,
  `convert_timezone`), and the cost of the walk there; the bounds against a
  real estate; the answers of the Genie space; two runs of the Gold task at
  once on one warehouse, or a second try of a run while a statement of the
  first still runs, which the check of the working table is there for.

### The changed conditions no test can fail

On 2026-12-26, 506 single changes were each run against the tests: 225 to the
rules file, which all fail a test, the 140 of a direction each in the test
that reads it through the walk; and 281 to a condition of the statements, of
which 264 fail a test. The conditions written after that day (the run of a
walk, the check of the working table, the word for a walk without a source)
were each changed by hand, and each change fails a test. The other 17 change
no row, and no test can fail them:

- In the sources of a dependency, `LEFT JOIN` to `JOIN` on the newest batch
  of records: the row is joined to an application, and none exists without
  such a batch.
- In the impact of an application, `max(walk_status)` to `min`: every row of
  a thing that fails carries one status.
- In the things an application runs on, `max` to `min` of the flag for a part
  of another application: the join keeps only such parts, so the flag is one
  for a group.
- In the owner of an element, each of two `UNION ALL` to `UNION`: the three
  branches differ in their place word and each is distinct in itself.
- In the running resources, `UNION ALL` to `UNION` between the sources (a
  staged record is once in a batch), and `min(entity_type)` to `max`,
  `max(batch_id)` to `min` and `max(source_system)` to `min` (a group is one
  entity and one source, and identity resolution never puts two records of
  one source in an entity).
- In the sources of a review, `max(row_count)` to `min`: the batch log holds
  one row for a kind, a source and a batch.
- In the costs of an application and in the parts of every area, `UNION ALL`
  to `UNION`: the rows are grouped, or each word is taken once, next.
- In the doubted pairs, `1 = 0` to `1 <> 0` where no source has a typed list
  (the one row holds no type and no end, and joins nothing), and `UNION ALL`
  to `UNION` (the sources of a pair are counted distinct).
- In the relationships and the links, `UNION ALL` to `UNION`: one
  relationship of a pair and certainty is shown either way.
- In the two ways of a relationship, `UNION ALL` to `UNION`: the two rows are
  `true` and `false`.
- In what a possibly affected thing is reached from, `UNION ALL` to `UNION`:
  the rows of one branch are at no step, those of the other at one or more.

## Alternatives considered

- **A recursive view.** It fails past a limit where it should say it stopped,
  and its reader cannot lift the limit. Rejected.
- **One view with an expression for each step.** Built first. Its cost
  rests on whether the engine computes a common table expression once, and
  Spark writes a deterministic one out wherever it is named. Rejected.
- **Changing the CMDB connector's mapping of the two rack types.** It changes
  what the sync sends to Ardoq. Not done here.
- **`None found` where a source never gave a batch.** It takes a source
  nobody read for one that holds nothing. Rejected.
- **`Affected` for a type of no known direction.** A guess stated as a
  finding. Rejected.
- **Leaving such a type out.** It hides a connection a reviewer should see.
  Rejected.
- **Walking on from what is possibly affected.** Rows nobody can act on.
  Rejected.
- **A score of coverage.** It hides which area is open and why. Rejected.
- **Counting rows of the detail views for coverage.** A second rule beside the
  status words of the views that own each area. Rejected.
- **The sync's flags for "read".** The Gold job does not hold them, and they
  say what a run may read, not what it read. Rejected.
- **Guessing the publishing target from the evidence.** Wrong for a run that
  published nothing new. Rejected.
- **Matching the uncarried links by name.** A guess. Rejected.

## Note, 2026-12-26: two more review areas (ADR 0079)

The coverage view names ten areas, not eight. ADR 0079 adds `policy findings`
and `drift findings`, which are answered from the evaluations the sync stages
of the policy engine and of the drift comparison, and not from a status word of
an application view. An application with no staged evaluation of an engine says
`Not read` for that area, one with no declared design says `Not reported`, and
`None found` is said only where the engine was evaluated in the newest run over
a design the application declares. The eight areas of this record, their words
and their order are unchanged.

## Note, 2026-12-27: the views and the statements of the walk ran on a SQL warehouse

`tests/test_sql_on_both_backends.py` ran whole on a Databricks SQL warehouse
on 2026-12-27 (UTC), at commit `2837a0ee`: 179 passed with 304,221 subtests
in 2 hours 36 minutes 40 seconds, on DuckDB and on the warehouse alike. Its
test `test_impact_and_review_coverage_say_what_is_known_and_what_is_not`
took 342 seconds there. The Gold step of that test writes the walk, so the
seven views and these statements are verified on a warehouse, where
"Verified, and not" above lists them as not verified: `INSERT OVERWRITE` of
the walk's tables, the insert that reads the table it writes,
`convert_timezone`, `explode` of `from_json`, the read that checks the
working table, and the stamps of the run and of the pass.

A first run, at commit `ced21656`, failed one comparison of
`vw_application_review_coverage_current`. The cost rows of the test estate
were dated by the clock of the machine and not by that of the run. It was a
fault of the test estate and was corrected in the tests; no statement
changed.

That is evidence for the SQL only. Still not verified: two runs of the Gold
task at once on one warehouse, or a second try of a run while a statement of
the first still runs; a walk cancelled part way and repaired by the next run;
the cost of the walk on a full estate, of which the 342 seconds of a test
estate say little; the bounds against a real estate; and the answers of the
Genie space. No decision of this record changes.

## Note, 2026-12-27: repositories whose libraries were not read (ADR 0082)

Where the reports of repositories are asked for, the review area `technology`
counts the build area `libraries` too. An application with a repository whose
dependencies were not read whole is answered in part there, also where the
libraries of another of its repositories were found. Where the reading is
switched off there is no such area, and this coverage answers as it did.

Either way the build area `repository` now counts what cannot be told: a
repository that carries the key of an application and is tied to it by nothing,
as where two applications share the key, and one a design declares by a link
that was not read. The review area `composition` of such an application is `Not
read`, or answered in part where something else was found, and `not_read` names
`repository`. No word and no other area of this record changes.

## Note, 2026-12-27: no direction is in doubt as shipped

"A direction a source leaves in doubt" says the doubt over the CMDB's
`CONTAINS` ends when the connector maps the two rack types apart. It now does
(ADR 0033, its note of the same day): the words of the types were read from a
ServiceNow instance, and `In Rack::Rack contains` is read with the rack as the
source. `doubtedDirections` is therefore empty as shipped. A rack that fails
has the servers in it `Affected` and no longer `Possibly affected`, and the
walk goes on from them to what depends on them.

The doubt covered everything the CMDB states as containing, so this changes
answers with the placement flag off too: `Contains::Contained by`, a
capability and what is below it, a value stream and its stages, and a cluster
and its members. None of their directions was open.

A ServiceNow batch staged before this release holds the rack relationship the
wrong way round. Until the source is read again, the views state that the
failure of a server reaches its rack as `Affected`, and go on from there.

`Rack::Racked in` was on no instance read. It is taken by the rule its name
follows, which the ten types that were read all follow, so the rack is the
source of it too.

The key stays in the rules, for a source whose statement of a type cannot be
trusted. The text of the column `impact_certainty` names what it holds.

## Note, 2026-12-28: a large estate, and a walk that was cut

The test estate was multiplied to 7,818 entities and 9,681 relationships. The
walk took 34 seconds on a 2X-Small warehouse and wrote 48,563 rows for the
5,354 things whose failure reaches something. For 149 of them something lay
past the fifth step, and their rows say so. The most one step found was 1,539
things, below the bound of 2,000.

A statement of the walk was then cancelled while it ran. Two of the seven
statements that fill the working table had run. The attempt of the task failed,
and the served table still held the walk of the run before. The second attempt,
which the job makes by itself, began anew and served the same rows as before.

Still not verified: two attempts of one run at once, and the bounds against an
estate in use.

## Note, 2026-12-28: a twelfth kind of link (ADR 0086)

Where one component stands for the records of several sources, a last step ends
on it the links that were asked for of a record behind it. That is a kind of
link of its own, `merged_record`, and it is `Partly` carried:
`vw_entity_records_current` holds the records behind each component, and a link
another step keeps to itself is on no staged record, whichever component it
ends on.
