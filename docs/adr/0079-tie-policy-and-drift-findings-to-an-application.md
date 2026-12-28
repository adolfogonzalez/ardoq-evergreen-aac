# 0079. Tie policy and drift findings to an application by identifiers, and say when an engine was not read

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

Two engines judge an architecture. The policy engine evaluates the rules of
`policies/` over a design as the architecture source reads it, and the sync
signs what it found as evidence of the category `architecture_policy`. The
drift comparison holds a design against what a cloud provider runs, and signs
what it found as `architecture_drift`. Both name a design element by the ID the
design gives it, or a running resource by the ID its provider knows it by.

ADR 0078 gave a reviewer one pack for an application and left these findings
out of it, for three reasons it states: the canonical Gold job is granted
nothing of the schema the evidence stands in; a masked reader is served a
separately signed masked document of the evidence, which a Gold view over its
content would mask a second time by other rules; and no view the API reads
carries the join from an element's own ID or a provider's resource ID to an
enterprise entity ID. It named the way through: stage the findings as
canonical records, as ADR 0065 did for the comparison of the architects'
designs with what runs.

Three things had to hold for any such staging:

- A finding belongs to an application because an identifier says so, never
  because two names look alike.
- A finding that cannot be tied is still a finding. Dropping it would make the
  estate look cleaner than its evidence says.
- A run in which an engine was not read must not read as a run in which the
  engine found nothing. An application with no row is clean only when the
  engine ran over it.

## Decision

### The findings are records of the architecture source's batch

`ardoq_sync.architecture_findings` turns the content of one envelope of each
category into records: one of the type `Architecture Evaluation` for the
engine, and one of the type `Architecture Finding` for each thing it found.
`SyncHandoffPublisher` adds them to the records of the source
`ArchitectureAsCode` in the canonical hand-off, and nowhere else: they are not
in the tree the run builds, not in the copy of the tree written to Bronze for
the push, and not in any request to Ardoq. No source, staged kind, table or
feature flag is added; the canonical model is already behind its own flag, and
a run without it stages nothing.

A record of a finding has no parent and no relationship. Its ID is the prefix
`architecture-as-code-_finding-` and sixteen hexadecimal characters of a
SHA-256 over the engine, the kind, the record ID of its subject, the provider,
the resource ID, the detail and the two values that differ, so the same
finding has the same ID in every run. The digest has no key: whoever can guess
all of that can confirm the guess by it, the ID of a resource included. The
ID is therefore masked as an identifier (see Masking), and the name of a
finding's record does not repeat it. An evaluation's ID is
`architecture-as-code-_evaluation-policy` or `-drift`. An element's ID in a
design begins with a letter or a digit (`ELEMENT_ID_PATTERN`), so the record
of no element can begin `architecture-as-code-_`.

The classification gives both types the class `ARCHITECTURE_FINDING`, which
identity resolution matches with nothing, as it does a cloud's security
finding (ADR 0048). A finding is therefore an entity of its own in
`vw_canonical_entity_current`, of the type `architecture finding` or
`architecture evaluation`, and `not_a_finding_sql` keeps both out of every
count of the estate and of every data quality dimension, as it keeps a
security finding out. No other Gold view holds one: a test reads every Gold
view of a run with findings and of a run without, and finds the same rows in
each beside the entity view and the three views below.

### What is staged is what was signed, read back and verified

The run does not stage what it holds in memory. `FindingsStager`
(`ardoq_sync.sync.staged_findings`) reads the envelope back from the engine's
store and verifies it with `verify_envelope`: its digest, its HMAC where the
run holds a signing key, and its category. The records carry the envelope's ID
and its SHA-256, and whether it was verified against a key.

- **Policy.** The envelope is the one the run has just written. Where the
  source evaluated no policy, where the envelope could not be written, or where
  it does not verify, the batch carries an evaluation that says `Not
  evaluated` with the reason, and no finding.
- **Drift.** The comparison runs outside the sync (`python -m
  ardoq_sync.architecture.drift`), so the run takes the newest envelope of the
  category its store holds (`latest_evidence`, by the timestamp the envelope's
  name begins with). One written more than seven days before the run started,
  one whose time cannot be read, one dated more than five minutes after the
  clock of the run that reads it, and one that does not state which bindings
  it compared are not staged: the batch says `Not evaluated` with the reason.
  Seven days and five minutes are constants of the module
  (`DRIFT_EVIDENCE_DAYS`, `DRIFT_CLOCK_MINUTES`), not settings. The clock is
  the machine's and not the start of the run, because a comparison may be made
  while a run is under way.

The evidence is not changed, not signed again and not copied. The Gold job
reads only the cleansed rows of the batch; it is granted nothing more than it
was.

Evidence that cannot be read back or does not verify is audited as
`canonical.findings.unverified` with its category, beside the warning in the
log: it may have been changed.

A failure of the staging never fails the run, and the two engines are staged
apart. What fails for one is logged and audited as
`canonical.findings.failure` with the engine; the batch says `Not evaluated`
of that engine and keeps the findings of the other.

At most 500 findings of one kind of one engine are staged
(`MAX_FINDINGS_OF_A_KIND`). The evaluation carries how many different ones the
evidence held and how many were listed, and the review coverage says `Not
read` for "findings beyond those listed" where the two differ. Two entries
that say the same of the same thing are one finding in both counts.

A drift comparison states more than differences. What it could not observe of
a property (`resiliencyNotObservable`) and the elements it did not compare
(`notEvaluated`) are staged as findings with the statuses `Not observable` and
`Not compared`, because neither is a finding of none.

### The comparison states what it looked at, and is held against today

A report that lists differences alone cannot tell a binding that was compared
and agrees from one the comparison never saw. Two things follow the
comparison: the design changes, and the run reads it again. So the drift
report states each binding it compared, whatever it found of it
(`bindingsCompared`: the element's ID, the provider and the resource's ID as
the design writes them), and `notEvaluated` names the binding too. Both are
additions to evidence written from now on; no stored envelope is changed. A
comparison without the list is `Not evaluated` with its own reason, until the
next one is made.

The list holds the resource's ID and not a digest of it. A digest without a
key could be confirmed by guessing, as the finding's ID can, and would only
look safe; the ID is already in the same envelope wherever something differs,
is masked there by its key, and an envelope's content needs `intel.read`. The
MCP tool `list_drift_findings` reads the lists of differences alone and does
not show it.

When it stages, the run holds the list against the bindings it has just read
of the design (`last_runtime_links`):

- A binding of today the comparison does not state is a finding `Not compared`
  that names the element, tied to its application as any other. It is listed
  whatever the bound of a kind, because an element left out reads as one that
  agrees; there are never more than the design binds. It is no finding the
  envelope holds, so it is in neither count of the evaluation.
- A finding on an element that is bound to another resource today, or to none,
  is of another binding: it is kept and tied to nothing. So is a resource the
  comparison found unclaimed and the design binds since, by the ID the
  comparison lists it under, by an ARN that ends in that ID or by the name of
  a Google Cloud resource without its service. The comparison knows some
  resources by one more ID that it does not list: a VMware machine by its
  `instance_uuid`, and an AWS resource whose ID is not the end of its ARN, as
  a queue known by its URL. One of these that the design binds since by the
  other ID stays an open finding of a resource nothing claims until the next
  comparison: a wrong finding, and never a wrong `None found`.

The evaluation's scope says how many bindings of the design were compared. The
identity of a binding is the element, the provider and the ID, in any case of
letters; that the ID is written in another form since counts as another
binding, which is a wrong `Not compared` and never a wrong `None found`. What
else the design states of a bound element (its type, its properties, its
`nfr`) can change after the comparison too, and is not held against it:
`evaluated_at` says when the comparison was made.

### A detail shows no text of a configuration

The detail of a finding is for every consumer of the canonical model, and a
value of a configuration can hold a cloud account: an ARN, a key's path, a
registry's host. No list of such forms would be whole. So the detail of a
configuration or resiliency finding names the property and says that the two
values differ; it shows a value only where it is a truth value or a number of
at most 36,500, which no account is. The declared and the observed value stand
in the resources view, for the exposure readers alone, each cut to 120
characters. A value of an attribute whose name `redact_sensitive_fields` takes
for a credential's is replaced there by that function's own word. That is a
match on the attribute's name alone: a secret held in an attribute of another
name is staged as the evidence holds it.

A policy message is the rule's own sentence. The rules of the engine read no
runtime binding, so none names a running resource by its provider's ID; what a
message quotes of a design (an element, a technology, a decision) is in the
detail as the rule wrote it.

### Three views

`ArchitectureFindingsViews` runs in the Gold chain after the hosting and
exposure views and before impact and coverage.

- `vw_architecture_findings_current`: one row for each finding and each
  application it is tied to, or one row with no application. It says the
  application's enterprise entity ID and key, `finding_tie`, `untied_reason`,
  the finding's ID, the engine, the kind (the policy rule, or `phantom`,
  `shadow`, `configuration`, `resiliency`, `not_observable`, `not_compared`,
  `risk-mitigation`), what it is on (`application`, `design element`,
  `running resource`, `risk`, `design`), the entity it is on, the element or
  risk ID, the provider and resource type, the severity as the source states
  it (`Not reported` where it states none), the status (`Open`, `Waived`,
  `Not observable`, `Not compared`) with the day a waiver ends, the basis, the
  detail, the source and batch, when the engine evaluated, and the ID and
  SHA-256 of the envelope.
- `vw_architecture_finding_resources_current`: the running resource a finding
  names, with the ID and name the provider knows it by, the entity that
  carries the ID and the declared and observed value where the finding is of
  one, joined to the first view on `finding_id`. It is a view of its own
  because a provider's resource ID holds the account or subscription it is in
  and a value can: it is granted to the exposure readers alone, as ADR 0076 grants
  the views of hosting.
- `vw_architecture_evaluations_current`: always two rows, one for each
  engine, whatever was read. `evaluation_status` is `Evaluated` or `Not read`,
  with the reason, the scope (the rules applied of those defined with the ones
  that were not, or the providers and bindings compared), the count of rules
  applied, how many findings the evidence held, how many are listed, how many
  are tied and how many are not, and the envelope. A rule counts as applied
  where the engine evaluated it and noted no reason for passing over it: a
  rule that is switched off judged nothing, although the engine reports it.

All three read the newest batch of the architecture source alone
(`latest_source_batch_sql`), and a batch that left the records out says `Not
read`. Where the newest run did not read the designs, that batch is of an older
run: the evaluations then say `Not read` of both engines with that reason and
no count, and the findings of the older batch stay listed under its
`batch_id`.

The basis is `declared` for a policy violation (a rule over what a design
declares), `observed` for a resource that runs and no element is bound to, and
`derived` for every other drift finding, which comes from a comparison of the
two.

### The tie is by identifiers alone

No step reads a name.

1. What the finding is on gives an entity. An element or a risk: the record
   ID `architecture-as-code-<element>` or `architecture-as-code-risk-<risk>`,
   where the newest batch still holds that record, through the identity
   cross-reference, which keeps the records of elements long removed. A
   resource: the provider and the ID,
   lower-cased, against the cloud records that carry the same ID
   (`cloud_ids` of the hosting views, ADR 0076), then the cross-reference.
2. A risk reaches the elements its record is related to, through
   `vw_fact_entity_relationships_current`, by a relationship of any type.
3. An entity is an application's where it is the Business Application itself,
   a component of it (`vw_application_components_current`, ADR 0075), or
   something it runs on or the resource of that (`vw_hosting_current`,
   ADR 0076). So is a part of the newest design that states the application's
   key, with what it contains two levels down and the nodes either is deployed
   on. The model links a key to an application only where the CMDB holds the
   application, so for one that a design alone declares, the two views name no
   such part, and it would read as clean over a part nobody asked about. The
   views of the components and of the hosting are unchanged.

`finding_tie` is `Tied`, `Tied to several` where more than one application
holds the entity, with a row for each, or `Untied`. An untied finding is kept
with one of five reasons, the step that failed: it names nothing (a rule broken
by the repository as a whole), no record of the newest batch has the ID it
names, the design binds the element or the resource otherwise than when the
two were compared, no cloud record of the newest read carries the resource's
ID, or what it is on is part of no application. The evaluation's row counts
them.

A resource that no element is bound to is tied to the application it hosts by
the provider's own record of it. That is what `shadow` means, and it is the
one tie that does not pass through a design.

### An absence is one of three words

The review coverage of ADR 0077 gains two areas, `policy findings` and
`drift findings`, after `cost`: ten areas, each with one of the five answers.
For an application and an engine:

- **Answered** or **Partly answered**: a finding is tied to it.
- **None found**: the engine's results are in the newest batch, a design
  declares the application itself or a component of it (an element it contains,
  one whose own record states its key, or one inside such a part), and nothing is tied to it. For the
  policy engine at least one rule was applied. For drift something of that
  design is bound, every binding of it was compared, every node it runs on is
  bound, and every container and component of it is placed: bound, deployed on
  a node, or the container or a component of one that is.
- **Not reported**: no design declares it (the engines judge designs, so no
  finding could have been made of it), and neither a node of another design it
  happens to run on nor a part of another application that is one entity with
  a resource of it declares anything of it; for the policy engine, no rule was
  applied; for drift, nothing of its design is bound to a running resource, a
  node it is deployed on is not, or a container or component of it is not
  placed; or a property was `Not observable`.
- **Not read**: the batch holds no evaluation of the engine or one that says
  `Not evaluated`; the list was cut at 500; a binding of it was `Not
  compared`; or the architecture source was not read in the newest run.

What another design binds is no binding of the application. A binding counts
where the element is the application's own by the same test as its design, or
is a node that a design deploys a part of it on (`vw_hosting_current`, relation
`DEPLOYED_IN`). A platform's node, or a part of another application, that is
bound to a store tagged for the application, or to a server the CMDB says it
runs on, says nothing of the application's own design, which may bind nothing.
The basis `declared` would not do: a relationship of the CMDB has it too.

A component runs where its container does, and a container where a component
of it does: one of the two placed places the other, and a component beside a
placed one is asked for on its own. The system itself and an element of the
level `Code` are asked for no place, because the containers and components
are what a design deploys.

A policy with no rule applied is `Not reported` and not `Not read`: the engine
ran and read the design, and it is the policy that asks nothing.

An untied finding does not make an application's area `Not read`. It is tied
to nothing, so it cannot be said of any one application; it is counted on the
evaluation's row and shown in every pack.

### The review pack

Five sections join the findings part of ADR 0078, before the security
findings; the pack has thirty-nine sections over twenty-eight views.

- `architecture_evaluations`: the two rows, in every pack.
- `policy_findings` and `drift_findings`: the rows of the findings view whose
  `application_enterprise_entity_id` is the application's, by engine.
- `finding_resources`: the resources of those findings. It needs
  `intel.read`.
- `untied_findings`: every finding of the estate tied to no application, in
  every pack.

The sections are found by the application's own ID in the view's column, and
not by the sets of IDs of its elements and resources that `entity_findings`
uses. The view already holds the tie, made once by identifiers in the
warehouse; searching it again by sets of IDs would show a finding on a shared
node once for each set it is in, and would lose the tie of a risk, which
passes through a relationship.

Policy and drift findings, the untied ones and the evaluations are not
restricted. The tools `list_policy_violations` and `list_drift_findings` of
the MCP server (ADR 0028) show the same findings, with their element IDs, to a
caller of the basic scope; the entity an element is, and what it belongs to, are in
the entity and relationship collections the same caller reads. What the
existing reads do restrict is what says where something vulnerable runs, and
of a finding that is the provider's resource ID and the values of its
configuration, which are in the restricted section alone.

Seven question rules are added: an engine that was `Not read`; open and waived
policy violations; open drift findings, elements `Not compared` and properties
`Not observable`; and the untied findings, each of the last six asked once
with its count. The three coverage questions name the two new areas. A pack
runs at most 68 statements, 43 without `intel.read`.

`not_in_pack` no longer says the findings are missing. Its first entry now
names what the evidence holds and a finding does not: the control IDs a rule
maps to, the reason and approver of an exception, the rules that were
evaluated, and findings past the five hundredth of a kind.

### Masking

Every column of the three views is classified. The entity a finding is on is
an identifier, masked as every enterprise entity ID is (ADR 0070), so the
masked rows still join. So is `finding_id`: it is a digest without a key over
the ID of a resource, and an ID of few forms, a machine's number for one, is
found by trying them. It is replaced whole by its keyed pseudonym, the same in
the findings view and the resources view, which a masked reader joins as any
other does. The resource's ID and name are masked as the hosting views mask
theirs. `finding_detail`, `declared_value` and `observed_value` are text,
masked as other free text of a source is: it stays readable, and what the text
rules recognise in it is replaced. The words of the views (the tie, the reasons, the kind, the status,
the basis, the severity) are plain.

`evidence_id` and `evidence_sha256` are plain. They are of the envelope as it
was signed. A reader outside the unmasked group is served the masked form of
that envelope under the same ID (ADR 0061), whose own digest is another: the
hash of the view names the signed document, and does not verify the masked
one.

So a masked reader can read a finding in two places masked by two sets of
rules: the Gold view by the classification of its columns, the evidence by the
rules of masked envelopes. ADR 0078 gave that as a reason not to join the
evidence in Gold. It holds no longer as a reason, because the Gold job reads
records and not the evidence, but the consequence stands and is stated below.

### Ardoq sees no difference

The records are added after everything a push reads. A test runs the offline
review (ADR 0071) three ways, with a comparison to stage, with none and with a
staging that fails, and holds every request sent to the Ardoq stand-in equal,
byte for byte, to the recorded requests; another holds that no request names a
finding, an evaluation, their types or a resource of one. A deployment that
publishes nowhere (ADR 0072) stages the same findings and builds no client.

### Genie

No space is changed. The review board's space is at its bound of thirty
objects.

## Consequences

- A reviewer reads the policy violations and the drift of one application in
  its pack, each with the envelope it came from, and reads beside them whether
  each engine was read at all.
- The estate's untied findings are in every pack. On an estate whose designs
  name many removed elements that section is long; it is bounded by the pack's
  row limit and says so under `cut`.
- A drift comparison is staged only if it was signed into the store the run
  reads within seven days before the run. A deployment whose comparison runs
  elsewhere, or less often, reads `Not read` for drift on every application
  until it does. That is the honest answer, and it is a thing to operate.
- Canonical entities grow by one for each finding and two for the
  evaluations. They are of a class no estate view counts; a reader of the
  entity collection who filters by nothing sees them, as it sees security
  findings.
- A finding's record changes when its detail changes, because the ID is a hash
  over it, and a finding that is closed is in no later batch. The three views
  read the newest batch and never show either. The entity view keeps the
  entity of the earlier record as active, as it keeps the entity of any record
  a source stopped sending: it is not where the current findings are read.
- A masked reader reads a finding's text masked by the view's rules in Gold
  and by the envelope's rules in the evidence. The two can differ in what they
  replace. The masked rows of the views were read on the DuckDB model, where a
  masking function is a Python model of the SQL one, and not on a warehouse.
- The redaction of a configuration value is by the attribute's name. A secret
  under another name reaches the resources view as it reached the evidence.
- Where nothing is masked, a reader of the findings view who can guess an ID
  of a resource and everything else a finding says can confirm it by
  `finding_id`. Such a reader is a consumer of the unmasked model; keying the
  ID would need the masking key in a deployment that has none.
- Drift says `Not read` everywhere from the day this is deployed until the
  next comparison is made, because the ones in the store do not state what
  they compared.
- An application deployed on a node that no design binds to a running resource
  never says `None found` for drift, and neither does one with a container or
  component that is deployed nowhere. The coverage names which of the two is
  missing, and the remedy is to bind the node or to deploy the part. A
  component in a container of another application is asked for a place of its
  own, because the node of that container is asked of the other application
  alone.
- The three views were run on the DuckDB model alone. The case that runs them
  on a SQL warehouse is in the tests of both back ends and has not been run
  there.
- Nothing is sent to Ardoq, the evidence is as it was, and the API and the MCP
  server hold no more than before but the grant to read three more views.

### Conditions changed by hand

Ninety-one conditions of the staging, the views, the coverage of the two
areas, the hand-off, the store's read, the class and the rules of the pack
were changed one at a time, and the tests of the change were run against
each. Seventy-one failed a test as they stood. Seventeen of the other twenty
were real gaps and each now fails a test: a part of an application that runs
nowhere, a part of a level the build does not list, an element related to a
part of another application, a finding on an element that names the resource
of another application, a provider written in capitals, an element a design
gave the type of a finding, what a finding with a resource is on, the count
of untied findings of an engine that was not read, an evaluation and a design
of an older batch, a waived violation as the only answer, a design asked of
an engine that was not read, the two bounds, the day of an exception on an
open violation, a finding listed twice at the bound, and a store that answers
no text. Three change no answer and are listed as equivalents:

- **The first of two subjects by the greatest ID.** A finding has one
  subject: a record is of one entity, and the resource a finding names is
  already reduced to one entity before it is a subject. The `min` only says
  so to the statement.
- **Any record of the newest batch counts as a declared design.** The
  condition that the record has a C4 level keeps a risk, a register and a
  staged record from being read as a design. None of them is an application,
  a part of one, hosted or a resource it runs on, so no estate the tests can
  build gives the two statements different rows. The condition stays as a
  guard.
- **The newest evidence by the whole path.** Every file compared is in one
  folder, so the greatest path is the greatest name.

Ninety more were changed after an independent review had changed the staging,
the views and the coverage. Seventy-four failed a test. Twelve were gaps and
each now fails one: an element left out of the comparison whose binding also
changed, a resource claimed under another provider, the count of the bindings
compared, a record of another source with the same ID (in three joins), a
newer batch of another kind, a node read as a design by the key it states or
beside what is bound (in three conditions), an element that states another
application's key, and a part of another application read as a design. The
last was a fault of the view and not of the tests: an application whose tagged
store is a part of another's design read as `None found`. Two conditions
changed nothing because another already held what they held, and were removed.
Two are equivalents and stay as guards:

- **Any listed finding of an element says that it was not compared.** A
  finding of another kind that is of today's binding is of one the comparison
  states, so the element is passed over already.
- **An ID that was merged into another is no application.** The
  cross-reference names the entity a record is now, and the views of
  components and hosting do too, so nothing leads to a retired ID.

Nineteen more were changed with the rule of whose binding counts and the
word for a part that is deployed nowhere. Fifteen failed a test and four were
gaps, each of which now fails one: another application's part that is one
entity with a resource, a system asked for a place of its own, an element
placed by a part in it that has none, and the word said while the comparison
was not read. None is an equivalent. The rule that a
container places only a component of its own application came later: leaving
the application out of its join fails a test.

## Alternatives considered

- **A Gold view over the evidence.** Set aside by ADR 0078, for the grant and
  the second masking.
- **A source of its own for the findings.** Set aside: a source has a
  descriptor, a table, a batch, a place in the coverage rules and a row in
  every list of sources, and these are results about the architecture
  source's own records. One batch also means a finding and the element it
  names are always of the same reading.
- **Facts beside the records, as exposures are staged.** Set aside: a fact
  needs an entity to hang on, and a finding that names a removed element or an
  unread resource has none; those are the ones that must not be dropped.
- **State a digest of each binding compared, and not the binding.** Set aside:
  a digest without a key only looks safe, and the content it would stand in
  holds the same IDs.
- **Hold a comparison to the digest of the whole design.** Set aside: any edit
  of a design would turn every application to `Not read` until the next
  comparison, and the word would be ignored.
- **Mask the detail and leave the values in it.** Set aside: a deployment that
  masks nothing would still show an account to every consumer, and the text
  rules find the forms somebody thought of.
- **Stage from what the run holds in memory.** Set aside: the view would then
  point at an envelope it was not read from, and a finding could be staged
  whose evidence failed to write.
- **Read the drift comparison at any age.** Set aside: a comparison of last
  quarter would be shown as current against this run's designs.
- **Tie a finding by the element's name or the resource's name.** Set aside:
  nothing is tied by a name.
- **Drop a finding that cannot be tied.** Set aside: the evidence holds it.
- **One view with the resource's ID in it.** Set aside: every consumer of the
  findings would then need the grant of the exposure readers, or the view
  would be granted to readers the hosting views are kept from.
- **Mark an application `Not read` while any finding is untied.** Set aside:
  one removed element in one design would mark every application of the
  estate.
- **Find the pack's findings by the sets of IDs.** Set aside: see above.
- **A feature flag for the staging.** Set aside: the canonical model already
  has one, the records reach nothing else, and a second flag would be a second
  state to test of something with no effect outside the model.
- **A setting for the age of a drift comparison.** Set aside until a
  deployment needs another number: a setting nobody sets is a constant with
  more to go wrong.
- **A severity scale of the platform's own.** Set aside: the two engines use
  different words, and mapping them would state a judgement neither made.

## Note, 2026-12-27: the three views ran on a SQL warehouse

`tests/test_sql_on_both_backends.py` ran whole on a Databricks SQL warehouse
on 2026-12-27 (UTC), at commit `bcebb84c`: 181 passed with 321,938 subtests in
3 hours 39 minutes 16 seconds, on DuckDB and on the warehouse alike. It runs
the three views and reads their masked rows there, which this record lists
above as not done.

That is evidence for the SQL only. Still not verified: the grants by a real
apply, and a comparison that the drift command writes into a deployed store
and a deployed run stages. No decision of this record changes.

## Note, 2026-12-28: a deployed run staged what the drift command wrote

The drift command ran as the sync's identity against AWS, Azure, Google Cloud
and OCI, and signed a comparison with 266 findings into the deployed store.
The next sync verified and staged it, and all of them reached the view: 66 tied
to an application and 200 to none. 260 are resources that no element declares
and 6 are things no source can observe. No declared resource was missing and no
policy was violated, so neither has been seen live. No decision of this record
changes.
