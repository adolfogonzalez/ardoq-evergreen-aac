# 0070. Mask the enterprise entity ID in DEV and QA

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

The canonical model gives one real-world thing one ID across its sources, the
enterprise entity ID (ADR 0015). It is `ENT-` and sixteen hexadecimal digits
of the SHA-256 digest of `<source system>:<source record ID>`
(`mint_enterprise_id` of `src/ardoq_sync/canonical/identity_clustering.py`),
with no key.

A DEV or QA deployment serves its readers masked views (ADR 0061). The source
record ID is masked there as a name. The enterprise entity ID was classified
`plain`, so a reader outside the unmasked group was served the production
value: in nine columns of thirteen published views, through three collections
of the API and through six tools of the MCP server. Two things follow from
that:

- The value is the same in every environment, so a row of a masked view can
  be matched to a production row by it.
- The value is a digest without a key of a value the views mask. Someone who
  guesses a record's source system and ID computes the digest and confirms
  the guess. The ID cannot be turned back, but a list of candidates can be
  tested against it without the masking key.

The same audit found one Ardoq field of the Entra ID source,
`entra_directory_roles`, classified `plain` although its text names the group
a role is held through.

## Decision

1. **Every column that holds an enterprise entity ID is of kind `id`** in
   `src/ardoq_sync/masking/classification.json`: `enterprise_entity_id`,
   `current_enterprise_entity_id`, `original_enterprise_entity_id`,
   `app_enterprise_entity_id`, `workload_enterprise_entity_id`,
   `original_workload_enterprise_entity_id`, `source_enterprise_entity_id`,
   `target_enterprise_entity_id`, `original_source_enterprise_entity_id`,
   `original_target_enterprise_entity_id` and `surviving_enterprise_id`.
2. **A masked reader is served a keyed pseudonym**, `masked-` and twelve
   hexadecimal digits of `HMAC-SHA256(key, "id:" + lower(ID))`. It is what
   the `id` kind gives every identifier that is not an account, a
   subscription or a tenant ID, in the views' SQL and in the engine's Python
   alike. No code changes for it.
3. **The ID is never shown as asterisks and its last four characters.** See
   "Why not the last four characters" below. The owner accepted the form
   `masked-` and twelve digits in their place on 2026-12-23.
4. **The real IDs do not change.** The mint, the crosswalk, the merge history
   and every base table are as they were. There is no keyed mint and no
   re-keying.
5. **`entra_directory_roles` is of kind `text`**, as `entra_azure_roles`,
   which is built the same way, already was.
6. **`entra_conditional_access_policies` is of kind `text`.** It is the
   display names of the Conditional Access policies that cover a service
   principal. A policy is a control and not an identity, so its name is not
   masked as one, but it is words an administrator types, and `plain` is for
   a fixed vocabulary alone (ADR 0061). As `text` its words are kept and an
   address, a host name, an email or an identifier written into it is
   replaced. The owner accepted it on 2026-12-23.
7. **No flag.** A value served unmasked by mistake is a defect.
8. **A text the platform composes is served to a masked reader without the
   names, IDs and figures in it; every other reader reads it as before.**
   Free text is masked by the shapes it holds, an address or an account ID,
   and not by what it names, so an entity ID, a name or an amount written
   into a sentence would be served whole. Three findings' summaries hold one.
   Each now also writes the sentence without it, which the masked rows serve
   as the summary, and what the sentence names in columns masked as an ID and
   a name are; see "Text the platform composes" below.
9. **A masked form of an envelope is served only under the rules that made
   it.** The read model keeps, beside each envelope's masked form, a
   fingerprint of the rules it was made under, and the publisher makes again
   every form whose rules are not its own; see "An envelope masked under
   earlier rules" below.
10. **The six fact IDs that are digests without a key stay as they are, as a
    documented limit.** The owner chose the limit on 2026-12-23 over masking
    them; see "What a masked reader can still confirm" below.

### Why not the last four characters

ADR 0061 shows an account, a subscription and a tenant ID by its last four
characters, so that a developer reads it as the console writes it, and says
that the form is "wrong where the ID tells components apart". The enterprise
entity ID tells entities apart in every view that holds it, and readers join
on it.

Four hexadecimal digits are 65,536 values. Among 1,000 IDs about eight pairs
would read alike, among 10,000 about 760, and among 100,000 every ID would
share its form with one or two others. A join would pair the rows of different
entities, a count of distinct entities would fall, and the Lakebase copy keyed
by the ID (ADR 0057) would fail every refresh.

The keyed pseudonym has 48 bits. The chance that any two of 100,000 IDs share
one is about 1 in 56,000, and of 1,000,000 about 1 in 560. The entity view
holds one row for each ID ever issued, so that is the count that matters.
Where two do share one, a masked reader's join pairs the rows of both, a
look-up by that ID returns one of them, and the copy of the entity view fails
its refresh and keeps its earlier rows. Production, UAT and the base tables
are not affected. ADR 0061 accepts the same odds for a catalogue item's ID.

An ID is never of a shape shown in part: it is twenty characters and begins
`ENT-`, and the view's function shows in part only a value of 36, 32, 14 or 12
characters that matches a pattern. The canonical model's own data quality
rule holds every ID to the prefix.

### Joins and round trips

- **In the views.** The publisher writes each view's masked rows with one
  function over one key. Equal real IDs are equal masked IDs in every view of
  a deployment, so a join, a filter, a group and a count on the ID give a
  masked reader the rows they give anyone else. The comparison of an ID with
  its current ID, by which the ontology, the metric views and the MCP server
  count an entity once, holds because both columns are of the same kind.
- **Through the API and the MCP server.** Both read the views, or the
  Lakebase copies made from the tables of masked rows, as an identity outside
  the unmasked group, and bind a caller's value as a parameter. An ID read
  from one answer matches in another: the `enterprise_entity_id` filter of
  the three collections, and `get_canonical_entity`, which reads the entity,
  takes its surviving ID and reads its relationships, costs and exposures
  under that. Nothing checks the shape of an ID.
- **A real ID** sent by a masked reader finds nothing: the masked rows hold
  no enterprise entity ID. That does not make a masked deployment proof
  against a guess: two other IDs it serves still confirm one. See "What a
  masked reader can still confirm" below.
- **Writes and triggers.** No operation, idempotency key or job parameter of
  the API takes an entity ID. A masked ID cannot reach the engine.
- **The engine and the canonical job** read the base tables, and the Gold
  views as members of the unmasked group; a publisher that is not a member
  refuses to mask (ADR 0061).

### Text the platform composes

Every text the canonical SQL and the engine's Python compose for a published
row was read for a value of a kind a masked deployment hides: a person's name
or email, the name of an identity or an account, a cloud account, subscription
or tenant ID, an address, a host name, a cost, and the enterprise entity ID.
The texts are the summaries of the data quality findings, the failure detail
of a quality rule, the envelopes, and the audit and log lines of the canonical
job. Three summaries hold one:

| Finding | What its summary holds |
|---|---|
| `RESTRICTED_DATA_TO_EXTERNAL_AI` | The name and the enterprise entity ID of the dataset an AI system reads |
| `PHANTOM_CMDB_CI` | The ID of the resource a CI names, which for a cloud resource holds its account or subscription |
| `UNALLOCATED_FINOPS_COST` | The amount of the spend |

A reader in production needs each of them: the dataset by name, the resource
by its ID, the amount. So the summary is not changed. The finding is given
three more columns, and the masking serves one of them in the summary's place:

- `masked_issue_summary`, of kind `text`: the same sentence without the name,
  the ID or the amount. A finding whose summary holds none of them has its
  summary here.
- `subject_id`, of kind `id`: the ID the summary names. The dataset's
  enterprise entity ID, or the resource's ID. It is masked as every
  identifier is (ADR 0061): an entity ID always as its keyed pseudonym,
  `masked-` and twelve hexadecimal digits; a resource's ID that is a UUID, 32
  hexadecimal digits, twelve digits (an AWS account) or three groups of four
  by its last four characters, an asterisk for each of the others; any other
  resource ID, `i-0dead` say, as a keyed pseudonym of the same form.
- `subject_name`, of kind `name`: the name the summary names. The dataset's.

The masked rows of a view already serve a column the publisher prepared in
place of the column it is named after: `masked_content` for `content` in the
evidence view (ADR 0061). That rule is now general. Where a view has a column
`masked_<name>`, its masked rows serve it as `<name>`, masked as the prepared
column's own kind says: as it is when the kind is `plain`, as the evidence
view's is, and through the masking function of its kind otherwise. A prepared
column that holds nothing serves nothing; the real value never stands in for
it. So `issue_summary` is, for a masked reader,
`ardoq_mask_text(masked_issue_summary)`, and for a member of the unmasked
group, UAT and production the column the finding wrote. Nothing in the API or
the MCP server chooses between the two: both read the view.

What each reader is served:

| Finding | A member of the unmasked group, UAT, production (as before this change) | A masked reader |
|---|---|---|
| `RESTRICTED_DATA_TO_EXTERNAL_AI` | `The externally hosted AI system reads <sensitivity> data of <dataset name> (<dataset entity ID>)` | `The externally hosted AI system reads <sensitivity> data of the entity in subject_id and subject_name.` with `subject_id` the pseudonym the dataset has as `enterprise_entity_id` in every view and `subject_name` the one it has as `canonical_name` |
| `PHANTOM_CMDB_CI` | `The CI names <provider> resource <resource ID>, which its connector did not discover.` | `The CI names the <provider> resource in subject_id, which its connector did not discover.` with `subject_id` the resource's ID as an identifier is masked: by its last four characters where it is a UUID, 32 hexadecimal digits, twelve digits or three groups of four, and as a keyed pseudonym otherwise |
| `UNALLOCATED_FINOPS_COST` | `Unallocated spend of <amount> <currency> in <period>` | `Unallocated spend in <currency> in <period>; the cost record in source_record_id holds the amount.` |

A figure in a sentence cannot be scaled as a cost column is, because the
masking function for text does not know a figure is a cost. So the masked
sentence of an unallocated spend holds no amount. The finding's
`source_record_id` is the cost record's ID, masked as `cost_record_id` is in
`vw_fact_entity_finops_current`, where the same record's `actual_cost` is
served scaled: a masked reader reads the scaled amount there, and the real one
nowhere.

`subject_id` and `subject_name` are fields of the API's data quality exception
and of the MCP tool's answer; `masked_issue_summary` is a column of the view
and no field of either. The findings table gains the three columns on the
first run after the upgrade, before the view that selects them is refreshed:
Task 5 adds a derived table's missing columns when it makes sure of its
tables, where it used to add them only when it rewrote the table, after the
views.

**The API before the job.** The API and the canonical job are deployed apart,
and the API selects every column by name. Deployed first, it reads a view
that has neither `subject_id` nor `subject_name` until the canonical job has
run once on this release, and a statement that named them would fail in
every environment, production included. So the reader of the data quality
exceptions asks the catalog's information schema for the view's columns, as
the engine does for a table's, and reads each of the two the view lacks as
`CAST(NULL AS STRING)`: the collection and the two MCP tools over it answer
every finding without the two fields. A view found with both is not asked
about again; one found without is asked again after a minute, so the fields
appear without a restart; and a view the information schema shows no column
of is read by name, as before, because what it lacks cannot be told.

The same holds where the store will not answer the statement at all, as an
identity the information schema is closed to is refused it (SQLSTATE 42501).
The reader catches the store's own failure of that one statement
(`APIError`, which a refused statement and an unavailable copy both are),
logs it once for the view, through the class's logger and without the
store's text as it came, and reads the view by name. That answer is kept for
the same minute as an answer that names a missing column, so a refused
statement is sent once a minute and not with every request, and a store that
answers later is believed from then on. What "by name" means is what it meant
before a column could be late: over a view that has both columns, in either
order of deployment, every finding is served whole; over a view of the
release before, the statement names two columns the view lacks, the
warehouse refuses it, and the collection and the two tools fail until the
canonical job has run. An identity that cannot read the information schema
therefore gains nothing from the tolerant read and loses nothing by it. The
recommended order is still the job first (Runbook 34): only then are the two
fields served from the first request, whatever the identity is shown.

The Lakebase copy of the view (ADR 0057) is a snapshot table and is not asked
for its columns. A copy made before the view gained the two refuses the
statement that names them (SQLSTATE 42703), which is a refusal of that
statement and no fault of the copy: the SQL warehouse answers that read, the
copy goes on answering every other, and the two fields are served from the
view. The copy serves the collection again once it is recreated from the
view as it is now.

A finding's ID does not change. `exception_id` is a digest of the anomaly
code, the source system and record, the entity, the field, the dog tag and
the finding's own key, the dataset's entity ID here; no new column is part of
it, and the summary, by which two findings equal in every part are ordered, is
the text it was. The findings table is written whole by each canonical run and
has no history of its own.

Every other summary holds constants, the names of fields, a value of a fixed
vocabulary, a date, a count, a score or a dog tag. The failure detail of a
quality rule and of a rejected cost row holds constants, counts and column
names. None holds a value of the kinds above.

### An envelope masked under earlier rules

An envelope's masked form is made once, when it is published, and kept
(`masked_content`, `masked_sha256`). A form made before a key was classified
holds what that key held: a site rotation envelope masked before this change
holds the real `app_enterprise_entity_id`. So the read model's evidence table
has a third column, `masked_rules`: 32 hexadecimal digits of a keyed digest
over the classification's view columns, attributes and envelope keys, the
public domains and a version of the masking's own code
(`masked_form_rules` of `src/ardoq_sync/masking/documents.py`).

- **The view** serves `masked_content` and `masked_sha256` only where
  `masked_rules` is the publisher's own, and null elsewhere. The view is
  rebuilt before a publication writes anything, so from the first publication
  after a change of rules no form made under others is served: the envelope
  reads as one not yet masked, with no content and no digest.
- **The publisher** gives the newest envelopes whose rules are not its own a
  masked form at each publication of evidence, as it already did for an
  envelope with none: up to 2,000 of them, and up to 6 MiB of their content
  counted in characters, whichever is reached first, and the newest of all
  whatever its size. An envelope it cannot read or verify is marked under the
  current rules and is tried again only when they change. The statement that
  chooses them ranks the waiting envelopes by ID, date and length alone and
  joins the content of the chosen ones: with a backlog, a window that carried
  the content would sort every waiting envelope's text at each publication.
- **The API and the MCP server** treat an envelope a reader is served no
  form of as one that reader does not have. `GET /api/v1/evidence` leaves it
  out, since a record without a digest is not the record the contract
  describes. Its record, its content and its verification
  (`GET /api/v1/evidence/{id}`, `.../content`, `POST .../verifications`) and
  an exposure check against it answer one problem, 404
  `evidence-not-available`, whose detail says whether the envelope waits for
  its masked form or could not be masked. Never a record without the digest,
  an empty body, or `digest_valid: false`, which says a digest was checked
  and did not match. The newest envelope of a category, which the dashboards
  and the MCP tools over evidence read, is the newest the reader is served a
  form of. 404 because the API has no status for a thing that is not there
  yet and the list already says it is not there; the code tells it from an
  unknown ID. Before this change the three routes answered such an envelope
  with 200, as a rare state; after this upgrade it is the state of every
  envelope until the first publication.
- **The digest and the signature** are as before: `masked_sha256` is taken
  over the masked form, the form carries no signature, and `signed` says
  whether the real envelope's verified.
- **A row with no rules recorded** was masked before the column existed and is
  made again. So after this upgrade every envelope of a masked deployment
  waits its turn, newest first.
- **A change of the key** changes the rules too, as it changes every
  pseudonym.

`masked_rules` is not a column of `v_evidence`. An unmasked deployment has
none of the three columns.

**The two bounds.** The publisher reads the envelopes to mask in one statement
whose result the warehouse returns inline, and an inline result is limited to
25 MiB; the client refuses a truncated one, which would fail the publication.
Six mebibytes of characters leave room for the quotes JSON escapes and for
text that is not ASCII. Two thousand keeps the work of one publication small
where envelopes are small. Measured on the DuckDB stack the tests run on, on
one laptop, a publication with the bounds as they are:

| Envelopes waiting | Size of each | Made by one publication | Time added to it |
|---|---|---|---|
| 10,000 | 1.5 KB | 2,000 (the number bounds it) | 0.5 s |
| 3,000 | 3.1 KB | 2,000 (both bounds, nearly) | 0.6 s |
| 10,000 | 8.8 KB | 716 (the characters bound it) | 1.9 s |

Of that time the masking is 0.1 to 0.25 s and the merge 0.1 to 0.2 s; the rest
is reading, verifying and writing the batch. Without the bounds, 5,000
envelopes of 8.8 KB took 3.3 s and 1,000 of 82 KB took 12 s. The time on a SQL
warehouse, where each of the three statements is a round trip, was not
measured.

So 1,000 envelopes of up to 6 KB each are caught up with by one publication,
and 10,000 of up to 3 KB by five; larger ones by the total of their characters
divided by 6 MiB, rounded up: 10,000 of 8.8 KB by fourteen. Before this, 25 a
publication made 1,000 wait forty publications.

### What a masked reader can still confirm

Six IDs of the published rows are digests without a key, and are served as
they are, the same in every environment:

| ID | A digest of | What a reader who can list candidates confirms |
|---|---|---|
| `relationship_id` | `REL-` and 32 digits of SHA-256 over the source entity ID, the type and the target entity ID | A pair of real entity IDs, and so the two records they are minted from |
| `exception_id` | SHA-256 over the anomaly code, the source system, the source record ID, the entity ID, the field, the dog tag and the finding's key | A source record ID with its entity ID, for any record that has a finding |
| `finops_fact_id` | SHA-256 over the source system and the cost record ID | A cost record's ID, which the views mask as a name; no entity |
| `placement_id` | SHA-256 over the run, the application's dog tag, the workload's entity ID, the site, the zone and the host | A workload's entity ID, once the site, the zone and the host, which the views mask, are guessed with it |
| `rotation_id` | SHA-256 over the application's dog tag, the kind of move, the sites and units it moved between and the earlier run | The names of the sites and units, which the views mask; no entity |
| `exposure_fact_id` | SHA-256 over the exposure's row, the source record ID and the path of the staged file among it | Nothing practical: the path is served nowhere |

The first two are the ones that matter; the other four are weaker, each
needing a value guessed that the views mask or do not serve. Someone who
holds a list of candidate records, a CMDB export or the pattern of a cloud's
resource IDs, mints each candidate's entity ID as the platform does, hashes
pairs of them with each relationship type, or one of them with the code, the
field and the dog tag a finding's row serves, and looks the result up among
the IDs a masked deployment serves. A match confirms the record and its
entity ID. The work is a hash for each candidate, without the masking key.
And because each of the six is the same in every environment, a masked row
can be joined to the production row it was made from by anyone who can read
both.

Classifying them `id` would close both. They are the keys of five Lakebase
copies and the `id` of the API's and the MCP tools' records. The owner chose
on 2026-12-23 to keep the six as they are and to state this as a limit of a
masked deployment, over masking them: nothing is built for them.

### The key of a copy

`vw_canonical_entity_current` is copied to Lakebase by its ID. A key of a copy
that is an identifier was one column, `quarantine_summary_id`, a digest no
view shows in part. `enterprise_entity_id` is the second, for the same
reason. `tests/test_infra_lakebase.py` names both.

## Consequences

- A reader outside the unmasked group sees `masked-` and twelve digits where
  it saw `ENT-` and sixteen: in the thirteen views, in the `enterprise_entity_id`
  of the API's data quality exceptions, site rotations and rotation
  compliance, in the IDs the MCP tools return and take, and in the masked
  form of a site rotation envelope.
- A real ID kept from before, in a saved filter or a dashboard, finds nothing
  in a masked deployment. An ID read again from it does.
- `vw_fact_entity_relationships_current` held no sensitive column and was its
  own query. It is now a guarded view over its query and its table of masked
  rows, as every other view with a sensitive column is.
- The classification is part of each view's fingerprint, so the publication
  that follows the upgrade rebuilds every view and writes its masked rows
  again. Until the sync and the canonical job have each run once, the tables
  of masked rows hold what they held.
- An evidence envelope that was given its masked form before the upgrade,
  a site rotation envelope with the real ID in it among them, is served to a
  masked reader with no content and no digest from the first publication
  after it, and is given a new masked form by one of the next: up to 2,000
  envelopes and 6 MiB of them a publication, newest first. Nothing is run by
  hand. The audit events
  `read_model.evidence.masked` and `read_model.evidence.masking_pending` say
  how many were made and how many wait.
- Until then the API does not list such an envelope for a masked reader and
  answers its ID with 404 `evidence-not-available`, where it answered 200
  with no digest, an empty body or `digest_valid: false`.
- The API reads the data quality exceptions from a view of the release
  before, without the two new fields, until the canonical job has run.
- A masked reader is served three findings' summaries without the dataset's
  name and entity ID, the resource's ID and the amount, and reads the first
  three as pseudonyms in `subject_id` and `subject_name`. Every other reader
  reads the summaries as before.
- `fact_data_quality_exceptions` and `vw_data_quality_exceptions` have three
  more columns, and the API's data quality exception two more optional
  fields, `subject_id` and `subject_name`.
- Task 5 adds the columns a derived table lacks before it refreshes the
  views, on every deployment.
- In a masked Ardoq environment the field `Entra_Directory_Roles` shows a
  group's identifier by its last four characters. It is a field update on the
  next run.
- In a masked Ardoq environment the field `Entra_Conditional_Access_Policies`
  shows a policy's name with any address, host name, email or identifier in
  it replaced, and every other policy's name as it is.
- A member of the unmasked group, UAT and production see nothing change.

### Not changed, and why

- **The fact IDs.** See "What a masked reader can still confirm".
- **A cost held as text.** The engine scales one that is a figure and masks
  any other as a name; the views mask every cost held as text as a name. The
  two agree on `nan`, an infinity, an underscore between digits and the
  digits of another script: each is masked as a name, with one pseudonym. They
  differ on a figure, as ADR 0061 says: `1234.50`, `1e3` and the same figure
  between spaces, ` 1234.50 `, which the engine also scales. No published view
  holds a cost as text, and `tests/test_sql_on_both_backends.py` fails if one
  does.

## Verified on a warehouse

The masked rows are written by SQL functions (`ardoq_mask_id` and the others)
whose bodies DuckDB cannot run. On DuckDB each call answers what a Python
model of the function gives, so the tests there prove which column is masked
by which function, and nothing about the function. What the function gives
is proven only on a Databricks SQL warehouse, by the same cases of
`tests/test_sql_on_both_backends.py` when the warehouse's variables are set.

On 2026-12-23 the whole module ran on an Azure Databricks SQL warehouse at
commit `8e12df20`: 143 passed with 32,883 subtests in 1 hour 20 minutes 49
seconds, on DuckDB and on the warehouse alike, and the run's schemas were
dropped, none left behind. At that commit the module's cases on the warehouse
cover:

- `ardoq_mask_id` over real enterprise entity IDs, as minted, in another
  case and padded: the bytes `Pseudonymizer.shown_identifier` gives;
- every column of the thirteen views that holds an entity ID, read masked
  beside its real value, and a join on the ID inside and outside the group;
- a cost held as text, masked as the engine masks what is no figure;
- the findings table and view with their three new columns, the masked rows
  that serve the prepared sentence in place of the summary, and `subject_id`
  and `subject_name` masked as an identifier and a name;
- the statements that read, merge and count the masked form of an envelope
  by its rules as they were at that commit, and the view that serves a form
  only of the current rules.

The same day the whole module ran there again, at commit `8f2dc1cd`: 147
passed with 32,883 subtests in 1 hour 25 minutes 39 seconds, and none of the
run's schemas was left. That run holds what was written after the first: the
statement that chooses the envelopes to mask again, which ranks without the
content and joins it, held to eight envelopes written by hand; the API's
read of a view's columns from the information schema and of a view built as
the release before built it, with a missing column read as
`CAST(NULL AS STRING)`; and the list of evidence and the two readers of a
category's newest envelope with `content IS NOT NULL`. No SQL text of this
record changed after that commit.

## Not verified

- **Whether the API's identity is shown the view's columns on a deployed
  catalog.** It holds `USE CATALOG`, `USE SCHEMA` on the Gold schema and
  `SELECT` on the view; that `information_schema.columns` of that catalog
  then answers the view's rows to it was not checked. Where it answers none,
  or refuses the statement, the reader names every column as before the
  change: whole answers over a view that has the two columns, and a
  statement the warehouse refuses over a view of the release before, which
  the order of Runbook 34, jobs first, avoids. A refusal was injected in the
  tests and never met on a warehouse.
- The time one publication takes to mask its envelopes on a SQL warehouse,
  and that a result of 6 MiB of characters is returned inline whole: the
  bound is set from the warehouse's documented limit and was not exercised
  against one.
- That the findings table of a deployed warehouse gains its three columns
  before the view is refreshed: proven on DuckDB, against a table made as an
  earlier release made it.
- That no deployed warehouse holds an ID without the `ENT-` prefix.

## Alternatives considered

- **A keyed mint.** Minting the ID with a key would close the guess in every
  environment, production included, and would change every ID ever issued,
  with the crosswalk, the merge history and every fact. Not approved: the
  fix is to be small.
- **Asterisks and the last four characters.** See above.
- **Mask the ID as a name.** The pseudonym would have the same form, from
  another digest. The value is an identifier, the owner asked for it to be
  classified as one, and the `id` kind gives the keyed form to this shape
  already.
- **Leave it and document it.** The value is production's, and the views are
  the boundary a DEV or QA reader is given.
- **Clear the earlier masked forms by hand.** A statement in the runbook that
  an operator runs after the upgrade. An operator who does not run it goes on
  serving the real ID, and the next key to be classified needs the same step.
- **Mask an envelope again on every publication.** No record of rules, and no
  bound on the work: every envelope, every run.
- **Take the name and the ID out of the summary for every reader.** The
  first form of this decision. A reader in production could then no longer
  tell from the finding which dataset or which resource it was about, and the
  resource's ID was in no published view. Rejected: the masking is for DEV
  and QA, and production reads what it read.
- **A kind for prose with named parts.** The sentence would carry marks
  around the name and the ID, and a new masking function would replace what
  is between them. It needs a SQL function and a Python twin kept equal, and
  marks that every other reader of the column would have to be spared. A
  prepared column uses what the views already do.
- **A scaled amount in the masked sentence.** It needs the sentence composed
  where the masked rows are written, for one finding. The scaled amount is
  one join away.
- **Mask the six fact IDs.** See "What a masked reader can still confirm".
- **Twenty-five envelopes a publication.** The first bound: 1,000 envelopes
  waited forty publications, and DEV and QA are to stay readable.
