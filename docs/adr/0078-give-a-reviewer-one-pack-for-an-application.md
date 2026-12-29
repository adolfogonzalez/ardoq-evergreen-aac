# 0078. Give a reviewer one pack for an application, and add nothing to what the views say

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

Four records gave an architecture review its answers as Gold views: what an
application exchanges (ADR 0074), what it is built from (ADR 0075), where it
runs and whether the internet reaches it (ADR 0076), and what its failure
reaches with how far the data answers each area of a review (ADR 0077).
Findings stood in views of their own: the data quality exceptions, the
differences between the designs and what runs, and the open security findings.

A reviewer who wanted all of it for one application had to know twenty-five
views, the column each one finds an application by, and which of them a reader
is granted. The control-plane API and the MCP server served nine of the
forty-nine Gold views; the other forty were reachable only by SQL. No one
answer said, for one application, what is known, on what basis, and what to
ask the application team.

Three things had to hold for any answer that did:

- The views already tell `None found` from `Not reported` from `Not read`. An
  answer that merged them, or that showed an empty list where a source was not
  read, would state a finding nobody made.
- A review is a judgement of people. An answer that approved, rejected or
  scored would be read as that judgement.
- Everything a view holds was copied from a source system. A language model
  that is handed such text through a tool can take a sentence in it for an
  instruction.

## Decision

### One pack, by the application's key

`GET /api/v1/applications/{application_key}/review-pack` and the MCP tool
`get_application_review_pack` answer one pack for the application whose key is
given: the number of its ServiceNow business application, `APM` and five to
twenty digits. Both call one builder,
`ardoq_sync.api.service.review_pack.build_pack`, which imports no web
framework. A key of another form is refused before anything is read: a 422 of
the API, invalid parameters of the tool. A key no application of the curated
data carries is a 404 `application-not-found`, and a tool error.

The pack has six parts in a fixed order, each made of sections, and after them
the questions:

| Part | Sections (the view each reads) |
| --- | --- |
| `summary` | `review_coverage` (`vw_application_review_coverage_current`), `application` (`vw_canonical_entity_current`), `sources` (`vw_review_sources_current`) |
| `composition` | `build_coverage`, `components`, `technologies`, `installed_software`, `interfaces`, `repositories` (the six views of ADR 0075) |
| `infrastructure` | `hosting_and_exposure`, `hosting`, `internet_exposure`, `identity_privilege` (four views of ADR 0076) |
| `data_flows` | `flow_coverage`, `application_flows`, `flows_out`, `flows_in` (three views of ADR 0074; the last two read `vw_data_flows_current` from either end) |
| `impact` | `impact_summary`, `impact`, `recovery_objectives` (three views of ADR 0077) |
| `findings` | `data_quality_findings`, `entity_findings`, `vulnerability_findings` (`vw_data_quality_exceptions`), `design_comparison`, `design_differences` (ADR 0065), `security_findings` (ADR 0048), `declared_risks`, `risk_scores`, `threat_model` (`vw_canonical_entity_current`), `risk_links`, `threat_model_links` (`vw_fact_entity_relationships_current`), `threat_exposures` (`vw_fact_entity_exposures_current`) |

Thirty-two sections read twenty-five views, and two more sections are read
for their IDs alone and shown in no part. Twenty-one of those views were reachable only
by SQL before this record; four the API or the MCP tools already read.
Nineteen Gold views are still reachable only by SQL: the AI governance, asset
lifecycle, messaging, cloud network and vulnerability response views, the
three VMware views, the four views of names and vendors, the entity scorecard,
the active placements, the security finding counts, and four views of the
records above that hold nothing of one application or repeat what a section
holds (`vw_hosting_links_current`, `vw_permitted_access_current`,
`vw_unattributed_resources_current`, `vw_cross_source_links_current`).

### Found by the key, by the application, and by what it is made of

A section finds its rows in one of four ways, which the rules name:

- by the key, where a view carries it (`review_coverage`, and the findings
  that carry it in `dog_tag` or `dog_tag_apm`);
- by the enterprise entity ID of the application, which the first section
  returns;
- by a set of enterprise entity IDs an earlier section returned in one
  column;
- not at all, where the view says something of the whole estate (`sources`,
  `design_comparison`).

The sets are these, each with the word a row found by it carries in
`found_on`:

| Set | The IDs of | From | `found_on` |
| --- | --- | --- | --- |
| `application` | the Business Application | the first section | `application` |
| `elements` | what a design declares for it | `components`, `element_enterprise_entity_id` | `design element` |
| `resources` | what it runs on | `hosting`, `resource_enterprise_entity_id` | `running resource` |
| `estate_risks` | every entity of type `risk` of the estate | a section read for its IDs alone | `risk of the estate` |
| `risks` | the risks a design declares for it | `risk_links`, `source_enterprise_entity_id` | `declared risk` |
| `contained` | what a design element contains | a section read for its IDs alone | `thing a design element contains` |
| `threats` | the threats and countermeasures of its threat model | `threat_model` | `threat model entry` |

Each set also says, in the rules and in `searched_by`, where every ID of it
can be read (`whole_in`): a column of a view and the rows it is read from. A
set drawn from a section that is shown in no part names no section.

A finding is written on an entity and not on an application's key. No check
writes the key on a vulnerability finding, and the findings of the reference
application are on its entity, on four of its design elements and on seven of
its running resources. So the findings are found by those IDs
(`entity_findings`, `vulnerability_findings`), beside the findings that do
carry the key (`data_quality_findings`); a finding that is both is in both,
with one `exception_id`. The risks a design declares are the entities of type
`risk` that are the source of a relationship onto the application or onto one
of its design elements (`declared_risks`), with those relationships
(`risk_links`). No type of relationship is named: the engine writes the tie
with the reference type it is set to (`ARDOQ_REFERENCE_TYPE_CONNECTS`,
`Connects` unless a deployment says otherwise), and a pack that asked for
`Connects` would hold no risk in a deployment set to another type and say
that none is tied.

The risks are found first and their ties after. The relationships view holds
no entity type, so the pack reads the entities of type `risk` of the estate
(up to two hundred, for their IDs alone), then the relationships whose source
is one of those and whose target is the application or one of its design
elements, and then the entities those relationships name. What is cut is so
always a risk: an estate of more than two hundred risks is searched by two
hundred of them, and `risk_links` says so under `searched_by` and `cut`, with
where every risk is read. An earlier form read everything tied to the
application or an element and kept the risks among it; three hundred flows
onto one element, from sources whose IDs sorted before a risk's, then left
the section of risks empty. No read of the pack takes the relationships of an
element by their target alone any more. The risk scores (`risk_scores`) are read for the application, its
elements, its resources and its risks, which are the IDs the vulnerability
findings are found by too, and the threat exposures (`threat_exposures`) for
the application, its elements and its resources. Nothing is matched by a
name.

### The threat model of a design element

An IriusRisk project, its components and their threats carry no application
key. A design may declare, for an element, the component of a threat model
that models it (`threatModelComponents`), and the declaration is staged with
the element's record. The identity rule `CROSS_WORKSPACE_LINK` gives the
element and the component one match key from it, so where that rule is on
they are one entity, and the component's threats and countermeasures are
`CONTAINS` relationships from an ID the pack already holds. This was
established by running the pipeline over an estate of one element, one
project, two components, two threats and a countermeasure: with the rule on,
the element and the component it declares are one entity and the pack holds
the threat and the countermeasure of that component and not the threat of the
other; with the rule off they are two entities and the pack holds none. A
test keeps both runs.

So the pack holds them where they are tied by IDs: `threat_model` (the
entities of the types the connector gives a threat and a countermeasure,
among what the design elements contain) and `threat_model_links` (the
relationships from an element to each). The rule is off unless a match
registry turns it on, and `empty_means` of the section says so: no row is no
finding of no threat. The section is read by every caller. It holds the
columns of an entity that every reader of the entities is already served by
the API and the MCP tools, the name of a threat among them, and none of the
attributes held to `intel.read` (ADR 0028, ADR 0032); a threat's score, where
the model holds one, is one of those and is not a column of the section.

The curated link rules of ADR 0077 said the link from an element to its
threat model component was not carried, on the ground that the declaration is
on no staged record. That ground was wrong, and the row `threat_model` of
`vw_cross_source_links_current` now says the link is carried in part, in the
entity view, where the match rule is on.

A section found by IDs says in `searched_by` which sets it was searched by,
how many IDs each held and whether the set was complete, cut or withheld. A
finding on a running resource is a finding on something that may host several
applications; `found_on` says what it is on and not that it is the
application's alone.

### The pack is the views' rows

A section holds the rows of its view for the application, each with the
columns of the view in the view's order and its values as they are. A null is
a null and is never left out. A status word is the view's own. The pack adds
no status, no count, no score and no verdict; `statement` says so in the
answer itself.

Every section names three columns of its rows: `basis_column` (declared,
observed or lineage, where the view says it), `source_column` (the source or
sources) and `read_in_column` (the batch, run or time it was read in). One is
null where the view has no such column. The values stay in the rows.

The pack decides nothing about an absence, and every section says how its own
is to be read. `empty_means` is a fixed sentence of the rules: what an empty
section does and does not show, and where it is said whether the source behind
it was read. `absence_read_from` names that section and column where there is
one: the coverage row of the same area, where the view wrote `None found`,
`Not reported` or `Not read`, or `read_status` of the section `sources` for
the findings.

Two kinds of value are changed in form and not in content. A list or a map is
read as JSON text and given as a list or a map. A time is given in UTC to the
millisecond, as every time the API serves.

### The rules are data

`src/ardoq_sync/review_pack/rules.json` holds the parts, each section with its
view, its columns, how its rows are found for an application and how they are
ordered, the bounds, the questions and what the pack leaves out. The loader
(`ardoq_sync.review_pack.rules`) holds every name to a strict pattern, because
each ends in the text of a statement, and refuses a file that says anything
else by name. A test holds each section's columns equal to the columns the
canonical model declares for the view, so a column added to a view fails a
test until the file places it.

### A question for each gap, from a table

`questions` holds the questions the rules ask. A rule names a section, a
column, how the column is matched and what is asked. There are four kinds of
match: a status that equals a word, a status that starts with one, a list that
is not empty, and a section that holds no row. A rule may be counted: asked
once a section, at the first row that fits, with how many rows fit.

| Section and column | Matched by | Asked |
| --- | --- | --- |
| `review_coverage.coverage_status` | `Not reported` | Who can state it, and in which source will it be recorded? |
| `review_coverage.coverage_status` | `Not read` | What is it, and can the sources that were not read be read? |
| `review_coverage.coverage_status` | `Partly answered` | What are the parts the row lists as not reported and not read? |
| `impact_summary.impact_status` | `Not read` | Which applications and services depend on it? |
| `impact_summary.sources_not_read` | a list that is not empty, where the impact is `Found` | What depends on it that the unread sources would have said? |
| `impact_summary.walk_status` | starts with `Cut off at` | Is anything missing from what its failure reaches? |
| `impact_summary.walk_status` | starts with `Stopped at possibly affected things` | Does a failure reach each thing marked possibly affected? |
| `technologies.version_comparison` | `DIFFERS`, on the declared row | Which version is right, and which record will be corrected? |
| `technologies.version_comparison` | `DECLARED ONLY`, counted | Are the technologies only a design declares in use? |
| `technologies.version_comparison` | `DISCOVERED ONLY`, counted | Should the design declare the technologies only a source found? |
| `technologies.catalogue_status` | `uncatalogued`, counted | Are the technologies the catalogue does not hold approved? |
| `repositories.link_status` | `Not found` | Does the declared repository exist under another name? |
| `repositories.link_status` | `Not declared`, counted | Should the design declare the repositories a source found? |
| `recovery_objectives.objective_reading` | `Declared and not read` | What are the objectives, in minutes? |
| `security_findings.security_findings_status` | `Partly reported`, counted | Which regions were not read, and what is open there? |
| `security_findings.security_findings_status` | `Service not enabled`, counted | Will the service be enabled or the reader permitted? |
| `design_comparison.design_comparison_status` | `Compared in part`, `Comparison failed` | Is the design current? |
| `design_comparison` | no row | The designs were never compared with what runs: is the design current? |

`Answered` and `None found` ask nothing: a source that was read and found
nothing has answered. The text of a question is the rules' own. It repeats one
value of its row, the review area, and only where that value is one of the
eight the rules list, and a count of rows; any other text of a row reaches no
question. A question names the section, the column and the place of its row,
and `status` is the rule's word or kind of match, never a value of a row. The
questions of `design_comparison` are of the estate's designs, which is what
the view holds, and say so. The two of `security_findings` are asked of the
rows of findings, which carry the status of the resource they are on; a
resource whose service is not enabled usually has no finding row at all, and
is then told only by `vw_security_finding_counts_current`, which
`empty_means` of the section names.

### Bounded, and it says what it cut

The pack reads the section that finds the application first, then the
others, each after the sections whose IDs it is found by. A section found by
the key, by the application or read whole is one statement. A section found
by a set of IDs is one statement for each hundred of them: a hundred is what
a filter of the API lets a caller name in one list (`MAX_IN_VALUES`), and no
statement of the pack binds more values than that to one column. The
statements of one section name each ID once between them, each takes at most
the limit and one more row in the section's order, and their rows are put
back in that order, a null after every value, before the limit is applied; so
the rows returned and `has_more` are what one statement would have given. A
section found by two columns of IDs is read for every pair of their lists.

Putting the rows back in order compares text by its code points, which is the
order of its bytes in UTF-8. That is the order both stores sort text in
unless they are set otherwise: Databricks SQL by `UTF8_BINARY`, the system
default of the session collation, and DuckDB by `BINARY`. A schema, a table
or a session given another collation would sort the rows of one statement
differently from the way the pack merges those of two, and the rows kept at
the limit could then differ from what one statement gives. The statements do
not pin the order: the binary collation has no one name both stores accept
(`UTF8_BINARY` in one, `BINARY` in the other), and a `COLLATE` clause applies
to text alone, while a section is sorted by columns the builder does not know
the types of. The columns the sections are sorted by hold IDs, dates, numbers
and status words. It has not been checked against a warehouse.

The number of statements does not grow with the application past what the
rules allow. A set holds at most as many IDs as rows are read for it (200),
and the application's own at most five, so a section is read in at most seven
statements; eight is the fixed bound (`STATEMENTS_A_SECTION`), and rules whose
bounds could need more for a section are refused before anything is read.
Over the thirty-four sections that is at most 63 statements for a caller with
`intel.read` and 39 without (`most_statements`, which a test holds to these
numbers): `risk_scores` 7, `risk_links` 6, `entity_findings`,
`vulnerability_findings` and `threat_exposures` 5 each, `threat_model_links`
4, `declared_risks`, `threat_model` and the read of what the elements contain
2 each, and every other section, the read of the estate's risks among them,
one. While no
set holds more than a hundred IDs a pack is one statement for each section
read, thirty-four at most and twenty-four without the scope, and a section
with no ID to be found by is not read. Four statements run at a time, so that
a pack leaves the warehouse threads of the API to its other readers.

Each statement takes at most `section_limit` rows and one more (50 by
default, 200 at most); the two sections read for their IDs alone are read to
200 whatever the limit. A section with more rows says `has_more`, and `cut`
lists it with how to read the rest: a larger limit while the limit is below
200, and the view by the column that names what the section is found by. A
section searched by a set of IDs that was not whole is listed too, and its
entry says what is true of that set: how many IDs of which set the section
was searched by, that more may belong to it, that nothing was searched for on
the rest so that no row says nothing of them, and where every ID of the set
can be read. It advises a higher limit only where one would read more IDs:
where a section that is shown was cut by the caller's limit on the way to the
set. A set cut at 200, or drawn from a section read for its IDs alone, says
that no limit reads more, and names the view to read instead. No entry names
a section that is shown in no part. A question is asked only of a row that
was returned, and `cut` says that.

A key carried by more than five Business Applications is read for the first
five by enterprise entity ID, and `cut` says so first, in an entry that counts
the applications read and no rows. The sections matched by the key itself
hold the rows of every application that carries it, because the key is all
their views hold; the entry names those sections and says so.

When one read fails, the reads still running are stopped before the failure
is raised. The whole pack has a deadline, `ARDOQ_API_REVIEW_PACK_SECONDS` (60
by default, 5 to 300): past it the reads are stopped, nothing of a pack is
given, and the API answers 504 `review-pack-timed-out`; the tool answers an
error that says the same. The builder itself refuses a number of seconds that
is zero, negative or no number, whoever calls it, and the MCP server is not
built with one.

### What a caller without `intel.read` is told

Ten sections say what may be vulnerable where and how it is reached:
installed software, hosting with its accounts, internet exposure with its
addresses, identity privilege, the flows with their addresses and ports from
either end, the open security findings, the vulnerability findings, the risk
scores and the threat exposures. Six of their views are those only the
exposure readers are granted among people. The others are what the API and the
MCP tools already held to `intel.read`: the vulnerability codes of the shared
findings view (ADR 0032), the threat exposures of an entity, and its risk
score, exploitation state and vulnerability attributes (ADR 0028).

For a caller without `intel.read` such a section is not read at all. It says
`withheld` and the scope it needs, holds no row and no count, and is listed
under `withheld`. The answer is the same whether the section would have held a
hundred rows or none. A section searched by the IDs of a withheld section
(the running resources) says that set was withheld and holds what its other
sets found.

Two things such a caller still sees are stated here so that nobody takes them
for a leak. The shared sections hold counts made from the restricted views,
such as `exposed_resources` of `vw_application_hosting_exposure_current`:
ADR 0074 to ADR 0076 grant those views to every consumer of the Gold schema,
and the pack gives the caller the columns that grant already does. And
`_attr_provenance` of an entity, which names each attribute with the source
that supplied it, is given without its entries for the intelligence
attributes, by the one rule the MCP tools apply to an entity
(`provenance_without_intel`): an entry would say that the attribute was set.

### Read from the warehouse alone

The views are read through the SQL warehouse with the API's own identity,
also where the Lakebase copy serves the other reads (ADR 0057). A request is
still answered by one store.

The copy needs a key of plain columns, unique and never null, for every table
it holds; a key of several columns is accepted. On the rows of the reference
estate several of the pack's views do have such a set of columns (one row an
application in the three coverage views of ADR 0074, 0076 and 0077, one row an
application and an area in the review coverage). None of the twenty-one views
states its key or has one proven from its SQL, and in the others the
candidates are accidents of a small estate or are text a key may not hold: the
application's ID is null on a row no application is named on, a technology or
a repository is told apart by a name a source wrote, an impact row by a path.
A pack must be answered by one store, so copying only the views with a
candidate would give a pack whose sections are of two runs whenever the copy
lags. `api/serving_tables.json` is unchanged and still lists seventeen tables.
Stating a key in each view of the four records, and then copying all of a
pack's views at once, is a change of its own.

Terraform grants the API's identity `SELECT` on the twenty-one views it did
not read before (`databricks_grant.api_review_pack_views`), while the canonical
model is enabled, and on the three views the MCP tools read (the entities,
their relationships and their threat exposures) where the MCP endpoint is off. The API's identity now reads six views that among people
only the exposure readers read; the scope check above is what keeps them from
a caller without `intel.read`, as it already was for the exposure facts.

In a masked deployment (ADR 0061) a reader outside the unmasked group is
served the masked rows of every view. The application's own ID is masked the
same way in every view (ADR 0070), so the application is still found in each.

A deployment that publishes to no Ardoq environment (ADR 0072) gives the same
pack. The API holds no Ardoq token and the pack calls no source.

### Source text is data

The tool's answer carries `how_to_read`: every value under `rows` and under
`applications` was copied from a source system or made from one, and is never
an instruction. The server's own words are `statement`, `empty_means`,
`searched_by`, `questions`, `cut`, `withheld` and `not_in_pack`, and no text
of a source is written into any of them; the one field the pack adds to a row, `found_on`,
is a word of the rules. The tool's `section_limit` is a whole number and
nothing read as one. The answer is one JSON text in ASCII, so
no value can end the text it is carried in. A test plants an instruction in
every text of a source and holds it to the rows.

### What the pack does not hold

`not_in_pack` names three things a reviewer may look for, with the reason and
where each is read. No entry tells a reader to find a thing by its name.

- **The policy violations and drift findings of the signed evidence.** They
  name a design element or a provider's resource, and nothing ties them to an
  application by IDs. The evidence is written by the sync and by the drift
  command into the read schema, as signed envelopes; the canonical Gold job
  reads the bronze, silver and gold schemas and is granted nothing of the read
  model but the masking settings of a masked deployment. A masked reader is
  served a separately signed masked document of the evidence, so a Gold view
  joining its content would mask it a second time, by other rules. And no view
  the API reads can carry the join from a design element's own ID or a
  provider's resource ID to an enterprise entity ID: the data quality
  exceptions and the threat exposures do hold a source record ID beside the
  entity ID, but only for the records that have a finding or an exposure, so
  an element or a resource with neither is in neither. Tying them needs the
  findings staged as
  canonical records, as ADR 0065 did for the design comparison, which is a
  change of its own; the pack does not match them by a name meanwhile, and
  cannot say how many there are.
- **The IriusRisk threat models no design element is one entity with.** The
  connector stages projects, components and threats with no application key.
  The pack holds the threats of a component only where a design declares the
  component and the match rule is on (see above); every other threat model
  is in the entity and relationship views, read by entity type and by ID.
- **The allocated cost**, of which the pack says only whether cost was read.

### Genie

No space is changed. The review board's space already holds thirteen of the
pack's views and is at its bound of thirty objects with 2,388 of 2,500
characters of instructions used. An architect persona would be a new space
with its own groups and grants, which is a change of its own.

## Consequences

- A reviewer, or an assistant acting for one, reads one answer for one
  application, with every statement traceable to a row of a named view.
- The API and the MCP tools reach twenty-one more Gold views, and only through
  the pack: for one application, bounded, with the restricted sections behind
  the scope.
- The API's identity is granted more than before. A fault in the scope check
  would show a caller the restricted sections of one application at a time;
  two tests hold the check, and one holds that a withheld section is never
  read.
- A pack costs one statement for each section read while no set of its IDs
  holds more than a hundred, thirty-four at most, and up to 63 for an
  application of two hundred elements, resources and risks (39 for a caller
  without `intel.read`). It is never answered from the Lakebase copy.
  A stopped warehouse makes the first pack slow or, past the deadline, a 504.
  How long a pack takes on a real warehouse has not been measured, and neither
  has whether stopping a read stops its statement there.
- The rows of a section read in more than one statement are merged in the
  binary order of text. A warehouse whose schema or session is given another
  collation than the default would order them otherwise; that has not been
  run.
- An estate of more than two hundred entities of type `risk` is searched by
  two hundred of them, in the order of their IDs. The pack says so; it does
  not find the risks of an application past them.
- A column added to a view of the pack fails a test until `rules.json` places
  it, so the pack cannot silently fall behind a view.
- The policy and drift findings stay outside the pack until they are staged
  as canonical records. A reviewer who reads an empty findings part must still
  read them with their own tools, and `not_in_pack` says so in every pack.
- A finding on a shared resource appears in the pack of every application the
  resource hosts. That is what the views say; `found_on` keeps it from being
  read as the application's own.
- Nothing is sent to Ardoq, and nothing of the sync engine changes: no module
  on the engine's side names the pack.

## Alternatives considered

- **A model writes the pack.** Set aside: the pack would hold statements no
  view made, and could not be held equal to the views by a test.
- **A verdict or a score for each part.** Set aside: it is the review's
  judgement, and a number would be read as one.
- **One wide view of everything for an application.** Set aside: the parts
  have different columns and different readers, and a view cannot withhold a
  part by the caller's scope.
- **Serve each of the twenty-one views as a collection of its own.** Set
  aside: twenty-one resources and tools to answer one question, each to be
  filtered, paged and guarded apart, and the questions would have no home.
- **Copy the pack's views to Lakebase.** Set aside for now, for the key the
  copy needs; see above.
- **Copy only the views with a candidate key.** Set aside: one pack from two
  stores.
- **A Gold view that ties the signed evidence to an application.** Set aside:
  the Gold job may not read the evidence, and it would mask signed content a
  second time; see above.
- **Name the relationship type that ties a risk.** Set aside: the type is a
  setting of the engine, which the API does not hold, and a pack that named
  the default would be empty, and say none is tied, wherever it was changed.
- **Read everything tied to an element and keep the risks among it.** Set
  aside: it was the second form. The things tied to an element are mostly no
  risk, and a read of two hundred of them in the order of their IDs could
  hold none; the cut was then on flows and services, not on risks.
- **A join of the relationships to the entities in one statement.** Set
  aside: the builder reads one view by bound values through the filters the
  API already checks, and makes no SQL of its own.
- **One statement with every ID of a set.** Set aside: it bound up to 401
  values to one column, four times what the API lets any caller name.
- **Cut a set at a hundred IDs.** Set aside: the findings of every element
  past the hundredth would not be searched for.
- **Find a threat model by the name of its project or component.** Set aside:
  nothing in the pack is found by a name.
- **Find the findings by the application's key alone.** Set aside: few checks
  write the key, so the section was empty while the view held findings on the
  application and on what it is made of.
- **Keyed copies of the views for the copy.** Set aside: every masked row
  would be written twice, by statements no test can run on a warehouse here.
- **Read the restricted sections and blank them.** Set aside: a blanked
  section still says how many rows it has, and a read that is never made
  cannot leak.
- **Questions written in code beside each section.** Set aside: which word is
  a gap is a rule a reviewer must be able to read in one place.
- **Ask a question of `None found`.** Set aside: it would treat an answer as a
  gap, and bury the gaps that are real.

## Note, 2026-12-26: policy and drift findings are in the pack (ADR 0079)

This record listed the findings of the policy engine and of the drift
comparison among what the pack does not hold, because nothing tied them to an
application. ADR 0079 stages them and ties them by identifiers, so that entry
of `not_in_pack` is replaced by one that says what is still outside: the signed
evidence itself, which the pack points to and does not copy. The pack has 39
sections (37 shown, two read for their IDs alone) over 28 views, 11 of them
restricted, and 26 question rules; a pack is built with at most 68 statements,
43 for a caller without `intel.read`. The decisions of this record are
unchanged.

## Note, 2026-12-27: the views under the pack ran on a SQL warehouse, the pack did not

`tests/test_sql_on_both_backends.py` ran whole on a Databricks SQL warehouse
on 2026-12-27 (UTC), at commit `55690baf`: 179 passed with 304,221 subtests
in 2 hours 35 minutes 3 seconds, on DuckDB and on the warehouse alike. Only
documents and one test file changed after that commit. The run verifies the
SQL of the views the pack read then, the changed row of
`vw_cross_source_links_current` among them.

It sent none of the statements the pack makes itself. Still not verified on a
warehouse: a statement that binds a hundred IDs to a column; that the rows of
several statements, put together in the order Python gives text, are in the
order of the warehouse's collation; `to_json` of a map in a row of the pack;
how long a pack takes; and that a read that is cancelled stops its statement.
No decision of this record changes.

## Note, 2026-12-27: the libraries of repositories are in the pack (ADR 0082)

The sections `technologies`, `repositories` and `build_coverage` show the
columns ADR 0082 adds to their views; there is no new section, set or
statement. Three question rules are added, of repositories whose dependencies
were read in part, are not available or are not permitted: 29 in all. A rule may
now name, under `unless`, a word of a column it is not asked of. The two
questions about technologies that no design declares and no catalogue holds use
it to leave out a library only another library needs, of which a repository has
hundreds. The technologies are ordered by where they were found, their kind and
then how a library stands to its repository, so that the bound of a section cuts
those libraries first. The other decisions of this record are unchanged.

## Note, 2026-12-27: a pack was timed on a SQL warehouse, and is quicker (ADR 0083)

Two of the points above are now known. A whole pack ran on a 2X-Small
warehouse, so its statements answer there. It took 364 seconds over about 800
records, which its limit of 60 seconds ends. ADR 0083 stores the rows of the
heavy views once a run, and a pack took 6 to 14 seconds after that, over another
estate of 333 to 341 entities, and 7 to 14 on the first deployment on 2026-12-28. The limit is unchanged. Two question rules are added, 31 in all:
libraries of which it cannot be told whether the catalogue covers them, and
connections a design declares without a flow. A key the coverage does not hold is
now looked for among the entities too, in a second statement: where a live
Business Application carries it, the answer is a 404 `review-not-written` that
says which task writes the review, and only otherwise `application-not-found`. That a cancelled read stops its
statement is still not verified.

## Note, 2026-12-28: the pack's own statements ran on a SQL warehouse

The pack was read on a live workspace from the deployed API and its MCP
server, with a real token, and by a script that gave the sections found by
sets of IDs more than three hundred of them. What the note of 2026-12-27 left
open is settled: a statement binds a hundred IDs to a column; the rows of
several statements are in the order one statement gives them; `to_json` of a
list and of a map reads back as the view holds it; and a read that is
cancelled stops its statement. How long a pack takes is in ADR 0083. A schema
or a session with another collation than the default was not tried. No
decision of this record changes.

## Note, 2026-12-29: the scorecard and the product capabilities (ADR 0090)

[ADR 0090](0090-give-the-review-the-scorecards-and-the-product-capabilities.md) adds the
sections `product_capabilities` to the part `infrastructure` and `scorecard` and
`scorecard_findings` to the part `findings`: forty-four sections of thirty-two
views, and four question rules, thirty-seven in all. The pack still works out no
score. It shows the one the rules gave the application, so its statement now says
that it gives no score of its own.
