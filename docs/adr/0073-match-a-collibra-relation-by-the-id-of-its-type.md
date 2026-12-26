# 0073. Match a Collibra relation by the ID of its type, and read the types an operator names

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

The Collibra connector reads systems, tables and data sets. It was written
to place each table under its system and to connect tables, and their
systems, by the flows Collibra records. It chose the relation types to ask
for by the words "contains" and "flows to" in a type's role, and then kept a
relation only when the name of its type held "Contains" or "Flows To".

Collibra documents the response of `GET /rest/2.0/relations`: a relation's
`type` is a reference with an `id` and no name. So the second test never
passed. The connector's own test records carried a `type.name` the API does
not return; on the documented shape no table was placed and no flow was
read. The offline review (ADR 0071) listed the result as three known gaps.

Two more things did not fit a catalogue as Collibra ships it. No
out-of-the-box relation type joins a system to a table: a table is in a
schema, or a database, that belongs to a technology asset such as a system.
And no type is called "flows to": lineage is "Data Element targets / sources
Data Element", recorded between columns, which the connector does not read
as assets.

No Collibra instance was available for this change. Everything this record
says about Collibra was read from Collibra's published documentation on
2026-12-26, and nothing in it was verified against an instance.

## Decision

1. **A relation is told by the ID of its type.** The connector resolves each
   configured relation type to its resource ID through
   `GET /rest/2.0/relationTypes`, asks for the relations of that ID, and
   counts a relation only when its own `type.id` is that ID. A server that
   answers with relations of another type places none of them; they are
   counted. No name, role or other text of a type decides anything.

2. **The operator names the types, with what each means and its
   direction.** `COLLIBRA_RELATION_TYPES` (bootstrap parameter
   `sources.collibra.relationTypes`) holds comma-separated rules
   `<relation type>=<meaning>[:<end>]`. The type is a public ID, which
   Collibra documents and which is the same in every instance, or a resource
   ID. The meaning is `contains`, `element` (a data element belongs to a
   table or data set) or `flows`. The end, `head` (the relation's `source`,
   the default) or `tail`, names the holder, the table or data set, or the
   sender. At most 40 rules; a type is named once; a rule that is not well
   formed stops the run without repeating the value. `none` reads no
   relation.

3. **The defaults are Collibra's documented out-of-the-box types.** No ID is
   guessed and no resource ID is a default.

   | Rule | Collibra's wording, head first |
   |---|---|
   | `SchemaContainsTable=contains` | Schema contains Table |
   | `TableIsPartOfDatabase=contains:tail` | Table is part of Database |
   | `TechnologyAssetHasSchema=contains` | Technology Asset has Schema |
   | `TechnologyAssetGroupsTechnologyAsset=contains` | Technology Asset groups Technology Asset |
   | `ColumnIsPartOfTable=element:tail` | Column is part of Table |
   | `DataSetContainsDataElement=element` | Data Set contains Data Element |
   | `DataElementTargetsDataElement=flows` | Data Element targets Data Element |

   The head of "targets" sends: Collibra's lineage documentation calls the
   tail the dependency, "a data object that is targeted by another data
   object". `SystemImplementsDataSet` is left out: "implements" is not
   containment, and a site that reads it so adds
   `SystemImplementsDataSet=contains`.

4. **The match by the words of a role is removed.** A site with a custom
   type, such as one whose role is "flows to", names its public ID:
   `<PublicId_C>=flows`.

5. **A table is under the nearest system above it.** The walk follows
   `contains` relations for at most eight steps and fifty holders a step.
   Of several systems equally near, the first by ID is taken and the number
   of such tables is logged.

6. **A flow is lifted to what was read.** An end that is no table, data set
   or system is followed through `element` and `contains` relations to the
   nearest ones. The sending table connects to the receiving table, and the
   sending system to the receiving system where they differ. The relations
   of data elements, the largest read of a catalogue, are asked for only
   when a flow has such an end, and only those naming one are kept. A flow
   counts as placed only when it connected something; the assets it was
   lifted to then say `Found`, also where the line is drawn between their
   systems only.

7. **Every read is bounded, and what happens at the bound depends on the
   meaning.** Relations are read by cursor, 1,000 a page, by offset from a
   server that knows no cursor, at most 200 pages a type. By offset, a
   read that ends on the last full page is cut only when one more row
   exists: one request asks for it. Containment past the bound fails the
   source (ADR 0016): half a structure would move tables out of their
   systems. Flows, and the relations of data elements, are cut there,
   counted and logged, and what was read is kept. After a cut read of the
   data elements, the ends of flows still without a table are asked for one
   at a time, by the documented `sourceId` or `targetId` filter: at most
   1,000 elements, one request for each element and type, and only an ID
   that is a UUID is sent. These requests are one after another for
   lineage already marked cut, so they also stop after 300 seconds in all,
   and at the first that fails: the read then stays cut, one warning gives
   the count and the sanitized reason, and the source is kept. A page of
   any other read that fails fails the source.

   The relation types are asked for 1,000 a page, the documented maximum.
   That endpoint has no cursor and sorts by role only, which is not unique,
   so the list is taken as whole only when it names no type twice and is as
   long as the total Collibra gives; one page needs no total. From any
   other list nothing is resolved and no relation is read: a configured
   type missing from part of a list would be reported as a type Collibra
   lacks. With a rule of containment configured the source then fails, as
   for containment past the bound: no table could be placed, so every
   table would leave its system and every system lose what it takes from
   its tables. With rules of flows only, the assets say that the list was
   not read whole.

8. **An asset with nothing says why.** Every system and table carries
   `collibra_containment` and `collibra_flows`: `Found`; `None found`;
   `Not reported: Collibra holds relations, none of a configured type`;
   `Not reported: no relation of a configured type joins two assets that
   were read`; `Not reported: its flows join no two tables and no two
   systems`, for an asset whose flows were lifted to it and connected
   nothing; `Not read: no relation type is configured`; `Not read: the
   read was cut at its limit`; or `Not read: Collibra's list of relation
   types was not read whole`. To tell the first "not reported" from "none
   found", one request for one relation of any type is made, and only when a
   configured meaning read nothing. One log line gives the counts, and one
   warning each meaning that is not reported or was cut.

9. **The curated model reads the type of each connection.** A node keeps
   its connections in `collibra_relationships`, each with `Flows To` or
   `CONNECTS`, as ServiceNow's records keep theirs (ADR 0022). The
   canonical model reads that list, and the plain connections only for a
   record without it. No table, view, column or Genie object is added, and
   no view or grade of flows.

10. **What Ardoq is sent, by the project's decision.** The read was always
    part of the connector and its result was always pushed; the defect made
    the result empty. The project decided that the correction may send what
    the connector was written to send, and no more:

    - a parent on each table placed under a system, and a `Contains`
      reference from that system to the table;
    - a `Connects` reference for each flow between two tables, and between
      their two systems;
    - on a system, the most sensitive value of its own and its tables'.

    The three fields of item 8 and item 9, and the mark of item 12, are not
    in the attribute registry and are not sent.

11. **No flag.** `COLLIBRA_RELATION_TYPES=none` is the switch: no relation
    type and no relation is asked for, and the requests to Ardoq are those
    of the code before, byte for byte. A flag beside it would either keep
    the defect as the default or duplicate the setting.

12. **A sensitivity taken from a system's tables never lowers one a source
    states.** Collibra comes first for sensitivity in the survivorship of
    the curated model (ADR 0015). The value a system takes from its tables is a conclusion of
    the connector, not a statement of Collibra's about the system, and with
    the corrected read it exists on real catalogues. The connector marks it
    with its rank (`collibra_rolled_up_sensitivity_rank`). In survivorship
    a marked value survives where no source states a value, or where it
    ranks above the stated value the precedence would take. Otherwise the
    stated value stays, and of equal ranks the stated one. A stated value
    is ranked when it is exactly one of the model's words, whatever its
    case and the blanks around it: restricted, secret or high; confidential
    or medium; internal; public or low. Any other stated value, such as
    "Highly Confidential" or "Top Secret", keeps its place against every
    rolled-up value: what it means is not known to the model, and the
    curated model has no table of a source's own labels to read it by. The
    provenance names the source the surviving value came from. A value
    stated on the Collibra asset itself is not marked and keeps Collibra's
    place.

## Consequences

- On the offline review's records one request to Ardoq differs: the batch
  of the Collibra workspace. Two tables gain a parent; the system holding a
  Confidential table becomes Confidential, with the quality score and the
  list of missing fields that follow; and four references are added, two
  `Contains` from a system to its table and two `Connects`, table to table
  and system to system. The other 29 requests are byte-identical.
  `tests/test_collibra_relations.py` compares a run with no relation read
  with the requests recorded before
  (`tests/data/review_ardoq_requests_before_collibra_relations.json`) and
  names every item that differs with the defaults.
- The offline review answers 20 of 28 facts, 2 partly, 6 missing, where it
  answered 17, 2 and 9: which system holds the table, the recorded flow and
  what is downstream are answered. The application's sensitivity is
  answered from ServiceNow, as before: the Collibra system takes the same
  value from its table, and of equal ranks the stated value stays.
- In the curated model, a table marked Internal or Public under the system
  of an application the CMDB calls Confidential leaves the application
  CONFIDENTIAL, from ServiceNow, with its risk score. A table marked
  Restricted makes it RESTRICTED, from Collibra. The rule is generated into
  the survivorship statements once and runs the same on both SQL back
  ends. It holds while Collibra is among the sources of the field in the
  registry. The value sent to the Collibra workspace in Ardoq is the
  connector's own and does not change with it.
- The first run after the change on a real catalogue may place many tables
  and add many references at once. They are additions; nothing is deleted.
- In the curated model a Collibra relationship that was `CONNECTS` and is a
  flow becomes a `Flows To` row, and the `CONNECTS` row is no longer
  asserted and goes stale. A flow that a cut read did not reach does the
  same until a later run reads it. In Ardoq a `Connects` reference a run
  does not restate is left as it is.
- A site that relied on a custom type being found by the words of its role
  reads nothing of it until it names the type. The log says that Collibra
  holds relations and none of a configured type.
- A site whose administrator removed an out-of-the-box type sees it named,
  sanitized, in one log line, and the other types are read.
- A limit: once one flow is placed, an asset to which no flow was lifted
  says `None found`, although a flow that could not be lifted to anything
  might have been its own. The number not lifted is in the log line.
- A limit: a stated label that is none of the model's words is not
  raised by a rolled-up value either, so "Highly Confidential" in the CMDB
  stays where the catalogue's table says Restricted. The connector reads a
  level out of a longer label for its own value; the SQL of the curated
  model compares whole words only.
- A limit: the relations endpoint documents no sort. Read by offset, from a
  server that knows no cursor, the pages of a catalogue that changes during
  the read may repeat or miss a relation. The cursor is the documented way.
- A limit: `ColumnIsPartOfTable` of a large catalogue is cut at 200,000
  relations. The read that follows asks for at most 1,000 elements, logs
  how many of how many it asked for, and stays cut beyond them. An element
  the cut read gave one holder is not asked for again.
- A limit: the nearest system is a choice. A table in a schema of two
  systems is placed under the first by ID.
- Warehouse: the survivorship SQL of item 12 ran on a Databricks SQL
  warehouse on 2026-12-26, in the whole of
  `tests/test_sql_on_both_backends.py` at commit `d8fd77b1`: 149 passed
  with 32,883 subtests in 1 hour 19 minutes 13 seconds, on DuckDB and on the
  warehouse alike. That is evidence for the SQL only; Collibra itself stays
  documentation only, with no instance.
- Not verified against an instance: that the documented public IDs are held
  by a given instance, that `relationTypeId` filters and the cursor pages as
  documented, and how long the read of a large catalogue takes. The
  connector does not depend on the filter being honoured, and falls back to
  an offset where the cursor is not known. The documentation pages, each
  read on 2026-12-26:
  - relations: <https://developer.collibra.com/api/references/data-governance/relations>
  - relation types: <https://developer.collibra.com/api/references/data-governance/relation-types>
  - assets: <https://developer.collibra.com/api/references/data-governance/assets.md>
  - out-of-the-box relation types: <https://docs.collibra.com/platform/admin/operating-model/characteristic-types/relation-types/out-of-the-box-relation-types.md>
  - out-of-the-box asset types: <https://docs.collibra.com/platform/admin/operating-model/asset-types/out-of-the-box-asset-types.md>
  - lineage: <https://docs.collibra.com/platform/platform-products-and-features/data-lineage/data-lineage-basics/about-collibra-data-lineage>
- Not read from the documentation, and not used: the resource IDs of the
  out-of-the-box relation types, and the public IDs of the asset types,
  which are still found by name.
- The setting and Collibra's answers are outside text. A rule's type is
  held to a closed character set and a length; only a resource ID that is a
  UUID is sent, as a query parameter; nothing is put in a URL path; the
  connector sends `GET` only; log lines carry counts and sanitized names.

## Alternatives considered

- **Ask the relations endpoint by `typePublicId`.** Documented, and it would
  save the read of the relation types. But the answer names its type by
  resource ID only, so a relation could not be checked against what was
  asked. Rejected.
- **Keep the match by the words of a role as a fallback.** It decides by
  free text an administrator can change, matches types that are no
  structure, and knows no direction. Rejected; a custom type is one rule.
- **Read columns as assets.** Lineage would need no lifting, but columns are
  most of a catalogue and none is modelled. Rejected for the bounded read of
  the relations that name an end of a flow.
- **A flag for the corrected read.** Rejected; see item 11.
- **Cut containment at the bound as flows are cut.** A table would be shown
  outside its system and the system would lose its sensitivity. Rejected.
- **Fail the source when flows reach the bound.** Nothing of a large
  catalogue would be read at all for the sake of lineage. Rejected: a
  missing connection removes nothing, and the assets say the read was cut.
- **Default resource IDs.** They differ in every instance. Rejected.
- **Leave a rolled-up sensitivity out of survivorship whenever another
  source states one.** It needs the same extra column as item 12 and would
  hide a system that holds Restricted data behind a CMDB record that says
  Internal. Rejected: the higher value is the safe one in both directions.
- **Ask for the containment of each element from the start.** The filters
  take one ID each, so it is a request for every column that sends or
  receives. Rejected as the first read; it is the read after a cut.
