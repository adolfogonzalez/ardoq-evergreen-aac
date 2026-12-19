# 0046. Read business capabilities, value streams and their stages from ServiceNow

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

The ServiceNow source reads `cmdb_ci_business_capability` as one of its CI
classes (ADR 0022), so a capability reaches the model as a name with an owner
and whatever CMDB relationships it has. It does not say where the capability
sits in the capability map, who delivers it, or which part of the business it
serves. An architect who asks "which capabilities does a partner deliver, and
which value streams stop if that partner does" has no answer in the model.

On 2026-12-18 a ServiceNow instance held that answer in three places: the
capability table, with a parent, an identifier and two columns of the
instance's own that say how a capability is delivered and by which entities; a
table of value streams; and a table of the stages of each stream, each stage
related to the capabilities that enable it by a CMDB relationship of the type
`Enabled by::Enables`.

Only the capability table is ServiceNow's. Value streams, their stages and the
delivery columns are tables and columns an instance adds, and another instance
names them differently or has none. The instance's own `hierarchy_level` column
counts the top level as 0.

## Decision

1. Behind `feature.servicenow_business_architecture.enabled`, off by default,
   the ServiceNow connector reads the business architecture after its other
   tables. With the flag off no request is made and no record differs.
2. Every table and column name is a setting, and the defaults are in one place:
   `ServiceNowBusinessTables` in `src/ardoq_sync/setting_parsers.py`.
   `SERVICENOW_BA_CAPABILITY_TABLE`, `SERVICENOW_BA_VALUE_STREAM_TABLE` and
   `SERVICENOW_BA_STAGE_TABLE` name the three tables, each `none` to leave it
   unread; `SERVICENOW_BA_COLUMNS` renames any of fourteen columns as
   `field=column`; `SERVICENOW_BA_ENABLES_RELATIONSHIP` names the relationship
   type from a stage to a capability. A table name passes the check every
   ServiceNow table name passes, a column name is lower-case letters, digits
   and underscores, and the relationship name, which is placed in a query, is
   words around one `::`.
3. A capability is a configuration item the connector has already read. Its
   record is enriched; no second record is made. A capability the CI classes
   did not return, because the class was taken out of `SERVICENOW_CI_CLASSES`,
   is added once from the capability table.
4. A capability carries its identifier, its parent's name, its level, its
   delivery model, its executing entities, the count of applications a CMDB
   relationship places under it, the count of stages it enables and the names
   of the value streams those stages belong to, at most 20.
5. The level is counted from the parents: `L1` for a capability with no parent
   among those read, `L2` for its children and so on. The instance's level
   column is not read. A chain longer than 12 is a loop or a mistake, and its
   capabilities carry no level, no parent name and no containment. Where no
   capability row carries the configured parent column, the instance does not
   have it: nothing is known of the hierarchy, so no level, parent or
   containment is written and one warning names the column. An absent column
   is not read as "every capability is at the top".
6. A value stream is a record of type `ValueStream` and a stage one of type
   `ValueStreamStage`, both in the CSDM domain Design and Planning. A stream
   carries its identifier, trigger, the value it delivers, its client segment,
   its type (what starts it: a client or a regulator) and its count of stages; a stage carries its identifier, its stream's name,
   its stream's type, its sequence, its execution type, its participating
   entities and its count of capabilities. A sequence that is not a whole number from 0 to 9,999 is
   not set.
7. Three kinds of typed relationship are added to `cmdb_relationships`:
   `CONTAINS` from a capability to each child and from a stream to each stage,
   and `ENABLED_BY` from a stage to each capability. A relationship whose other
   end was not read is not added. The relationship rows are asked for by type
   name and each row's type is checked again when it is read, without regard
   to case, as ServiceNow itself matches the name. A relationship the
   connector already holds with the same ends and kind, as where an instance
   records its hierarchy as CMDB relationships too, is not added again, and two
   kinds of relationship between two records are one connection.
8. Each of the three tables is asked for the rows that are of neither other
   table, as the CI classes are, and a row that says it belongs to another of
   them is dropped: where the stage table extends the stream table, no stage
   is read as a stream. A table named for more than one of the three is read
   as the first only, with a warning. A count is written only of a table that
   was read: with the stage table unread a stream carries no count of stages,
   not a count of 0.
9. A table the instance does not have is not a failed source here. The Table
   API answers such a name with a 400 or a 404 whose message says
   `Invalid table`; the connector raises `MissingTableError` for that answer
   and nothing else, the business read logs one warning that names the table
   through `sanitize_for_log`, and the rest is read. Every other failure of a
   read still fails the ServiceNow source (ADR 0016). A column the instance
   lacks is left out of its answer by ServiceNow, and the field is not set.
10. Records of both new types reach Bronze, the canonical model and Unity
   Catalog as every ServiceNow record does: the canonical classes
   `value_stream` and `value_stream_stage` are added, and the relationships
   are rows of the canonical relationship table.
11. In Ardoq the ServiceNow workspace gains the component types `Value Stream`
    and `Value Stream Stage`, twenty-one fields, and use case UC-18, "Business
    Architecture: Capabilities and Value Streams", wanted only where the
    product `business` is switched on: the reports "Business Capability Map",
    "Value Stream Stages" and "Partner Dependent Capabilities and Stages", the
    viewpoints "Business Capability Map", "Value Stream to Capability" and
    "Value Stream to Runtime", a broadcast for a capability with no supporting
    application, and three widgets on the Business Owner dashboard.

The bootstrap refuses, for `sources.servicenow.baColumns`, every value the
engine refuses: a field that is not one of the fourteen, and a field named
twice. The engine checks the setting whenever its settings load, so a value the
bootstrap let through would stop every source, not only this read.

The blueprint lists a viewpoint only with its use case, a dashboard's use
cases only where they are included, and a widget only on a field its workspace
holds. With the product off the blueprint is the one before it, in every list.
The rule is general and holds for every product.

## Consequences

- An instance with none of this loses nothing: the flag is off, and with it on
  each missing table is one warning.
- The defaults are one instance's names. An operator of another instance sets
  the names once, in the settings or the bootstrap's parameters, and changes
  no code.
- A capability's level is the same on every instance whatever its level column
  counts from, at the cost of not showing the instance's own number.
- The ServiceNow source makes four more requests at least, one for each table
  and one for the relationships, and more where a table holds more than a
  page.
- The delivery model, execution type, stream type and client segment are the instance's
  text, sent as it is. A report that filters on one of them names the
  instance's values.
- Verified on 2026-12-18 against a live instance, read only: 139 capabilities,
  7 value streams, 38 stages and 119 stage-to-capability relationships
  (`docs/testing.md`). Not verified: the fields, reports and viewpoints in an
  Ardoq tenant, the records in a Unity Catalog workspace, and an instance that
  names its tables differently.
