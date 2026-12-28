# 0074. Grade a data flow by how it is known, and compare the recorded with the observed

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

An architecture review asks what sends an application data, what it sends
out, how, and whether any of it is sensitive. The curated model held the
answer in pieces. Every connection a source stated without a type of its own
was one relationship type, `CONNECTS`: lineage between two lakehouse schemas,
a topic delivering to a queue, an identity that may reach an API. The
connections a VMware machine was seen to make (ADR 0064) were in a view
between machines and addresses. What an architecture file says a
relationship carries was not read, which the offline review (ADR 0071) listed
as a known gap. The CMDB's own flow relationships were not read.

The sources do not say the same kind of thing. A person or a catalogue states
that data moves. A platform records lineage. A machine was seen to open a
connection, which says who called and on which port, and nothing of what
moved or which way. A CMDB dependency says one thing needs another. A
permission says one thing may reach another. A review that reads any of the
last three as a flow of data reports something no source said.

## Decision

### Five grades

Every row of a view of flows carries one grade and the basis it rests on.

| Grade | Basis | Says |
|---|---|---|
| `RECORDED` | `declared` | A person or a catalogue states data moves |
| `LINEAGE` | `lineage` | A platform recorded data moving |
| `OBSERVED CONNECTION` | `observed` | Traffic was seen between two ends |
| `DEPENDENCY` | `declared` | One thing is stated to need or connect to another; no claim about data |
| `PERMITTED` | `permission` | An identity source says one thing may reach another |

The list is closed. There is no score.

### One rules file

`src/ardoq_sync/data_flows/rules.json` holds what a site may need to change:
the grade of each relationship type, the end of it a row starts from and
which way its data moves; the sources and types that state a permission; the
relationship types that tie a record to its application; the vocabularies of
a flow's style and sensitivity; the protocols a declared flow may be shown
with; the classes of entity a sensitivity is suggested from; the shared
services, each by its ports or by the applications that are it; the sources
that record a flow and the sources that observe connections, each with the
field of its records that says whether it looked; the classes of what an
application runs on; and how many applications one end of a row may be
multiplied by. `src/ardoq_sync/data_flows/rules.py` checks the
file when it is read and refuses it by name. Every word of it that reaches a
statement matches a pattern of letters, digits, spaces, hyphens and
underscores, so a rule cannot change a statement's shape.

As shipped: `Flows To`, `RECEIVES_DATA_FROM` and `EXCHANGES_DATA_WITH` are
`RECORDED`; `FEEDS` and `DELIVERS_TO` are `LINEAGE`; `DEPENDS_ON`, `CONSUMES`,
`CONNECTS_TO` and `CONNECTED_BY` are `DEPENDENCY`. A `CONNECTS` relationship
that Entra ID, AWS IAM, Google Cloud identity or Oracle Cloud identity states
as a grant is `PERMITTED`.

### A grant is what its source says is one

An identity source connects a record to more than what it may reach: an
application registration to the API it asks for, a Conditional Access policy
to the principal it is scoped to, a user to the group it is a member of. None
of those permits anything. Each identity source therefore states which of a
record's connections are grants in the record's list `access_grants`, the
target record IDs, as a flow is stated in `flow_relationships`: Entra ID for
what a service principal was consented or assigned, AWS IAM for the roles a
trust policy lets an identity assume, Google Cloud for the accounts an
account may act as. Oracle Cloud identity reads memberships and policy
subjects and states none. `vw_permitted_access_current` holds a `CONNECTS`
relationship only where the newest batch of its source lists the pair. The
list has no Ardoq field, and the connections are the ones they were.

### A flow keeps its type where its source knows it

A source that knows which of a record's connections is a flow says so in the
record's typed list `flow_relationships`, `[target record ID, type]`, beside
the connection it always added. The lakehouse lineage stamp states `FEEDS`.
The messaging stamp states `DELIVERS_TO` for what a channel takes from and
what it delivers to; who holds a channel, where its dead letters go and the
schema it names stay plain. The canonical model reads the list as it reads
the CMDB's and Collibra's (ADR 0073) and leaves the pairs it names out of the
record's plain connections, so a pair is one relationship.

A relationship's ID hashes its type. A pair that was `CONNECTS` and is now
`FEEDS` is therefore a new relationship, and the old one is `STALE` from the
same run. The two are never active together. A consumer that kept the old ID
finds it stale, which is what the model now says of the plain connection.

Ardoq is sent the connection as before. The typed list has no Ardoq field.

### Four Gold views

All are views over what the model already holds. None owns a table, and no
job, task or service is added.

- `vw_data_flows_current`: every flow, lineage, dependency and observed
  connection between two entities, once for each pair of applications its two
  ends belong to, with its grade, basis, direction, what is declared of the
  data, the address, ports and process names of an observed connection, the
  shared service it is a connection to, its sources, its batch and the window
  it was observed over.
- `vw_application_data_flows_current`: each pair of Business Applications
  from each side, with how many rows of each grade lie between them, how many
  recorded flows leave and reach the application, how many observed
  connections between them are to a shared service, and the comparison.
- `vw_application_flow_coverage_current`: each Business Application once,
  with how many distinct connections of each grade it has, which sources that
  record flows read it, whether its machines were analysed and how many of
  its hosts nothing observes.
- `vw_permitted_access_current`: the grants, apart.

The summary and the coverage read the detail view by name, once each: a row
is given to the application of each of its ends by a join to two constant
rows, not by a second read. A masked reader is served each view's masked copy
(ADR 0061), so the rules are applied once and the masked IDs agree.

### How many rows

A row of the detail is multiplied by the applications of its two ends. An
end that belongs to more applications than `maxApplicationsPerEnd` of the
rules file (5 as shipped, 50 at most) is not multiplied: the row shows no
application for that end, and its attribution says `Many applications (N)`,
N being the larger count of the two ends. The detail
therefore holds at most the number of flows and connections times the limit
squared: 25 rows for each as shipped, and that only where both ends are shared
by five applications. The summary holds at most two rows for each pair of
applications in the detail, and the coverage one row for each application.

The bound is on the rows, not on what an application is told. A row whose
end is over the limit is in no pair of the summary, and the coverage still
counts it for every application of that end, through the lift before the
limit: a machine of six applications that was seen to make two calls gives
each of the six two observed connections. Without that, an application
whose only machine it shares with five others would read `Reported` beside
a count of zero, which is the answer for none seen. The join adds a row for
each application of the end, never one for each pair. Of such a row a
shared service is known by its ports and by the application of its other
end; the applications of the end over the limit are not looked up.

### What a row claims

- **The caller is not the sender.** An observed connection starts at the end
  that called and says `Not reported` for the direction of the data, the data
  and everything declared of it.
- **Direction is a rule, unless the file states it.** A row of another grade
  starts from the end its rule names. The parent of
  `Receives data from::Sends data to` receives, so the row starts at the
  child. A declared flow that states its `direction` runs that way from the
  element that declares it, whatever its type.
- **One declaration, one row.** Each distinct declaration of a relationship
  is a row of its own. No field of one declaration is ever shown beside a
  field of another, and the manifest parser and the CALM reader both refuse
  two declarations for one reference.
- **Application by what is recorded.** An end that is a Business Application
  is its own. Any other is lifted through the relationships a dog-tag and
  the CMDB give. Several applications give a row for each, all `Ambiguous`;
  more than the limit give one row marked `Many applications (N)`; none
  gives `Not attributed`. An end that has its application only through its
  parent, which no source states of it, is `Inherited from parent`, and the
  summary says so of the pair. No application is chosen.
- **An address names a record only alone, in one writing.** An address
  outside the estate ends at a ServiceNow record when exactly one record of
  the newest read holds it. Both sides are compared in one form
  (`src/ardoq_sync/utils/ip_addresses.py`): an IPv4 address without the zeros
  a person pads an octet with, an IPv6 address compressed and in lower case.
  A zone (`fe80::1%eth0`) is kept and written in lower case, because the
  views compare a kept address in lower case; an address that maps an IPv4
  one is written with that address dotted (`::ffff:10.1.1.1`). The helper
  builds the text itself, so it is the same on every version of Python the
  platform runs on: the standard library prints a mapped address one way
  before Python 3.13 and another from it.
  The ServiceNow connector writes that form beside the address the CMDB
  holds, which is published as it was read, and the holders of an address are
  counted on that form. Otherwise the row ends nowhere, says
  `Unidentified address`, and the address is counted for the calling
  application.
- **Shared services are marked.** A row whose every port is a service's, or
  whose end is an application the rule names, is marked with the category.
  It is not deleted. An observed row so marked is no observation of a flow:
  the summary counts such rows of a pair apart, and the coverage counts them
  apart for the application. A pair with an application the rule names is in
  no row of the summary. In the coverage a recorded flow, lineage or a
  dependency of an application is counted for it whoever the other end is.
- **The comparison.** `RECORDED AND OBSERVED`;
  `RECORDED AND SHARED SERVICE OBSERVED` where a flow is recorded and the
  only connections seen between the two are to a shared service, which is
  neither a confirmation nor an absence; `RECORDED ONLY`; `OBSERVED ONLY`; or
  `DEPENDENCY ONLY` where there is neither a recorded flow nor an observed
  connection. A pair that only shared-service rows tie together is in no row
  of the summary.
- **What was looked for.** Of recorded flows the coverage says `Found`;
  `None found` when a source that records flows read those of the
  application or of its parts in its newest batch and recorded none;
  `Partly read` when the most any such source says is that it read a part
  of them, as the lakehouse does of lineage it could not read whole and a
  cloud does of a messaging service; `Not reported` when such a source holds
  the application and says it had nothing it could report; and `Not read`
  when none read them. Only `None found` is a finding that there are none.
  `flow_sources_read` names the sources that did, one that read a part
  marked `(partly)`. A source says so in a field of its records, named in
  the rules file: Collibra and the lakehouse in the fields they already
  wrote, ServiceNow in `cmdb_flows`, which the connector writes only when
  the flow types were asked for, and the four clouds in
  `messaging_read_status`, which a messaging resource carries: a channel
  that was read and delivers nowhere is a finding of none, and a resource
  that is no channel says nothing. The words that say a record was read
  whole are a closed list (`Reported`, `Found`, `None found`, `Read`); a
  state that is none of the known words, one a source adds later included,
  counts as not read. Of observed connections it says `Reported` only when every
  machine of the application in a source that observes was analysed and
  `hosts_not_observed` is 0: a host of the application that no observing
  source holds a record of may connect to anything. Otherwise
  `Partly reported`, `Not reported` or `Not read`. A count of zero beside
  `Reported` is none found. Another source that observes connections is a
  row of `observingSources`.
- **Counts are of connections.** The coverage counts each flow or connection
  once however many pairs of applications its ends were lifted to, and for
  every application of an end, those of an end over the limit included.
- **A grant is the ID its connection holds.** An identity connector states
  a grant as the ID of the record it reaches, and the cleaning of a node's
  texts leaves that list alone (`clean_node`), so a grant can never name
  something its connection does not.
- **No order.** None of the four views orders its rows. Two reads may give
  them in another order; what reads a view sorts what it shows.
- **The protocol is of a closed list.** `flow_protocol` shows a declared
  protocol as the rules file lists it, case ignored, or `Other`;
  `flow_protocol_declared` keeps the text as it was written.
- **The window.** An observed row shows the 30 days the dependency analysis
  exports.
- **Suggested, never stated.** Where nothing is declared of a row's
  sensitivity and it ends at a store whose classification a source states,
  `suggested_sensitivity` says `may carry <level> data` and
  `suggestion_basis` says why. `flow_sensitivity` holds only what a person
  declared of the flow. A default classification suggests nothing. A level a
  catalogue rolled up from a system's tables (ADR 0073) is worded as the
  level of the tables the entity holds.
- **A permission is no flow.** It is in its own view, with its own basis,
  and in no other.

### Who reads what

`vw_data_flows_current` holds addresses, ports and process names, which are
network metadata of the estate. It is granted as the exposure views are and
is in no Genie space. The other three hold none of them and are granted to
every consumer; they are objects of the review board's Genie space, each
joined to the entities it names, with an instruction that an observed
connection says nothing of data, that a suggestion is a suggestion, that no
row is no answer and that a permission is never a flow.

Every column is classified for masking: entity IDs as IDs, the declared
texts, the protocol as it was written and process names as text, the address
as an address.

### The CMDB's flow types, behind a flag

`feature.servicenow_flow_relationships.enabled`, off by default, adds four
relationship types to the one relationship read the ServiceNow connector
makes: `Receives data from::Sends data to`,
`Exchanges data with::Exchanges data with`, `Connects to::Connected by` and
`Connected by::Connects`. Each is typed for the canonical model and is never a
connection of the node, so none becomes a reference in Ardoq. Off, no request
and no record differs.

The views have no flag. They are derived and are empty where the model holds
nothing.

### Declaring a flow in an architecture file

A relationship of a manifest takes an optional `flow` block: any of `data`,
`sensitivity` (`PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `RESTRICTED`, `SECRET`),
`style` (`synchronous`, `event`, `batch`, `file`), `protocol`,
`authentication`, `purpose` and `direction` (`from_to`, `to_from`, `both`),
each one line of at most 200 characters. Without `direction` the flow runs as
it did before the key existed: the way its relationship type runs, or from
the declaring element to its target where the type states none. One
reference, a target and a type, takes one block: a second is refused.

A CALM bundle says the same in the `data.flow` of a governance decorator on a
`connects` or `interacts` relationship or on a flow, with or without
`referenceType`. The architecture file stays plain CALM. A declared flow
takes the protocol of the CALM relationship it crosses unless the decorator
states one.

The element's node carries the declared flows as the list `declared_flows`,
which no Ardoq field is named for. A relationship with a declared flow is a
`RECORDED` flow whatever its type. An element that declares none is the node
it was, so every existing file gives the tree it gave.

### Ardoq is sent nothing new

No component, reference, field, report or viewpoint is added or changed. The
offline review (ADR 0071) runs with the canonical model on, with every flag
off and with the CMDB flow types on, and each run's requests to the stand-in
equal the recorded ones.

## Consequences

- A reviewer reads, for two applications, what is recorded and what was
  observed, and which of the two is missing.
- `OBSERVED ONLY` pairs are candidates for the data catalogue. `RECORDED
  ONLY` pairs may be retired flows, or flows the tools cannot see: a
  connection to a managed service, a file transfer outside the window, a
  machine that was not analysed.
- The relationship of a lineage or delivery pair has a new ID from the first
  run with this change, and the `CONNECTS` relationship of the pair is stale.
- The offline review answers the protocols of the declared flow: 21 of 28
  facts where it answered 20, with seven known gaps where there were eight.
- A site whose CMDB uses these relationship types otherwise edits the rules
  file.

### Verified, and not

- **Verified live, read-only, 2026-12-26**: that `cmdb_rel_type` of a
  ServiceNow developer instance holds the four type names, and holds no
  `Sends data to::Receives data from`.
- **Verified offline**: everything else, on the DuckDB model and against the
  Ardoq stand-in.
- **Not verified**: the views on a SQL warehouse; a relationship of the four
  types read through the connector from an instance; the observed
  connections on real exports; the shared-service ports against a real
  estate; the Genie space's answers.

## Alternatives considered

- **One relationship type for every flow, with a quality column.** An
  observed connection would be a data flow by name. Rejected.
- **A confidence score.** It hides which kind of statement a row is.
  Rejected.
- **Assume the caller sends.** A client may fetch. Rejected.
- **Choose one application for a shared server.** It invents a fact.
  Rejected for a row for each, marked ambiguous.
- **A row for every pair of applications however many.** A server shared by
  forty applications that calls another would be 1,600 rows that say nothing
  a reviewer can use. Rejected for one marked row above a limit.
- **Read every connection of an identity source as a permission.** What an
  application asks for and what a policy is scoped to would be listed as
  granted. Rejected for the list each source states.
- **Merge two declarations of one relationship into one row.** The row would
  show the protocol of one beside the purpose of the other. Rejected.
- **Call a recorded pair whose only traffic is to a shared service
  `RECORDED ONLY`.** It would say nothing was seen where something was.
  Rejected for a value of its own.
- **Match an address by host name, or a flow by the names of its ends.**
  Guessing from names is what this record rules out.
- **Delete connections to shared services.** A reviewer could not check the
  rule. Rejected for a mark.
- **Infer a flow's sensitivity from the store it reaches.** A connection to a
  confidential database may carry a health check. Rejected for a suggestion
  beside the stated value.
- **Draw a permission as a flow.** That a role may read does not say it
  does. Rejected for a list of its own.
- **Keep a relationship's ID when its type changes.** Every relationship ID
  in the model would change. Rejected.
- **A flag on the views.** The board's space would name objects that do not
  exist. Rejected: the flag guards the read of a source.
- **New Ardoq fields or references for flows.** Not sent: the curated data
  answers the review without them.
- **Read flow logs, agents or packet capture; read column lineage.** Out of
  what this record decides.

## Note, 2026-12-26: the statements of the four views ran on a SQL warehouse

`tests/test_sql_on_both_backends.py` ran whole on a Databricks SQL warehouse
on 2026-12-26, at commit `e3df4fd8`, the last that changed a statement of
the four views: 159 passed with 37,491 subtests in 1 hour 36 minutes 43
seconds, on DuckDB and on the warehouse alike. That is evidence for the SQL
only. No decision of this record changes.

## Note, 2026-12-26: cloud workloads are observed too (ADR 0080)

This record left flow logs out. ADR 0080 reads them for AWS, and application
telemetry and traffic analytics for Azure, where the organisation already
collects them. The grade, the rules of lifting, the comparison and the shared
services are unchanged. What the detail view gains: the columns
`destination_name` and `observed_protocols`, and the value `Unidentified
target` of `to_identified_by`, where a source gives a host name or only the
kind of a call. An address a cloud knows a holder of, and could not settle, is
not looked up in the CMDB. The observing sources are
VMware, AWS and Azure, and the window is no longer always thirty days: a pair
of applications shows the longest of its connections and the coverage the
shortest of what was analysed.

## Note, 2026-12-27: stated host names and declared connections (ADR 0083)

Two things change by ADR 0083. A called host name leads to a record where
exactly one record's provider states that very name, and `to_identified_by`
says `Stated host name`. A name is still compared with nothing else, and the
guess this record ruled out stays ruled out.

A connection a CALM file declares and no flow of the file crosses is a row under
the new grade `DECLARED CONNECTION`, with its protocol and nothing of its data. The
summary has two new values of `comparison` for it, and the summary and the
coverage the column `declared_connections`. It is counted as no flow. The five
grades of this record and their meaning are unchanged. The rows of the detail and
of the coverage are now stored once a run.
