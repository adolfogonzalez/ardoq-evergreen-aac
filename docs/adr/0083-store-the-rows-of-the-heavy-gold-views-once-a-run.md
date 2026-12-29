# 0083. Store the rows of the heavy Gold views once a run, and state only what a source states

- **Status:** Accepted
- **Date:** 2026-12-27

## Context

The review pack (ADR 0078) answers what the curated data holds of one
application. It has 60 seconds. Asked for on a 2X-Small SQL warehouse, over an
estate of about 800 records, it did not answer in that time: the whole pack took
364 seconds. The longest sections were the review coverage at 230 seconds, the
build coverage at 86 and the policy and drift findings at 58 each.

The Gold views are queries over other Gold views. The review coverage expands to
99 of them and half a megabyte of SQL, and a warehouse plans all of it again for
each question. `EXPLAIN` of a section took about as long as its planning did,
and planning was the larger part of nearly every section. More data makes that
worse only slowly; more views make it worse at once.

The same pack was read against what the sources state. Five answers were wrong
or missing:

- A person of a design was counted as an application.
- The client library `redis` of PyPI had the status `approved` of the server
  product Redis in the catalogue.
- Calls to the host name of a database that Azure itself states were shown as an
  unidentified target.
- A service of a cluster whose status states a public address was `Not reported`.
- A connection a design declares, and none of its flows crosses, was in no list.

## Decision

### Write the rows down once, by the pass that refreshes the views

`src/ardoq_sync/canonical/stored_views.py` lists the views. For each of them the
Gold task runs its query once, into a table beside it, `<view>__rows`, and the
view selects from that table. The name, the columns, the comments and the rows of
the view are what its query gives. The views are written in the order they read
each other, and the query of a later one reads the tables of the earlier ones.

Each table is replaced by one statement, `CREATE OR REPLACE TABLE ... AS SELECT`,
which a Delta table does whole or not at all. A view is refreshed after its table
is written, so no reader meets a view over a table that lacks a column.

`vw_canonical_entity_current` and `vw_fact_entity_relationships_current` are
written too, because nearly every view reads them, but their own readers are
served the query: they have no column that could say of a row that it is older.

To store another view, one entry is added to the list. A test refuses an entry
that cannot say when it is old, and one whose query reads the clock without a
column worked out on reading.

A view that holds stored rows against tables as they are now is stored too, or
it would set the rows of an older pass beside those of the newest batch.
`vw_unattributed_resources_current` is in the list for that reason and for no
other: it takes the link of each running resource from the hosting view. One view
that is not stored reads a stored one, `vw_application_data_flows_current`. It is
a grouping of `vw_data_flows_current` and of nothing else, so its rows are of one
run, and `last_seen_batch_id` names it as it does there.

A rollback, or an entry taken off the list, leaves the view's `<view>__rows` table
behind with its unmasked rows, granted to no reader; the runbook has the
statement that drops it.

### Never show an older row as today's

Each pass first writes one row in `stored_rows_newest`: its run and when it
began. Each stored row carries the run and the start of the pass that wrote it. A
row is older when it began at another time than the newest pass, or is of a run
before the newest batch that was loaded. Another time and not only an earlier one:
a clock that was set back gives the newest pass the earlier start. The columns
that say how sure a row is then say `Not read`, a word they already had
(`high_privilege`, which has no such word, says `Not reported`), and the column
with the reason says `Rows of an older run: <run>`.

Five of the served views have no column that says how sure a row is: the data
flows, the hosting, the architecture findings, the resources of a finding and the
recovery objectives. Their rows say nothing of their age. They name their run in
`batch_id` or `last_seen_batch_id`, to be held against the newest batch.

When a table cannot be written, the views after it in the list are not written in
that pass: rows made of older rows would pass for new. The pass goes on with
everything else, writes the data quality tables and the log of the run, does not
write the impact walk (ADR 0077), and then fails with the stage `stored_rows`. The
review coverage is last in the list, so a pass that stops anywhere before it
leaves each area of a review not read.

There is one exception. On a first install no pass has made the views, so there
are no older rows to serve. A refused write leaves its view unmade, a view after
it that reads that one cannot be made either, and the pass stops there, without
the data quality tables and the log of the run. It is reported as `stored_rows`
all the same, because that is what has to be put right.

A pass that is started again replaces the same tables with the same rows.

### An application the newest load added is known, and its review is not written

The review pack (ADR 0078) finds its application in the review coverage, which
is stored now. Between a load and the Gold task, or after a write that failed, an
application the load added has no row there. Where the coverage has none, the pack
looks for a live Business Application with the key among the entities, whose view
is served its query. Where there is one the API answers 404
`review-not-written`, and the tool an error, with the task that writes the review.
`application-not-found` is said of a key that neither view holds.

In a masked deployment a reader outside the unmasked group reads the masked rows
the last pass wrote, of the entities as of the coverage. That reader is told that
the key is not known until the Gold task has run, as before this record.

### The stored rows are unmasked, and no reader is granted them

A view reads its table as the view's owner. A reader needs SELECT on the view and
has it by the grants there were, each of which names one view. Only the identity
that writes the Gold schema can select from the whole of it. No grant and no
Terraform changed; a test reads the Terraform for a grant of a stored table.

In a masked deployment (ADR 0061) the masked query is put over the stored rows,
and the test of whether a row is older is put over the masked query. So a reader
outside the group is served masked rows, and is told of an older one too.

### Read the fingerprint of a view as a warehouse answers it

The task keeps a fingerprint in a property of each view, to leave an unchanged
view alone. `SHOW TBLPROPERTIES <view> ('key')` answers one column for a view, and
two for a table. The code asked for two. So on a real warehouse no fingerprint
was ever read: every view was refreshed on every pass, and the check that asks
before a masked view is published unmasked (ADR 0061) never saw that a view was
masked. The property is now read by its last column, and the stand-in for a
warehouse in the tests answers as the warehouse does.

### A person of a design is a person

An element of type `person`, a CALM `actor` and a shape whose kind is a person get
the class `PERSON`. It has no CSDM class, so nothing that counts applications
counts it. It is not matched by the dog-tag of an application and is not said to
realise or support one. A design keeps it, with its C4 level and its connections.

**What this does to entity IDs.** The entity of a person without a dog-tag keeps
its ID. A person whose record carried an application's key was one entity with the
application's own record. The two part: the ID stays with the design's record it
was made from, the CMDB's record goes to the entity of the design's own system
where there is one and otherwise gets an ID of its own, and one `SPLIT` event in
the merge history names both. Masking does not go by class, so it is unchanged.

### A library is a product only where that is written down

`libraries` in `src/ardoq_sync/application_build/rules.json` lists the packages
that are the technology themselves, as an ecosystem and a name: `pypi/fastapi` is
FastAPI. A library that is not listed and bears the name or an alias of a
catalogue entry has the catalogue status `Cannot be told`, is given no replacement
and is compared with no declared version. The pack counts such libraries. The
list is short on purpose: a package is added when its publisher says that it is
the technology and no client of it.

### A host name is a record's where the provider states it, for one record

`src/ardoq_sync/data_flows/stated_hosts.json` lists, by cloud and resource type,
the property in which the provider documents the whole host name of that resource.
The connectors keep the names on the record. A call to a host name leads to a
record when exactly one record of the newest reading, over all clouds, states that
name, and `to_identified_by` then says `Stated host name`. Case is ignored and
nothing else is: no short name, no custom domain, no shape of a name.

| Cloud | Types |
|---|---|
| Azure | Container apps, Cache for Redis, Managed Redis, MySQL and PostgreSQL flexible servers, SQL servers and managed instances, Cosmos DB, Event Hubs, Service Bus, Key Vault, storage accounts, web apps |
| AWS | ElastiCache replication groups, load balancers (version 2), RDS instances and clusters |
| Google Cloud | Cloud Run services, Cloud SQL instances |
| OCI | None: the search the connector asks answers no whole host name |

Only the telemetry of Azure names a called host today. The flow logs of AWS give
addresses, and no reader of Google Cloud or OCI observes connections. The tie
works for a record of any cloud, so an application on Azure that calls a database
on AWS by its stated name is led to it.

### A load balancer service is exposed when its own status says so

The Kubernetes connector reads `status.loadBalancer.ingress` in the answer it
already has. It keeps one word and no address.

| What the status states | Word kept | `exposure_status` |
|---|---|---|
| An address the internet routes to | `Public` | `Internet exposed`, `Stated` |
| The same, and `loadBalancerSourceRanges` names ranges that are not all sources | `Public, for named sources` | `Not reported` |
| Only addresses the internet does not route to | `Internal` | `None found` |
| A host name and no address | `Host name only` | `Not reported` |
| Nothing yet | `Not reported` | `Not reported` |

AWS states a host name. That name does not say whether the load balancer faces
the internet; the `internal-` it may start with is how a name is built and no
statement. The load balancer's own record, read from AWS, says it.

### A declared connection without a flow is shown as that

A CALM file declares connections and, apart from them, flows that cross them. The
data flow views read the flows. A connection no flow crosses, and no decorator
says a flow of, is now a row of the grade `DECLARED CONNECTION`: its protocol as
declared, its direction, data and sensitivity `Not reported`. It counts in
`declared_connections` of the summary and of the coverage, and in no count of
flows. In the summary a pair with nothing better is `DECLARED CONNECTION ONLY`, or
`DECLARED CONNECTION OBSERVED` when a connection was seen as well.
`recorded_status` does not change: a declared connection is no recorded flow.

The connector lists these connections itself, from the CALM model. The type of the
relationship alone does not tell them: the same type ties risks, technologies and
hosting. **Only a CALM file can state one.** A relationship of the platform's own
manifest has a type and no more, so a connection there is shown once it is given a
`flow`; the comment of the column says that others are not counted.

### Nothing is sent to Ardoq

The three new fields of a record (`stated_host_names`, `load_balancer_address`,
`declared_connections`) have no name in the attribute registry, so none is pushed.
The recorded requests of the offline review are byte for byte the same.

## Measured

On 2026-12-27, on a 2X-Small serverless warehouse that was running, with the
shipped MCP server. Eighteen views were stored then;
`vw_unattributed_resources_current` was added to the list afterwards, which is one
statement more a pass and was not timed.

| | Before | After |
|---|---|---|
| The whole pack of one application | 364 s, about 800 records | 6 to 14 s, nine applications, 341 current entities; on 2026-12-28 the deployment of the 364 s: 13.5, 8.0 and 7.1 s |
| Longest statement of a pack | Over 200 s | 5.0 s |
| A pass of the Gold task with no view changed | 520 s, 396 statements | 479 to 502 s, 182 statements |
| The first pass after the upgrade | 542 s | 626 s |

The pack was first measured on two estates: the first number is of the deployment
in which the problem was found, over about 800 records, and the second of an
estate of less than half that size. That deployment was then read again with this
record's code, and its pack asked three times. The passes were measured on one estate, before and after
alike with the comments of the views not sent. So the times leave out what sending
those comments takes: a pass that refreshes a view sends them, and a pass that
leaves it alone does not.

A pass spends 220 seconds on the stored rows. It does not get longer because the
fingerprint is read: about 270 seconds of refreshing unchanged views are gone.
**Without that correction this decision would have made the task slower by about
three and a half minutes.**

## Consequences

- The API, the MCP server, the Genie spaces and every other reader of the views
  are served stored rows, with nothing to change on their side.
- A view shows what the last pass read. Before, it showed a change of a table of
  the model at once. Only the tasks of the canonical job write those tables, so
  the two differ while the job runs, when the rows are called older, and after a
  statement somebody ran by hand, until the next pass.
- The first pass after the upgrade is longer, once: by about 80 seconds in the run
  that was timed.
- The Gold schema holds 20 more tables: one for each of the 19 stored views, the
  size of its view's answer, and the one row of the newest pass.
- A pass that cannot write one table now fails, where it had nothing to write.
- Fewer applications are counted where a design names people. Some libraries lose
  an approval they never had. Some targets get a name. Some services become
  exposed that were `Not reported`, which is a finding to look at.

## Verified, and not

- Each of the 19 stored views equals its own query over the test estate, on DuckDB
  and on a SQL warehouse, where the whole of `tests/test_sql_on_both_backends.py`
  passed on 2026-12-27. Masked stored rows were read on DuckDB alone.
- The properties of Azure were read in Microsoft's resource reference, those of
  AWS in the CloudFormation reference and those of Google Cloud in its discovery
  documents, on 2026-12-27. Resource Graph answered the host name of a real
  PostgreSQL server, at which observed calls then ended. That it answers the other
  kinds, and that Cloud Control and Cloud Asset Inventory answer theirs, was not
  seen.
- The load balancer service of a cluster on AKS was read as exposed, from its own
  status.
- Not seen: a pack over an estate of thousands of records, a real load balancer
  service of AWS and Google Cloud, and a warehouse larger than 2X-Small.

## Alternatives considered

- **Raise the limit.** Set aside: nobody waits six minutes, and the next view
  makes it seven.
- **Materialized views of the warehouse.** They need a pipeline for each, refresh
  when they choose to, and answer nothing on the second back end the tests run
  on.
- **Rewrite the slow queries.** Set aside without a trial: the stack is planned
  again for each reader whatever each query looks like.
- **Store only the coverage.** The findings and the flows are slow by themselves.
- **Store every view.** Each costs a statement a pass; the ones that answer in
  under five seconds have nothing to gain.
- **Keep the old rows without a word when a write fails.** Set aside: it is the
  one thing a reviewer could not see.
- **Leave a person's class and take it out of the counts.** Each count would need
  the same exception, and the next one would forget it.
- **Tell a client library from a product by its CPE, its purl or the element that
  declares the repository.** The catalogue holds no purl, a CPE of a client may
  name the server, and a design that names both Redis and the repository says
  nothing of the package.
- **Give a host name to the application whose record has that short name.** That is
  how a name would tie a call to the wrong system. `payments-cache` stays
  unidentified.
- **Keep the address of a service.** Whether it is public is what is asked.
- **Show every `Connects` as a declared connection.** It would list each risk,
  technology and host as one.
- **Only count the gap in the coverage.** The list of flows would still be read as
  whole.

## Note, 2026-12-28: host names read from real resources, and two for Cloud Run

Real resources were read with the shipped connectors. A key vault, storage
accounts and a PostgreSQL server of Azure and a load balancer of AWS each stated
its host name in the property listed here. A Cloud Run service has two addresses:
`status.url` held the older one, and the one Google's documentation gives as
known beforehand was only in the annotation `run.googleapis.com/urls`, the JSON
text of a list. A property may now be marked as a list, and that annotation and
`urls`, the same list in the second version of Google's interface, are read.
Google documents it as all addresses that serve traffic for the service. The rule
is as decided: a name is kept because the provider states it, and none is built.

## Note, 2026-12-28: a pack over thousands of records

What the sources had answered was multiplied to 7,933 records of 180
applications, each copy with IDs, names and keys of its own, and loaded by the
canonical job as shipped. Over the 7,818 entities that made, a review pack took
12.5 seconds, then 6.5 and 7.0, on a 2X-Small warehouse: as long as over the
estate it was made from. The Gold task, which writes the stored rows, took 462
seconds. The estate is test data. One in use has another shape, and none was read.

## Note, 2026-12-28: a host name of Oracle Cloud

The search of all resources still answers none. An Autonomous Database states
its own through the Database interface, which the source now asks (ADR 0087), and
Google Cloud and Oracle Cloud observe connections, so a called name can lead there.
