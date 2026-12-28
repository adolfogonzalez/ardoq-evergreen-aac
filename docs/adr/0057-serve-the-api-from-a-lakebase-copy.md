# 0057. Serve the API from a copy of its views in Lakebase Postgres

- **Status:** Accepted
- **Date:** 2026-12-20

## Context

The control-plane API and the read-only MCP server read the Unity Catalog read
model and the Gold views through a SQL warehouse (ADR 0009, ADR 0028). Each
read is one statement of a few hundred rows at most, and the warehouse answers
it in a third of a second to more than a second when it is warm and in tens of
seconds when it has stopped. A warehouse is built to scan, and it is billed by
the hour it stays up; a console or an agent that asks many small questions is
the wrong load for it.

Databricks Lakebase is managed Postgres in the same workspace. A synced table
copies a Unity Catalog table or view into it, and an endpoint of a Lakebase
project scales to zero and wakes in under a second.

The trust boundary of ADR 0009 stays as it is: the API side holds no Ardoq
token and no connector secret and never builds a secrets manager. Whatever
reads Lakebase must not add a stored credential to it.

## Decision

Behind a setting that is off by default, the API and the MCP server read a copy
of their views in Lakebase Postgres. The SQL warehouse stays the default store
and stays behind the copy as its fallback.

### The switch

`ARDOQ_API_SERVING_STORE` is `warehouse` unless it is set to `lakebase`. It is
a setting of the API's own environment and not a feature flag: the API side has
no flag client and is given none, and the engine does nothing differently
either way. The MCP server reads the same setting, on the API route and as
`ardoq-sync-mcp`, so the two never read different stores. A setting that is
missing or refused stops the start.

### No stored credential

The API asks the workspace for a database credential
(`POST /api/2.0/postgres/credentials`, naming the endpoint) with the Databricks
identity it already reads the warehouse as: the pod's workload identity on
Azure, or the service principal's client ID and secret elsewhere. The
credential lasts one hour. It is kept in memory and handed to the connection
pool as the password of each new connection. It is never part of the connection
string, a log line, an error message or a `repr`.

Only the reading of the copy's state asks for it, first of all it does and
again five minutes before the credential ends. A statement uses the one held,
up to a minute before its end, and never asks: without one it fails at once
and the warehouse answers, so no read waits on the workspace for a credential,
and a workspace that does not answer holds no thread a warehouse read needs.
The reading runs on a thread of its own, not on one of the warehouse's.

No password is stored anywhere. The project is created with password login
off; start-up refuses `ARDOQ_API_LAKEBASE_PASSWORD` and `PGPASSWORD`; Terraform
gives the pod where the copy is and who reads it, and nothing secret.

The connection verifies the server's certificate and name
(`sslmode=verify-full`), which is more than the encryption Lakebase requires.
The certificate authorities are a named file: the one `SSL_CERT_FILE` names or
Python's own TLS uses, or else the operating system's bundle, and without one
the API does not start. The driver is never left to find them itself
(`sslrootcert=system`): the OpenSSL built into its Linux wheel looks in
`/usr/lib/psycopg-openssl`, a directory no image has, and would trust nothing.
Terraform sets `SSL_CERT_FILE` in the pod to Debian's bundle, which is also the
first place the API looks without it.

The session is read-only (`default_transaction_read_only=on`) and a statement
is stopped after 15 seconds. A connection is waited for five seconds, and an
attempt to connect is given five. A result of more than 100,000 rows is an
error and never a part served as the whole, and it is never held in memory:
rows arrive a thousand at a time, and at the first row past the limit the
connection is closed with the rest unread.

A connection that has gone silent is found dead by the kernel and not waited
on: keepalives start after 10 idle seconds, every 5 seconds, and three
unanswered ones end the connection (`keepalives_idle`, `keepalives_interval`,
`keepalives_count`), and data sent and not acknowledged within 20 seconds ends
it too (`tcp_user_timeout`, in milliseconds, on Linux, where the pod runs).
The server's own time limit cannot end a statement whose connection no longer
reaches the server; these do.

### A role that can only read

The API connects as the Postgres role of its own service principal, which
belongs to no other role. What it may read is granted in Postgres by the owner
of the synced tables: `USAGE` on the copy's schema and `SELECT` on its tables.
The API does not take that on trust. Before it serves the copy it asks Postgres
two things of the role it is connected as and of every role that one is a
member of, inherited or not: whether any could insert into, update, delete from
or truncate a table of the schema, and whether any is a superuser, may create
roles, bypasses row security, or may create in the schema or in the database.
A role for which either holds is refused: the warehouse answers and the state
says `role-can-write`. What the check does not cover is said under
Consequences.

The same statement counts what the role may read: whether the schema exists
and the role may use it, and how many of the served tables exist there with
`SELECT` granted. A role short of either is refused with `role-cannot-read`,
and the log says how many tables it may read. Without that count the state
would say the copy answers while every read of the missing table was refused
by Postgres and answered by the warehouse.

### What is copied, and how

The seventeen views the API and the MCP tools read are named once, in
`src/ardoq_sync/api/serving_tables.json`, each with the columns that identify a
row. The file is the allow-list a Postgres statement may name, and Terraform
reads the same file to create the synced tables, so a view that is not in it is
neither copied nor readable.

Six of them are read only by the MCP tools, the view of exposures among them,
and are marked so in the file. They are copied, granted and allowed in a
statement only while the MCP endpoint is on (`api_expose_mcp`), which is the
condition on which the API's identity may read those views in the warehouse.
The copy widens nothing: the API's identity holds `USE_SCHEMA` on the copy's
schema and `SELECT` on each copied table by name, never on the schema, and no
other principal is granted anything of it.

A synced table leaves out a row with a null in its key and stops on two rows
with one key, so every key is total. Two views had no such columns and were
given one. `v_evidence_ardoq_readiness` gains `check_position`, a number of its
own for each check of an envelope, since any field of a check may be missing
and two checks may be alike. `vw_data_quality_quarantine_summary` gains
`quarantine_summary_id`, a digest of the four columns it groups by, any of
which may be null. Neither column is read by the API.

Every view is copied as a **snapshot**. The triggered and continuous modes
apply a change data feed, and a view has none; a snapshot needs only `SELECT`
on its source and reads the whole view at each refresh. The largest view holds
hundreds of rows in the test estate and tens of thousands at the scale the
platform is built for, so a whole read is seconds. All the tables share one
pipeline, so one refresh copies them all.

The copy is refreshed by a job of its own, which the sync job and the
canonical job each run as their last task: the read model changes in the first
and the Gold views in the second. The task runs whether or not the tasks before
it succeeded (`run_if = "ALL_DONE"`), since a run that failed part way has
still changed some views. One refresh runs at a time and one asked for during
another waits. A refresh that fails fails the run that asked for it; the
alternative is a copy that goes stale with nothing to show for it.

Synced tables, the project, its endpoint, the role and the refresh job are
declared in Terraform (`infra/terraform/lakebase.tf`), behind
`lakebase_serving_enabled`. The Databricks provider has had
`databricks_postgres_synced_table` since release 1.113, so nothing is created
by a script. The Postgres grants are the one step Terraform cannot take. It
writes them instead, as the output `lakebase_role_grants`: `USAGE` on the
schema and `SELECT` on each copied table by name, with no grant on all tables
and no default privilege, so a table added later is not readable until it is
granted.

### One reader, two dialects

The readers were written for Databricks SQL. They now build each statement
through a dialect: the Databricks one writes what was written before, and the
Postgres one writes the same reads for Postgres. Values travel as parameters in
both. The one change to the Databricks text is that every `ORDER BY` now says
where its nulls go (`NULLS FIRST` or `NULLS LAST`, or a flag that sorts on
whether the value is null): left unsaid, the warehouse puts them first and
Postgres last, and the same read would return another first row. A view is named through the allow-list and a schema that
was validated at start, so no identifier comes from a request. Text is sorted
and compared in the `C` collation, byte order, which is the order the warehouse
and the in-memory repository use, so a page read from one store continues on
the other.

### The warehouse is the fallback

A read is answered by the copy only while the copy can be vouched for:

- every served table is online, with no refresh under way, and has been
  synced, as the workspace reports it;
- the oldest of them last read its source no longer ago than
  `ARDOQ_API_LAKEBASE_MAX_AGE_SECONDS` (26 hours by default, so three of the
  six-hourly scheduled refreshes in a row can be missed);
- the role can read every served table and cannot write, as above.

**The state is read when a read arrives, behind it.** A read is decided from
the last reading. One that finds the last reading a minute old starts the next
in the background, never more than one at a time, and is answered from the old
one for 30 seconds more. Nothing reads the state while no read arrives: a
timer would wake the endpoint every minute and it would never scale to zero.

Until the first reading after a start the warehouse answers at once, with the
reason `copy-state-unavailable`, and so it does after a reading that failed or
said no, which is taken again after 15 seconds. One case waits: a read that
finds the last reading good and more than 90 seconds old, as the first read
after a pause does, waits up to three seconds for the new one. It reads the
copy if that reading is good, and the warehouse if it is not or has not come.
Without the wait every read that follows a pause would go to the warehouse,
and an MCP tool called every few minutes would never read the copy. So a
workspace or an endpoint that cannot be reached costs a read three seconds at
most, once, and the reads after it nothing until the copy has been vouched for
again.

**A refresh is not served.** Databricks documents that a snapshot loads a
table's rows into a new partition and swaps it in under a brief lock, so one
table is never seen half loaded. The tables of one refresh are swapped one
after another, though: on the test workspace their sync times moved a few
seconds apart over about eighty seconds. While any table reports a refresh
under way the warehouse answers, with the reason `table-updating`, and a state
this code does not know counts as not online. A refresh that starts after a
good reading is seen at the next one, so for up to 90 seconds reads can come
from tables of two moments; the warehouse's own views are never
of one moment either while the jobs that write them run.

**One request, one store.** The API marks each request and the MCP protocol
each tool call; the first read under the mark chooses the store and the reads
that follow go to it, whatever the state says by then. Only a copy that fails
under a read moves the rest of that request to the warehouse. The verdict on a
readiness result that did not verify is kept once for both stores.

**A failed statement.** When a statement fails because no credential is held,
no connection could be had within five seconds or the connection was lost, the
read is answered by the warehouse and so is every other read: for 30 seconds,
and after them until a new reading vouches for the copy. A lost connection is
tried once more first, since an endpoint that scaled to zero drops its
connections.

A statement stopped at its 15 second limit is answered by the warehouse and is
that read's own: one slow statement does not move everyone. Three of them
within a minute do, as a failed statement does.

A statement that Lakebase refused for what it was (a value Postgres cannot
hold, a result past the row limit) is answered by the warehouse too, and says
nothing of the copy: the other reads stay on it, so one caller's value cannot
move everyone to the warehouse. A NUL or half of a surrogate pair in a filter
or a tool argument is refused before that, as the caller's mistake. A refusal
for a privilege, a table or a schema that is missing (SQLSTATE 42501, 42P01,
3F000) is not of that kind: no caller names a table, so every read of it would
be refused alike. The first one moves the state to `role-cannot-read`, and
the warehouse answers without asking Postgres until a reading finds the role
able to read every table.

Falling back was chosen over failing closed because the warehouse holds the
views themselves: it is the source of truth, and an answer from it is never
staler than one from the copy. Failing closed would make the API less
available with the feature on than with it off. The fallback is not silent:
each change of store is logged once with its reason, and
`GET /api/v1/serving-status` says which store answers now, how old the copy is
and why the warehouse answers when it does.

A copy is never served stale without saying so. Its age is the age of its
oldest table, measured from when that table's last sync started, and no read is
fresher than that.

## Consequences

- With the setting off nothing changes: no connection, no request, no
  dependency loaded.
- The `api` extra gains `psycopg` and `psycopg-pool`. The engine does not.
- Measured on the test workspace on 2026-12-20, endpoint of half a compute
  unit, as the read-only role: a read took 80 to 490 ms from Lakebase and 270
  to 1,700 ms from a warm warehouse. Every reader returned the same rows from
  both stores, for up to 833 rows a view, before and after the keys and the
  ordering changed. The first statement after the endpoint had scaled to zero
  took 0.48 s. A refresh of all seventeen tables took 112 to 140 s. A statement
  selecting five million rows of a kilobyte each was refused at the limit in
  under a second, with the process at 82 MB.
- An idle endpoint costs no compute; storage is billed for what the copy
  holds.
- The API serves a copy. A change is visible through the API after the refresh
  that follows it, which adds about two minutes to a run. During those minutes
  the warehouse answers.
- After a start the first reads come from the warehouse, until the first
  reading of the copy's state has come back, a few seconds later.
- The first read after a pause of more than 90 seconds waits for a reading of
  the copy's state, three seconds at most. Measured on the test workspace: a
  reading took 0.7 s with the endpoint awake and 1.9 to 2.5 s after it had
  scaled to zero, most of that the workspace's answer about the tables and
  0.4 s the endpoint's wake; one read after 125 idle seconds was answered from
  the copy in 2.4 s. The seventeen tables are asked about at once, and the role
  at the same time.
- A read that arrives within five minutes of the credential's end, or after
  it, starts a reading that asks for a new credential first. That reading
  takes longer, and the read that waits for it may be answered by the
  warehouse.
- Deleting a synced table drops its Postgres table and with it the grants on
  it. Databricks documents both that and the opposite; on the test workspace
  the table was gone from `pg_tables` when the delete returned. The grant of
  `USAGE` on the schema, and the schema, stay until they are revoked and
  dropped by hand (Runbook 32).
- The API's pods must be able to reach port 5432 of the endpoint. Terraform
  adds the port to the egress policy while `api_serving_store` is `lakebase`;
  `api_egress_cidrs` must cover the endpoint's addresses.
- The two views with a new key column must be recreated by the engine before
  their copies are made: the sync job and the canonical job run once on the
  release that adds the columns, then Terraform is applied.
- The check on the role reads Postgres's catalogue at the moment of each
  reading. It covers the tables of the served schema, creating in that schema
  or in the database, and the role attributes named above, for the role and the
  roles it is a member of. It does not cover a privilege on another schema, a
  function that runs as its owner, or a grant made and used between two
  readings. The session is read-only whatever the role may do.
- The workspace reported one table of seventeen as offline for about half a
  minute after a refresh had ended, and then online again with the same sync
  time. The warehouse answers for that long, with `table-not-online`.
- A refresh that fails marks the sync run or the canonical run failed although
  its own work succeeded.
- Unity Catalog row filters and column masks do not carry to a synced table.
  The views served have neither today; one that gains either must leave
  `serving_tables.json` or the copy would show what the view hides.
- A row whose key columns hold a null is not copied, and two rows with one key
  fail the refresh. Each key is a column the engine merges on, or one of the
  two columns added for the purpose, which are never null.
- A map is stored as JSON whose keys Postgres orders its own way. The readers
  decode it, so the values are the same and their order in the text is not.
- A number is written as text in the warehouse's own form between a
  thousandth and ten million; outside that range the two stores write an
  exponent differently.
- Lower-casing for a case-insensitive search is Postgres's, which differs from
  the warehouse's for a few letters outside ASCII.
- A read that was cancelled is not cancelled in Postgres; the 15 second limit
  ends it.
- `ardoq-sync-mcp` has no status resource; its log says which store answers.

## Not verified

- A service principal. The credential was minted, and every read made, as the
  signed-in user and as a group role, on an Azure workspace. The same request
  as a service principal with a client ID and secret, and as an AKS workload
  identity, was not run: the test workspace has no service principal to use and
  the cluster is stopped. Databricks documents that a service principal needs
  the workspace access entitlement to mint a credential, which the API's
  already has.
- That the API's service principal may read the state of a synced table with
  `USE_SCHEMA` on the copy's schema and `SELECT` on each table. Databricks does
  not document which privilege the request needs. If these are not enough, the
  state cannot be read and the warehouse answers, with the reason
  `copy-state-unavailable`.
- The connection from the API's image. The Linux wheel of the driver was
  opened and its OpenSSL directory read; the connection with a named file of
  authorities was made from macOS, with `SSL_CERT_FILE` set and unset. It was
  not made from a container of the image, for want of a container runtime.
- Where nulls sort, with rows. The readers whose `ORDER BY` changed returned no
  row with a null in the sorted column on the test workspace; the clauses are
  standard SQL and are checked by the tests.
- The two new key columns on the views the engine creates. On the test
  workspace they were added to copies of the two views in a schema of their
  own, with rows that hold nulls and rows that are alike, and every row reached
  Postgres; the engine's own jobs were not run on this release.
- The egress policy and the pod's `SSL_CERT_FILE`, which are Terraform that was
  not applied.
- The Terraform. It validates against provider 1.141 and was not applied; the
  project, the tables, the role and the refresh were created with the
  Databricks CLI.
- The refresh as the last task of the sync and canonical jobs. One run of a job
  with the pipeline task was made by hand, twice; grants and freshness held
  across the second.
- The keepalive and `tcp_user_timeout` settings against a connection that
  goes silent. libpq accepted them on the test connection and the names and
  units are its documentation's; `tcp_user_timeout` has no effect on macOS,
  where the test ran, and no silent connection was made.
- A workspace that does not answer the request for a credential. The tests
  hold that no statement asks for one; the live workspace always answered.
- A workspace on AWS or Google Cloud.

## Alternatives considered

- **A stored Postgres password.** Simplest to connect with, and a standing
  secret on the API's side of the boundary. Rejected.
- **Fail closed when Lakebase is away.** Simpler to reason about, and it makes
  the API less available than without the feature while the source of truth
  stands ready. Rejected.
- **Triggered or continuous sync.** Fresher, but both need a change data feed
  that a view does not have. Rejected for views.
- **Create the synced tables from the bootstrap script.** The provider declares
  them, so a script would only be a second, weaker way. Rejected.
- **A feature flag in the engine.** The engine does nothing differently, and
  the API has no flag client. Rejected for a setting.
- **Build the copy's state from Postgres alone.** Postgres does not know when
  a table last read its source. Rejected: the workspace is asked.

## Notes

- **2026-12-26.** ADR 0078 adds the review pack of one application, which
  reads twenty-five Gold views. Four of them are among the copied tables;
  none of the other twenty-one states a non-null unique key of plain columns,
  which a synced table needs, though several have a candidate for one. A pack
  must be answered by one store, so it is read from the SQL warehouse whatever
  the serving store, also for the four. The tables of
  the copy are the same seventeen.
- **2026-12-28.** The copy was made with `lakebase.tf` and read by the API's own
  image on AKS, signed in as its workload identity. Two things the module left
  out were found. The workspace answers the state of a synced table with 403 to
  an identity that may not see the pipeline that fills it, so the API never read
  the copy: the module now grants `CAN_VIEW` on the pipeline, which lets the API
  see its state and not start it. And tables that join a pipeline at the same
  moment are refused, so an apply that adds tables takes `-parallelism=1`; the
  tables stay offline until the refresh job has run (Runbook 32). The API kept
  answering from the warehouse throughout.
