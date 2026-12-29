# 0080. Read the connections of cloud workloads from logs already collected, as totals, and say what was not read

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

ADR 0074 grades how a flow is known, and one of its grades is an observed
connection: one end was seen to call the other. Only VMware machines had any,
from the dependency analysis of Azure Migrate. For an application that runs in
a cloud the coverage could say no more than that nobody looked.

Most organisations already collect logs that answer the question. Azure holds
application telemetry and the output of traffic analytics in Log Analytics.
AWS holds VPC flow logs in CloudWatch Logs. Three things about such logs shape
the decision:

- They hold far more than a reviewer needs: the text of a query, a full
  address with its parameters, a user, the address of a person's device.
- They cover only what logging is on for. A workload with no row has not been
  shown to call nothing.
- They are sampled and aggregated. A number of rows is not a volume.

## Decision

### Read, never collect

The platform turns no logging on, installs no agent and captures no packet. It
asks a log the organisation names for totals by pair, over a bounded window,
and the aggregation is in the query. No line of a log reaches the platform and
none is stored.

`feature.cloud_observed_connections.enabled`, off by default, and the settings
that name the logs both have to be there. Off, no request differs.

### One small contract for every cloud

`ardoq_sync.data_flows.observed` defines three fields of a record:

- `observed_connections`: a destination each, with the ports and protocols seen;
- `observed_connection_status`: whether the logs show the record, and why not;
- `observed_connection_window_days`: the days of traffic the reading covers. A
  connection seen longer ago than that carries its own (`window_days`).

A reader asks its log and tells an `ObservedReading` which record was seen,
which called what, and what part was not read. The reading applies the bounds
and writes the fields. The Gold views read the fields and know no cloud: a
source whose `stateField` in `data_flows/rules.json` is
`observed_connection_status` is read from them.

Azure and AWS have a reader. Google Cloud and Oracle Cloud have none and are
not built here. Each would need a reader that fills the reading and its name
in `observingSources`; the views, the contract and the two readers here would
not change.

### Azure: two tables of Log Analytics

- `AppDependencies`: which monitored application called which target, and of
  what kind. The caller is the Application Insights component of the row's
  `_ResourceId`.
- `NTANetAnalytics`: which virtual machine called which machine, load
  balancer, application gateway or address, and on which port. Only allowed
  flows are read.

Each has a setting of its own (`AZURE_TELEMETRY_WORKSPACE_IDS`,
`AZURE_TRAFFIC_WORKSPACE_IDS`), so a workspace named for a table is expected to
hold it, and one that does not is a gap to be stated. The client that reads
Microsoft Sentinel's intelligence is now shared (`utils/log_analytics.py`);
there is no second one.

`Data` and `Properties` of `AppDependencies` are named in no query, nor is any
column that holds a user, a session, a client address or a request's address.
`Target` may hold more than a host, so the host and the port are cut out of it
in the query and what does not begin with a host is dropped there.

### AWS: VPC flow logs through CloudWatch Logs Insights

One aggregating query is run for each log group of `AWS_FLOW_LOG_GROUPS`, with
the group and the window as parameters of the request, and the network
interfaces of the region are listed with `DescribeNetworkInterfaces` to say
which instance holds which address.

Insights names the fields of a flow log of the default format alone. That
format says neither who opened a connection nor what stands behind an address.
A rule decides where it can, and what it cannot decide is dropped and said:

- **Who called.** A record is a call in two cases. From a port of 32768 or
  above to a port below it: Linux opens a connection from 32768 to 60999 and
  Windows from 49152 to 65535, and most services listen below. And from a port
  of 1024 or above to a port below 512: load balancers, NAT gateways, functions
  and callers on the internet open theirs anywhere from 1024 on, and 443, 80,
  22, 53 and 25 are no caller's. The second bound is 512 and not 1024, because
  the clients of NFS and rsh open theirs from 512 to 1023 and would be taken
  for the service. What neither decides, such as a load balancer's call to 8080
  from a port below 32768, is common and not rare. Such a record
  is counted by its interface, with no address and no port, and the instance
  says `Partly read: some of its traffic does not say which end called`.
- **A reply is explained by its call.** The record the other way is of kind
  reply, with the port of the service alone. Where the same interface logged a
  call to that port and transport, it adds nothing. Where none was, it is
  undecided. Without this every instance would be partly read for good, since
  each call has a reply.
- **One port towards several is a service.** A service above 32768 that answers
  callers below it (a load balancer in front of a container on a high port)
  has records that look like calls. Its port gives it away: one address uses
  it, and no other, towards two ports or more. A caller does so only by chance,
  and then its calls are dropped and said to be. Those records are undecided.
- **More than 20 ports between two addresses are the caller's.** Two services
  above 32768 on one instance (two containers behind one load balancer) use two
  ports, so the rule before does not see them, and their answers go to every
  port the load balancer called from: thousands of calls that were none. An
  application does not use more than 20 services at one address, so all that is
  between such a pair is undecided. The number is a judgement: a monitor or a
  port scan that calls more loses its rows and says so.
- **What remains of the limit.** A service on a port of 32768 or above that was
  reached from exactly one lower port in the window, or several such services
  of one instance that one address reached from at most 20, still read as calls
  to those ports. So does a connection opened from a port below 512 to one of
  1024 or above. A server of FTP in active mode opens one from port 20: the
  client is shown to call it on 20 beside 21, and the server says nothing of
  the connection it opened.
- **An SNMP trap sent from port 161 to one of 1024 or above is left out.** No
  answer comes back, so nothing is reversed: the record reads as an answer of
  the agent's port 161. Alone it is undecided, and both ends say `Partly read`.
  Where the port is also polled, the poll explains it: both ends say
  `Reported`, the poll is shown and the trap is missing.
- **A connection is the caller's own record.** It is taken only from the
  interface that holds the caller's address. The record of the same call on the
  interface of a NAT gateway, a transit gateway or the end called would be a
  second connection that never was.
- **A public address is kept only where it was called on a port below 1024.**
  Above it, the record may be the reply to a person's device, whose address is
  not to leave the log.
- **An address is an instance's where the interface held it through the whole
  window**: in the same VPC, as its primary private address, attached to the
  instance before the window began. The interfaces are listed as they are now,
  the log is of the past, and addresses move. An address in another VPC may be
  another host's under the same range. Any address that an interface of the
  region holds and that this does not tie is marked, and the CMDB is not asked
  for it either: that one CMDB record holds it does not say it was called.

What Insights cannot give is said too: callers over IPv6, callers with an
address outside the private ranges inside a VPC, records the flow log service
skipped (`SKIPDATA`), an interface attached within the window and an interface
of a logged instance that has no record at all.

A flow log may record refused traffic alone. An interface whose records are all
of refused traffic, of no traffic (`NODATA`) or of a protocol without ports
says `Partly read: the log holds no accepted traffic of it`, whatever the
interface does. An interface may be in two groups, its accepted traffic in one
and its refused in the other, so it is judged over all of them.

What usual traffic gives, held row by row by
`test_the_state_each_usual_mix_of_traffic_gives`:

| An instance that | Its state | What is shown |
| :--- | :--- | :--- |
| serves 443 behind a load balancer and calls a database | `Reported` | the call to the database |
| serves 8080 behind a load balancer and calls a database | `Partly read` | the call to the database |
| is reached by SSH from the internet | `Reported` | nothing; no address of a caller |
| is a database on 5432 that a function, or anything behind a NAT gateway or a load balancer, calls | `Partly read` | nothing |
| serves 27017 to the internet | `Partly read` | nothing; no address of a caller |
| keeps time from port 123 to port 123 | `Partly read` | nothing |
| is a database on 5432 that Linux instances alone call | `Reported` | nothing |

So load balancers, NAT gateways, functions and callers on the internet are the
usual causes of `Partly read` on a port of 512 or above, beside services on
high ports.

### A tie is an identifier

The rules of ADR 0074 hold unchanged. What ties a connection to a record:

| Seen in | Ties the end called |
| :--- | :--- |
| Application telemetry | the component whose request names the call as its parent (`AppRequests`, by operation and parent ID) |
| Traffic analytics | the resource ID made of the subscription, group and name the row gives, for a virtual machine, an application gateway or a load balancer |
| Flow logs | the network interface that held the address through the window, in the same VPC |
| Any | an address none of these knows a holder of: the one ServiceNow record that holds it |

A host name ties nothing, however much it looks like a record's. An end that
is tied to nothing is kept: `Unidentified address`, or the new value
`Unidentified target` where the telemetry gave a host name or only the kind of
the call.

**NAT, load balancers and shared addresses.** None is looked behind. Traffic
analytics names a load balancer or a gateway by ID, and the row ends at its
record; a flow log does not, and the row ends at the address. A NAT gateway's
interface belongs to no instance, so a call that left through one keeps the
address the instance itself called, the record of its second leg is no
connection, and a call that arrived through one has no caller. An address two
records hold names neither, and one that a log or the cloud ties to something
the estate does not hold is not looked up in the CMDB.

**Services that share one Application Insights component are one caller.** The
telemetry names the component and not the service; the role name beside it is a
name and ties nothing.

**A caller nobody knows is not a row.** The view lists what the organisation's
workloads call. A caller outside the private ranges may be a person, so its
address is not selected: AWS replaces it in the query and Azure does not name
the column. A point-to-site client and a browser's own telemetry are left out
in the query.

### Seen is what a workload's own log shows

Being called does not show a workload: the record is of the caller. An AWS
instance is shown by the records of its own interfaces. An Azure machine is
shown by the side the flow was logged at (`FlowDirection`): outbound shows the
source and inbound the destination, and a flow captured at a user-defined
route's hop shows neither. A component is shown by a call of its own. One that
is known only from the other end says
`Partly read: it was seen from the other end alone and its own traffic is not in the logs`.

The window stated is what the log holds of that workload and not what was asked
for. Each query returns how far back its records go, and the oldest of the
workload's own accepted traffic counts: a log of a month in the same workspace
or group says nothing of a machine that joined it an hour ago, and refused
traffic nothing of the accepted. Two days of the ten asked for are two, and
below a day the state says so. A quiet workload whose oldest traffic is recent
therefore states less than its log might hold: a gap and no wrong answer.

A connection may be older than its caller's window: the log of the end called,
or of a second interface or workspace, goes back further than the caller's own.
Such a connection states the days that hold the oldest record of it, at most
those asked for, and `observed_window_days` of its row shows them. The days are
rounded up, since a log answers whole hours rounded down, and those of the
workload are rounded down: of one log that goes back 100 hours, the workload
says 4 days and the oldest connection 5. The coverage keeps
the window of the workload, because only within that does no connection mean
that none was seen.

### A row is an attempt that was allowed

A flow log row says that the caller's side let the traffic pass. It does not
say that the other end took the call. A dependency that failed
(`Success == false`) is counted as well: an answer of 404 or 503 is an answer,
and a call that times out every time still shows what the application is built
to call, which is what a reviewer asks. The comment of the view and Runbook 37
say it.

### Every absence says why

| The logs | The record says |
| :--- | :--- |
| show the record, and all of them were read | `Reported` |
| show it, and a part was not read, could not be decided or was cut | `Partly read: <reason>` |
| show it from the other end alone | `Partly read: <reason>` |
| do not show it, and all were read | `Not reported` |
| do not show it, and a part was not read | `Not read: <reason>` |

A workspace or log group that does not exist, one that holds no such table or
no row in the window, a refusal, a time that ran out and a query that failed
are each a reason, in the platform's own words. The text of an answer is
repeated nowhere. None of them fails the source: the inventory is not the
poorer for a log that did not answer.

The coverage view counts `Partly read` as analysed in part, never as whole, and
its window is the shortest of what was analysed: only within it does no
connection mean that none was seen.

### Bounds

| What | Bound | Where a cut is said |
| :--- | :--- | :--- |
| Window | 24 to 720 hours in whole days, 24 by default | `observed_connection_window_days` |
| Pairs of one query | 5,000, the most seen | the state |
| Destinations of one record | 200, the most seen | the state |
| Ports shown of one destination | 20, the lowest | not said; the counts hold all |
| One query | 120 seconds (Azure, repeated once), 180 seconds (AWS) | the state |
| All queries of a cloud, or of an AWS region | 900 seconds, with the listing of interfaces, the time-outs and the repeats of every request inside them | the state |
| Logs named | 5 workspaces of each kind, 10 log groups | the settings are refused |

### A count is presence

`observations` is how many rows of the log a connection was seen in. Telemetry
is sampled and a flow record stands for many packets, so the view's comment
says that it is no measure of volume, the telemetry's own `ItemCount` is not
used to make it look like one, and two logs that hold one connection keep the
larger count instead of a sum.

### Nothing in Ardoq

The three fields have no name in the attribute registry, so none is sent. No
component, reference, field or report is added. A whole run with the switch on
and the logs of both clouds answering sends the Ardoq stand-in the bytes of a
run with it off.

### Least privilege

| Cloud | Grant |
| :--- | :--- |
| Azure | Log Analytics Data Reader on each workspace named, which can be narrowed to the three tables |
| AWS | `logs:StartQuery` and `logs:GetQueryResults` on the log groups named; `logs:StopQuery` and `ec2:DescribeNetworkInterfaces`, which take no resource |

## Consequences

- A reviewer sees what a cloud workload was seen to call, beside what the CMDB
  records and the design declares, and whether they agree.
- `vw_data_flows_current` gains two columns, `destination_name` and
  `observed_protocols`, and the review pack shows them in the two sections it
  already had.
- An application of which one workload's logs were read and another's were not
  says `Partly reported`, so switching the reading on may show gaps where
  nothing was said before.
- CloudWatch Logs Insights is billed by the data scanned: each run scans the
  window of each log group once.
- What a cloud's logs do not hold stays unknown: IPv6 callers inside a VPC,
  callers with public addresses inside a VPC, interfaces of another account or
  gone since, flow logs of a custom format, in Amazon S3 or in the Infrequent
  Access log class, and workloads with no telemetry.
- Many AWS instances will say `Partly read`: those called on a port of 512 or
  above through a load balancer or a NAT gateway, by a function or from the
  internet, and those with a service above 32768. An instance started within
  the window is tied to nothing for that window. A marked gap is preferred to a
  connection that runs the wrong way.
- One busy service on a high port can use up the 5,000 totals of its log group:
  its answers go to thousands of ports and each is a total. The most seen are
  kept, so other instances of the group can lose theirs. Every instance of the
  region then says that pairs were cut, or `Not read`. The query cannot fold
  such rows without a second pass over its own totals, which would lose the
  ports of the calls that are right. A log group for each VPC, or a shorter
  window, gives each more room.
- What ran against real services is below; the rest is listed in
  `docs/testing.md`.

## What was run live, 2026-12-27

- **Azure telemetry**: the two tests of the telemetry reader passed against a
  real Application Insights component. The join of calls and requests returned
  the calling and the called component on real rows. A component also shows the
  calls of its own telemetry library, to a host of Azure Monitor: true, and
  kept, since a host name is judged by nobody here. A call to the metadata
  address of the machine itself is link-local and no connection.
- **Azure traffic analytics**: the test of the traffic reader passed against
  real rows of two machines in one network. The query as first corrected failed
  on them: the documentation writes a column `IsFlowCapturedAtUDRHop` and the
  table has `IsFlowCapturedAtUdrHop`, and KQL answers an unknown name with 400,
  so nothing would have been read. The query now asks for it by
  `column_ifexists`, and a test holds every column the query names to those the
  table was seen to have. The real words are `Outbound` and `Inbound`,
  `Allowed` and `Denied`, `TCP` and `UDP`; the short forms of the documentation
  are accepted too. One connection logged at both ends came as two rows and is
  one connection, with the larger count. A row stands for many flows of an
  interval.
- **Log Analytics** answers a table it does not know with 400
  (`BadArgumentError`), and a known table without rows with 200 and none.
- **The AWS query** as it is shipped was accepted by CloudWatch Logs Insights
  and gave the 13 expected totals of 22 made-up records of the default format, with a line in
  front that names the fields: AWS names them by itself only for logs its flow
  log service delivers. The port of a service came back as `5432.0`, which the
  reader takes. A role with `logs:StartQuery` and `logs:GetQueryResults` alone,
  on the ARN of the group without `:*`, ran an earlier text of the query and
  read it.
- **Not run**: the AWS reader has not run against a real VPC flow log. The
  Azure rows held no load balancer, application gateway, NAT gateway, scale set,
  peered network or flow at a user-defined route's hop, and the reader was not a
  role narrowed to the tables.

## Alternatives considered

- **Install agents or turn flow logs on.** It changes the estate and costs
  money nobody approved. Rejected.
- **Copy the logs into the lakehouse and aggregate there.** It would store
  addresses and query text the platform has no use for. Rejected.
- **A table and a view for each cloud.** A third cloud would change both.
  Rejected for one set of fields.
- **One setting for all Azure workspaces.** A workspace without one of the two
  tables is usual, and the platform could not tell a gap from a workspace that
  was never meant to hold it. Rejected for one setting a table.
- **Tie a host name by DNS or by the resource's own host name.** A name moves
  and is shared. Rejected; the host is shown.
- **Sum `ItemCount`, bytes or packets.** It would be taken for volume and is
  none after sampling and a cut. Rejected.
- **Show unknown callers.** Their addresses may be people's. Rejected.
- **Fail the source when a log does not answer.** An estate would go stale
  because of a log. Rejected for a stated reason.
- **Read AWS X-Ray, Azure service maps, Google Cloud or Oracle Cloud logs.**
  Out of what this record decides.

## Conditions changed one at a time

A first count, of 129 conditions chosen by hand, said that 2 passed unseen. It
was wrong: the stand-ins knew each query by the constant they were to hold, so
11 of 27 changes an independent reader made, most of them in the text of a
query, failed no test. The text of each query is now written out in the tests,
and the totals of the flow log query are worked out from raw records by its
rule.

Since then every comparison, condition, operand, sum and call of the two
readers, the contract and the Log Analytics client was changed by a script, 470
changes, and 29 of these, the views, the settings and the connectors by hand.
484 of the 499 fail a test. The 15 others alter no answer: a guard against a shape the
next line refuses as well, the word a log line gives for an error, an equal
bound, and a mention of a record nobody asks for.

## References

- [AppDependencies](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/appdependencies),
  [AppRequests](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/apprequests)
  and [NTANetAnalytics](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/ntanetanalytics)
- [Log Analytics query API: timeouts](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/timeouts)
  and [access to a workspace](https://learn.microsoft.com/azure/azure-monitor/logs/manage-access#azure-rbac)
- [CloudWatch Logs Insights: discovered fields](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_AnalyzeLogData-discoverable-fields.html)
- [VPC flow log records](https://docs.aws.amazon.com/vpc/latest/userguide/flow-log-records.html)
- [Traffic analytics schema](https://learn.microsoft.com/en-us/azure/network-watcher/traffic-analytics-schema)
- [Elastic network interfaces](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-eni.html)

## Note, 2026-12-27: the flow views ran on a SQL warehouse

`tests/test_sql_on_both_backends.py` ran whole on a Databricks SQL warehouse
on 2026-12-27 (UTC), at commit `8a2a00f9`: 183 passed with 327,942
subtests in 3 hours 39 minutes 7 seconds, on DuckDB and on the
warehouse alike, the connections a cloud's logs show among them. That is
evidence for the SQL only, and no decision of this record changes.

## Note, 2026-12-27: a host name the provider states ties a call (ADR 0083)

This record rejected tying a host name by the resource's own host name, because a
name moves and is shared. ADR 0083 does so within those two limits: only a
property the provider documents as the whole host name of one resource is read,
from the newest reading, and only a name that exactly one record states ties a
call. Calls to a managed database, a storage account or a web app by its own name
therefore end at its record. DNS is still not asked, a short name still ties
nothing, and `Unidentified target` stays for every other name.

## Note, 2026-12-28: Google Cloud and Oracle Cloud are read too

ADR 0087 adds a reader for each. The contract, the states and the views of this
record are unchanged; the rule of which end called and the tie of an address to
an instance are now modules the readers share.

## Note, 2026-12-28: the AWS reader ran against a real VPC flow log

The reader found the one call between two instances from the records AWS itself
delivered, with the permissions this record names and no others. CloudWatch Logs
named the fields by itself, as its documentation says, and the answers of the
instance called were not taken for calls. "Not run" above no longer holds for
AWS. No query has been stopped with `logs:StopQuery` yet. The run is in
`docs/testing.md`.

## Note, 2026-12-29: traces fill the contract too

ADR 0089 adds a reader of Datadog's traces for Kubernetes workloads. A connection
may now carry a note, shown as `observation_note`, and may state no number of
observations where its source gives none. What the readers of this record write is
unchanged.
