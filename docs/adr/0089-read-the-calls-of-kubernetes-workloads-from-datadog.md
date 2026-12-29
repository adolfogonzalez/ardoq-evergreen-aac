# 0089. Read the calls of Kubernetes workloads from Datadog, tied by what a workload states of itself

- **Status:** Accepted
- **Date:** 2026-12-29

## Context

A reviewer asks what an application calls. The platform answers from observation
for VMware machines and for the machines and application components of four
clouds (ADR 0080, ADR 0087). For a workload on a Kubernetes cluster nobody
looked: a flow log names a node, and a node runs the workloads of many
applications.

Datadog APM holds which service called which, by name. Datadog's own tagging has
a workload state the name of its service as a label, and the Kubernetes source
already lists labels. That is an identifier a workload states of itself, the only
tie ADR 0074 and ADR 0080 accept.

Three things make the reading less than simple:

- The endpoint is a public beta of Datadog.
- An organisation may use several Datadog sites, whose accounts know nothing of
  each other, and nothing on a workload says which one it reports to.
- Labels are not always kept well. Some workloads carry both, some one, some none.

## Decision

The Kubernetes source asks Datadog, behind
`feature.datadog_observed_connections.enabled`, off by default. It fills the
contract of ADR 0080 and gives nothing to Ardoq. A cluster of any cloud, and one
the organisation runs itself, is read alike.

### One endpoint, one scope

`GET /api/v1/service_dependencies` is asked and nothing else. It signs in with a
service access token that has the one scope `apm_read`. No trace, log, metric,
host, user or cost is read, nothing is written, and nothing of Datadog is
installed or switched on. `DATADOG_ORGANISATIONS` is one secret that lists at
most five organisations: a name, a site from the closed list of nine, a token and
the clusters that report there. The operator says which cluster reports where. A
cluster two organisations name stops the run.

### A tie is what the workload states

- The labels `tags.datadoghq.com/service` and `tags.datadoghq.com/env`, on the
  workload or on its pod template.
- The plain values of `DD_SERVICE` and `DD_ENV` in its containers, which Datadog's
  libraries read. No other variable is looked at: it may hold a secret.
- For the environment alone, and only where the workload states none, what the
  setting states for its cluster.

Two statements that disagree tie nothing. A similar name, an application label or
a namespace ties nothing. A variable that takes its value from elsewhere, such as
a config map, ties nothing where no label states the value, and the environment of
the cluster is not put in its place.

A name Datadog would write in another way is not guessed at. It keeps lower-case
letters, digits and `_`, `-`, `:`, `.` and `/`, drops an underscore at either end,
writes several in a row as one, and cuts a service at 100 characters and a tag at
200 with its key.

### A name several workloads state

Datadog does not tell them apart. Where all carry one same application key, each
has the calls, says `Reported`, and each connection carries a note of how many
workloads state the name. Where they do not, or where the key of one is not known,
none is tied and each says so. A workload that states the name and is itself not
tied, because its labels disagree or its environment is not known, counts here.

The note is a new column of `vw_data_flows_current`, `observation_note`. It is no
part of the state, because the coverage counts the word `Reported` alone as whole.

### What Datadog does not say is said

- **When.** The answer covers the time asked about and names no day. Each day of
  the window is asked apart, the newest first, and the window stated is no longer
  than the days the service was listed in.
- **How often.** No count is given, so none is stated.
- **Nothing called.** A service listed without a call may call nothing, or may send
  no traces. Its workload says `Partly read`.
- **What it could not answer.** A refusal, a used-up rate, no answer, one that
  cannot be read or time that ran out is a reason on the workloads of that
  environment. It never reads as `Not reported` and never fails the source.

### Bounds

At most ten environments in an organisation, those most workloads state first; 900
seconds for all organisations, of which each has its share; two tries a question;
8 MiB an answer; a rate waited out for at most 60 seconds; three questions in a row
without an answer end the asking.

The time a question may take assumes that an answer, once it has begun, keeps
coming. One that trickles can outlast its 30 seconds, and the time limit of the
job ends it.

Of more than 200 destinations of a workload, those with a record are kept first,
because no count says which matter most.

## Consequences

- An architect sees what a Kubernetes application was seen to call beside what the
  CMDB records and the design declares.
- An application whose parts in a cloud said `Reported` can say `Partly reported`
  once its workloads are looked at, because one of them states no service. That is
  the more honest answer.
- Where labels are missing, the first result is the list of those workloads by
  application (Runbook 41).
- A service may also be stated by a workload the platform does not read: in a
  namespace an entry excludes, on a cluster that is not listed or that no
  organisation is named for, or a pod that no Deployment, StatefulSet, DaemonSet or
  CronJob made. The platform cannot see that the name is shared. The calls are then
  stated on the workloads it reads, without the note.
- A container may take all its variables from a config map or a secret (`envFrom`).
  The platform does not read what is in one, so it cannot see that a variable there
  names another service or environment than the label or the setting does.
- Datadog also lists databases, queues and outside addresses that send no traces,
  under names it takes from the calls to them. One may have the name a workload
  states, also a workload of another application. A connection to a workload whose
  service was not seen calling anything says so in its note.
- A call from a cluster of one organisation to one of another ends at an
  unidentified target: Datadog does not join them.
- Two shared names that call each other are a row for each pair of workloads.
- Machines and services without servers are not read here. The logs of their own
  cloud answer for them (ADR 0080, ADR 0087).

## This rests on a public beta

Datadog may change or withdraw the endpoint. **Once Datadog makes it generally
available and supported, the reader has to be rebuilt where needed and tested
again**, and this record gets a note with what was found.

## Not verified live

No Datadog organisation has been read. Every test runs on a stand-in written from
Datadog's documentation, read on 2026-12-28 and 2026-12-29. To be verified on a
live organisation:

- that a service access token with `apm_read` alone is accepted;
- that a single day is answered, back to the start of the window;
- how a service that sends no traces is listed;
- how a name the label holds in capitals is written;
- how databases, queues and outside hosts are named;
- the rate the endpoint allows;
- two organisations at once.

## Alternatives considered

- **Tie by a similar name, or by `app.kubernetes.io/name`.** Neither is a
  statement about a Datadog service. Rejected, as ADR 0074 does.
- **Ask every organisation for every workload.** `payments` in `prod` may stand in
  two accounts, and a call of one would land on a workload of the other. Rejected.
- **One request for the whole window.** It would state thirty days for a service
  seen on one. Rejected.
- **Say that a service without a call calls nothing.** A labelled database would be
  a wrong finding. Rejected until a live organisation shows how it is listed.
- **Partly read for a shared name.** The calls are the application's either way,
  and a blue and a green workload are usual. Rejected for the note.
- **Network monitoring, spans or metrics of Datadog.** They need wider scopes and
  hold addresses, users and query texts. Rejected.
- **An API key with an application key.** Two secrets, and the second may hold
  everything its owner may. Rejected for one token of one scope.

## References

- [Service Dependencies API](https://docs.datadoghq.com/api/latest/service-dependencies/)
- [Service access tokens](https://docs.datadoghq.com/account_management/service-access-tokens/)
- [Unified service tagging](https://docs.datadoghq.com/getting_started/tagging/unified_service_tagging/)
- [Inferred services](https://docs.datadoghq.com/tracing/services/inferred_services/)
- [Rate limits](https://docs.datadoghq.com/api/latest/rate-limits/)
