# 0076. Say where an application runs and what is exposed, and never call unread closed

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

An architecture review asks where an application runs and what of it is
exposed to the internet. The connectors read most of the answer, and the
curated data lost it before the Gold layer. The offline review (ADR 0071)
listed three facts of the question as gaps:

- An architecture file says which node each element is deployed on. The fact
  is staged on the element and becomes a `CONNECTS` relationship, like any
  connection.
- The run compares a Kubernetes cluster's nodes with the cloud inventory and
  writes what it found on the cluster's record, for Ardoq alone. To the
  curated data the cluster and its cloud resource were two unrelated things.
- The exposure assessment (ADR 0049) writes its conclusion on each cloud
  record, for Ardoq alone, and kept no address. An ingress's host names stay
  on its staged record.

The danger of answering the second half is a wrong "not exposed". The
assessment runs only when asked for, reads some kinds of resource, and often
cannot tell. A view that showed its conclusions and left the rest blank
would read as closed.

## Decision

### Five Gold views over staged facts

`canonical/hosting_exposure_views.py` builds five views with the other Gold
views, from the statements of `canonical/hosting_exposure_sql.py`. They own
no table, add no job and call no source.

| View | Holds | For |
|---|---|---|
| `vw_hosting_current` | Each resource an application runs on: kind, provider, account, region or site, cluster and namespace, whether it is managed as code | the exposure readers |
| `vw_hosting_links_current` | What the run concluded between two sources: the cloud resource a cluster is, the machines it runs on, the cloud resource behind a resource managed as code | every consumer |
| `vw_internet_exposure_current` | Each resource with its status, the reason and one word for how it is known, the address, host names and rule details | the exposure readers |
| `vw_identity_privilege_current` | The identities tied to an application, with the level their source gives them | the exposure readers |
| `vw_application_hosting_exposure_current` | Each Business Application once: how much is known of where it runs and whether the internet reaches any of it | every consumer |

Every row names its basis (`declared` or `observed`), its source and its
batch.

### One rules file

`hosting_exposure/rules.json` holds what a site may change: the relationship
types that lead to where an application runs with the basis of each, the
sources of running resources in the order one speaks for a shared resource,
what each provider calls its account, the reasons of exposure in order, the
suffixes of an internal host name, the privilege levels, the identity
sources and the kinds of their records that are no identity.
`hosting_exposure/rules.py` checks it when read and refuses it by name: a
list of running sources that names none, among the rest. A word with a quote
or a backslash never reaches a statement.

### Where an application runs

A row is the other end of a `SUPPORTED_BY`, `RUNS_ON` or `REALIZED_BY`
relationship of a Business Application that is a record of a running source,
or the node an architecture file deploys a part of the application on. The
second is `DEPLOYED_IN`, `declared`, read from the staged `deployedOn` of the
architecture source's newest batch.

"Deployed in" is a fact of the view and not a relationship type. A
relationship's ID hashes its type (ADR 0074), so typing it would retire the
plain connection and change what Ardoq is sent.

The account is read from the ID the provider gives the resource, and only
from an ID of the provider's form:

| Provider | Read from | An account when |
|---|---|---|
| Azure | The resource ID | It begins `/subscriptions/<subscription>/` |
| AWS | The ARN | It begins `arn:<partition>:<service>:<region>:` and twelve digits follow |
| Google Cloud | The full resource name | It begins `//<service>/projects/<project>/`, the project an ID or a number in lower case and never the `-` that stands for any project |
| OCI | The compartment of the record | The whole of it is the OCID of a compartment or of the tenancy, `ocid1.<type>.<realm>.[region][.future use].<unique ID>` |

Anything else is `Not reported`, and no text of an ID of another form is
shown as an account. An ARN need not name an account (AWS, "Identify AWS
resources with Amazon Resource Names": some omit the Region, the account ID
or both), and not every record has one: of what the AWS connector reads, a
bucket's ARN names none and an EC2 instance is read without an ARN, so both
say `Not reported`; a database instance, a function, a container cluster
and service, a load balancer, a table, a queue, a registry and a Kubernetes
cluster carry an ARN with the account.

A value no source gave is `Not reported`. Nothing is guessed. A record tied
to the application that no running source reports, such as an identity or a
repository, is no place it runs.

The summary says `None found` of where an application runs only when every
running source the deployment uses was read in the newest run. A source is
in use when its newest batch holds a record that is no application, so the
CMDB counts by its servers and not by the applications it lists. With none
read the status is `Not read`; with some, `Partly read`; and
`hosting_sources_read` names the sources that were, as the flow coverage
names its own (ADR 0074).

The newest run here is the newest run that read a running source: the
highest batch among the running sources. A later run that stages no running
source at all, a run of other sources alone or one in which every running
source failed together, leaves no batch of theirs, so the status keeps the
answer of the run before it. That is a limit of a view over staged batches.
The status says what the last reading of the running sources found, and
`last_seen_batch_id` beside it and the age of the data say how old that
reading is.

### The links the run already found

The run's own conclusion is read from the cluster's and the managed
resource's staged record and shown in the run's words. A cluster is always
listed; one the run never compared says `Not read`. A status that is none
of the run's words is shown as `Not recognised`: the text of a record is
never shown as a status. The cloud resource a cluster is, is named only
where the status is one that confirms a managed cluster, the run stamped
the name of that cluster and exactly one managed cluster of that provider
has the name. The views do no comparison of their own.

### Exposed, and three ways of not saying so

| Status | Says |
|---|---|
| `Internet exposed` | The assessment found the internet reaches the resource, or an ingress publishes a public host name |
| `None found` | The resource was assessed and nothing lets the internet in |
| `Not reported` | It was assessed, and the source's answer does not say |
| `Not read` | Nothing assessed it |

Only `None found` says anything was found closed, and only of what the
assessment reads. An application takes the least that is known of any of its
resources: `Internet exposed` when one is; else `Not read` when one was not
assessed or none is known; else `Not reported`; `None found` only when every
one was assessed and found closed. The counts of each are beside the status.

An exposed row carries the reason of the first rule it fits and one word:
`Stated` when a setting or a record of the provider says so, `Inferred` when
it is concluded from a rule, a path or a host name.

An ingress is taken for exposed, `Inferred`, when it publishes a host name
with a dot that does not end as an internal one does. A name is judged in
lower case, and its ending is compared as text, with or without the full
stop that ends a whole name. A host that holds a space, a line break or
anything else outside printable ASCII is never judged internal: with those
taken out it could end as an internal name it is not (`attacker.com .corp`),
so it is taken for public wherever anything of it is left, the cautious
answer. A pattern's end of text is not the same place on DuckDB and on a
warehouse when a line break ends the text, so none is used there, and a
host with a line break at its end reads public on both. A service of type load balancer is `Not reported` and names its
reason, the one row that is not exposed and has one: whether its address is
public is not read.

### One address is kept

The exposure assessment now keeps the address of a public address resource,
where the Azure or the Google Cloud inventory gives one, in the extra field
`exposure_public_address`, at most 45 characters, on that record alone. Only
one whole address is kept: an address with a zone (`fe80::1%eth0`) is
refused, since what follows the mark is any text and no public address has
one. It is outside the attribute registry, so no Ardoq field is named for it
and the mapper sends none. No other address is kept. ADR 0049 carries a note.

### Privilege is not exposure

What an identity may do is in `vw_identity_privilege_current` alone: each
identity tied to an application by its key, by a grant its source lists on a
resource of the application, or by a resource of the application running as
it. It is in no view of exposure and no count of the summary.

A grant is a row of `vw_permitted_access_current` (ADR 0074) and nothing
else. An identity source connects records for other reasons: a registration
to the API it asks a permission of, a policy to what it is scoped to, a user
to a group. None of those permits anything, and none is a row. Entra ID, AWS
IAM and Google Cloud identity list grants; OCI identity lists none, so its
identities are tied by key or, for a dynamic group the link step found a
resource of the application to run as, by that resource, and never by a
grant.

A record of an identity source is an identity when its source gave it a
kind, and the kind is none of those the rules file names as a definition or
a policy: an app registration and an OCI policy. A tenant, a policy of
conditional access and an API carry no kind and are no rows.

### Who reads what

The hosting detail holds the account a resource is in, the exposure detail
addresses and host names, the privilege detail identities: the three are
granted as the exposure views are and are in no Genie space. The summary and
the links hold none of those and are granted to every consumer; they are
objects of the review board's space, with joins to the entities they name
and two sample questions. How to read the three absences is in the comments
of the views and their columns and in one sentence of the board's text
instruction, beside one for how an application is built (ADR 0075). The
instruction had fewer than 60 characters left of the 2,000 the generator
allowed it. That bound was the generator's own: the Azure Databricks
documentation ("Use the Genie Agents API", size and length limits) allows a
space one text instruction of strings of at most 25,000 characters each, and
asks only that instructions be few and concise, since their tokens count
against the space. The bound is now 2,500 characters, which holds the two
sentences and keeps the instruction short.

Every new column is classified for masking within the approved list: entity
IDs and the account as IDs, the cluster, the namespace, the host names, the
entry points and the path as names, the addresses as addresses, the
privilege reason as text. The path is masked whole because it is made of
names, those of the entry points beside it among them: masked as text it
showed a reader outside the group the names its neighbour hid. What one
column of a row masks no other column of the row shows, and a test reads
every row of the five views for it.

The attribute `exposure_path` of the same file stays `text`. That entry
says how the Ardoq field is sent to a masked development or test
environment (ADR 0061), where the engine masks a text with the names of the
record's tree in hand and replaces each inside it with its pseudonym. A
masked view has only the cell, so there the path is masked whole.

### No flag

The views are always built and show what the model holds. A fact a product
flag keeps the run from stamping is absent, and the view says `Not read`.

### Ardoq is sent nothing new

No component, reference, field or report is added. The offline review's
requests equal the recorded ones, and a run that keeps the address sends the
bytes of a run that keeps none.

## What is read, and what stays a gap

| Source | Carried into the views |
|---|---|
| Architecture file | The nodes each element is deployed on |
| Azure, AWS, Google Cloud, OCI | Kind, region, the account from the provider's ID; the assessment's status, role, path, entry points, open ports and source range; the address of an Azure or Google Cloud public address |
| Kubernetes | Cluster, namespace, ingress host names, services of type load balancer; what the run found the cluster stands on |
| Terraform state | The cloud resource behind a managed resource; whether a cloud resource is managed as code |
| VMware, Ansible, ServiceNow | Site, host cluster, whether in use; the servers an application runs on |
| Entra ID, AWS IAM, Google Cloud identity, OCI identity | Kind, level, the reason of a high level, what ties the identity to an application |

| Gap | Why |
|---|---|
| Rule sets, attachments and the internet as rows | The assessment stages its conclusion, not the rules it read |
| The address of an AWS or OCI public address, and any other address | Not in the answers the assessment uses; not kept |
| Whether a load balancer service's address is public | Not read |
| The account of an AWS bucket or EC2 instance | Its ARN names none, or it is read without one |
| What an OCI group or user is granted | The source lists no grants |
| A cluster or a managed resource on VMware and its machine | Matched by BIOS UUID in the run; no ID is staged that the views can join |
| The Azure resource an Entra ID identity may act on; the AWS or OCI resource that runs as a role or a group | Read for the level or by application, not staged as pairs |
| Two managed clusters of one name | Neither is taken |
| Anything of a run with the product flag off | Not stamped: `Not read` |

## Consequences

- The offline review answers "deployed in" and the ingress's host. It
  answers 27 facts, 2 partly and 2 missing of 31, with four known gaps. Its
  run, its records and its recorded requests are unchanged. The cluster link
  and the public address stay gaps of that run because it reads neither; a
  second run of the same estate with the two readings on holds every fact of
  the question.
- A reviewer reads `Not read` for most resources of an estate that does not
  run the exposure assessment. That is the honest answer.
- The exposure assessment keeps an address where it kept none. It is masked
  outside production and granted as the exposure views are.
- The views depend on the names of the fields the run stamps on a cluster, a
  managed resource and an identity. A test of each fails if one is renamed.

### Verified, and not

- **Verified offline**: everything, on the DuckDB model and against the
  Ardoq stand-in. One condition of the exposure rules, of the absence
  states, of the account forms, of the host names, of the grants and of the
  cluster's status was changed at a time, and a test failed for each. The
  mapper's payload for a record that carries the public address, a canonical
  address and the grants of an identity holds none of them.
- **Not verified**: the views on a SQL warehouse, the judging of a host
  name and of an account there included, which rests on the documented
  behaviour of its patterns; the address a real Azure or
  Google Cloud inventory gives; the links of a real cluster; the internal
  host suffixes against a real estate; the Genie space's answers.

## Alternatives considered

- **A relationship type for "deployed in".** It changes relationship IDs and
  what Ardoq is sent. Rejected.
- **One "Unknown" in place of three absences.** It hides whether anybody
  looked. Rejected.
- **Blank where nothing was read.** A blank reads as closed. Rejected.
- **A score that adds privilege to exposure.** Two different statements.
  Rejected.
- **Resolve an ingress's host name.** A probe. Rejected.
- **Compare the cluster with the inventory in SQL.** The run already did;
  two comparisons would disagree one day. Rejected.
- **An attribute of the registry for the address.** It would be an Ardoq
  field. Rejected.
- **Switch the two readings on in the offline review.** It changes the
  recorded requests for a fact about views. Rejected for a second run.
- **A flag on the views.** The board's space would name objects that do not
  exist (ADR 0074). Rejected.

## Note, 2026-12-26: the statements of the five views ran on a SQL warehouse

`tests/test_sql_on_both_backends.py` ran whole on a Databricks SQL warehouse
on 2026-12-26, at commit `ad409cc8`: 177 passed with 111,508 subtests in
1 hour 59 minutes 31 seconds, on DuckDB and on the warehouse alike. Only
documents changed after that commit. The views, with the judging of a host
name and of an account, are therefore verified there, where "Verified, and
not" above lists them as not verified. That is evidence for the SQL only:
the address a real Azure or Google Cloud inventory gives, the links of a
real cluster, the internal host suffixes against a real estate and the
answers of the Genie space stay unverified. No decision of this record
changes.

## Note, 2026-12-27: the address of a load balancer service is read (ADR 0083)

The table of gaps above says that it is not read whether the address of a load
balancer service is public. ADR 0083 reads it from the status of the service: a
public address makes the service `Internet exposed` and `Stated`, internal ones
alone `None found`, and no address, a host name or a public address open to named
ranges alone `Not reported`. The address itself is not kept. The reason and the
word of evidence of a service that is not exposed are now empty, as they are for
every other resource. The other decisions of this record are unchanged.
