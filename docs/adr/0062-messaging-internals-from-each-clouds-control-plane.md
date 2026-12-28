# 0062. Read the internals of messaging services from each cloud's control plane

- **Status:** Accepted
- **Date:** 2026-12-20

## Context

The cloud sources list an Event Hubs namespace, an SQS queue or a Pub/Sub topic
as one more resource. They say nothing of what is inside a namespace, of which
consumer takes from which stream, of where a subscription sends or of where
failed messages go. An architect who asks how an application's events travel,
or which topic nothing reads, has no answer in the model.

Each cloud keeps that in its control plane, and each says it differently.
Azure Resource Graph returns a namespace and none of its event hubs, consumer
groups, queues, topics or subscriptions; those are listings under the namespace
in Resource Manager. AWS Cloud Control lists a stream or a topic as a resource
type, and lists a stream's registered consumers and a cluster's topics only
under the resource that holds them. Google Cloud's Cloud Asset Inventory already
returns the whole document of a Pub/Sub topic, subscription and schema with the
asset. Oracle Cloud's resource search names a stream and returns nothing of it.

The data plane of each service holds what must never be read: the messages,
and the keys and connection strings that let a client read them.

Every name below was read from the provider's documentation and then run
against test resources on 2026-12-20, as the identities the sources sign in
as. What could not be run is listed under "Not verified".

## Decision

Behind `feature.messaging_internals.enabled`, off by default, the Azure, AWS,
GCP and OCI sources say what is inside their messaging and streaming services,
from the control plane only, and one stamp links each tree.

### One rules file, one vocabulary

`src/ardoq_sync/messaging/rules.json` names every resource type read, what it
is called, which part it plays and which property each field is read from. A
kind is one of a small vocabulary used in every cloud (`Namespace`, `Kafka
cluster`, `Stream pool`, `Connect harness`, `Event hub`, `Stream`, `Topic`,
`Kafka topic`, `Queue`, `Delivery stream`, `Consumer group`, `Registered
consumer`, `Subscription`, `Event source mapping`, `Schema`, `Schema group`),
and plays one of four parts: it holds
channels (`Message Broker`), carries messages (`Message Channel`), takes them
(`Message Consumer`) or says their shape (`Message Schema`). Twenty-seven
fields, `Messaging_*`, mean the same thing in every cloud. A change of what is
read is a change of the rules file, which is parsed strictly. An unknown key
at any level, a type the model does not name, a kind outside the vocabulary,
an api-version that is not a date and a true or false that is neither are
refused. So is any path or listing whose name says it may hold a key, a
connection string, a password, a token or a credential, however it is cased
or joined, and the request that answers with keys. A property or listing
named `key` or `keys` is refused whatever is read under it, and so is a label
that names a secret. The listing `authorizationRules` is read by a summary of
each rule's name and rights and by nothing else: not as resources of the
tree, not by a field or a link, and not with any other part. A property named like an
endpoint, a URL, a user name or a passphrase may be read only under a guard:
by a link that keeps its host alone or takes it only when it is an ARN, or by
a field that says whether there is one and never what it is. A file that
drops such a guard, or that would keep such a property on the node while a
link guards it, is refused. That no secret is read is held by the parser, not
by what the file happens to say.

### What is read, and how

- **Azure.** For each Event Hubs and Service Bus namespace Resource Graph
  listed, GET listings under it in Resource Manager, with the credential of the
  inventory: event hubs, their consumer groups, schema groups; queues, topics,
  their subscriptions; and, as one text on the resource that holds them, the
  names and rights of authorization rules, the geo-recovery pairing, the
  network rule set (its default action, how many IP and virtual-network rules
  it holds, public network access and whether trusted services pass, and
  never an address) and, for an Event Hubs namespace of the `Premium` or
  `Dedicated` tier, its application groups by name with the names of their
  throttling policies, never the client identifier of a group. The
  namespace's own document comes from one listing for each subscription and
  service, and for Event Hubs says each region the namespace is replicated in
  (api-version `2026-01-01`, the first stable one that answers it). Resource
  Manager is asked on the public cloud's host, which is not a setting: a
  sovereign cloud's namespaces say `Not reported`. A namespace's ID is
  taken apart against the shape Resource Graph gives it and the naming rules
  Azure states for each segment (Microsoft Learn, "Naming rules and
  restrictions for Azure resources", read 2026-12-21): a resource group is 1
  to 90 letters or digits of any script, underscores, hyphens, periods and
  parentheses, and does not end with a period; a namespace is 6 to 50
  letters, digits and hyphens. Each segment, and each name, is
  percent-encoded into the path, so a resource group named beyond ASCII is
  read (Resource Manager answered such a group's listings by the encoded name
  on 2026-12-21), and the subscription is asked for in lower case. An ID of
  another shape is not read, and every kind it would hold is named unread.
  What a namespace holds is named as its resource ID ends, with each listing
  it is in (`namespace/eventhubs/hub/consumergroups/group`,
  `namespace/queues/queue`). A consumer group called `$Default` is in every
  event hub, a schema group may be called as an event hub is, and a queue
  `a/b` as the subscription `b` of topic `a`, so any shorter name could be
  shared and the push would rename one of them. A topic's subscriptions alone
  are written `subscription` in a name (`namespace/topics/topic/subscription/name`),
  as what follows `subscriptions/` is how an Azure subscription's ID is
  written (see "In a masked environment"); the resource ID, which is the key,
  keeps `subscriptions`. Only a topic whose own name holds
  `/subscription/` can then share a name with another topic's subscription,
  and the tree tells the two apart as it does any two components of one name.
  A name longer than 250 characters, the bound the
  tree puts on any name, is cut and ends in a digest of the resource's ID, so
  it is the same on every run. Ardoq's own limit on a component's name is not
  verified: its public REST API reference (version 2, read 2026-12-20) gives
  the name of a component no maximum length, and no push of a name that long
  was tried. An entity a queue or
  subscription forwards to is documented as its name ("Queue/Topic name to
  forward the messages", Microsoft.ServiceBus namespaces/queues template
  reference) and was a name when read live; were it a URL, its path alone is
  taken as the name. Service Bus is included because it is read by
  the same listings at no further cost.
- **AWS.** Seven resource types join the Cloud Control listing, and two are
  listed once for each stream or cluster read, with a resource model that names
  it. SQS queues were listed already; SNS is included because a topic and its
  subscriptions are the same shape of question. An MSK topic is read only
  through Cloud Control's own type; the sync opens no connection to a broker.
  Topics are asked for of provisioned clusters alone: Amazon MSK's topic
  requests are "not available for MSK Serverless clusters" and need Apache
  Kafka 3.6.0 or later on a cluster that is active (Amazon MSK Developer
  Guide, "Topic Operations", read 2026-12-20). A cluster that does not answer
  leaves the type unread and the next cluster is asked; after three that do
  not, no more are.
  A subscription nobody confirmed is listed under an identifier that is not
  its own and cannot be read by it, so a type may say which prefix an
  identifier has, and anything else is passed over.
- **Google Cloud Pub/Sub Lite is not read.** Google closed it to new customers
  on 2024-09-24 and turns it down on 2027-01-31, and names Pub/Sub and Managed
  Service for Apache Kafka, both read here, as where to move
  (`https://docs.cloud.google.com/pubsub/lite/docs`, read 2026-12-20). A
  reader for a service with weeks to live would be removed before it was
  used.
- **Google Cloud.** From the document the search page already holds. No request
  is added.
- **Oracle Cloud.** The search returns no document of a stream and does not
  name a stream pool. The Streaming administration API is asked for each
  stream the search found, for the pools of the tenancy and of each
  compartment the search named, and for each pool. A stream says its
  partitions, its retention and its pool; a pool whether it is private, whose
  key encrypts it and that it answers Kafka clients. Of a pool's document the
  key's identifier, the bootstrap servers and the subnet are not kept. The
  client is signed as the search is and is made only with the flag on. A
  queue, a connect harness and a notification topic or subscription say what
  they are and no more.

### Never a message, a key or a connection string

No request goes to a data plane; Oracle Cloud's reader holds a client of the
administration API alone, which has no request that opens a cursor. The Azure request that returns keys is a POST
the reader does not make; listing authorization rules returns names and rights.
A summary is built from the named parts of a row alone, so a key a listing did
return could not reach a node. A push endpoint is kept as its host, since its
path and query may hold a token. An SNS endpoint is a target only when it is an
ARN, so the address or telephone number of a person is never a target, and it
is kept among the properties of the node, which are staged to the catalogue
whole, only when it is an ARN too: an email address, a telephone number or a
URL with a token in it is dropped where the document is read. An endpoint
that is kept holds the account ID its ARN holds, as every ARN of the
inventory does. Every other
property of the types this feature adds that could hold a secret (a delivery
stream's HTTP endpoint and its access key, a Splunk token, a Redshift
password, a mapping's bootstrap servers) is nested in the document, and
nested properties are never kept on a node. A schema says its type and never
its definition.

### Links use the reference the model has

A resource names another by the ID the inventory already keys resources with:
an Azure resource ID, an ARN, a Cloud Asset name. The stamp matches those to
the nodes of the same tree and draws `connects` references the way messages
pass: from what holds or feeds a thing to the thing, and on to where it sends,
its dead-letter target and its schema. No reference type is added: `connects`
is what a cloud tree already uses between resources, and a new type would have
to be created in every workspace before a flow could be drawn. A name the tree
does not hold stays a name in a field and makes no reference. A Pub/Sub
subscription names the BigQuery table it writes to as `project.dataset.table`,
as Pub/Sub documents it, or in the older form `project:dataset.table`; either
is matched by the table's Cloud Asset name and, where the tree does not hold
the table, shown by its resource path, `projects/<project>/datasets/<dataset>/tables/<table>`,
as Cloud Asset Inventory names it. A table written in neither form makes no
reference and shows nothing.

### A gap is said only when it is known

`Messaging_Attention` says `No consumer` on a channel whose every consumer is a
resource listed under it (a Service Bus topic) when none was read. It says
`No consumer recorded` where none was named and that is not the whole answer:
on a channel whose control plane names only some consumers (an event hub, a
Kinesis stream), where a client that only connects is invisible, and on a
Pub/Sub or SNS topic, whose subscription may be held in another project or
account that the read of this one does not list. Only `No consumer` is
broadcast, and only for a cloud that has such a kind. A queue's readers are
never resources, so a queue says neither. A resource without a dead-letter
target says so, unless it is itself one.

`Messaging_Consumer_Count` is written only when it is the count: the channel
was read whole and so was every kind that could take from it. Consumers found
while something was not read are linked, and are not counted: a lower bound
is not shown as a count.

Nothing is said to be missing while what could show it was not read; the
resource says `Not reported` instead:

- a channel, while a kind that could take from it was not listed (a consumer,
  or a delivery stream, which takes from a stream as a consumer does), or while
  a consumer was listed without its document, so that what it takes from is
  not known;
- a channel without a dead-letter target, while a kind that names dead-letter
  targets was not listed: it may be the target;
- any resource none of whose internals were read, which was judged on
  nothing. An AWS resource whose own read answered with nothing (it is gone
  since the listing, or the answer was empty or no document) is one.

A channel whose every consumer is a resource of its own service looks at that
service's kinds alone, so an SNS topic is judged though Kinesis is refused; a
channel that names only some of its consumers looks at every kind. A type AWS
refused in one region is unread under that region's root alone
(`unread_resource_types_by_root`, ADR 0060): a channel of another region is
judged as ever. A field that names another resource says the name it is
pushed under, which differs from its own where two resources of a tree share
one. `Messaging_Read_Status` says `Read`, `Partly read` or `Not reported` on
every resource.

### A refusal costs the feature, never the source

A messaging type Cloud Control refuses, or a listing Resource Manager refuses
or fails, is logged with a sanitized reason, named among the source's unread
resource types so that nothing of it is taken for deleted, and reported as not
read. AWS names such a type under the root of the region it was refused in
and under no other, so what is gone from a region that listed the type whole
is taken for gone and deleted after the grace period, as with the flag off,
while what the refusing region holds of it is spared (ADR 0060 places each
component by the sync's own records). AWS warns once for each type in each
region; Azure warns for each
listing that is refused, so once for each namespace or event hub the listing
is under. Any failure of a type listed only for this feature is treated so,
whatever its code: with the flag on, the inventory is never worse than with it
off. Without a credential for Resource Manager every kind inside a namespace
is named unread.

Every read is bounded, and what a bound cuts is named unread and warned of,
never left out in silence:

| Source | Bound of one run |
| --- | --- |
| Azure | 5,000 listings; 20,000 resources inside namespaces. A resource whose listing is cut says `Partly read`. |
| AWS | In each region, 5,000 reads of a messaging resource by its identifier (each resource costs one), 2,000 resources a nested type is listed under, and 3 of them that do not answer. Once the reads are spent a nested type is not listed. The inventory's own types are not counted. |
| Oracle Cloud | 5,000 requests; 100 pages and 5,000 pools. |

Azure and Oracle Cloud name their unread resource types for the whole source,
as each reads one tree; AWS names each under the root of the region it was
not read in. A type AWS refused in one region has its components of that
region kept, and its channels there say `Not reported`, until the region lists
it again; another region's components of it are deleted after the grace period
once gone, and its channels are judged. A deletion in the refusing region is
then late by the runs the refusal lasts, and is never lost. What a resource
kept as listed holds is named unread in its region too: a stream or a cluster
whose own read answered with nothing names none of the properties its
consumers or topics are listed by, so the nested type is unread there and
none of it is taken for deleted. So is a resource a listing holds and the
tree cannot make one of: an Azure row without a name, or with one no path
holds, leaves its listing not whole and its kind and what is under it unread,
and an Oracle Cloud stream pool listed without its identifier leaves the pool
type unread, each with a warning. Whatever the flags, a resource Resource
Graph lists without an ID, which the Azure tree has always passed over, names
its type unread for the Azure source, in every case the read gives it, and the
warning names the first 20 such types. One without a type either cannot be
told apart from any resource of the source, even of a type nothing else in
the read names, so the connector counts it (`untyped_resources`) and, for
that run, the tree stage takes every type the source holds in its tree, its
last Bronze copy or Ardoq for unread: Ardoq and Bronze keep what the tree
lacks, marked as not read, no orphan mark is added or comes due, the mark of
a name the tree holds again is dropped as on any run while that of a name
still missing keeps its date, what the deletion breaker last held back stays
on record, no reference the source owns is removed, none of its threat links
is reconciled, and no channel is judged on a consumer of any kind the rules
name. The run says so once for the source, with how many such resources the
read held, since when a read has held one and how many components it keeps
(`sync.read.held`), and names no type it holds for that alone among the
kinds it could not list. The next read that names a type for everything
clears it. For a source that says it names its types in no set case
(`case_insensitive_types`), which Azure alone does since Resource Graph does
not promise the case of a type, the aligner, the carry of a kind's last read,
the Bronze copy, the run's state and the threat links match an unread type
whatever its case; for every other source two types that differ in case alone
stay two types, as before. A record this run read again is never held back
for a value Bronze replaced in its last copy. A threat link to a component of
a type its cloud could not list is kept, as the component is.

A kind whose link may name a resource of another region is unread under every
root where it is unread under any, for what that link could name; the rules
file says so of the link (`anyRegion`). AWS documents that an SQS queue's
dead-letter queue and an SNS subscription's must be in the same account and
region as the resource that names them (Amazon SQS Developer Guide, "Using
dead-letter queues in Amazon SQS"; Amazon SNS Developer Guide, "Amazon SNS
dead-letter queues"), and that a Lambda function and the SQS queue it reads
must be in the same region (AWS Lambda Developer Guide, "Tutorial: Using a
cross-account Amazon SQS queue as an event source"). It states no such rule
for an event source mapping's on-failure destination, and its example sends
one from a stream in `us-east-2` to a queue in `us-east-1` (AWS Lambda
Developer Guide, "Retain discarded batch records for a Kinesis Data Streams
event source in Lambda"; each read on 2026-12-21). So an event source mapping
AWS refused in one region, or listed there without its document, leaves no
queue of any region said to lack a dead-letter target, while a refused
subscription leaves its own region's queues alone unjudged. A resource of any
kind listed without its document is, for what it would name, as a kind that
was not listed, under its own root. Only a link a judgement reads by region
may say `anyRegion`: what a consumer takes by (`consumes`, `source`) and what
names a dead-letter target; the parser refuses it on any other link, where it
would change nothing.

An Oracle Cloud reader that may list a pool and not read it says what the
listing says and `Partly read`; one that may not list the pools of a
compartment names the kind unread.

### Off means as before

With the flag off no request is added and no node carries a field. The type
registry's defaults for the messaging types are withheld, so a namespace, a
queue or a topic the inventory already lists keeps the component type it had;
a second list of gated defaults, of type registry keys, does this beside the
list of gated fields. An entry an operator published stays the operator's.

### Ardoq and the catalogue

The internals are switched on in the blueprint as the product `messaging`
(ADR 0032). With it on, each cloud's workspace gains the component types of the
parts its cloud has, the fields, the report "Messaging Flows and Gaps", two
charts and the broadcasts its cloud can answer ("Topic with no consumer" for
Azure alone; "Consumer with no dead-letter target" for AWS and Google Cloud,
as Service Bus keeps a dead-letter queue for every entity and Oracle Cloud's
kinds say nothing of one); the viewpoint "Application Messaging Flows" goes
from a business application through its brokers and channels to their
consumers. The application integration use case gains the clouds' workspaces
and the reports; no use case is added. The Gold view `vw_messaging_current`
holds the same fields for each cloud's newest batch, open to the readers of the
other shared views.

### In a masked environment

A development or test environment is sent what ADR 0061 masks, and the
classification file names each messaging field. A namespace, a Kafka cluster
and a stream pool are each a broker's host name, so their names are masked as
every cloud resource's name is. A queue, a topic, a stream, a subscription, a
consumer group and a schema are no approved kind: their names are text and
read as they are named, less any masked name of the tree and any value of an
approved kind they hold, so an event hub reads
`masked-<digits>/eventhubs/orders` under its masked namespace and a Service
Bus topic's subscription `masked-<digits>/topics/events/subscription/audit`.
A name of a channel or a consumer that holds such a value loses it as any text
does: an SNS subscription is named by its ARN, which keeps its region and its
topic and loses its account and its UUID, each replaced by a keyed value of
the same shape, and a Lambda event source mapping, named by its UUID, shows
another UUID, the same on every run. The names of these types are text
whenever masking is on, whether `feature.messaging_internals.enabled` is on or
off: the classification file sets them by the cloud source and the type, and
the cloud sources sync an SQS queue, a Pub/Sub topic, subscription and
schema, and an Oracle Cloud stream, queue and notification topic with the flag
off too, which therefore read as text. A component a masked environment
already holds under the whole pseudonym of its name, pushed before its type
read as text, is found under that pseudonym and keeps it; one pushed anew
reads as text. An Oracle Cloud notification subscription is not text: its
name is masked whole, as Oracle Cloud's names are, because Search may name a
subscription by its endpoint (not verified), and text keeps the path and the
query of a URL, where a token may be.

The fields that name another resource (`messaging_parent`, `messaging_source`,
`messaging_delivery_target`, `messaging_dead_letter_target`) are text too,
which replaces a masked name of the tree, a host, an ARN's account and a Google
Cloud project in a resource path. A BigQuery table the tree does not hold is
shown by its resource path for that reason: written as `project.dataset.table`
it holds its project where no pattern finds one. A domain-scoped project, the
older form `example.com:name`, is a limit in that path as in any Google Cloud
resource path, and the patterns are not widened for it: the name after its
colon is kept (`masked-<digits>.com:name`), and where the domain's first label
has fewer than six characters, which is no project ID to the patterns, the
whole project is kept (`acme.com:payments-prod`, `corp.example:payments`). The access rules, the
application groups and the schema are text; a geo-recovery pairing names an
alias and a partner namespace, both host names, and is masked whole. Every
other field is a count or a word of the rules file's vocabulary and is plain.
A view holds no tree, so `vw_messaging_current` masks the four fields that
name a resource and the pairing whole, as it masks `resource_name`, and one
name shows one pseudonym in either column.

## Consequences

- An architect sees how events travel through an application and which
  channel nothing reads, in the same words for four clouds.
- The AWS reader needs read actions it may not have, and the shipped
  least-privilege policy gains them. Until they are granted, or while a
  service control policy of the organisation denies them, the types say
  `Not reported` and nothing else changes.
- A cluster's topics need `kafka-cluster:Connect` and two describe actions.
  `Connect` is not a read by its name: Cloud Control lists topics through the
  cluster's own API, which answers no identity that may not connect. It is
  part of the standard reader, in a statement of its own, with no action that
  reads or writes a message, alters a topic or joins a group.
- The Oracle Cloud reader's group needs `read streams` and `read
  stream-pools`, which grant the two get requests and neither producing nor
  consuming; those are granted at `use`.
- **Switching the flag on changes the component type of resources Ardoq
  already holds.** A namespace, a queue, a topic and a stream the cloud
  sources already sync become one of the four types on the first run whose
  workspace model holds that type. A report, viewpoint or broadcast that
  selects them by the old type must change with the flag. Until the model
  holds it, each keeps the type it had, through the mapper's choice of the
  first `TYPE_REGISTRY` key whose type the model holds (ADR 0060), and each
  build warns once for each type passed over; none falls to the fallback
  type.
- In AWS each messaging resource is read once more by its identifier, as the
  listing returns the identifier alone: at most 5,000 such reads in a region
  in one run. An account with more messaging resources than that in one
  region has the types past the bound named unread on every run, and their
  channels say `Not reported`.
- A Pub/Sub or SNS topic nothing subscribes to is not broadcast: it says `No
  consumer recorded`, which the report and the chart show.
- An Azure run makes about three requests for each namespace and two for each
  event hub and topic; a namespace of thousands of entities is read in pages
  and stops at the bound.
- Changing which component type a resource takes renames nothing in the
  model: its node keeps its ID and its name. That Ardoq changes the type of a
  component it already holds in place, keeping the component's ID, is the
  intent and is not verified (see below).

## Not verified

- Kinesis, Firehose and MSK through Cloud Control: read from the
  CloudFormation registry's schemas. A service control policy of the test
  account's organisation denies their list actions to every identity, which
  was itself run and survived. Lambda's event source mappings were listed
  live, empty; their properties are from the schema.
- MSK clusters and topics, and Google Cloud Managed Service for Apache Kafka:
  from documentation only.
- A geo-recovery pairing's properties, a second replica region, an
  application group and its policies (each needs a `Premium` namespace), a
  BigQuery or Cloud Storage subscription: from documentation only. A
  BigQuery table written `project:dataset.table` is read as well, though
  Pub/Sub documents the form with a period alone.
- What Oracle Cloud's Search gives as a notification subscription's display
  name: none was read live. Were it the endpoint, the component would be
  named by it, as the inventory names any resource by its display name.
- An Oracle Cloud stream pool that is private or holds a customer's key: from
  the SDK's models. The public pool Oracle makes for a stream was read live.
- The component types, fields, report and viewpoint in a live Ardoq tenant,
  and that a component Ardoq already holds takes its new type in place.
- Which subscriptions Cloud Control lists for a topic another account
  subscribes to. `ListSubscriptions` answers with "the requester's
  subscriptions", which is why an SNS topic says `No consumer recorded`.

## Notes

- **2026-12-28.** Kinesis streams and consumers, Firehose delivery streams,
  Lambda event source mappings and Amazon MSK's provisioned clusters, serverless
  clusters and topics were read live, as the read-only identity, and agreed with
  what AWS says of them. The two entries about them under "Not verified" no
  longer hold; Google Cloud's Managed Service for Apache Kafka is still read from
  its documentation alone.
