# 0063. Read OpenShift through the Kubernetes source, from documentation, and never a route's key

- **Status:** Accepted
- **Date:** 2026-12-20

## Context

ADR 0036 reads the applications of a Kubernetes cluster of any flavour, and
ADR 0052 says what each cluster runs on and ties it to its cloud's inventory.
An OpenShift cluster answered both as a plain Kubernetes cluster. Its flavour
said `Kubernetes`. Its platform namespaces, dozens of them, were read as if
they held the estate's applications. Its routes, which are how an application
is exposed on OpenShift, were not read. Nothing said which version it runs,
whether an update waits, whether its cluster operators are healthy or which
operators were installed on it.

OpenShift is one platform in three places:

- **OpenShift Container Platform**, installed and run by the estate, on
  premises or on any cloud.
- **Azure Red Hat OpenShift**, a resource of an Azure subscription of type
  `Microsoft.RedHatOpenShift/openShiftClusters`, or, with hosted control
  planes, `Microsoft.RedHatOpenShift/hcpOpenShiftClusters`.
- **Red Hat OpenShift Service on AWS**, bought through the AWS Marketplace and
  created through Red Hat's cluster manager.

There was no cluster of any of the three to read, and none was created: the
two managed offerings are far beyond a trial account. The decision was to
build from documentation alone and to say, of each thing read, whether the
documentation verifies it.

## Decision

Extend the Kubernetes source to read what an OpenShift cluster says of itself,
behind `feature.kubernetes_openshift.enabled`, off by default. Have the Azure
source keep what it already reads of an Azure Red Hat OpenShift resource. Add
no AWS request. Behind a second flag, `feature.openshift_cluster_manager.enabled`,
off by default, read Red Hat's cluster manager for the organisation's Red Hat
OpenShift Service on AWS clusters. With the flags off no request is made,
nothing is written and nothing is wanted in Ardoq.

### A cluster is OpenShift by the API groups it serves

With the flag on, each cluster is asked `GET /apis` once. A cluster whose
answer names the group `config.openshift.io` is an OpenShift cluster, and its
flavour says so. No label, name or version string is consulted: none is
reserved, and the group list is the cluster's own and readable by every
authenticated identity. The same list says which of the further reads the
cluster would answer, and a read whose group is not served is not made.

This one read is required. A status other than 200, or an answer that holds
no list of groups, fails the source as any read of ADR 0036 does. To carry on
would be to guess, and the guess that the cluster is not OpenShift is the
costly one: its routes and operators would be reported as read and absent,
and Ardoq's removed, and its platform namespaces would be pushed as the
estate's applications. Holding the flavour of the run before was the other
choice; the engine keeps no such state between runs, and a guess that is
usually right is still a guess. Every authenticated identity may read the
group list, so a reader that cannot has a fault an operator should see.

### What is read

Each from its list endpoint, with the pagination and limits of ADR 0036:

- The cluster version: version, update channel, cluster ID, whether an update
  is available, the newest one and the last five entries of the history.
  Whether an update is available is `Unknown`, not `No`, where the cluster
  says it could not retrieve updates.
- The infrastructure: platform, infrastructure name, control plane topology
  and infrastructure topology.
- The cluster operators: how many, which are degraded, which are not
  available, and the state of the image registry's operator.
- The cluster's image configuration: the registry's internal and external
  hostnames and the registries allowed, blocked and insecure.
- Machine sets and machine config pools: names and machine counts. A cluster
  whose control plane topology is `External` has hosted control planes and
  serves neither; the fields then say `Hosted control plane`.
- Subscriptions and cluster service versions: the installed operators, in
  the namespaces the source keeps. An operator in a namespace the cluster's
  `excludeNamespaces` names is left out, as that namespace's workloads are.
  The cluster says how many operators it has, and says so where more than the
  500 kept were found. The 500 are the first in namespace and name order;
  those beyond were read and are not pushed, so they are no more gone than
  the operators of a refused listing, and the type is named unread (below).
- Routes.

A project's display name and requester are annotations of the namespace the
source already lists, and cost no request. On an OpenShift cluster the
namespaces `openshift` and `openshift-*` are left out, as `kube-system` is.

Everything is metadata. No Secret, ConfigMap, pull secret, kubeconfig or token
is requested.

### A route is read as a table, never as itself

A route may hold the private key of its certificate inline, in
`spec.tls.key`. It is a field of the route, not a Secret, so no RBAC rule
grants the route without it. And a route someone applied from a file repeats
its whole manifest, key included, in an annotation of its metadata, so the
metadata is no safer than the route.

The connector therefore never requests a route, and never a route's metadata.
It asks for the server's table of routes (`Accept:
application/json;as=Table;g=meta.k8s.io;v=v1`) with `includeObject=None`: each
row is its cells alone, the route's name, host, path, services, port,
termination and wildcard policy. The table has no column for the namespace,
so routes are asked for one namespace at a time, in the namespaces the source
keeps, and the namespace is the one asked for. The key does not leave the
cluster.

The cost is one request for each kept namespace, at most 2,000, and that a
route carries no label of its own: its dog-tag and owner are its namespace's.
Routes are read in every one of those namespaces or reported unread; a
refusal in one namespace never leaves a part of them taken for the whole.

An answer whose kind is not `Table` is not read: the connector logs one
warning and reports the routes as unread. Should a server ignore the header
and send routes whole, or send an object in each row, the body is received
and that part of it discarded without being looked at, kept or logged.

Cluster service versions are read as a table too, for another reason: each
holds its operator's whole deployment and is copied into every namespace the
operator watches. The table is a few columns. Each row's metadata is asked
for, because it holds nothing secret and says the namespace, and the copies
are left out by the label Operator Lifecycle Manager gives them.

The reader's token can still read a route whole if someone else uses it. The
published role says so, and an estate that will not accept that leaves the
rule for routes out.

### A subscription is read as itself

A subscription holds no key, but its `spec.config` may: the environment
variables an administrator gives the operator's deployment
(`spec.config.env`) are written there as plain values, and someone may have
put a credential in one. The table would keep it in the cluster, as it does a
route's key, and it cannot be used: the resource's definition prints three
columns, the package, the catalogue and the channel, and neither the
installed version nor the approval nor the state the connector reads. A
custom resource takes no field selector but its name and namespace, so the
listing cannot be narrowed either. Subscriptions are therefore listed whole.
The connector reads `spec.name`, `spec.channel`, `spec.source`,
`spec.installPlanApproval`, `status.installedCSV` and `status.state` by name
and nothing else; `spec.config` is never looked at, kept or logged, and a
test holds a value planted there out of every node and log line. The value
does cross the network and sit in memory for the length of the read, which
the route's key does not. The published role grants the listing and says so
beside the rule, with how to keep a credential out of what is sent: give it to
the operator from a Secret, through `spec.config.envFrom` or an `env` entry's
`valueFrom.secretKeyRef`, which Operator Lifecycle Manager's subscription
configuration takes, so that only the Secret's name crosses the network. An
estate that leaves the rule out all the same has its operators known from
their cluster service versions alone (below), and the run's log names the
subscription listing as refused.

### The image registry operator's configuration is not read

`configs.imageregistry.operator.openshift.io` documents `spec.httpSecret`. No
table is documented for it, so it is not requested at all. The cluster's image
configuration and the `image-registry` cluster operator say what is needed.

### Each OpenShift read is optional, and nothing else is

What a cluster serves differs by version and by offering, and a reader is
granted the role in steps. A read of this feature, the group listing apart,
answered 403, 404 or 406 is
one warning, and what it would have filled says `Not reported`. Any other
status, a network error, a malformed body or the page limit fails the source,
as ADR 0016 requires: such a failure says nothing of what the cluster holds.
The reads ADR 0036 makes fail the source as before.

A refused listing is not an empty one. Where routes or installed operators are
served and were not read, the connector names their type in
`unread_resource_types`, and the components Ardoq holds of that type are kept.
Installed operators are known from two listings, and one installed without a
subscription from its cluster service version alone, so the type is unread
where either listing was not read, and where more operators were found than
the 500 kept. A route listing that is refused is said in one warning.

Where subscriptions are refused and cluster service versions are read, which
is what leaving the rule for subscriptions out of the role does, each
operator is made from its cluster service version alone, as one installed
without a subscription is: its version, phase and display name are read, and
its package, channel, catalogue, approval and subscription state say
`Not reported`. The type is still named unread, so the components Ardoq holds
from an earlier run that did read subscriptions are kept beside the new ones
until subscriptions are read again or the orphan rule is applied by hand; an
estate that leaves the rule out from the start never has both.

A list cut to fit its field says so: a joined list of hosts or registries
that is longer than its field, and a route's services beyond the four kept,
end `(truncated: n of N)`, n being how many the field holds.

Such an operator is named, and its component keyed, by its cluster service
version's name without the version it ends in (`etcdoperator`, of
`etcdoperator.v0.9.4`), so that an upgrade changes its fields and not its
component.

### One field, addressed by path

Everything is held under one field of a node, `openshift_platform`, and each
of the 74 attributes is a path in it, as ADR 0052 holds a cluster's footing.
A tag or label named as such a path publishes nothing. Unlike other structured
fields, its leaves are never addressed bare: several are named as other
sources' attributes are (`version`, `channel`), and a cluster must not fill
those.

### Azure Red Hat OpenShift

Azure Resource Graph lists the resource in the table the Azure source already
queries, so no request and no permission is added. With the flag on the source
keeps the cluster's version, provisioning state, API server and ingress
visibility, master size, worker profiles and count, pod and service ranges,
outbound type, FIPS setting and encryption at host. It picks those properties
by name: the pull secret and the service principal's client ID and secret are
never kept, whether or not Azure returns them.

The worker profiles and count are read from `workerProfilesStatus`, which
Microsoft's reference for API version 2023-11-22 marks read-only and
describes as the status of the worker profiles: its example holds one entry
for each machine set (`worker1`, `worker2` and `worker3`, of one machine
each), where `workerProfiles` holds the one profile of three machines the
cluster was created with, which the reference lets a caller write. Where the
status is absent or holds no profile, the profiles the cluster was created
with are read. Encryption at host is chosen when the cluster is created, and
is read from the master profile and those profiles.

Azure Red Hat OpenShift with hosted control planes is a resource of another
type, `Microsoft.RedHatOpenShift/hcpOpenShiftClusters`, which Resource Graph
lists in the same table. The source keeps it under the same fields where the
meaning is the same: its version (`version.id`, a minor version such as
`4.19`), provisioning state, API server visibility, ingress visibility
(`ingress.type`, which may also say `Disabled`), pod and service ranges and
outbound type. Its cryptographic restrictions, `FIPS` or `None`, are said as
the FIPS setting is, `Enabled` or `Disabled`. Such a cluster has no master
machines of its own, so its master size says `Not reported`. Its workers are
node pools, resources of their own
(`Microsoft.RedHatOpenShift/hcpOpenShiftClusters/nodePools`) that Resource
Graph lists in the same table, so the one query the source already makes
returns them and no request is added. Each pool whose ID is the cluster's
followed by `/nodePools/{name}`, compared without regard to case, is summed
onto the cluster: the worker profiles name each pool with its machines
(`replicas`, or `2 to 6 autoscaled` from `autoScaling.min` and `max`) and
their size (`platform.vmSize`); encryption at host is what the pools say
(`platform.enableEncryptionAtHost`), `Mixed` where they differ; the worker
count is the sum of the pools' fixed numbers, and is not written when a pool
scales, because such a pool states a range and no number. At most 50 pools of
a cluster, or 50 worker profiles of a classic one, are named: the first 50 by
name, whatever order Resource Graph returns them in, so that a run names the
same ones as the run before. A pool returned twice is one pool. Beyond that
the worker profiles end `(truncated: 50 of N)`, one line is logged and no
worker count is written: a sum of some of the machines is not the cluster's.
A cluster the query returned no pool for says
`Not reported` in those fields. A pool's subnet, disk encryption set, labels
and taints are not kept. Its identities and the key
that encrypts its etcd are never kept. Its API server address is `api.url`
and its machines' resource group is `platform.managedResourceGroup`, so it is
confirmed and named `Azure Red Hat OpenShift` by the same rule.

With `feature.kubernetes_cloud_links.enabled` also on, the source keeps the
resource's API server address and the resource group it keeps its machines
in. An Azure Red Hat OpenShift cluster keeps its machines in a resource group
of its own, as AKS does, so the confirmation of ADR 0052 applies unchanged: a
cluster is that resource only when its machines sit in that group, in the
same subscription, and the server it was read from is the address the
resource holds.

### Red Hat OpenShift Service on AWS

No AWS API lists or describes a cluster of the service. The AWS user guide
documents the Marketplace subscription and the IAM roles the service uses; the
service's own command line lists clusters through Red Hat's cluster manager,
with a Red Hat login and no IAM permission. A read-only AWS identity can
therefore list nothing that is the cluster.

What it can see is the cluster's machines: EC2 instances, which the AWS
source already holds and ADR 0052 already links a cluster to on its nodes'
word. Red Hat reserves two tags on what the service creates,
`red-hat-managed` and `red-hat-clustertype`, and its documentation shows a
cluster and its machine pools tagged `red-hat-clustertype=rosa` and
`red-hat-managed=true`. A cluster says
`Red Hat OpenShift Service on AWS (by instance tags)` only when no managed
cluster of AWS owns its instances, every instance its nodes name was found,
and every one carries `red-hat-managed=true` and `red-hat-clustertype=rosa`.
A tag is not proof, so one instance that disagrees leaves the cluster
`Not confirmed`, and so does one the inventory lacks, which may carry neither
tag. The value says what it rests on: it is not the value Red Hat's own
record gives, and it does not contradict a cluster manager that does not
list the cluster.

### Red Hat's cluster manager

The cluster's own record is Red Hat's. With
`feature.kubernetes_openshift.enabled` and
`feature.openshift_cluster_manager.enabled` both on, the Kubernetes source
reads it. The first draft of this record left the cluster manager unread,
because its reference could not be read without signing in; the clusters
management API publishes its OpenAPI document without one
(`https://api.openshift.com/api/clusters_mgmt/v1/openapi`), and every path and
property below is taken from it.

**The credential** is a Red Hat service account: a client ID and a client
secret, `RED_HAT_CLUSTER_MANAGER_CLIENT_ID` and
`RED_HAT_CLUSTER_MANAGER_CLIENT_SECRET`, held in Key Vault and read at run
time like every other connector secret. Neither is shown by `repr`, logged or
kept on a session. The account needs to view clusters and nothing else.

**The requests** go to two hosts that are fixed in the code and are no
setting, so that no configuration can send the secret elsewhere:

- `POST https://sso.redhat.com/auth/realms/redhat-external/protocol/openid-connect/token`,
  the client credentials grant as Red Hat's own SDK sends it: the form holds
  `grant_type=client_credentials`, the client ID and `scope=openid`, and the
  client ID and secret are the request's basic credentials.
- `GET https://api.openshift.com/api/clusters_mgmt/v1/clusters`, a hundred to
  a page, to its last page and at most fifty pages, with
  `search=product.id = 'rosa'`, so that Red Hat sends the service's clusters
  alone. The product of each cluster answered is checked all the same. The
  same request states `order=id`: Red Hat's OpenAPI document says the order
  of a listing is undefined without the parameter, and a listing whose order
  changes between pages can leave a cluster out or send it twice. A cluster
  sent twice is kept once, by its cluster manager ID.
- For each cluster whose `product.id` is `rosa`, at most 500 of them:
  `GET .../clusters/{id}/node_pools` where `hypershift.enabled` is true and
  `.../machine_pools` where it is not, and `GET .../clusters/{id}/ingresses`.
  An ID that is not letters and digits is put in no address.

No request follows a redirect, and none writes. A token lasts minutes and a
long reading outlasts it more than once: wherever a request is answered 401
the account is exchanged again and the request repeated once, at most twenty
exchanges in a reading. A listing ends at the total its own answer states,
whatever the size of the pages Red Hat sends.

**What is kept** of a cluster: its cluster manager ID and name, `state`,
`openshift_version`, the version's `channel_group` and `available_upgrades`,
`region.id`, the AWS account (`aws.account_id`, or the account in the ARN of
`aws.sts.role_arn`, whose role name is dropped), whether the control plane is
hosted, how the API server and the ingresses listen (`external` or
`internal`), `aws.private_link`, `multi_az`, `fips`, the pools with their
machines and instance types as the Azure pools are written (at most 50,
beyond which the text ends `(truncated: 50 of N pools)`, one line is logged
and no worker count is written), at most 20 of its available upgrades,
beyond which the text ends `(truncated: 20 of N)`, and the count of reasons
its support is
limited (`status.limited_support_reason_count`). Its API server address is
kept as its scheme, host and port alone, without a user name, a password, a
path or a query it may have been written with. A
classic cluster's listing of machine pools that leaves out the pool it was
installed with takes that pool from the cluster's own `nodes`. Never kept:
AWS access keys, role and instance profile names, subnets, tags, the trust
bundle, an identity provider's password file, the console's address. The
subscription's support level is held by another API, the accounts
management service, and is not read.

**Where a record lands.** A cluster the source read itself is the listed
cluster that names its `OpenShift_Cluster_ID` as its `external_id`, provided
it was read from the API server address the record states, where the record
states one. A cluster states its own ID and any cluster can state another's:
without the address, a development cluster that stated production's ID would
take production's record and, by the key below, its component. The address
alone joins a cluster to a record only where one of the two states no ID: the
cluster reports none (`Not reported` is no ID and is never looked up), or the
record has no `external_id`. Two IDs that differ are two clusters, whatever
address they are reached at.

The cluster takes the record's fields, says `Found` in
`OpenShift_Cluster_Manager_Record`, and says
`Red Hat OpenShift Service on AWS` with certainty. A cluster no record is
found for says `Not listed` and is otherwise untouched. A record two clusters
read both claim is given to neither: each says
`Claimed by more than one cluster`, the record stands alone, and one warning
says how many records were contested. A contested record that stands alone
carries no key (see below): one of its claimants may be the cluster it
records, and a key on both would have the next run rename or orphan the real
cluster's component. A cluster whose ID is a record's `external_id` and which
was read from another address than the record states says
`Listed at another address`, and one warning counts such clusters: it may be
a copy that states another cluster's ID, or the cluster itself reached
through a proxy or a second name, and only a person can say which.

Addresses are compared by scheme, host (whatever its case) and port, an
unstated port being 443. Red Hat's OpenAPI document describes `api.url` only
as "the URL of the API server of the cluster", a string with no format, and
does not say whether it states a port. So a stated `:6443` and an unstated
port are different ports and are not taken for the same address: to do so
would be to guess. Such a cluster says `Listed at another address` and the
operator writes the entry's `server` as Red Hat's record states it.

With the flag on, two entries of `KUBERNETES_CLUSTERS` with one server
address (the same host, port and path) are refused when the setting is read,
by an error that names both: they would be one cluster read twice, and both
would claim its record. With the flag off such a list is read as it was
before this decision, with no refusal and no log line: an estate that runs
today must not stop starting because this was merged.
The records and the clusters are joined in sorted order, so the same estate
gives the same join whatever order either list arrives in.

A listed cluster that was not read
stands as a `Kubernetes Cluster` of its own, of resource type
`OpenShiftManagedCluster`, carrying the same fields; with a service account
configured, the source needs no `KUBERNETES_CLUSTERS` at all. It is named as
Red Hat names it followed by ` (ROSA)`, with the ID
`kubernetes-rosa:<cluster manager ID>`. A configured cluster's name is
lower-case letters, digits and hyphens and its ID follows from it, so neither
can equal a listed cluster's, whatever either is called: a shared name would
have both renamed and the configured cluster's component orphaned.

**One component, whichever way it is read.** A cluster read in the cluster is
named as `KUBERNETES_CLUSTERS` names it, one that stands alone as Red Hat
names it, and Ardoq finds a component by its name. So that a cluster keeps
its component, and whatever architects attached to it, when it passes from
listed to read or back, both forms carry in their description a key that is a
digest of the cluster manager's own ID of the cluster, the one thing every
record has, with or without an `external_id`. The rename in place of ADR 0056
then renames the component that carries the key, by its Ardoq ID, before the
tree is pushed; nothing is deleted and nothing is made twice. With both
readings on from the first run the record lands on the cluster read and there
is one node, so one component. Two cases are left: a listed cluster that is
not joined by the rule above is not known to be the cluster read, and stands
beside it, without a key where it is contested; and a cluster first read in
the cluster in a run in which the cluster manager was to be read and was not.
Pushed, that cluster would be a second component beside the one Ardoq may
already hold for it: as a listed cluster, or as a cluster read before under
another name, its entry in `KUBERNETES_CLUSTERS` having been renamed while
the reading was unmade; the next run would find the key on two components
and rename neither. So it is not pushed in that run: where a service account
is configured, the reading was unmade, Ardoq holds none under the new
cluster's own name and holds either a listed-only cluster of this source or
a cluster of this source that carries an identity key and that the tree
lacks, the cluster and everything beneath it wait, with one warning that
counts them, for the run that reads the cluster manager, which renames the
component that carries the key. A
cluster Ardoq already holds under its own name is pushed as ever, and keeps
the key its component carries. The reading that would give the key was not
made; pushed without it, the component would lose the key, and the next run
that found the cluster listed alone would make a second component and leave
this one to be deleted.

What that leaves: while the account stays refused, a cluster newly added to
`KUBERNETES_CLUSTERS` is not pushed to an Ardoq that holds listed-only
clusters, or a keyed cluster the list no longer names, and the warning is
repeated each run; it is left out of the push to Ardoq only, and the tree
the source returned is not changed. Where neither is held, or no service
account is configured, nothing waits, and a cluster that is in truth one
Red Hat lists is then pushed without its key, as before the record was read.

**What a refusal or an outage does.** A service account that is not
configured, or that the token endpoint (400, 401, 403) or the cluster listing
(401, 403) refuses, leaves the reading unmade: each OpenShift cluster says
`Not reported` in `OpenShift_Cluster_Manager_Record`, the 17 fields the
record fills keep what Ardoq holds, and the clusters Ardoq holds from the
cluster manager alone are kept, by the rule of ADR 0016 for a type that was
not read. Where a service account is configured, the type of a cluster read
in the cluster is named unread too: a cluster taken off `KUBERNETES_CLUSTERS`
while Red Hat cannot be read may be one Red Hat still lists, to stand alone
under the name Red Hat gives it, and its component is kept until a reading
succeeds, so that it is renamed then rather than deleted and made again. A
source that reads the cluster manager alone returns an empty tree while Red
Hat cannot be read; the kinds it names unread reach the aligner all the same,
which spares their components as it does in a tree, so an outage removes none
of them. The source says why each of those types is unread: the run's
summary says the components of the type could not be confirmed because Red
Hat's cluster manager was not read, and a component kept so says the same on
its last line, where a type the source could not list itself says that it
could not list it. A cluster's pools or ingresses that answer 403 or 404, or
401 after the account was exchanged again, say `Not reported` for that
cluster and the reading goes on.

A record that states an `external_id` and no API server address, in a run in
which a cluster read in the cluster reports no ID of its own (its
`ClusterVersion` refused), may be that cluster: neither the ID nor the
address can tell. The cluster says `Not reported` in
`OpenShift_Cluster_Manager_Record` and keeps its record's fields and key; the
record is neither made a cluster of its own nor removed, and both types are
named unread for the run, because no reading could tell whether a cluster
Red Hat lists is one read in the cluster; one warning counts such records.
Made, it would stand beside the cluster's own component under the name Red
Hat gives it, and the key would then be on two components.

Any other failure (Red Hat unreachable, another status, an answer that is no
listing, a listing beyond its bound) leaves the reading unmade in the same
way, with one warning, and does not fail the source. This departs from the
rule for the cluster's own reads on purpose. By the time Red Hat is asked,
every configured cluster has been read whole; the reading adds fields to
them and lists clusters that were not read. To fail the source would be to
push none of what was read because a service outside the estate was down.
Nothing is lost by carrying on: the record says `Not reported`, its fields
keep what they held and are not emptied into a false statement, and the types
that were not read are named unread, so no component is removed. A reading is whole or unmade, never part
of one: a cluster half read would be pushed as if it were whole.

The reading is the Kubernetes source's and not a source of its own, though
its credential is Red Hat's: its records are clusters of the same workspace
and the same component type, and a second source would own the same
components twice.

### The managed service is the inventory's word

A cluster cannot be asked which offering it is: all three are OpenShift.
After the cloud trees are pushed, with the cloud links on, the cluster says
`Azure Red Hat OpenShift` where ADR 0052 confirmed it to be such a resource,
`Red Hat OpenShift Service on AWS (by instance tags)` by the rule of tags
above, and otherwise `Not confirmed`. A cluster on premises always says
`Not confirmed`. A cluster whose record Red Hat's cluster manager holds
(`Found`) already says the service, on Red Hat's own record, and the
inventory neither takes that from it nor writes over it, whatever the Azure
or AWS trees hold.

### In Ardoq

Each flag switches on a product of its own, the cluster manager's only with
both flags on, since its reading is made only then: alone, its flag asks
Ardoq for no field and no report and writes none. Only with the `openshift` product
on does the blueprint ask for 56 fields, each on the component type that
carries it; one new component type, `Installed Operator`; four reports
(cluster updates and operator health, routes without TLS, installed
operators, and Azure Red Hat OpenShift clusters); three viewpoints (a route to
its workload, a cluster's operators, and an application, by the dog-tag of
the namespaces it runs in, to those namespaces and their routes, the cluster
that holds them with every operator of that cluster and, for Azure Red Hat
OpenShift, the cloud resource the cluster is; an operator carries no dog-tag,
since it hangs off the cluster and its subscription's namespace is often one
many applications share, so the viewpoint does not narrow the operators to
the application's); and two broadcasts (an operator degraded or unavailable, and an update
available). Only with the
`openshift_cluster_manager` product on, which
`feature.openshift_cluster_manager.enabled` switches, does it ask for the 18
fields Red Hat's record fills and the report of Red Hat OpenShift Service on
AWS clusters, which lists a cluster while `ROSA_Cluster_Manager_ID` is not
empty: a reading that gives the cluster no record (`Not listed`,
`Listed at another address`, `Claimed by more than one cluster`) empties the
ID, and a reading that was unmade sends none, so Ardoq keeps the ID it holds
and an outage takes no cluster off the report, configured or listed alone.
Its condition was the record saying `Found`, which an outage turns to
`Not reported` on a configured cluster and not on a listed-only one, whose
fields Ardoq keeps: the report then lost the one and kept the other. The sync
writes those 18 fields only with that flag on too, so an estate that reads
no cluster manager is neither asked for them nor written `Not reported` in
them. Both are added to the hybrid hosting use case, UC-06, which every
estate has, so neither product needs another. A route is an `Ingress`.

The viewpoint of ADR 0052 from a workload to its cloud resources,
`Kubernetes Workload to Cloud`, now starts at the ingresses and services
that lead to the workload. This is a change to the `kubernetes` product and
applies to every estate that has it, OpenShift or not, behind neither flag
of this record: an `Ingress` and a `Service Endpoint` are what the Kubernetes
source pushes of any cluster (ADR 0036), so the viewpoint asks for no
component or reference type such a tenant lacks.

The fields are stored with their nodes in Bronze and the read model, as every
flavour's are. No table or view is added.

### A published role

`examples/sample-estate/kubernetes/reader-openshift.yaml` declares a second
read-only `ClusterRole` for the reader of ADR 0036: `list` of the nine
resources read, and nothing else. Every read is a listing, so `get` is not
granted. A test holds it to exactly what the connector requests. Operator
Lifecycle Manager's subscriptions are among the nine, with what the role
says of `spec.config` (above).

## Consequences

- An OpenShift cluster of any of the three kinds says its version, updates,
  operator health, machines, registry settings, projects, routes and
  installed operators, from one more role bound to the reader it already has.
- With the flag on, an OpenShift cluster's platform namespaces and whatever
  the sync held of them leave Ardoq at the first run, as any resource a source
  stops returning does. This is the one change to what an estate already
  holds, and it is intended.
- A cluster without the role is read as before and its OpenShift fields say
  `Not reported`. Nothing fails. A cluster that does not answer its group
  listing fails the source, as one that does not answer its node listing does.
- Hostnames are kept, each in a field named for what it holds: a route's
  host and its admission, which may repeat a host a router refused, the
  registry's internal and external hostnames, and the registries allowed,
  blocked and insecure. They are listed by name so that they can be masked
  by name, as are a project's requester, which is the user name of whoever
  asked for the project and may name a person, the name a cluster was
  created under at Red Hat, and its AWS account ID. Nothing consumes the
  lists yet; the masking of sensitive values is a feature of its own.
- A subscription's whole object crosses the network, with whatever an
  administrator wrote in its `spec.config`; none of that is kept.
- Each OpenShift cluster costs nine more requests a run and one for each
  namespace kept, more where a listing spans pages.
- A route has no labels in the model, so a dog-tag set on a route and not on
  its namespace is not seen.
- An installed operator is also counted as an instance of a technology
  product, `OpenShift Operator`, and a route as `OpenShift Route`.
- Without the cluster manager read, a Red Hat OpenShift Service on AWS
  cluster is named only on tags; one whose instances lack them, or whose AWS
  account is not read, says `Not confirmed` and is otherwise complete.
- With it, the estate holds one more secret, a Red Hat service account's, and
  the run makes one token exchange, the cluster listing and two requests for
  each cluster of the service. An organisation's clusters appear in Ardoq
  whether or not anyone gave the sync a token for them.
- The AWS account ID of each such cluster is kept, in a field named for it.
- While Red Hat's cluster manager cannot be read and a service account is
  configured, no `Kubernetes Cluster` component of the source is removed:
  one taken off `KUBERNETES_CLUSTERS` meanwhile is judged by the first run
  that reads Red Hat, renamed if Red Hat lists it and otherwise marked, and
  deleted after the days of grace. A mark already started keeps its day.
- A cluster with more than 500 installed operators names the type unread on
  every run, so the components of operators that left it are kept until it
  has 500 or fewer again.
- A kind one cluster cannot list is unread for the whole source, so while
  any cluster's role leaves routes or subscriptions out, a namespace deleted
  from any cluster, or a cluster taken off the list, that holds a route or an
  operator is kept in Ardoq with what it holds, unmarked and with no
  not-read line of its own, until every cluster lists the kind again: Ardoq
  deletes no component that holds one it keeps.
- Nothing here has met a live cluster. The first run against one of each kind
  is expected to correct details, and the list below says where.

## Not verified

Verified from documentation: the paths and versions of every resource; the
fields read of the cluster version, the infrastructure, cluster operators and
the image configuration; that a route holds its key inline and the registry
operator's configuration a secret; the columns and cell formats of the route
table, from the source of the server that prints it; the columns of the
cluster service version table; the three columns of the subscription table,
from the resource's definition in the `operator-framework/api` repository,
which are not the fields read; the table header and the 406 answer; the
project annotations; the Azure resource's properties and its Resource Graph
table; the reserved tags; and, as far as an absence can be verified, that no
AWS API lists a cluster.

Not verified:

- Anything against a live cluster.
- That `includeObject=None` leaves a row without its object, and
  `includeObject=Metadata` limits it to its metadata. A route row's object is
  never looked at whatever is sent.
- That copies of a cluster service version carry the label `olm.copiedFrom`.
  Without it an operator shows once a namespace, up to the bound of 500.
- That the single objects are named `version` and `cluster`, and the
  registry's operator `image-registry`. These are the names the documentation
  uses in its examples.
- A machine config pool's condition types; only its counts are used.
- That Resource Graph returns each property of the Azure resource to a reader.
- That every instance of a Red Hat OpenShift Service on AWS cluster carries
  both tags.
- A cluster with hosted control planes, read in the cluster. On Azure its
  resource's properties are verified from Microsoft's reference (API version
  2026-10-01) and its software development kit's reference for the read-only
  `api.url` and `provisioningState`; that its worker machines sit in
  `platform.managedResourceGroup` as virtual machines or scale sets the Azure
  source lists is not verified. Its node pools' properties and that Resource
  Graph lists their type are verified from Microsoft's references; that
  Resource Graph returns a pool's properties to a reader, and that a pool's
  ID is written as the reference writes it, are not verified.
- Red Hat's cluster manager, read live. Verified from its published OpenAPI
  document: the three listings, their `page` and `size` parameters and
  `items`, `page`, `size` and `total` answer, the cluster listing's `search`
  parameter and its syntax, bearer authentication, and every property kept. Verified from the source of Red Hat's SDK and command line:
  the token address, the client credentials form with basic credentials and
  the `openid` scope, and that the service's clusters are those whose
  `product.id` is `rosa`. Not verified: that a service account's token is
  accepted by the API; which role lets an account view clusters, since Red
  Hat's documentation refuses automated readers; that a listed cluster carries its version's
  `available_upgrades`, its `status` and its `hypershift` setting inline; and
  whether a classic cluster's listing of machine pools holds the pool it was
  installed with. `docs/testing.md` gives the steps that settle each.
- That `external_id` is the cluster ID the cluster's `ClusterVersion`
  reports, in words. The documentation shows it only in use: the clusters
  management model describes `external_id` as the external identifier of the
  cluster, generated by the installer; Red Hat's documentation passes the
  `ClusterVersion`'s `spec.clusterID` to `rosa describe cluster -c`, and the
  command line looks a cluster up by its ID, its name or its `external_id`.
  The address the record states is compared all the same.
- That `workerProfilesStatus` follows a classic Azure Red Hat OpenShift
  cluster's machine sets when they are scaled. Its example is one entry for
  each machine set.

## Alternatives considered

- **A source of its own.** A second credential and a second read of every
  cluster, owning the same components twice. Rejected.
- **Read a route and drop its key.** Simpler parsing, and the key crosses the
  network and sits in memory on every run. Rejected.
- **One table of every namespace's routes, with each row's metadata.** One
  request, and the namespace and labels of each route; but a route applied
  from a file carries its key in an annotation. Rejected.
- **Skip routes.** Nothing sensitive is in reach, and the way applications are
  exposed is missing. Rejected in favour of the table.
- **Fail on a refused read.** No run completes on a cluster without the role.
  Rejected.
- **Take every failure for `Not reported`.** An outage would empty the fields
  and delete components. Rejected for the cluster's own reads.
- **Fail the source when Red Hat's cluster manager fails.** Every cluster
  already read would go unpushed for an outage outside the estate. Rejected:
  the reading is unmade, says so, and removes nothing.
- **Take a cluster that refuses its group listing for a plain one.** Its
  routes and operators would be removed and its platform namespaces pushed.
  Rejected: the listing is a required read.
- **Read subscriptions as a table.** Its columns hold neither the installed
  version nor the approval nor the state. Rejected.
- **One product for both flags.** An estate without the cluster manager would
  be asked for 18 fields it can never fill and a report that is always
  empty. Rejected: a product for each flag.
- **Join a record to a cluster on the cluster's stated ID alone.** A cluster
  can state another's. Rejected: the address must agree where Red Hat states
  one.
- **Build a cluster manager reader from memory.** Unverifiable. Rejected: it
  is built from the API's published OpenAPI document and Red Hat's own SDK.
- **A cluster manager source of its own.** Its own workspace and credential,
  and the same cluster as two components. Rejected: one owner for each field.
- **A setting for Red Hat's addresses.** It would let a configuration send the
  service account's secret to any host. Rejected: both are fixed.
- **Take the cluster manager's word for a cluster's version and updates in the
  cluster's own fields.** Two writers of one field. Rejected: the record's
  fields are its own, beside the cluster's.
- **Name the service on AWS from the cluster's own infrastructure tags.** The
  cluster would be naming itself. Rejected: the inventory says, or nothing does.
- **Leave Azure Red Hat OpenShift with hosted control planes out.** It is a
  different resource with different properties, but it is the same offering
  to an architect, and an estate that runs it would find it missing. Rejected:
  it is read under the same fields.

## Notes

- **2026-12-21.** The lists of fields named for masking now have a consumer:
  the classification of environment masking (ADR 0061) gives every field of
  this record a kind. A host, the registry's own host names, a project's
  requester, the cluster's ID and infrastructure name, the ID of its record
  at Red Hat, the name it was created under, its AWS account and an Azure
  Red Hat OpenShift cluster's pod and service ranges are masked whole. A
  route's admission, its target services, a project's display name, the
  registry lists, the machine sets and the worker profiles are free text,
  which keeps its words and loses an estate's hosts and the names of its
  tree, so a list of registries still reads `quay.io`. Versions, channels,
  counts, states, operators, pools, regions and machine sizes are not
  sensitive. A cluster Red Hat lists alone is named as a cluster is, masked;
  a route and an installed operator keep their names, with the cluster's
  masked in them. A name held in a leaf of a structured field, as the
  infrastructure name, is looked for in the tree's free text too, as one a
  field holds was: the machine sets are named after it.
- **2026-12-22.** Two changes to what masking makes of this record. The
  registry's internal host name is free text, not a name: it is the same
  in-cluster service address on every cluster
  (`image-registry.openshift-image-registry.svc:5000`), so a pseudonym hid
  nothing and replaced the address wherever text repeated it; only the
  external host names are masked whole. And a word this record writes where
  a read gave no value (`Not reported`, `None`, `Not set`, `Unknown`) is a
  placeholder to masking, as are `Not applicable` and `Not known`, which
  other sources write, with their letters A to Z in any case. A placeholder
  is no name and no identifier: a field or a leaf whose whole value is one,
  and an item of a list that is one, is sent to DEV and QA as it is, and it
  is never a name of the tree in text, so text that holds the word keeps it.
  A masked view keeps a placeholder that is a column's whole value; ADR 0061
  says where a view and Ardoq differ. A refused read of the cluster's
  version, infrastructure or image configuration fills name and ID leaves
  with `Not reported`; taken for names, they had masked every `not reported`
  in the tree's text, and the record of names that left kept them for later
  pushes. The cost is a cluster named, whole, one of these words: its fields
  and its text keep the name, as masking cannot tell it from no value, while
  its component's name is masked, and so is the name inside the names of
  what it holds. The list is pinned to the constants the code writes, so a
  new word for no value must join it.
- **2026-12-27.** An Azure Red Hat OpenShift 4.20 cluster and Red Hat's
  cluster manager were read live, so "Nothing here has met a live cluster"
  and "Anything against a live cluster" no longer hold; `docs/testing.md`
  says for each item what was seen. The table with `includeObject=None` is
  what keeps a route's key out: the same table with its metadata, or with
  nothing asked, held it. The copies carry `olm.copiedFrom`. Four things
  changed. The lifecycle manager's own package server, a cluster service
  version on every cluster, is no installed operator. The service `openshift`
  in the namespace `default`, where it is an alias of the API server, is left
  out as `kubernetes` beside it is; with the flag off too, as it is a service
  like any other. Both are marked at the next run and deleted from Ardoq
  once they have been missing for seven days, as is every resource a source
  stops returning, the platform namespaces of the Consequences among them:
  "at the first run" there is when they are marked. A service account Red Hat
  never saw is refused every listing with 422 until it has asked for its own
  record; on that answer the reader asks for it once and lists again, one
  request more to the same host. It is a `GET`, and Red Hat makes its record
  of the account when it answers. These corrections ran against the stand-ins
  only: by then Red Hat knew the account, and the cluster was read before
  them. And Resource Graph returned neither the
  outbound type, the FIPS setting nor encryption at host of the cluster, so
  those three say `Not reported`; asking Azure for each cluster's own record
  would fill them with a request for each cluster, and is not done. No listed
  cluster of the service on AWS, and none with a hosted control plane, was
  read.
- **2026-12-28.** A Red Hat OpenShift Service on AWS 4.22 cluster with a hosted
  control plane was read live, in the cluster, through Red Hat's cluster
  manager and through AWS; `docs/testing.md` says for each item what was seen.
  Red Hat's record states the cluster's own ID and the address it is read from,
  and every instance carries both reserved tags, so either of the two ways to
  name the service holds. Three things changed. Such a cluster names the API
  group of the machine config pools and answers their listing 404, which was a
  warning on every run: a cluster with a hosted control plane is not asked for
  them. The namespaces Red Hat keeps of its own on a cluster it manages
  (`dedicated-admin`, `open-cluster-management-agent`,
  `open-cluster-management-agent-addon` and any other that carries the label
  `open-cluster-management.io/created-by-klusterlet`) are left out with
  OpenShift's. So are the services a hosted control plane keeps in `default`,
  told by the label `hypershift.openshift.io/managed`, with the flag off too.
  What Ardoq holds of them is marked and removed as the note above says. The
  API server's certificate there is signed by a public authority, and the
  `ca.crt` of a service account's Secret does not verify it: `caCertificate`
  is left out for such a cluster. No classic cluster of the service was read.
- **2026-12-28.** A self-run OpenShift 5.0.3 cluster was read live, on one
  machine: Red Hat OpenShift Local on a workstation. Every record agreed with
  the cluster's own command line and nothing had to be changed, so the reading
  holds on the next major version. The cluster was read by a DNS name that
  resolves to a loopback address: the check of an address refuses a private or
  loopback IP address and the names kept for a local network, not a full DNS
  name, which is how a cluster on premises is given. This is not a cluster of
  several machines on an organisation's own servers: its network, its hosts on
  VMware and their match to VMware or ServiceNow records were not seen.
