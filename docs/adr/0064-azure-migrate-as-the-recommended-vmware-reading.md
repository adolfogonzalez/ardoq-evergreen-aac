# 0064. Read the VMware estate from Azure Migrate's discovery, beside vCenter

- **Status:** Accepted
- **Date:** 2026-12-20

## Context

The VMware source reads vCenter's REST inventory API, its tags, and, behind a
flag, its Virtual Infrastructure JSON API (ADR 0039, ADR 0053). All of it needs
a network path from the sync to vCenter and an account there, and none of it
says what runs inside a guest. No vCenter has been reachable from where the
sync is built, so the reading stays unverified live.

A tenant that runs an Azure Migrate appliance in its VMware environment already
has the estate discovered: the appliance reads vCenter and the guests and sends
what it finds to Azure, where the resource provider `Microsoft.OffAzure` serves
it to an identity that may read. The engine already runs as such an identity.

Microsoft's documentation and API specification were reviewed on 2026-12-20.
Some of its current pages name the product "Azure Catalyst"; the resource
providers, the API specification, the built-in role and the PowerShell module
say "Azure Migrate". Both names are recorded as documented and nothing is
assumed about a rename. The stable API, version `2023-06-06`, returns to a
reader each discovered virtual machine with its identity, size, power state,
disks, network adapters, addresses, guest operating system, vCenter and host;
each vCenter; each host's datastores; a machine's installed software; SQL
Server instances and databases; and IIS and Tomcat web applications. It does
not return clusters, vCenter's own object IDs, hardware version, virtual TPM,
encryption, ESXi build or vSAN; secure boot is in a preview version only;
pending updates are collected and not served; and dependencies between
servers are offered to no reader: one action on a site, `exportDependencies`,
writes them to a file, and an identity that only reads may not call it.

No appliance is available to run against. The API version, the actions of the
roles and the shape of every empty listing were read live from a subscription
with an empty site; the content of a discovered estate was taken from the API
specification, and the export from the specification, Microsoft's sample
script and the page "Analyze server dependencies (agentless)". No export was
started.

## Decision

Azure Migrate's discovery becomes the recommended way to read a VMware estate,
and the vCenter reading stays for what the discovery lacks. Both are readings
of one source.

### A second reading of the VMware source

Behind `feature.vmware_azure_migrate.enabled`, off by default, and with
`AZURE_MIGRATE_SUBSCRIPTION_ID` set, the VMware source lists what Azure Migrate
discovered. It is no source of its own: its nodes are VMware nodes of the
VMware workspace. What a tenant that changes reading sees in Ardoq is set out
under "Changing reading", below.
`connector.vmware.enabled` still switches the source, and with the flag on
`VMWARE_VCENTER_URL` is optional.

### Read only, as the engine's identity

With that flag alone every request is a `GET` to
`https://management.azure.com`, of API version `2023-06-06`, as the engine
process's Azure identity, within the configured subscription and, with
`AZURE_MIGRATE_RESOURCE_GROUP` set, that resource group. The sync grants
nothing.

The least privilege is a custom role that holds the thirteen reads the sync
makes and no other, published as
`examples/sample-estate/azure/azure-migrate-reader-role.json`: the sites,
their machines, software inventory, vCenters, hosts and operation status, and
the master sites with their SQL Server and web application listings. It reads
no run-as account.

The built-in role `Azure Migrate Service Reader` also suffices and is broader
than its name says. Read live on 2026-12-20, it holds `Microsoft.OffAzure/*/read`
and `Microsoft.Migrate/*/read`, and with them `Microsoft.Resources/deployments/*`
and `Microsoft.Insights/alertRules/*`, which write, and reads of Recovery
Services, Data Replication and other discovery providers. An owner who wants
the identity to hold reads of Azure Migrate only creates the custom role.

The reading has a session of its own, because the connector's carries vCenter's
session token.

Resource Manager's addresses hold the subscription ID, which is to reach no
log line. urllib3 names the path and the query of a request in the warning it
logs before each retry of its own, and the text of a `requests` exception
names them too. So the session is built without urllib3's retries, a `GET` is
sent again by the reader itself, at most four times in all, after a connection
that fails or an answer of 429 or 5xx, with a growing wait and nothing logged
between; and a failure is logged and raised by its kind alone, such as
`ConnectionError`, with no cause chained to it, so that a traceback printed
with the error holds no address either. A resource ID an answer names that is
not one of the subscription read is refused without being logged. A test makes
a real connection fail and listens on the root logger and on urllib3's. What
urllib3 logs of every request at `DEBUG`, its path and query among it, is not
emitted: the engine's root logger is set to `INFO`.

A resource ID from an answer is asked for only when it is a
well-formed ID under the configured subscription, and a next page is followed
only on the same host. No action is called and nothing is exported unless the
flag of the dependencies, below, is on as well. A machine
names the account the appliance signs in to its guest with, and a site holds
the appliance's certificate and key vault: none of them is kept, and run-as
accounts are never listed.

### The instance UUID names a virtual machine

With `feature.vmware_azure_migrate.enabled` on, a virtual machine's node is
`vmware-vm-<instance UUID>`, lower-cased, in both readings. vCenter's own ID,
such as `vm-101`, is not reported by Azure Migrate and changes when a machine
is removed from the inventory and added again. The instance UUID is the one
identifier both readings report, and the canonical model already resolves a
VMware machine by it (ADR 0015).

With the flag off nothing changes. The vCenter reading keys a machine by
vCenter's ID, `vmware-vm-vm-101`, its record holds no other key, and the tree,
the node IDs and the raw records are those the source gave before this
decision.

Switching the flag on over an estate vCenter already filled changes each
machine's node ID once, and with it the ID of its record in Bronze and in the
canonical model, where the machine is found again by its instance UUID
(ADR 0015). It changes no component in Ardoq. Ardoq knows a component by its
name within the workspace and the push matches by that name, so the question
is whether a name changes; and one would, since of nodes that share a name and
a parent a digest of the node ID tells them apart. The source therefore gives
each node the name it has with vCenter's IDs as the keys. The components Ardoq
holds are updated in place, by matching on name; none is created anew, renamed
or left an orphan. A test pushes a vCenter tree with two machines of one name
on one host, then the tree of both readings, through the real client and
aligner, and finds every component under the ID and the name it had.

The vCenter reading keeps vCenter's ID as the key of a machine that has no
instance UUID or shares one with another.

An instance UUID is unique within one vCenter only: a machine cloned or
restored into another vCenter may keep it. The two readings are therefore
matched only within one vCenter, and a vCenter is known by an instance UUID of
its own. Azure Migrate's listing of vCenters carries it as `instanceUuid`, and
vCenter reports its own in the `about` of its service content, which the
source reads with one `GET` of the VI JSON API (vCenter 8.0 Update 1 or later,
as for ADR 0053) and only when Azure Migrate is read beside vCenter. A machine
of Azure Migrate is the machine vCenter listed when it has the same instance
UUID and its vCenter has the instance UUID the vCenter that was read reported.
The name Azure Migrate has for the vCenter then decides nothing: a vCenter the
appliance reaches by an address or an alias and the source by its DNS name is
one vCenter, its machines are merged, and the run warns with the count of
machines matched under another name. A machine of a vCenter with another
instance UUID is keyed by its vCenter as well, stays a component of its own
whatever its vCenter is named, and the run warns with the count.

Only where either side gives no instance UUID, a vCenter before 8.0 Update 1,
one that refuses the request, or a listing without the field, are the two
compared by name: Azure Migrate's name for the vCenter against the host of
`VMWARE_VCENTER_URL`, whatever the case. Where those differ for one vCenter no
machine is matched, every machine of both readings shows twice and a warning
says so on every run, naming the reason. The remedy is then to give
`VMWARE_VCENTER_URL` the name Azure Migrate has, where that is a name the
source may be given (an address, a name of one label and a name under `.local`
or `.internal` are refused), or to read that vCenter from one of the two
alone. That the listing at version `2023-06-06` carries `instanceUuid`, and
that it is the UUID vCenter reports of itself, are not verified.

Of two Azure Migrate machines with one instance UUID that vCenter did not
list, the first by resource ID keeps it on every run and the other is keyed by
its vCenter as well.

Hosts, datacenters, datastores and networks cannot share a key across the two
readings, since Azure Migrate names them by text alone. It builds them only
for machines vCenter did not list, keyed by a digest of the vCenter's instance
UUID and a digest of the name, so a vCenter two sites discovered is one
datacenter with one tree, and a machine both sites list is one machine. A
vCenter the listing gives no instance UUID is keyed by its resource in Azure
Migrate. Because the key rests on the listing of vCenters, that listing is
read whole or the reading fails, as the listing of machines is: a run that
was refused it would otherwise give every such node another ID.

### Azure Migrate alone

Without a vCenter URL the discovery is the inventory. The tree is a datacenter
for each vCenter and datacenter name, one group beneath it named to say that
clusters are not reported, the hosts the machines name, the machines, the
datastores their disks are on and the networks their adapters name. A listing
of sites, machines or vCenters that cannot be read fails the source for the
run, as a vCenter that cannot be read does (ADR 0016). Any other listing that
is refused or fails gives one warning and says nothing of what it would have held, and
nothing is deleted on its word: the source names the kinds of component the
listing would have filled as not read this run, and the run keeps the
components last read of each, marked with the day, as it does for any kind a
source could not list (ADR 0054). A refused listing of master sites, SQL sites
or SQL Server instances names the instances and their databases; of databases,
the databases; of web application sites, the web applications; of a site's
hosts, the datastores. Databases are named too when an instance holds more
than the 500 that are drawn, since the rest are then not known to be gone.

A listing's next page is read only within the subscription that was asked, and
within the resource group when one is configured. Resource Manager serves
every subscription from one host, so a link pinned to the host alone would
have the identity's token read another subscription and its machines join the
estate; such a link fails the listing it came from.

### Both readings on: one owner for each field

- vCenter owns the tree and every field its APIs return: identity, power
  state, processors, memory, guest operating system identifier, placement,
  tags, capabilities (ADR 0039) and platform properties (ADR 0053).
- Azure Migrate owns what only it reports: the guest's operating system
  version and support, FQDN, addresses, VMware Tools status, disk and adapter
  counts, software, and the SQL Server and web application nodes. It adds them
  to the machine of the same vCenter that vCenter listed with the same
  instance UUID.
- Three fields both can say, a machine's firmware and a host's maintenance
  mode and version, are ADR 0053's. Azure Migrate writes one only where it is
  absent or says `Not reported`.
- A machine of a vCenter the source does not read is added with a tree of its
  own. A machine of the configured vCenter that vCenter did not list is not
  added: vCenter is the newer word on its own inventory, and the discovery may
  lag it.
- Every node says which reading it came from: `vCenter`, `Azure Migrate` or
  `vCenter and Azure Migrate`.
- A failure of Azure Migrate leaves vCenter's tree as it is, with one warning.
  The kinds only Azure Migrate reads, the SQL Server instances, databases and
  web applications, are named as not read and the run keeps the components
  last read of them, marked with the day. The kinds vCenter reads too are
  judged by what vCenter read under its own datacenters: a machine vCenter
  stopped listing is marked and removed after the days every source allows,
  whatever Azure Migrate could not say. Named for the whole tree, a kind would
  be held under vCenter's datacenters as well, and holding machines so would
  keep every machine vCenter itself found gone. A run that cannot tell where
  a machine stands, as one that fails after a run that already found the
  machine gone, spares it; a mark it already holds keeps its day, so the
  first later run that reads its kind and still lacks it removes it when the
  days are over, and a run that finds it clears the mark. That holds for
  every source that names a kind as not read (ADR 0054, ADR 0060): a kind
  refused now and then no longer holds off for good the removal of what a
  read found gone.
- Under every other datacenter, in the trees of other vCenters that only Azure
  Migrate draws, those kinds are held: the source names them as not read by
  the root of each tree (ADR 0060), and what Azure Migrate drew of another
  vCenter is spared in Ardoq and kept in Bronze, marked as not read, until the
  discovery is read again. It names every datacenter vCenter read with nothing
  unread beneath it, and the six kinds vCenter reads too (machine, host,
  datacenter, group, network and datastore) under a root no node has,
  `vmware-azure-migrate-not-read`. A kind named by root is held under every
  root a run does not draw, which the trees of other vCenters are on such a
  run, and no root drawn then may name it, since each is vCenter's. Every
  datacenter is named on every run, so that the run keeps the record of the
  Bronze copy the first run that fails is judged by; without it that run
  spares every component of the six kinds, vCenter's as well. With a site's
  hosts refused, the datastore is named so under each datacenter of another
  vCenter, whose datastores only that listing gives.
- A machine vCenter stopped listing that holds a workload held unread stays
  until Azure Migrate is read again, since a component is not removed while
  one beneath it is kept.

No machine is counted twice where the two vCenters can be compared by instance
UUID, or failing that where Azure Migrate names the vCenter as the source's
URL does: both readings then give the machine one key.

### What the vCenter reading is kept for

Clusters with their high availability and resource scheduling; vCenter's
object IDs; vSphere tags, which carry the dog-tag; hardware version; secure
boot, virtual TPM, encryption, ESXi build and vSAN (ADR 0053); the product
capabilities (ADR 0039); networks with their type; and datastores no disk of a
discovered machine uses. A tenant that needs any of them turns the vCenter
reading on beside the discovery.

### What the discovery adds

- Installed software: a count and the server products among it in two fields,
  and the list, at most 500 entries for a machine, in the read model and a Gold
  view. The software asset management fields are not reused: another product
  switches them on, and Azure Migrate names no identifier a technology product
  could be matched by.
- SQL Server instances and databases and IIS and Tomcat web applications as
  nodes beneath the machine they run on, of three types of their own, with an
  instance on several machines connected to the others.
- The support status and end date of the operating system and of SQL Server,
  as Azure Migrate reports them.

### Dependencies between servers: the one action that is not a read

Behind a flag of its own, `feature.vmware_azure_migrate_dependencies.enabled`,
off by default and effective only with the discovery's flag on, the source
asks each site to export the dependencies its agentless dependency analysis
recorded, and reads the file.

**This is the one thing the engine's Azure identity is asked to do, on any
source, that is not a read.** It calls
`Microsoft.OffAzure/vmwareSites/exportDependencies/action`. (Its settings come
through API Management's `listValue/action` and Key Vault, which Azure names
actions and which return a value; they are reads of the engine's own
configuration, not of a source.) Azure Migrate
serves dependencies no other way: there is no listing of them, and the
alternatives are a person exporting from the portal by hand or an agent on
every server. The action is accepted for these reasons and within these
limits:

- It changes nothing an operator set and nothing that was discovered. It has
  Azure Migrate write a file to storage of Azure Migrate's own and answer with
  an address to fetch it from. It does not enable or disable dependency
  analysis on a server; the actions that do are never called and are in
  neither role.
- The permission is one action. The role published as
  `examples/sample-estate/azure/azure-migrate-dependency-export-role.json`
  holds it and nothing else, and a test ties that file to the constant the
  code calls. The status of the operation is a read and is in the reader role.
  No built-in role is recommended for it: `Azure Migrate Owner` and
  `Contributor` hold it with everything else.
- It has a flag of its own, so a tenant that reads the discovery need not
  grant it, and an identity without it loses only the dependencies.
- The sync grants nothing. The owner creates and assigns the role.

One run asks at most one export of a site, of at most 20 sites, for the last
30 days, which is all Azure Migrate keeps for export. The request that starts
an export is sent once and never again: sent again it would start another. The
operation is waited for at most 180 seconds, polled no more often than every 2
seconds and no less often than every 30, at the address the answer names. That
is `Azure-AsyncOperation` when the answer has it and `Location` only when it
has not, as Resource Manager documents for an operation that goes on ("Track
asynchronous Azure operations", read on 2026-12-20); with both, the status is
read at the first and the result once at the second. Failing both, it is the
operation the body names by its ID. Each must be Resource Manager's, over
HTTPS and within the subscription. A read of the status and the fetch of the
file are sent again after a connection that fails or an answer of 429 or 5xx,
at most four times in all, by the exporter and not by urllib3.

The file's address carries its own signature. It is fetched over HTTPS,
on a session of its own that never carries the identity's token, only from a
host that is a storage account's blob endpoint, on port 443, of the Azure
environment whose Resource Manager the export was asked of, with redirects
refused and at most 64 MiB. The suffix comes from a fixed table of the
environments Microsoft documents, chosen by Resource Manager's address and
never by a setting or by the answer: `blob.core.windows.net` for
`management.azure.com`, `blob.core.usgovcloudapi.net` for
`management.usgovcloudapi.net` and `blob.core.chinacloudapi.cn` for
`management.chinacloudapi.cn`. The source asks global Azure's Resource Manager
only, so only the first row is reached today; the other two are reached when
the reader is given such an endpoint, which is a decision of its own.

The address is never logged and never kept. A failure of the fetch is logged
by its kind alone, because an exception's text holds the address; and the
file's session is built without urllib3's retries, because the warning urllib3
logs before a retry of its own names the path and the query, signature and
all. A test breaks a real connection to the file's host and finds neither a
query nor the signature on the root logger or on urllib3's.

The file is untrusted text. It is read by the documented columns, as CSV or as
a ZIP archive holding one CSV of at most 256 MiB, a line at a time; a file
without the columns, with a line of more than 16,384 characters, a row of more
than 64 cells, more than 2,000,000 rows or more than 200,000 pairs of servers
is not read at all, since part of a site's dependencies is not its
dependencies. Names and processes are cut to a bounded length and stripped of
control characters, an address must parse as one, a port must be one in ASCII
digits, and a pair keeps at most 20 ports and 20 processes on each side: the
lowest ports and the first names by their letters, whatever the order of the
rows. A number is read as one only when its digits are ASCII: other digits
pass for digits and are refused as numbers, in a process name, a port, a
`Retry-After` and a `Content-Length` alike. A row that cannot be read is left
out and counted, and the export is then taken as read in part: nothing of it
fails the source, and what one site's rows cannot give leaves the other sites
and the tree as they are.

A row names a server by name and address. It is matched to a machine of its
site by display name, by FQDN or by an adapter's address; a name or address
two machines share matches neither.

- A dependency between two machines of the tree is a reference from the one
  that calls to the one called, of a type of its own: `Depends On`, or the ID
  or label `VMWARE_DEPENDENCY_REFERENCE_TYPE` gives. With the dependencies'
  flag on the run is refused when another reference type setting names that
  type too; with it off the type is none of the sync's and refuses nothing,
  so a configuration that gave another reference `Depends On` loads and runs
  as before. The blueprint holds it as
  `vmwareDependencyLink` on the VMware workspace with the product
  `migrate_dependencies`. A type whose references the sync removes must be one
  no other reference shares, so the type the workspace draws between a machine
  and what it connects to is not used.
- An address that is no machine of the tree is not made a component: a busy
  server talks to thousands. It is counted, and listed in two fields named as
  holding addresses, so that whatever hides addresses finds them.
- A machine says how many machines it calls, how many call it, how many
  addresses outside the tree are on either side and how many of the machines it
  calls are in another datacenter, with bounded lists of the machines, ports,
  processes and addresses. At most 200 dependencies of a machine are drawn and
  kept.
- A machine says `Reported` only when its site's export was read and either
  the machine is in a row or Azure Migrate says dependency analysis is enabled
  on it. Every other machine says `Not reported` and carries no count of this
  run: an export that was refused, failed, did not finish, was too large or
  could not be read, and a machine nobody watched, are not machines that call
  nothing.
- An export that was not read empties nothing. The source says of each machine
  of that site that its dependencies were not read, and the run gives the
  machine what the last export read of it held: its rows of the read model
  and its references to machines still in the tree, and its counts and lists
  counted from those rows, with the day in `VMware_Dependency_Last_Read`
  beside `Not reported`. The same holds when the discovery cannot be read
  beside vCenter. A machine of which nothing was kept shows nothing.
- **A dependency that has ended leaves Ardoq after two whole reads.** An
  export that was read and no longer lists a pair takes it out of the
  machine's counts and lists and out of the read model, and the tree states
  the reference no more. The VMware source owns the dependencies' type, as the
  four clouds own the network model's (ADR 0060): each reference of it the
  sync writes ends its description with the line that says so, the first
  whole read that does not state it adds `Not stated since <day>`, and the
  second removes it, at most 1,000 in a run. A reference without that line,
  drawn by hand or written by another source, is never removed, and is
  counted. Nothing is removed while the aligner or the deletion of orphans is
  switched off.
- The type is owned only with the dependencies' flag on and only for a read
  that is whole: every site's export read, no row left out, no machine calling
  more machines than are drawn, and no row naming a server by a name or an
  address two servers share, since such a row names neither and a pair that
  was real would drop out of it, which a warning then counts. Each end of a
  row is named by its name and then by its address, each first among the
  machines of the export's own site and then among those of every site: a
  row of one site's export names a machine another site discovered, as one
  an appliance took over, while names and private address ranges that repeat
  on another site, as another vCenter's, leave the machine the row's own site
  holds named. A row is taken as naming two servers only when neither its
  site nor every site holds the alias once.
- A machine whose dependency analysis is off, or that Azure Migrate does not
  discover or lists as deleted, says nothing of its own calls: no export
  records them. It is marked as a machine of an export that was not read is,
  and shows what was last read of it joined by what the machines it talks
  to saw of it this run, in its references, its rows of the read model and
  its fields alike: each machine or address it calls once, as the newer read
  says it, every count and list counted again from those rows, the machines
  that call it those the tree draws calling it, and the addresses outside
  that called it those either read named. The two are kept together, since
  neither says the other has ended, and the read stays whole for the others.
  `VMware_Dependency_Last_Read` is then the day of the oldest read so
  joined: the calls it makes are those read that day and every one a read
  since has added, none taken out until a read of its own is whole again.
  A machine of the tree that Azure Migrate does not discover or lists as
  deleted is also the end of no row, since a row that calls it names only an
  address: every reference to it is kept as last kept, the read again staying
  whole. While the discovery cannot be read beside vCenter, what was kept of
  a machine the tree lacks, as one of another vCenter, is kept for the run
  that reads it again.
- No failure of the export fails the source. After a 401 or 403 no other site
  is asked in the run.

### Two products

The discovery's flag switches on the product `migrate`: 29 fields with the
VMware source as their carrier, three component types, two reports, a
viewpoint, an alert and charts. The dependencies' flag, with the discovery's
on too, switches on the product `migrate_dependencies`: eleven fields, the
reports "VMware Server Dependencies" and "VMware Servers Talking Across
Datacenters", the viewpoint "VMware Application Dependency Map" and a chart.
Without the discovery's flag the dependencies are not read, so the engine
takes their flag for off: readiness, the gated fields and the reference type
all follow the pair (`FLAG_NEEDS` in `src/ardoq_sync/utils/feature_flags.py`).
With a flag off the sync neither writes nor empties a field of its product,
through the shared list of gated defaults, and the blueprint equals the one
built without it.

### A part of a component that was not read

Keeping a kind of component a source could not list (ADR 0054, ADR 0056) keeps whole
components. Here the machine was listed and one part of it was not read, so
that is extended: a source names a part of its components as a carried facet,
with the fields and the connections, or the references of one type, that
belong to it, and marks each node
whose part it could not read. Each run keeps, beside the last reads of the
unread kinds and under the same digest check, what every unmarked node says of
the part and the day; a marked node is given back what was kept of it, joined
by what it says this run, and the marker is taken off before the tree is
stamped, pushed or kept. A source may also mark a node no read of the part
could name: every node read keeps its references to it as last kept. While the
facet's kind is not listed everywhere, what was kept of a node the tree lacks
is kept too. A field the source wrote this run stands, so the status says
`Not reported`. What is kept is forgotten with the source, and with the facet
when the source names it no more (`src/ardoq_sync/sync/carried_facets.py`).

This is for what a run shows: the fields in Ardoq, and Bronze and the read
model, which hold only what a run hands them and would otherwise show a
machine with no dependencies for every run whose export was not read. It
deletes nothing. A reference given back is one the tree states, so a source
that owns its type does not remove it while the part is unread. The marker is the run's own. It is put on the node and never on a
record, so the raw copy of what was read does not hold it, and it is taken off
also on a run that carries nothing because a breaker holds the source's read
back.

### Fields that hold addresses and names of hosts

Of the values the sync treats as sensitive, the two products add IP addresses
and host names. They add no name or email of a person, no account or identity
name, no subscription, tenant or account ID and no cost: the run-as account a
machine names is never kept, and no node holds a resource ID of Azure.

| Holds | Fields in Ardoq | In the read model |
| --- | --- | --- |
| IP addresses | `VMware_IP_Addresses`; `VMware_Dependency_Destination_Addresses` and `VMware_Dependency_Source_Addresses`, of the addresses outside the tree | `vmware_ip_addresses` in `vw_vmware_machines_current`; `destination_address` in `vw_vmware_dependencies_current` |
| Host names | `VMware_Guest_FQDN`; `VMware_vCenter`; `VMware_Web_Server`; `VMware_Web_Bindings`, which holds the host name of each binding with its port; `VMware_Dependency_Targets`, the names of the machines called; and the names of the components themselves: a machine, a host, and a SQL Server instance, whose name begins with its server's | `vmware_guest_fqdn`, `vmware_vcenter` and `machine_name` in the three views; `destination_name` in `vw_vmware_dependencies_current` |

`VMware_Dependency_Ports` and `VMware_Dependency_Processes` hold port numbers
and process names, and the software list holds product names; none is on the
list, and each says how a machine is reached or what may be vulnerable on it.

Three Gold views show the newest batch: `vw_vmware_machines_current`, each
machine with its guest and its dependency status and counts;
`vw_vmware_installed_software_current`; and `vw_vmware_dependencies_current`.
All three are granted to the exposure readers only and to no other consumer,
as the views of exposures and of security findings are (ADR 0032, ADR 0048):
the first holds each machine's addresses, host name and vCenter, the second
says what may be vulnerable where, and the third who calls whom at which
address.

The three views are created with the other Gold views whatever the flags say,
as the views of security findings are (ADR 0048): the canonical job reads no
feature flag of the sync. With both flags off the software and dependency views are
empty and the machines view holds the machines vCenter read, with a discovery
source, guest columns and dependency status that are null, which its column
comments say means not read.

### Changing reading

A tenant that turns Azure Migrate on beside the vCenter it already reads keeps
its components, as set out above.

A tenant that stops reading vCenter and reads Azure Migrate alone does not keep
its tree. Azure Migrate reports no clusters, so every host and machine moves
beneath the group "<datacenter> (clusters not reported)"; the clusters, and
the group that held vCenter's hosts outside a cluster, are no longer in the
tree and are removed as any component its source no longer reads is; the
datastores no machine's disk is on go the same way, and so do the fields only
vCenter fills. A component keeps its identity through the move only if its
name is the same in both readings, which holds when Azure Migrate's
`displayName`, `hostName` and `dataCenterScope` are vCenter's names for the
machine, the host and the datacenter. That is not verified. Where a name
differs, the component is removed and another is created, and what people
added to it in Ardoq is lost with it. Such a tenant should run both readings
together first and compare the names.

## Consequences

- A tenant with an appliance needs no path from the sync to vCenter and no
  vCenter account to have its virtual machines in the model, and gets software,
  SQL Server and web applications that vCenter never held.
- A tenant that reads vCenter alone sees no change. One that switches Azure
  Migrate on beside it sees the record ID of each virtual machine in Bronze
  and the canonical model change once, from vCenter's ID to the instance UUID,
  and no component in Ardoq change its identity or its name.
- A tenant that changes from vCenter to Azure Migrate alone loses its clusters
  and may lose components whose names the two readings give differently
  ("Changing reading").
- Machines are matched across the readings by the instance UUID of their
  vCenter, and by its name only where that cannot be had. A vCenter before
  8.0 Update 1 that Azure Migrate knows by another name than the configured
  URL gives every machine twice, with a warning on each run.
- Read beside Azure Migrate, vCenter is asked one more request a run, for its
  own instance UUID; a vCenter that does not answer it is compared by name.
- A reading that is refused the listing of vCenters fails: alone the source is
  skipped for the run, beside vCenter the run goes on with vCenter's tree.
- A run that cannot read Azure Migrate beside vCenter removes what vCenter
  stopped listing under its own datacenters as any run does, and holds the
  trees of other vCenters until the discovery is read again. A machine such a
  run cannot place is spared and keeps the day of its mark, so it goes on the
  first later run that reads it after the days of grace. Each run keeps a copy
  of the nodes of the workload kinds only.
- The three Gold views exist, and add their statements to each refresh of
  Gold, for a tenant with both flags off.
- The three Gold views are open to the exposure readers alone. A consumer who
  wants a machine's guest or its dependency counts and may not read exposures
  is given neither.
- Read from Azure Migrate alone, the estate has no clusters, no vSphere tags,
  no hardware version and none of ADR 0053's security properties. A machine's
  dog-tag then comes from the tags Azure Migrate returns for it, if it holds
  one.
- The model is as fresh as the appliance's last discovery, which the sync
  cannot hasten; a machine says when its guest was last read.
- Software reads are bounded at 2,000 machines a run and stop at the first
  that fails, so a very large estate whose machine listing leaves software out
  is covered in part.
- The bootstrap takes a VMware source with a vCenter URL, an Azure Migrate
  subscription or both.
- With the dependencies on, the engine's identity holds one permission on a
  source that is not a read, and a run may wait up to three minutes for each site. Each run
  leaves one exported file in storage that Azure Migrate manages; the sync
  cannot remove it and does not know how long it is kept.
- A run whose export is not read says `Not reported` and shows the
  dependencies of the last export that was read, with its day; the day says
  how old they are, and the run warns each time.
- A reference between two machines leaves Ardoq only after two whole reads
  that do not list it. A server whose dependency analysis stays off keeps the
  references last read of it, and those its peers saw since, for as long as it
  is in the tree, and its fields and rows of the read model say the same
  calls, under the day of the oldest read they join; so does a reference to
  a server no export can name; and a run that is not whole removes nothing.
  The dependency map so lags an estate whose reads are seldom whole or whose
  analysis is switched off in waves, and never removes a call wrongly.
- A machine read whole that calls a server no export can name keeps the
  reference to it, and its fields and rows count that call as a call to that
  server, as last kept, never as one to the address outside the estate the
  row took the server for, nor as no call when the row is gone. The row of
  the Gold view names the day the call was last read in `last_read`, null on
  every row read since. A call from that server to the machine is counted as
  the export gives it: once no export names the server, its address is an
  outside caller's.
- What is kept between runs is used only when the run's state holds its
  digest. A run that ends between keeping it and saving its state, followed by
  a run whose export is not read, has nothing to give back, and the machine
  shows no dependencies until the next export that is read.
- Dependencies are what the appliance saw in 30 days: a call made once a
  quarter is absent, and a server without dependency analysis says nothing.

## Not verified

No discovered estate was read. Unverified, and to be checked in a tenant with
an appliance (`docs/testing.md`): that `instanceUuid` equals the instance UUID
vCenter's REST API returns, on which the shared key rests; that the listing
of vCenters at version `2023-06-06` returns `instanceUuid`, which Microsoft's
template reference for that version does not list (it lists what can be
written) and the `Az.Migrate` model of version `2020-01-01` documents as read
only, and that it equals the `about.instanceUuid` vCenter reports of itself,
on which the matching of the two readings and the keys of the trees of other
vCenters rest, each falling back to names and resources where it is absent;
the values of
`powerStatus`; the form of `dataCenterScope` and of a disk's `path`; whether
the machines listing carries the applications; whose tags a machine's `tags`
are; that `hostName`, `displayName` and `dataCenterScope` are vCenter's names
for the host, the machine and the datacenter, on which a change of reading
rests; the name Azure Migrate holds for a vCenter, on which the matching of
the two readings rests where no instance UUID is had; paging of a large site; and how often the appliance
refreshes the inventory.

No export was started, since a site without an appliance has nothing to
export and starting one is the action itself. Unverified: what the stable
version answers to the request, a 200 or a 202, and whether it names the
operation in `Azure-AsyncOperation`, in `Location` or in the body: no page of
the action itself was found, so the code follows what Resource Manager
documents for every such operation and accepts each; that
the operation's result holds `SASUri`, as Microsoft's sample script reads it
on a preview version; whether the file comes as CSV or zipped; the storage
host; the exact column names; what a site answers when dependency analysis was
never enabled or the action is refused; how the names in the file relate to a
machine's display name and FQDN; and how long the file is kept.

## Alternatives considered

- **A source of its own.** Every machine twice for a tenant with both, in two
  workspaces.
- **Replace the vCenter reading.** Loses clusters, tags and the security
  properties, which Azure Migrate does not serve.
- **Keep vCenter's ID as the key with both readings on and match them
  later.** Two keys for one machine, and a machine only Azure Migrate reads
  has no such ID.
- **Key every machine by its instance UUID, flag on or off.** The first form
  of this decision. It gave a source that reads vCenter alone other node IDs
  and other records for a feature it had not switched on.
- **Match the readings by instance UUID alone.** A machine of another vCenter
  with the same UUID would be given the guest of a stranger.
- **Match the vCenters by name alone.** The second form of this decision. The
  appliance and the source may reach one vCenter by different names, and the
  URL cannot always be given the other name.
- **Hold every kind Azure Migrate may fill as not read when it fails beside
  vCenter.** The third form. It kept the machines vCenter itself had stopped
  listing.
- **Create the Gold views only with a flag on.** No Gold view depends on a
  flag of the sync (ADR 0048).
- **Leave the retries to urllib3.** Its warning before a retry names the
  address, with the subscription ID or the file's signature.
- **A preview API version.** It adds secure boot and may be withdrawn.
- **Leave dependencies out.** The first form of this decision. The owner asked
  for them: an application dependency map is what the discovery is most wanted
  for, and nothing else in the model says which server talks to which.
- **A broader role for the export.** `Azure Migrate Owner` or `Contributor`
  would do and may change the project. One action is enough.
- **The actions that draw a map** (`generateCoarseMap`, `generateDetailedMap`,
  `clientGroupMembers`, `serverGroupMembers`). Four more actions, one machine
  or group at a time, for what one export gives for a site.
- **A component for every address a server talks to.** Thousands of components
  of no architectural meaning, each an address in a field nothing would mask.
- **Follow the file wherever its address points.** The address comes in an
  answer and would then choose where the sync connects.

## Notes

- **2026-12-22.** Environment masking (ADR 0061) gives every field, view
  column and component type of this reading a kind. A machine's guest host
  name, its vCenter and a web application's web server are masked as names,
  and its IP addresses and the addresses a machine calls or is called from as
  addresses, each one by one. A web application's bindings are masked
  binding by binding as URLs, a kind of their own (`url`): the host each
  answers for becomes a name's pseudonym, or an address's when it is one,
  and its scheme, its port and a host of `*` or none stay, so a binding
  reads `https://<pseudonym>:443`. Free text would have kept a host of one
  label, which has no shape to find it by, and the connector knows which part
  of a binding is the host. A SQL Server instance keeps the default of the
  VMware source, masked, as its name holds its server's. The servers a
  machine calls, the processes of a dependency and the server software are
  free text: they keep their words, and an address, a qualified host name or
  a name of the tree written into them is replaced, so a call reads
  `<pseudonym>: 1433, 1434`. Each such text, and the list of bindings, is bounded by
  leaving whole entries out and counting them in `... and N more`, and a
  value longer than its field, an application, a role, a database or a
  process, is cut between words or left out: masking replaces a name only
  whole, and a name cut inside would have reached a masked environment as
  its first letters. A binding with a part longer than such a part can be,
  with a space in one, or with a host that holds a colon and is no IPv6
  address (which is bracketed, as a URL writes one), is left out and counted
  among the bindings left out. The count follows the last binding listed and
  is no part of it: every list kind of the masking masks the entries before
  it and keeps it (ADR 0061). A vCenter's name is kept whole or not at all:
  one of more than 200 characters, with a space, or with a label longer than
  DNS allows, which no text can be searched for by its shape, is left out, and
  a datacenter that would have been named after it is named `Datacenter not
  reported`, told apart from another by its ID. Each kind of value left out
  whole, an application, a role, a datacenter, a database, a web application's
  name, a binding, a vCenter's name or a dependency's process, is logged once
  a run with its count and the reason that kind is left out for, never with
  the value; a vCenter's name is counted once for its vCenter, however many
  machines name it. A machine's count of installed software is the count of
  the applications Azure Migrate reported with a name, an application whose
  name is left out among them, so it may be more than the machine's rows in
  `vw_vmware_installed_software_current`, which lists each name, version and
  vendor once, without the names left out, and at most 500 of them. A database and a web application are
  named as free text too, as an application's name is a site's or a
  product's and not, by construction, a host's: a site named after a host
  name of one label (an IIS site called `shop`) is therefore sent as
  written, while one named after a qualified host name is replaced. That is
  a limit kept for readability. The operating system and its
  support, SQL Server's edition, version and support, counts, sizes, states,
  ports, the discovery source and the days read are not sensitive. In the
  Gold views a machine's name, its record ID and its instance UUID, which the
  masking takes for an identifier as it takes any UUID, a destination's name,
  record ID and address, the processes and the installed software are
  masked for a reader outside the unmasked group.

## Note, 2026-12-22

`FLAG_NEEDS`, and `in_effect`, which reads it, moved from
`src/ardoq_sync/utils/feature_flags.py` to `src/ardoq_sync/feature_manifest.py`,
where the flag a feature needs is one field of the feature's row (ADR 0066).
What the pair of flags does is unchanged.
