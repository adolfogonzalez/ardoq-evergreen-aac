# 0060. Build one network model for every cloud from what the connectors read

- **Status:** Accepted
- **Date:** 2026-12-20

## Context

The cloud connectors say what a resource is and which application it belongs
to, and since ADR 0049 whether the internet reaches it. None says how the
estate is wired: which networks exist and with which address ranges, which
subnets they hold, what is peered with what, where a subnet's traffic leaves
and which workloads sit where. An architect who wants the network of four
clouds in one place has to read four consoles, each with its own words for the
same things.

Most of the answer is already read. On 2026-12-20 Azure Resource Graph returned
a virtual network with its address space, its subnets and its peerings in the
`properties` the connector already receives; Cloud Asset Inventory returned
networks, subnetworks, routes and firewalls in the resource document the
connector already asks for; OCI's resource search returned a VCN, a subnet, a
route table and a gateway with `return allAdditionalFields`. AWS is the
exception: Cloud Control, which the connector lists resources through, does
not list most network types, and the EC2 `Describe` operations do.

Each cloud names the same thing differently (virtual network, VPC, VCN;
network security group, security group, firewall rule, security list), and a
model that kept each cloud's words would need four sets of fields, four sets
of reports and four viewpoints that could not be laid side by side.

## Decision

Behind `feature.cloud_network_model.enabled`, off by default, the Azure, AWS,
GCP and OCI connectors build one network model, in one vocabulary, and stamp
it on the tree they already build.

1. **One vocabulary.** Every network resource says what it is in
   `network_kind`: `Network`, `Subnet`, `Route table`, `Route`, `Peering`,
   `Gateway`, `Transit hub`, `Firewall`, `Rule set`, `Load balancer`,
   `Private endpoint` or `DNS zone`. Twenty-six more fields, the same for every
   cloud, hold the address ranges, the counts, the peers and their state, the
   route table, a summary of the routes, where the default route leads, the
   gateway type, the rule counts, the load balancer scheme, the private
   service, the DNS zone and how much of the network was read. A cloud's own
   word for a thing stays in the resource type the connector already writes.

2. **One model, four readers.** A module that makes no request
   (`connectors/cloud_network.py`) takes leaves each connector hands it, in one
   shape, and works out the fields and the references. Each cloud has a small
   module that turns its own answer into those leaves. Azure and Google Cloud
   read the response they already hold and make no request more. OCI makes one
   more resource search for each network type the tenancy holds, shares the
   searches network exposure already makes, and lists through their own API
   the three types the search returns too little of. AWS lists eighteen kinds of
   resource through the `Describe`, `List` and `Get` operations of EC2,
   Route 53, Direct Connect and Network Firewall, with clients that are built
   only while the flag is on.

3. **Metadata only.** Address ranges, names, states and counts are kept. No
   rule of a rule set is kept, only how many it holds; no address of a single
   host is kept, and a route to one host (`/32`, `/128` or a bare address) is
   counted and neither shown nor kept: each reader drops it before it keeps
   a record, so the address is in no leaf, no field and no Bronze row, and a
   table of such routes alone shows its count and no route; a next hop that is an address says what
   it is and the address is dropped; no key and no shared secret of a VPN is
   read. Fields that hold an address range or a host name are named as such in
   the catalogue, and so are the kinds whose component is named by a host
   name, so that whatever masks them can find them.

4. **Bounded, and honest about what was not read.** An AWS listing stops at
   50 pages and 5,000 items, an OCI search at the connector's page bound, a
   route table at 500 routes, any other list inside one resource at 200
   entries, a field at 20 names. A read the identity is refused, a search that
   fails and a list cut at its bound, inside a resource or of resources, are
   each named on the root of the tree in `network_unread`, and the root says
   `Reported`, `Partly reported` or `Not reported` in `network_read_status`. A
   refusal never fails the source and is logged by its error code only,
   because the message names the caller. Any other error from AWS fails the
   source for the run, and is raised without the SDK's error behind it. An AWS
   type that was not listed whole (refused, cut at its bound, or of a service
   with no endpoint in the region) is named to the aligner, which keeps the
   components Ardoq holds of it and marks them as not read: a listing that
   stops being allowed must not look like a network that was deleted. It is
   said of the region's own tree, by the tree's root
   (`unread_resource_types_by_root`), so a type refused in one region holds
   no deletion in a region that listed it whole. Which tree a component
   belongs to is decided by identity, from what the sync itself recorded,
   and never from where the component stands in Ardoq: the source's last
   Bronze copy places each record under a root by the records' own ids, and
   the run's state remembers what an earlier run found gone
   (`unread_kinds.listed_whole`). A component may be taken for gone only when
   those place it, and every component of its name, under a root this run
   read and listed the type under whole. Everything else is spared: a
   component Bronze does not know, one whose root cannot be established, one
   under a root that was not read, one whose name a component under such a
   root shares, and one the copy holds only as kept from an earlier read. A
   parent that a person moved or renamed in Ardoq, or that another region's
   tree took over, therefore changes nothing. A component is placed by its
   name as read, never by the name it was pushed under, which depends on the
   rest of the tree (two nodes of one name are each pushed as
   `<name> (<parent's name>)`). So of two firewalls of one name, the one a
   region that listed whole no longer holds and its namesake under a region
   that is unread are both spared while the gap lasts. A component that
   Ardoq knows by a name qualified that way is never given by the names as
   read: it is spared, saying it was not read, while any region of its
   source is unread for its type, whether its resource is gone or not, and
   goes after the grace period once every region has listed the type whole.
   When one of two firewalls of one name, both in regions that listed whole,
   is gone while a third region is refused firewalls, the one left is pushed
   under the bare name as a new component, and both old ones stay until the
   third region lists firewalls whole again; Bronze keeps the gone one's
   record as found gone. That is accepted as the price of never deleting by
   a name the tree as a whole decides: placing by the name a component was
   pushed under once deleted a live one. Ardoq, the carried kinds and Bronze
   otherwise keep the same components by the same rule: a record whose name
   Ardoq spares stays in Bronze, saying it was not read, so the canonical
   model does not take for gone what Ardoq still holds.

   A record of a component found gone under a region that listed its type
   whole stays in Bronze, marked as found gone (`found_gone_since`), until
   Ardoq has deleted a component of its type and name or the region lists
   the name again. The aligner says what it deleted by resource type, read
   from each component's description, so a deletion of a subnet never takes
   the record of a firewall of the same name; a name Ardoq no longer holds
   at all, as one a person deleted, is taken as of every type not listed
   everywhere, but for a type of which a component is still known by that
   name under its parent's. Later runs place the record as one that was
   read, so a run that could not tell what is gone does not leave the
   component spared for good: it goes once a run has written the copy and
   pushed again. The canonical model, drift and the product diagrams never
   read such a record. A run that may delete nothing, with the aligner or
   orphan deletion off, keeps no record as found gone, so neither Bronze nor
   the state grows while a gap lasts. Orphan deletion switched back on finds
   what a region listed whole without still remembered with its type in the
   unread state, and the first run that may delete marks it; the aligner
   switched back on remembers nothing of what went while it was off, and
   such a component is spared until its type is listed in every region
   again.

   Those records count only while they are what the last push left in
   Ardoq. For each workspace and source that says per root what it read, the
   run's state keeps a record of its Bronze copy (`tree_copies`): a digest of
   the copy (of each record its id, parent, name, type, whether it was read
   and whether it was found gone), whether the last push left it, the names
   of the records found gone that the sync vouches for in it, and which of
   those Ardoq has deleted. A source that says nothing per root keeps no such
   record and costs no write of the state. A run that pushes a tree without
   writing its copy, as when a deletion breaker holds the source back or the
   last copy could not be read, leaves the copy untrusted and no longer
   vouches for a record found gone whose name the tree holds: Ardoq is then
   ahead of the records, and a name that is unique in one region only, such
   as a firewall's or a type component's, may by then stand under another
   region. A copy that cannot be read, that is not trusted, that has no
   digest, or whose digest is another, as after the Bronze copy is restored
   without the state or the state is reset, names nothing: every component
   of a type that was not listed everywhere is spared, what earlier runs
   found gone is forgotten, a record found gone that the state does not vouch
   for in that very copy becomes a record that was not read, and nothing of
   such a type is deleted until a run has written the copy and pushed again.
   The first run after an upgrade to this is such a run. A component that
   went missing under a region that listed whole during such a run is kept in
   Bronze as not read, which places nothing, so it stays until its type is
   listed in every region again. The rule for the whole mechanism is: when
   in doubt, spare.

   The record is safe against a job that stops. As soon as a source's Bronze
   copy is written, and before its tree is pushed, the saved state is made to
   say, for that source alone, that the copy is the new one and not yet
   trusted, with the records found gone it keeps; the run's own save, at its
   end, trusts it once the tree was pushed. A job stopped in between, or a
   push that raised, therefore leaves no copy trusted, and the records found
   gone still vouched for: the next run spares, and the one after places
   them. A tree pushed without its copy first has the saved state say that
   its copy is not trusted and vouches for no name the tree holds; when that
   write fails the tree is not pushed at all, and fails the run, because the
   record still saved would outlive that push. A job stopped after a copy is
   written and before the state says so leaves a copy the state does not
   name: its records found gone become records that were not read. It costs
   one more read and write of the state file a run for each source that
   takes part. The digest reads each value as JSON holds it, so no two values
   read alike, and a copy that holds an id twice, or something that is not a
   record, has none.

   One case the digest cannot see: a volume restored whole, the state file
   and the Bronze copies together, to before a push. The two agree with each
   other and not with Ardoq. After restoring the volume the operator resets
   the sync state, or the sources restored; a reset forgets the digests, and
   the next run spares. The same holds after rolling back across this
   release: the release before it keeps the record unchanged while it
   pushes, so the operator resets the sync state before returning to this
   one. The write ahead of a push reads and writes the whole state file, so
   an operator command that changes the state while a job runs may be lost;
   such commands are run between runs. The record of a source no longer
   configured is dropped with its unread kinds.

   The subnets made beside one network are bounded at 3,000, the most Azure
   allows a virtual network, so a network within the provider's limit is
   never cut. One that still returns more is cut there, names the subnet
   type for the whole source (`unread_resource_types`), because
   Resource Graph answers for the subscription and not for one network: one
   such network holds the deletion of subnets in every network of the
   subscription until its subnets are listed whole again. The subnets are
   held out of the network's own catalogue record, which 1,200 of them would
   make longer than a catalogue line may be; each is a record of its own in
   the tree.
   `Not reported` is never replaced by a guess: a subnet whose route table was
   not read does not say its default route is `None`, and two networks cross
   environments only when each states one in its own tags; otherwise they say
   `Not known`. A peering that is disconnected, and one AWS still lists after
   it was deleted, rejected, failed or expired, joins nothing: no reference
   and no crossing is drawn from it.

5. **References with names.** Five reference types join the model:
   `Located In`, `Peers With`, `Attached To`, `Routes Through` and
   `Governed By`. Each has a setting, a numeric ID or a label, as the CALM
   reference types have. The mapper resolves a label to the ID the workspace's
   model gives it, and skips and counts a reference whose label the model does
   not hold. A reference that no longer holds is deleted: each cloud source
   names the five types as its own (`owned_reference_types`) for a tree read
   with no gap that could hide one, and after the push a reference of those
   types between two of the source's components that the tree states, which
   the tree does not state, is removed as a stale link between workspaces is
   (`sync/tree_references.py`, `ArdoqClient.reconcile_tree_references`), at
   most 1,000 a run. A refused or cut listing of peerings leaves `Peers With`
   out of the types, one of transit gateway attachments `Attached To`, and a
   list cut inside a resource or a detail read that failed leaves out all
   five; a source held back or a tripped breaker removes nothing. A reference
   to another source's component, of another type, or of a component carried
   from an earlier read is never touched.

   Four rules keep that clean-up from deleting what it should not:

   - **Only what the sync wrote.** An Ardoq reference carries a description,
     and the mapper ends the description of every reference of these types
     with a line of its own, `Source: <source> | Synced reference`. Only a
     reference that ends with that line for the source is ever removed. One
     drawn by a person or another tool does not, is left, and is counted as
     `by_hand` in the audit events. A reference drawn by hand between the
     same two components and of the same type as one the tree states is the
     same reference to Ardoq: the push writes its description, and it is the
     sync's from then on. The mapper writes the line only for the sources
     that may own the type, the four clouds
     (`tree_references.OWNED_REFERENCE_SETTINGS`); the same type stated by
     any other source is written as it always was.
   - **Two whole reads in a row.** A reference the tree does not state is
     first made to say so, `Not stated since <day>`, and stays. A later whole
     read that still does not state it deletes it; a read that states it
     again writes its description anew. One listing that returned less than
     there is, with no gap said, therefore deletes nothing. Each environment
     keeps this in its own references, so no state is shared.
   - **What the tree states is everything pushed for it.** The clean-up
     compares against every reference the mapper pushes for the tree:
     parents, connections, conformance and relationships
     (`ArdoqModelMapper.stated_references`). A workspace whose model gives a
     network reference and the tree's containment one type loses nothing; and
     a `CLOUD_NETWORK_REFERENCE_TYPE_*` setting equal to any other
     reference type setting, `ARDOQ_REFERENCE_TYPE_CONTAINS`,
     `ARDOQ_REFERENCE_TYPE_CONNECTS`, `ARDOQ_REFERENCE_TYPE_CONFORMS_TO`,
     that of another source's relationship or link, or another of the five,
     is refused when the settings load.
   - **No deletion while deletion is off.** The clean-up does not run with
     the aligner or the deletion of orphans switched off, or when the orphan
     marks could not be read. It is not a push: it records no environment as
     pushed, and a secondary environment that fails is tried again by the
     next run without being recorded as drifted.

   What the line cannot tell is left as a limit, each on the side of keeping:

   - A reference that an earlier run with the model on wrote before the line
     existed, and that no tree states any more, is never removed: nothing
     says the sync wrote it. It is counted as `by_hand` for as long as it is
     there, and goes when somebody deletes it in Ardoq.
   - A person who copies the line exactly into the description of a
     reference they drew makes it the sync's to remove.
   - A description Ardoq or a tool cuts at a length limit loses the line,
     which is its end, and the reference is then left as one drawn by hand.
   - Changing the description of a reference by its ID, which the first
     whole read does to say `Not stated since <day>`, is tested against the
     fake Ardoq and has not been run against a live tenant.

6. **Component types of the network's own.** A network, a subnet, a route
   table, a peering, a gateway, a transit hub, a private endpoint and a DNS
   zone become `Network`, `Subnet`, `Route Table`, `Network Peering`,
   `Network Gateway`, `Transit Hub`, `Private Endpoint` and `DNS Zone` in each
   cloud workspace. A load balancer, a firewall, a rule set and a route keep
   the type they had. Node IDs do not change, so a resource that was a
   component before the flag is the same component after it. The mapper takes
   the first of a node's type keys whose type the workspace model holds, so a
   workspace that has not been given the new types leaves each component the
   type it had and none falls to the fallback type. That rule is the
   mapper's for every source: a component that was on the fallback type
   because its most specific key named a type the workspace lacks takes the
   type of the next key the workspace holds, once, and each build warns once
   for each type passed over.

7. **It extends network exposure and does not repeat it.** ADR 0049 answers
   whether the internet reaches a resource; this answers how the estate is
   wired. They share the leaves a connector keeps and the OCI searches, write
   different fields, and neither needs the other's flag.

8. **Ardoq and Unity Catalog.** The product `network` adds the use case
   `UC-25`, for each cloud the reports "Network Topology", "Networks and
   Subnets Without Workloads" and "Peerings Across Environments", a viewpoint
   for each cloud and the cross-cloud viewpoint "Cloud Network Topology". The
   Gold view `vw_cloud_network_current` holds a row for each resource the model
   said something of in the newest batch of its cloud. It holds address
   ranges, so it is granted with the exposure views to the restricted readers.

## Alternatives considered

- **Each cloud's own fields.** Rejected: four sets of fields, reports and
  viewpoints that cannot be compared, for the same dozen ideas.
- **AWS through Cloud Control only.** Rejected: it does not list most network
  types, and reading each resource one at a time costs a request a resource.
- **Every rule and every route.** Rejected: a rule set of a thousand rules is
  not architecture, and rules and host routes hold addresses of single hosts.
- **A new source for networks.** Rejected: in Azure, Google Cloud and OCI the
  resources are already nodes of the cloud's tree, and a second tree would
  hold each of them twice. In AWS they are new, and belong under the region
  the workloads that sit in them are under: a tree of their own would part a
  subnet from what runs in it.

## Consequences

- Twenty-seven `Network_*` fields, eight component types and five reference
  types reach the four cloud workspaces with the flag on. With it off they are
  none of the sync's defaults: nothing is asked of Ardoq, no request more is
  made and no AWS client is built.
- With the flag on, in Azure, Google Cloud and OCI a virtual network, a VCN, a
  subnet and the like change component type once, from the type their
  resource type gave them to the network's. Their IDs, names and parents do
  not change.
- AWS gains components. Cloud Control lists no network type, so every VPC,
  subnet, route table, peering, gateway, endpoint, security group, network
  ACL, hosted zone, firewall and transit gateway attachment is a new node
  under its region, with a type node for each kind: on 2026-12-20 the test
  account's tree went from 12 nodes to 45 with the run's test network in
  place and an ended peering still a node, and from 10 to 24 after that
  network was deleted and ended peerings were left out. A transit gateway attachment has no kind of its
  own; it joins what it attaches to its transit gateway. Each is named by its
  identifier, as the rest of the AWS tree is, and never by a tag; a hosted
  zone and a Direct Connect resource by their name with the identifier after
  it.
- Azure gains a node for each subnet Resource Graph returns only inside its
  virtual network, at most 3,000 a network. The subnet is a sibling of its
  network, under the network's parent and named `<network>/<subnet>`, not a
  child of it: the network's own place in the tree does not change, and a
  `Located In` reference joins the two.
- A subnet's default route is the one a route of its table gives; without
  one, what the cloud applies (in Azure the subnet's NAT gateway, else the
  system route). In Azure a user-defined route for `0.0.0.0/0` to an appliance
  or a gateway overrides a NAT gateway, and one to `Internet` still leaves
  through it. Google Cloud's is the route of lowest priority that applies to
  every instance, the hop's name deciding between two ranked alike. An AWS route whose target is gone says `Blackhole`.
- The AWS identity needs twenty more read-only actions, which the shipped
  reader policy holds in the statement `NetworkMetadataRead`. Without them the
  AWS network says `Not reported`, and nothing else changes.
- OCI's resource search returns no detail of a local peering gateway and no
  scope of a DNS zone. The connector lists local peering gateways, remote
  peering connections and DNS zones through the Networking and DNS APIs, in the
  compartments that hold one, bounded, and keeps the VCN or DRG, the peer, the
  state and the scope. A listing that is refused leaves `Not reported` and is
  named on the root. A DRG is joined to its VCNs through its attachments.
- A workload count of zero means no resource the inventory lists sits there,
  not that nothing runs there; the report is named for what it shows.
- Five more optional settings are read when the engine loads its settings.
- The item shapes not seen live on 2026-12-20 are built from each provider's
  documentation and are listed in `docs/testing.md`.

## Note, 2026-12-21

A virtual network whose subnets are not listed whole for any other reason than
the bound names the subnet type the same way: a document that is not an
object, a `subnets` value that is not a list, or an entry the tree cannot keep
(not an object, or without an ID). Its subnets are there and were not read, so
none of them is taken for deleted while the gap lasts. An AWS listing that
holds an item the tree cannot name (not an object, or without its identifier)
names its type for its region the same way, and says so on the root, and the
references it states between two resources are not taken as stated whole.
Such a network's root says "subnets of a network whose document could not be
read whole", not that a list was cut short, which it says only of a network
whose subnet list is past the bound: a network's leaves carry that apart from
the cut of its other lists, so a network whose peerings were cut and whose
subnet entry has no ID says both, each of its own list. A resource Resource Graph lists without an ID names its type
unread for the Azure source, with a warning, whatever the flags. One without a
type either holds every type the source holds for that run, and none of the
network's references the source owns is removed in it, as what the read lacks
may have stated any of them (ADR 0062).

A component the aligner marked as an orphan and then spares, because its
type is not read under its root this run, now keeps the day of its mark while
it is spared. It goes on the first later run that lists its type whole under
its root and still does not hold it, once the grace period since that day has
passed, and its mark is cleared if that run holds it. It used to be spared
with its mark dropped, so a region refused a type now and then started the
grace period again after each refusal and its gone components were never
removed. A run that does not list the type under the root still deletes
nothing of it, in any environment: a marked component the primary
environment no longer holds has no type to read there, so while any type
is not listed whole where it may have stood it keeps its mark and its day
the same way, and another environment that still holds it keeps it until a
run that lists every such type. A source that returns no tree at all, as an
account whose every region refuses the network listings and whose inventory
is empty, is judged the same way: its components of a type it could not list
are spared and keep their marks' days, and only those of a type it listed
whole may be marked and deleted. One that returns no tree and names no type
as unread, as a source decommissioned, still has every component taken for an
orphan, which the breaker holds back for the operator. ADR 0064 found this
with the sites of Azure Migrate.

Ardoq deletes no component that holds one it keeps. A component of the
source that the tree lacks and that holds a spared one, as a region's root
or a cluster, is therefore kept with it: it is neither marked nor asked to
go while anything under it is spared, and a mark it had keeps its day. That
is judged component by component: of two of the source's components that
share a name, one that holds a spared component and one that holds none,
the name is marked, and once it is due Ardoq deletes the second and keeps
the first. An orphan that is due is asked to go in every environment, and
the client of each environment judges that environment's own components,
deepest first, and names those it left because they hold a component that
stays there: one marked later, one a person put under it in that
environment alone, or one of the source's own that only that environment
holds. Such a name keeps its mark and its day, is neither counted among the
orphans deleted nor named among the types deleted, and goes on the first run
after what it holds has gone; another source's component of a deleted name
is not named among the types deleted either. The run's log line and the
`aligner.orphans.left` event name each such orphan with the environments
that left it, at most ten in the line, and count without naming those of a
source whose names are hidden. A run whose source returned no tree has no
tree to say so, and the run's state keeps, beside the marks, whether each
source's last tree hid its names (`aligner_names_hidden`). Of a source whose
last tree hid them, or of which the state records no tree, as a state saved
before the record was kept, what is left is counted. Of one whose last tree
showed them, it is counted when one of the source's components in the
primary environment carries a person's key (ADR 0056), whichever of two
namesakes carries it, and also once the primary environment no longer holds
one of them, whose component it can then not judge: a name that cannot be
judged is never given. A secondary
environment that cannot be
reached names nothing, and the catch-up of drift deletes there what it
missed; what the catch-up must leave there, as it holds a component that
stays, keeps that environment drifted after a full run, is said once a run
for each workspace, only counted when one of them carries a person's key
(ADR 0056), and is asked for again on each run until it goes. Before, a full run
levelled the environment and nothing asked again, so such an orphan stayed
there, unmarked and unreported. Before, the run asked for
such an orphan, Ardoq kept it, and the run said it had deleted it, named its
type among those deleted and began its grace period again; judged by name in
the primary environment alone, a name carried twice kept the free component
with the held one, and what only a secondary environment held was not seen.

Marks are kept by name, and two limits follow from it. A component of a type
a run could not read spares every component of its source by that name,
whatever its type, until a run reads that type. And a component's ids
differ from one environment to the next, so the primary environment cannot
name to the others the components it judged; each judges its own by name
and owner, and says by name what it left. A marked name the primary
environment still bears as another source's component, or one made by hand,
is taken as found there once the source's own is gone from it: its mark goes,
and another environment that still holds the source's component of that name
keeps it until the catch-up of drift, if it drifted, or a person removes it.

A source that returns no tree records and reports
each type it could not list as a source with a tree does, from the first
such run, with nothing carried into the empty tree and no empty read kept as
a type's last read.

## Note, 2026-12-28: with the aligner switched off

The aligner switched back on now finds what went while it was off, as orphan deletion
switched back on does: with either off, what a region listed whole without is
remembered with its type in the unread state, and the first run that may delete marks
it (ADR 0088).
