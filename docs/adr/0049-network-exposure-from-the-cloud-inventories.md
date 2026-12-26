# 0049. Read whether the internet reaches a cloud resource from the inventories the connectors already read

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

The cloud connectors say what a resource is, where it runs and which
application it belongs to. None says whether the internet can reach it, which
is the first thing a security architect asks of an estate, nor through which
public address, load balancer or gateway, which is what an infrastructure
architect needs to close it.

The inventories hold the answer. On 2026-12-18 Azure Resource Graph returned,
in the response the connector already reads, each public address with what it
is attached to, each network security group with its rules and what it
governs, each load balancer with its backends, and the public network access
of each platform service. Cloud Asset returned each firewall and each
instance's network interfaces in the resource document of the search page the
connector already asks for. Cloud Control lists a security group by its ID
alone and returns its rules to a read by identifier. OCI's search of all
resources returns no additional field; a search of one resource type returns
them.

Each cloud also sells a reachability analysis. Each needs new permissions, a
paid run or a request for each pair of resources.

## Decision

1. Behind `feature.network_exposure.enabled`, off by default, the Azure, AWS,
   Google Cloud and OCI connectors say on every resource whether the internet
   reaches it. With the flag off they request, keep and write nothing more.
2. A connector keeps, of a response, only a few plain leaves for each resource
   (`src/ardoq_sync/connectors/network_exposure_azure.py` for Azure and
   `src/ardoq_sync/connectors/network_exposure_sources.py` for the others, one
   pure function for each cloud over the readers of
   `src/ardoq_sync/connectors/network_exposure_leaves.py`): its part on the way
   in, whether it states a public endpoint, what it fronts, the networks it
   sits in, the rule sets that govern it, and each rule open to the whole
   internet as its ports and its source. No IP address is kept, and nothing
   derived from one. OCI ties an interface to its instance by a private address
   only; the two are matched in memory inside the fetch, and the record keeps
   the instance's identifier.
3. Azure and Google Cloud make no request more. AWS lists three more resource
   types (`AWS::EC2::SecurityGroup`, `AWS::ApiGateway::RestApi`,
   `AWS::ApiGatewayV2::Api`) and reads each of their resources by its
   identifier: a listing gives identifiers, which say nothing of exposure. OCI
   makes one more search for each of instances, VNICs, subnets, security lists
   and buckets.
4. One judgement serves the four clouds
   (`src/ardoq_sync/connectors/network_exposure.py`). A resource is
   `Internet exposed` when it states a public endpoint, when a public entry
   point that calls its back ends itself (an application gateway) fronts it,
   or when a public address or a public entry point leads to it and a rule set
   that governs it allows the whole internet in. It is `Not exposed` only on
   evidence: it states no public endpoint; or the part of its document that
   would show a public address was read and shows none, and no door of its
   tree is open; or every rule set that governs it was read whole and none
   allows the whole internet in. In every other case it is `Unknown`.
5. A leaf that closes a resource is written only when what would show the
   opposite was there to read: an instance's network interfaces, a public
   address's attachment, a rule set's own rules. An empty document, a list cut
   at its bound and a rule of a shape nobody understood each say nothing. A
   door of a tree is open, and then no resource of it is `Not exposed` for
   want of a public address, when a public entry point passes traffic to back
   ends nobody read (an AWS or Google Cloud load balancer, an API gateway, an
   Azure API Management service or front door, an OCI load balancer), when a
   public address is attached to something nobody read (a firewall, a
   bastion), or when a kind of entry point could not be listed.
   The evidence has to be whole as well. A resource with several interfaces
   is judged on each: every interface it names or counts was read and is tied
   to it, and each one that holds an address or is fronted has a rule set of
   its own, read whole; the rules of one interface never close another. An
   IPv6 address is an address. An AWS instance is never closed for want of an
   address, because Cloud Control does not list a Classic Load Balancer and an
   accelerator or a distribution is not of one region; with an address its
   security groups decide. A Google Cloud instance on another project's
   network is not closed for want of an address, for the forwarding rules of
   that project were not read. An OCI instance is closed only when as many
   interfaces were tied to it as it lists, and an interface tied to no
   instance closes nothing.
6. A source is the whole internet when it is a range of prefix length zero,
   however written, or a cloud's word for it. A private range lets nobody on
   the internet in. Any other source, a public range, half of the internet, a
   service tag or a prefix list, is part of the internet: it is not counted as
   open, it is not kept, and its rule set counts as not read whole, so what it
   governs is `Unknown` unless another rule shows it open. Every inbound rule
   of an Azure security group is weighed in priority order, to the 1,000 a
   group may hold; a deny closes the ports it names only when its source is
   the whole of a family and its destination every destination. A deny that
   names source ports closes nothing; an allow from the internet that names no
   destination port, and two inbound rules of one priority, leave the group
   not read whole.
7. An exposed resource names its way in (`Internet -> entry point ->
   resource`), its entry points, its open ports and the source they are open
   to. A resource that names an application by its dog-tag carries the worst
   state among the resources of its tree that name the same application.
8. A tree in which anything is reached holds one node that stands for the
   internet, of type `InternetBoundary`, connected to each attached public
   address, whatever it is attached to, and each resource or entry point open
   by itself; those are connected on to what they lead to. Connections inside
   one tree are `connects` references: no reference type and no setting is
   added.
9. An AWS exposure type whose listing is refused or unsupported, and an OCI
   search of one type that fails, is logged and left out. The source does not
   fail, and what the missing reading would have judged is `Unknown`; when the
   type is an API gateway, so is every instance of the region without a public
   address. Any other
   failure of an AWS listing fails the source, as for every type: a type that
   comes and goes between runs would read as resources deleted.
10. The names of the fields, the states, the component type and the Ardoq
    visuals live in one module that imports the standard library only
    (`src/ardoq_sync/architecture/network_exposure_catalogue.py`), which the
    default registries, the blueprint and the use case catalogue each import.
11. In Ardoq the feature is the product `exposure`, which the flag switches on
    as a ServiceNow product is switched on (ADR 0032). With the flag off the
    blueprint and the readiness check ask a tenant for nothing of it: no field,
    component type, report, use case, broadcast, viewpoint or widget. The
    blueprint lists a viewpoint only with a use case that is included, and a
    dashboard widget only with a field its workspace holds.

## Consequences

- Eight fields reach Ardoq on the four cloud workspaces: `Internet_Exposure`,
  `Exposure_Role`, `Exposure_Path`, `Exposure_Entry_Points`,
  `Exposure_Open_Ports`, `Exposure_Source_Range`,
  `Application_Internet_Exposure` and `Exposure_Application_Criticality`, with
  the component type `Internet`.
- A judged resource that names an application carries that application's
  business criticality, so that a report of exposed resources can be ranked by
  it. The value is the one the ServiceNow Business Application holding the
  dog-tag states in the same run, copied before the Bronze copy. It is never
  assumed: with no ServiceNow tree in the run, no application or two
  applications holding the key, or an application that states none, the field
  is left empty.
- With the flag off the eight fields are none of the sync's defaults, so it
  neither writes nor empties a field of one of those names that a workspace
  keeps by hand; the feature is one row of the shared list of flag-gated
  defaults.
- With the flag on, the use case `UC-21` "Internet Exposure and Attack
  Surface" is wanted: each cloud workspace has a report "Internet Exposure"
  and a daily broadcast when a resource is exposed. The viewpoint "Internet
  Exposure Paths" goes from the internet through infrastructure to the
  business application. The CISO dashboard charts the exposure of resources
  and of applications, the CTO dashboard the parts resources play on the way
  in. `ardoq.readiness.servicenowProducts` of the bootstrap takes `exposure`.
- The fields are written before the Bronze copy, so the Unity Catalog read
  model answers the same question Ardoq does.
- With the flag on, an AWS role needs to list and read security groups
  (`ec2:DescribeSecurityGroups`) and API gateways (`apigateway:GET`); without
  them the run succeeds, a security group that decides leaves `Unknown`, and
  without the gateways no instance of the region is `Not exposed` for want of
  a public address. OCI needs nothing beyond what resource search already
  needs.
- `Not exposed` is rarer than a reading that assumed would make it, and it is
  true. An estate with a public load balancer or API gateway whose targets the
  inventory does not tie to it says `Unknown` of every instance without a
  public address, until a later feature reads the targets.
- What is read can overstate an exposure and is built not to understate one.
  A network ACL or a web application firewall the inventories do not return
  can only narrow what a security group opens. In Azure a subnet's group and
  an interface's group must both allow traffic; the ports of either are shown.
  An Azure rule that allows the internet to a public address is taken to open
  its ports on whatever its group governs behind a public way in, which
  overstates when one group governs resources behind two front ends. A Google
  Cloud denying rule or firewall policy of higher priority is not read.
- What cannot be judged says `Unknown`: an AWS or Google Cloud bucket whose
  public access is not blocked outright, a platform service that says nothing
  of its network or whose firewall lets address ranges in, a Cloud SQL
  instance with a public address open to some networks or to the
  authenticated connector alone, a Google Cloud instance with an address and
  no open rule, an OCI instance in a tenancy with network security groups,
  whose rules search does not return, and whatever is governed by a rule open
  to part of the internet.
- An entry point that reaches a private resource through application code and
  not through the network, a function or a web app joined to a virtual
  network, is not a way in. Classic load balancers, CloudFront and Global
  Accelerator in AWS are not listed.
- The reading was run on 2026-12-18 against live estates in the four clouds,
  with the flag off and on. In Azure (32 resources) a scale set behind a
  public load balancer said `Internet exposed` through the load balancer with
  the two ports its security group opens to the balancer's public address,
  five platform services with public network access and the API Management
  service said so, two with public network access disabled and a public
  address attached to nothing said `Not exposed`, sixteen said `Unknown`, and
  the internet's node had nine connections. In AWS a security group made for
  the run, open on one port, read as a rule set open on `tcp/443`, three
  buckets with every block on said `Not exposed`, and a read-only user that
  may list none of the three types got three warnings and a whole inventory.
  In Google Cloud (171 assets) the default network's rules read as open on
  `tcp/22`, `tcp/3389` and `icmp`, an instance whose interfaces show no
  external address said `Not exposed`, and 165 assets said `Unknown`. In OCI
  the default security list read as open on `tcp/22` and `icmp`, and an
  instance without a public address and a bucket without public access said
  `Not exposed`. In each cloud the flag off added no field and no node, no
  address was on any node, and two reads gave equal nodes.
- Not seen live: an exposed AWS instance, database, load balancer or API
  gateway; an exposed OCI instance or a public OCI bucket; Google Cloud
  forwarding rules, reserved addresses, Cloud SQL and private clusters; Azure
  application gateways and a virtual machine with its own interface. Each is
  read as the vendor documents it and is unit-tested. Whether a Cloud Control
  listing of an instance returns its addresses and security groups could not
  be seen: the account holds no instance; one whose listing returns nothing of
  its network says `Unknown`. The fields and references were not written to an
  Ardoq tenant.
- The exposure of an application is not written on its ServiceNow record; its
  criticality is read at the end of the viewpoint.

## Notes

- **2026-12-26.** ADR 0076 keeps one address the decision above dropped: the
  address of a public address resource, where the Azure or the Google Cloud
  inventory gives it, on that resource's record in the extra field
  `exposure_public_address`. It is the provider's record of a resource whose
  purpose is to be public, and the curated view of what the internet reaches
  names it. No attribute of the registry and no Ardoq field holds it, no
  request to Ardoq differs for it, and no other address is kept.
