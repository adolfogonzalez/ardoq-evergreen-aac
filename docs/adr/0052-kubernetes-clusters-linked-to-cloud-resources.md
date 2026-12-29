# 0052. Link a Kubernetes cluster to the cloud resources it runs on, from the node listing it already reads

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

ADR 0036 reads the applications of a Kubernetes cluster of any flavour through
the Kubernetes API. The AWS, Azure, Google Cloud and OCI sources read the same
estate from the other side: the instances a cluster's nodes are, and the
managed cluster (EKS, AKS, GKE, OKE) those instances belong to. Nothing joined
the two. An architect who follows an application to its workload and its
cluster stopped there, and could not reach the machines, the account or the
region it runs in; one who started from a managed cluster in the cloud
inventory could not reach what runs on it.

The connector had been run live against AKS only. On 2026-12-18 it was run
against GKE and EKS as well, each a one-node cluster holding the sample estate
of `examples/sample-estate/kubernetes`, and the node listing of the AKS
cluster was read again beside the Azure inventory. The reading of applications
needed no correction on either. An OKE cluster could not be created in the
test tenancy and stays unverified. The runs showed three things the code did
not handle:

- Every node already names the cloud instance it is, in `spec.providerID`,
  and its pool, kubelet, operating system, architecture and instance type in
  its labels and `status.nodeInfo`. The connector lists nodes for the flavour
  and the region and read none of this.
- GKE publishes what runs inside each cluster to Cloud Asset Inventory, as
  its list of supported asset types says it does for every one but Secrets. With
  one small cluster in the project the Google Cloud source read 708 resources
  where the project held 234: Pods, Nodes, roles, role bindings and webhook
  configurations, each under an asset type whose API group ends in `k8s.io`.
  The same objects are the Kubernetes source's to read, so a cluster's
  contents were in Ardoq twice, in two workspaces, under two models.
- The AWS source does not list EKS clusters, so the managed cluster of an EKS
  node was not in any inventory.

## Decision

1. Behind `feature.kubernetes_cloud_links.enabled`, off by default, the
   Kubernetes source reads more of the node listing it already makes. It sends
   no further request and its service account needs no further permission.
2. Everything the cluster says of what it runs on is held in one field of the
   cluster node, `kubernetes_cluster`, and each Ardoq field is addressed by its
   path in it (`kubernetes_cluster.distribution`). The mapper takes such a path
   from that field alone: a tag or a label on any resource, whatever its name,
   never fills one. The twelve Ardoq fields are the feature's own
   (`Kubernetes_Version`, `Kubernetes_Distribution`, `Kubernetes_Node_Pools`,
   `Kubernetes_Kubelet_Versions`, `Kubernetes_Node_OS_Images`,
   `Kubernetes_Node_Architectures`, `Kubernetes_Node_Instance_Types`,
   `Kubernetes_Cloud_Provider`, `Kubernetes_Cloud_Link_Status`,
   `Kubernetes_Cloud_Cluster_Name`, `Kubernetes_Cloud_Nodes_Linked`,
   `Kubernetes_Cloud_Nodes_Total`); none is shared with another source.
3. **The version and the flavour are gated too.** The connector has always
   kept `kubernetes_version` and `distribution` on the cluster node, and no
   Ardoq field took them. They reach `Kubernetes_Version` and
   `Kubernetes_Distribution` only through the cluster's field, so only with
   the flag on. With the flag off the sync writes none of the twelve fields.
4. The feature is switched on like a product (ADR 0032): the `kubernetes`
   product is on when the flag is. Only then does the readiness check want the
   twelve fields, on the component type `Kubernetes Cluster` alone, the report
   "Kubernetes Cluster Footing", the viewpoint "Kubernetes Workload to Cloud"
   and their use case, UC-23. The hybrid hosting use case, UC-06, is unchanged.
5. A node is not trusted. From the nodes the cluster carries, each as a sorted
   list of at most 50 texts: its node pools (the label each managed service
   sets), kubelet versions, operating system images, architectures and
   instance types. A text keeps printable characters only, is cut at 256
   characters, and one that starts with `=`, `+`, `-` or `@` is prefixed with
   an apostrophe, so that no spreadsheet a report is exported to runs it.
   Each of the five is written to its field as one text, the values in order
   and joined by commas, whole values only, of at most 2,000 characters.
6. A node's `providerID` is taken only in the form its provider writes an
   instance in, and becomes the ID that provider's inventory knows the
   instance by: a Compute Engine instance path for `gce://`, the instance ID
   for `aws://`, the instance OCID for OCI, and for `azure://` the lower-cased
   resource ID of a virtual machine or of a scale set, a scale set's member
   reduced to its scale set. Any other Azure resource ID is refused, as is an
   ID over 512 characters. The cluster carries the provider most of its nodes
   name, at most 500 such IDs with the number of nodes on each, the number of
   nodes that name an instance of that provider, counted before the list is
   cut, the number that name another provider, and the number that name no
   instance this code can read. Such a node is one that stands on no machine
   by design (an EKS Fargate node, a virtual node) or one whose ID is written
   in no known form; nothing but the node's own word tells the two apart, so
   both are counted the same way.
7. The Kubernetes tree is pushed after the cloud providers' trees. Before it
   is pushed and before it is copied to the read model, each cluster that
   names cloud instances says what this run's inventory holds of them. An ID
   is looked up only among the inventory's instances and scale sets: any other
   resource under the same ID is neither linked nor in the way of the instance
   that has it. `Kubernetes_Cloud_Nodes_Linked` is the number of nodes whose
   instance is linked, of `Kubernetes_Cloud_Nodes_Total`. The status is one
   of:
   - `Linked`: the managed cluster was confirmed (decision 8), every node
     names an instance, each was found and a reference type is set;
   - `Partly linked`: the managed cluster was confirmed and some instances
     were found, or some nodes name no instance, or the cluster has more nodes
     than the IDs it names, or nodes of another provider;
   - `Linked on the nodes' word`: the instances found are no managed
     cluster's and are linked (decision 9);
   - `Not confirmed`: the instances are a managed cluster's and the inventory
     does not show the cluster read to be that one; nothing is linked;
   - `Found, no reference type`: instances were found and
     `KUBERNETES_CLOUD_REFERENCE_TYPE` is not set, so no reference is written;
   - `Not in inventory`: the provider's tree was pushed and holds none;
   - `Provider not read this run`: the provider's tree was not pushed.

   A cluster with Fargate or virtual nodes beside its instances is therefore
   `Partly linked` for as long as it has them. The status is what the
   inventory held and what the run set out to link. It is written with the
   cluster, before the references are, and does not say Ardoq accepted them: a
   reconciliation that fails is logged and counted by the run. Writing the
   status after the references would take a second write of the cluster that
   depends on Ardoq's answer, and the same inputs would no longer give the
   same pushes.
8. A managed cluster's instances are linked only when the cluster read is
   shown to be that managed cluster. The evidence is the cloud's, never the
   cluster's own name, which is whatever the operator wrote in
   `KUBERNETES_CLUSTERS`, and never a name shown in Ardoq, which the sync may
   qualify:
   - An instance is a managed cluster's when it carries the service's mark:
     the label `goog-k8s-cluster-name` or `goog-gke-node` on Google Cloud; the
     tag `aws:eks:cluster-name` on AWS, whose `aws:` prefix no user can set
     (`eks:cluster-name`, which anyone can, is not read); on Azure the tag
     `aks-managed-poolName`, or sitting in the resource group a managed
     cluster of the subscription says it keeps its nodes in
     (`properties.nodeResourceGroup`, whatever the operator named it).
   - A mark says which cluster must confirm the instance, never that it did.
     Compute Engine's documented rules for a label's key reserve no prefix,
     and GKE's own documentation only asks that its labels not be edited, so
     whoever may label an instance can write `goog-k8s-cluster-name` on it.
   - Every instance must carry the mark of one cluster. That cluster must be
     the one resource of the service's type, with a provider ID of its own,
     whose provider identifier is that name (the last segment of a Google
     Cloud asset name or an Azure resource ID, the AWS identifier), in the
     instances' own Google Cloud project and region, AWS region, or Azure
     subscription. A zonal GKE cluster may keep nodes in other zones of its
     region, so the region is compared, not the zone.
   - The server the Kubernetes source read the cluster from must be an
     address the inventory holds for that managed cluster. With the flag on,
     each cloud source keeps those addresses from the read it already makes:
     `Endpoint` of `AWS::EKS::Cluster`, which Cloud Control gives only when
     the cluster itself is read, so the type is read one by one;
     `properties.fqdn` and `properties.privateFQDN` of the managed cluster in
     Azure Resource Graph; and from the cluster's document in Cloud Asset
     Inventory `endpoint`, the two of `privateClusterConfig`, and the DNS and
     IP endpoints of `controlPlaneEndpointsConfig`. Two addresses are the same
     server when their host, compared without case, and their port agree; a
     port left out is 443, the scheme and a trailing slash are dropped, and an
     address with a path is no server's.
   - Anything short of that confirms nothing: instances that disagree, two
     clusters that fit, a cluster the inventory does not list, an address
     that is another server's, and an inventory that holds no address at all.
     Then no instance of the cluster is linked, no managed cluster is linked
     or named, the instances are unresolved (decision 10) and the status is
     `Not confirmed`. One node on a managed cluster's instance is enough for
     that: the cluster is not what its nodes say.

   Each provider's managed clusters and instances are found once for a run.
9. Instances that carry no managed service's mark are a self-managed
   cluster's: kubeadm, k3s or another distribution on plain virtual machines,
   and every OCI instance, for no mark of OKE was read live. No inventory
   holds anything that ties such a machine to a cluster, so the only evidence
   is the node's own `providerID`. The cluster is linked to those instances,
   because that is what an architect needs of a self-managed cluster, and it
   says `Linked on the nodes' word` and never `Linked`, whether or not every
   instance was found.
10. With `KUBERNETES_CLOUD_REFERENCE_TYPE` set to a numeric reference type of
   the Kubernetes workspace, one reference of that type goes from the cluster
   to each instance linked and to the confirmed managed cluster. The links are
   reconciled per target workspace, only for the providers whose trees this
   run pushed, as ADR 0042 does for managed resources. An ID the inventory
   lacks and an instance that was not confirmed are unresolved in their
   provider's workspace, and a cluster that does not name every node's
   instance (more nodes than IDs, or nodes of another provider) is unresolved
   in every workspace: an unresolved reconciliation deletes no link, so a
   partly read inventory or one odd node never removes the links Ardoq holds.
   A node that names no instance holds no link and keeps none.
11. With the flag on, the AWS source also lists `AWS::EKS::Cluster` and reads
    each cluster by its name for its endpoint. Its reader must hold
    `eks:ListClusters` and `eks:DescribeCluster` first: they are a
    prerequisite of the flag. A reader without them is answered
    `AccessDeniedException`, and the AWS source then fails for the run, as for
    any type it cannot list (ADR 0016). Leaving the type out instead would
    make a partial read pass for a whole one, and the clusters and their
    links, pushed by an earlier run, would be aged and deleted as gone.
12. Behind a flag of its own, `feature.gke_cluster_contents_excluded.enabled`,
    off by default, the Google Cloud source leaves out every asset whose
    type's API group is `k8s.io` or ends in `.k8s.io`, and logs how many it
    left. The cluster, its node pools and its instances stay. It is a flag of
    its own because the links do not need it and because it is right only
    where the Kubernetes source reads every GKE cluster of the scope: with it
    on elsewhere, those objects would be in no workspace. Cloud Asset search
    cannot leave a type out on the server (its `assetTypes` takes no negation
    and its query has no asset type field), so the objects are passed over as
    they are paged, and at most 100,000 of them, above which the source fails
    as it does above 100,000 resources kept.

## Consequences

- An application can be followed from its workload to its cluster, the
  machines under it and the managed cluster in the cloud account, in the
  viewpoint "Kubernetes Workload to Cloud"; the report "Kubernetes Cluster
  Footing" lists every cluster with its pools, versions and link status.
- With the flag off nothing is written, wanted or changed: no field, report,
  viewpoint, use case, asset type or inventory differs from before.
- No new request reaches a cluster and no new secret is read. The IDs of
  instances are identifiers, not credentials, and are kept on the cluster for
  the link only; they are not an Ardoq field.
- A cluster whose nodes claim the machines of another cluster is linked to
  none of them: a managed cluster's instances are linked only to the cluster
  read from that managed cluster's own address. What stays on the nodes' word
  is a self-managed cluster on plain machines, and it says so. A plain machine
  can therefore still be claimed by a cluster the operator configured; the
  status tells the two apart, and no inventory can do more.
- The check is as good as the inventory's marks. Someone who can remove
  Google's labels from a GKE node, or tag an AWS listing out of the inventory,
  makes a managed cluster's instance look plain. AWS states only that a
  listing returns a resource's identifier; the tags of `AWS::EC2::Instance`
  were returned live and are not promised.
- The endpoint fields of Azure were read live from Resource Graph (`fqdn`,
  `nodeResourceGroup`) and from documentation (`privateFQDN`). Those of Google
  Cloud were read live from Cloud Asset search on a zonal cluster, which then
  read `Linked` from its own server and `Not confirmed` from another. In the
  first seconds after that cluster was running the search returned its
  document without the IP addresses, so a cluster just made may read
  `Not confirmed` for one run. That of AWS was read live through Cloud Control by a
  reader holding `eks:ListClusters` and `eks:DescribeCluster` and nothing more
  for it: the listing gave the cluster's name alone, the read by name gave
  `Endpoint`, and the cluster read `Linked` from its own server and
  `Not confirmed` from another.
  Where a field is not there, the cluster reads `Not confirmed` and nothing is
  linked.
- A cluster read through a proxy (an address with a path, or one the cloud
  does not hold for it) is `Not confirmed`.
- Turning `feature.gke_cluster_contents_excluded.enabled` on removes the
  in-cluster objects of GKE from the Google Cloud workspace. In the test
  project that was two thirds of the inventory, well above the share at which
  the disappearance breaker of ADR 0016 withholds a tree; until an operator
  accepts that deletion once, the Google Cloud tree is not pushed and each
  GKE cluster reads `Provider not read this run`.
- An AWS reader without the EKS permissions fails the AWS source while the
  flag is on. Grant the two permissions before turning the flag on.
- A cluster of more than 500 instances, or with nodes on a second provider,
  reads `Partly linked`, and its links are added to but never removed until
  it names every node's instance again. One with Fargate or virtual nodes
  reads `Partly linked` too, and its links are reconciled as usual.
- OKE is not verified. An OKE node is expected to name its instance by OCID,
  and is then linked to it on the nodes' word; its pools are not named and its
  managed cluster is not linked until a live cluster shows how the inventory
  lists them.
- Node pools and nodes are fields of the cluster, not components. Managed
  add-ons are not read: each cloud serves them from an API of its own, with
  permissions of its own, and they are left to a later decision.

## Note, 2026-12-28: Oracle Kubernetes Engine read live

A cluster of Oracle Kubernetes Engine was read on 2026-12-28, as shipped but for
its address, and linked to its record in the Oracle Cloud inventory (ADR 0087).
The points above that say it is not verified no longer hold. Its node names its
instance by a bare OCID and carries `oci.oraclecloud.com/node.info.managed`, not
the fault-domain label; its instance names the cluster in a system tag. The
cluster is linked by its OCID, kept beside its name, and `Linked` means what it
does for the others: the address was compared.
