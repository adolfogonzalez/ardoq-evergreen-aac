"""The links from a Kubernetes cluster to the cloud resources it runs on (ADR 0052).

A cluster read through the Kubernetes API names the cloud instances its nodes
are. Where a provider's tree of this run holds them, the cluster is linked to
each, and to the managed cluster they belong to. One numeric reference type
(``KUBERNETES_CLOUD_REFERENCE_TYPE``) carries both, so it need exist in the
Kubernetes workspace's model only.

What a node says is a claim, and the cloud's inventory is what is believed. An
ID is linked only when the inventory holds it as an instance or a scale set.
An instance that carries a managed service's mark (a label or a tag of the
service, or the resource group a managed cluster keeps its nodes in) belongs
to that service's cluster, and is linked only when the cluster read is that
cluster: every instance carries the mark of one cluster, that cluster is one
resource of the managed service's type in the instances' own project,
subscription or region, and the server the cluster was read from is an address
the inventory holds for it. Short of that nothing is linked, the instances are
unresolved and the cluster says ``Not confirmed``. A mark alone proves nothing:
a label can be set by whoever may label an instance.

Instances that carry no such mark are a self-managed cluster's, and nothing but
the nodes' own word ties them to it. They are linked, and the cluster says so:
``Linked on the nodes' word``.

The links are reconciled per target workspace, only for the providers whose
trees this run pushed, so a provider left out of a run keeps its links. An ID
the inventory lacks, an instance that was not confirmed, a list of IDs that had
no room for every node, and a cluster whose nodes name more than one provider
are unresolved, which keeps the links Ardoq holds from being deleted on the
word of a read that may not be whole. The Kubernetes tree is pushed after the
providers' for that.

Every cluster that names cloud instances says what became of them. The status
is what this run's inventory held and what the run set out to link, written
before the tree is pushed; it does not say Ardoq accepted the references:

- ``Linked``: the managed cluster was confirmed, every node names an instance,
  each was found and a reference type is set.
- ``Partly linked``: confirmed, and some were found, some nodes name no
  instance, or the nodes are more than the list of IDs holds or name more than
  one provider.
- ``Linked on the nodes' word``: instances of no managed cluster were found and
  are linked; no inventory confirms the cluster runs on them.
- ``Not confirmed``: the instances are a managed cluster's and the inventory
  does not show the cluster read to be that one; nothing is linked.
- ``Found, no reference type``: instances were found and
  ``KUBERNETES_CLOUD_REFERENCE_TYPE`` is not set, so no reference is written.
- ``Not in inventory``: the provider's tree was pushed and holds none of them.
- ``Provider not read this run``: the provider's tree was not pushed.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.architecture.drift import resource_key, resource_keys
from ardoq_sync.connectors.aro_clusters import ARO_CLUSTER_TYPE, ARO_HCP_CLUSTER_TYPE
from ardoq_sync.connectors.kubernetes_nodes import (
    CLOUD_NODE_COUNTS_FIELD,
    CLOUD_NODE_IDS_FIELD,
    CLOUD_NODES_ELSEWHERE_FIELD,
    CLOUD_NODES_TOTAL_FIELD,
    CLOUD_NODES_UNNAMED_FIELD,
    CLOUD_PROVIDER_FIELD,
)
from ardoq_sync.connectors.managed_clusters import (
    OCI_CLUSTER_TAG,
    OCI_CLUSTER_TYPE,
    SYSTEM_TAGS_FIELD,
    address,
    held_endpoints,
    held_name,
    held_node_group,
)
from ardoq_sync.kubernetes_attributes import CLUSTER_FIELD
from ardoq_sync.models import ResourceNode
from ardoq_sync.source_descriptors import KUBERNETES_SOURCE as KUBERNETES_SOURCE
from ardoq_sync.sync.link_reconciler import (
    CrossWorkspaceLinkReconciler,
    WorkspaceLinkPlan,
    plan_targets,
)
from ardoq_sync.sync.link_sets import CrossWorkspaceLink
from ardoq_sync.sync.runtime_resources import PROVIDER_SOURCES, RuntimeResourceIndex
from ardoq_sync.utils.flag_keys import FF_FEATURE_KUBERNETES_CLOUD_LINKS
from ardoq_sync.utils.json_types import is_json_array, is_json_object, is_mapping

CLUSTER_TYPE = "KubernetesCluster"
RUNS_ON_DESCRIPTION = "Runs on"
WorkspaceOf = Callable[[str], Optional[str]]
Pushed = Mapping[str, Sequence[ResourceNode]]

CLOUD_LINK_STATUS_FIELD = "cloud_link_status"
CLOUD_CLUSTER_NAME_FIELD = "cloud_cluster_name"
# The ID behind that name, where two clusters of one place may share a name.
CLOUD_CLUSTER_ID_FIELD = "cloud_cluster_id"
CLOUD_NODES_LINKED_FIELD = "cloud_nodes_linked"
LINKED = "Linked"
PARTLY_LINKED = "Partly linked"
FOUND_NOT_LINKED = "Found, no reference type"
LINKED_ON_WORD = "Linked on the nodes' word"
NOT_CONFIRMED = "Not confirmed"
NOT_IN_INVENTORY = "Not in inventory"
PROVIDER_NOT_READ = "Provider not read this run"

# The types a provider's inventory lists a node's machine under. An ID that
# resolves to anything else (a vault, a bucket, a database) is no machine, and
# is not linked whatever the node says.
INSTANCE_TYPES: Mapping[str, FrozenSet[str]] = {
    "gcp": frozenset({"compute.googleapis.com/instance"}),
    "aws": frozenset({"aws-ec2-instance"}),
    "azure": frozenset(
        {"microsoft.compute/virtualmachines", "microsoft.compute/virtualmachinescalesets"}
    ),
    "oci": frozenset({"instance"}),
}

_GCP_INSTANCE = re.compile(r"/projects/([^/]+)/zones/([^/]+)/instances/[^/]+$")
_GCP_CLUSTER = re.compile(r"/projects/([^/]+)/(?:zones|locations)/([^/]+)/clusters/([^/]+)$")
_GCP_ZONE = re.compile(r"^(.+[0-9])-[a-z]$")
_AZURE_SUBSCRIPTION = re.compile(r"^/subscriptions/([^/]+)/")


def _text(node: ResourceNode, name: str) -> str:
    value: object = node.extra_fields.get(name)
    return value if isinstance(value, str) else ""


def _lower(node: ResourceNode, name: str) -> str:
    return _text(node, name).lower()


def _gcp_region(location: str) -> str:
    """The region of a zone; a region is its own."""
    zone = _GCP_ZONE.match(location)
    return zone.group(1) if zone is not None else location


def _gcp_same_place(instance: ResourceNode, cluster: ResourceNode) -> bool:
    """One project and one region: a zonal cluster may keep nodes in other zones
    of its region, as a regional one does."""
    machine = _GCP_INSTANCE.search(_text(instance, "full_name"))
    managed = _GCP_CLUSTER.search(_text(cluster, "full_name"))
    if machine is None or managed is None or machine.group(1) != managed.group(1):
        return False
    return _gcp_region(machine.group(2)) == _gcp_region(managed.group(2))


def _same_region(instance: ResourceNode, cluster: ResourceNode) -> bool:
    """One region of the account or tenancy the source reads."""
    region = _lower(instance, "region")
    return bool(region) and region == _lower(cluster, "region")


def _azure_same_place(instance: ResourceNode, cluster: ResourceNode) -> bool:
    """One subscription; a resource group's name is unique within it."""
    machine = _AZURE_SUBSCRIPTION.match(_lower(instance, "azure_id"))
    managed = _AZURE_SUBSCRIPTION.match(_lower(cluster, "azure_id"))
    return machine is not None and managed is not None and machine.group(1) == managed.group(1)


def _gcp_identifier(cluster: ResourceNode) -> str:
    found = _GCP_CLUSTER.search(_text(cluster, "full_name"))
    return found.group(3) if found is not None else ""


def _aws_identifier(cluster: ResourceNode) -> str:
    return _text(cluster, "identifier")


def _azure_identifier(cluster: ResourceNode) -> str:
    return _text(cluster, "azure_id").rstrip("/").rpartition("/")[2]


def _oci_identifier(cluster: ResourceNode) -> str:
    return _text(cluster, "oci_id")


@dataclass(frozen=True)
class ManagedService:
    """How a provider's inventory shows a managed cluster: the resource type it is
    listed under, the name the provider itself knows it by (never the name shown
    in Ardoq, which the sync may qualify), how an instance and a cluster are told
    to be in one place, and what marks an instance as a managed cluster's: a tag
    or label the service sets that names the cluster (``name_tags``), one that
    only says the instance is a node (``mark_tags``), or sitting in the resource
    group the cluster keeps its nodes in (``node_group``)."""

    cluster_type: str
    identifier: Callable[[ResourceNode], str]
    same_place: Callable[[ResourceNode, ResourceNode], bool]
    name_tags: Tuple[str, ...] = ()
    mark_tags: Tuple[str, ...] = ()
    node_group: bool = False
    # Other resource types of the provider that keep their nodes the same way.
    more_cluster_types: Tuple[str, ...] = ()
    # The fields of an instance the tags are looked for in.
    tag_fields: Tuple[str, ...] = ("tags", "labels")
    # Whether the identifier is no name a person knows: the name shown is then
    # the cluster's own, and the identifier is kept beside it.
    by_id: bool = False


# Each row as seen live in that provider's inventory. A key that starts ``aws:``
# is reserved to AWS, and no user can set it; ``eks:cluster-name`` is an ordinary
# tag and is not read. Google's labels can be set by whoever may label an
# instance, so a mark says only which cluster must confirm the instance, never
# that it did. AKS says which resource group a cluster keeps its nodes in. Oracle
# Cloud sets a system tag that holds the cluster's OCID.
MANAGED_SERVICES: Mapping[str, ManagedService] = {
    "gcp": ManagedService(
        "container.googleapis.com/cluster",
        _gcp_identifier,
        _gcp_same_place,
        ("goog-k8s-cluster-name",),
        ("goog-gke-node",),
    ),
    "aws": ManagedService(
        "aws-eks-cluster", _aws_identifier, _same_region, ("aws:eks:cluster-name",)
    ),
    "azure": ManagedService(
        "microsoft.containerservice/managedclusters",
        _azure_identifier,
        _azure_same_place,
        mark_tags=("aks-managed-poolName",),
        node_group=True,
        # An Azure Red Hat OpenShift cluster, with or without hosted control
        # planes, keeps its machines in a resource group of its own too (ADR
        # 0065; from Microsoft's reference, not live).
        more_cluster_types=(ARO_CLUSTER_TYPE, ARO_HCP_CLUSTER_TYPE),
    ),
    "oci": ManagedService(
        OCI_CLUSTER_TYPE,
        _oci_identifier,
        _same_region,
        (OCI_CLUSTER_TAG,),
        tag_fields=(SYSTEM_TAGS_FIELD,),
        by_id=True,
    ),
}


@dataclass
class CloudInventory:
    """This run's pushed provider trees as the links read them: the index of every
    resource by its provider ID, and each provider's managed clusters, found once
    however many Kubernetes clusters ask."""

    index: RuntimeResourceIndex
    pushed: Pushed
    _clusters: Dict[str, List[ResourceNode]] = field(default_factory=dict[str, List[ResourceNode]])
    _instances: Dict[str, Dict[str, ResourceNode]] = field(
        default_factory=dict[str, Dict[str, ResourceNode]]
    )

    def instance(self, provider: str, instance_id: str) -> Optional[ResourceNode]:
        """The machine the provider's tree holds under ``instance_id``. Only a
        resource of a machine's type is looked at, so another resource that
        shares the ID (a bucket named as an instance) hides nothing."""
        if provider not in self._instances:
            kinds = INSTANCE_TYPES.get(provider, frozenset[str]())
            held: Dict[str, ResourceNode] = {}
            for node in self.pushed.get(PROVIDER_SOURCES[provider], ()):
                if node.resource_type.lower() in kinds:
                    for key in resource_keys(provider, node):
                        held.setdefault(key, node)
            self._instances[provider] = held
        return self._instances[provider].get(instance_id.lower())

    def managed_clusters(self, provider: str) -> List[ResourceNode]:
        """The provider's resources of its managed service's type that have a
        provider ID of their own: a resource of the inventory, never the node its
        type is grouped under."""
        if provider not in self._clusters:
            service = MANAGED_SERVICES.get(provider)
            self._clusters[provider] = [
                node
                for node in self.pushed.get(PROVIDER_SOURCES[provider], ())
                if service is not None
                and node.resource_type.lower()
                in (service.cluster_type, *service.more_cluster_types)
                and resource_key(provider, node.extra_fields) is not None
                and service.identifier(node)
            ]
        return self._clusters[provider]


@dataclass(frozen=True)
class CloudFooting:
    """What this run's inventories hold of one cluster: the instances it is
    linked to and how many nodes stand on them, the managed cluster when the
    inventory confirms it with its name, the IDs the inventory holds no machine
    under, and the IDs of a managed cluster's instances that were not confirmed
    to be this cluster's. ``cluster_id`` is set where the name is not the
    provider's own identifier (OCI, whose clusters may share a name)."""

    instances: Tuple[ResourceNode, ...]
    cluster_name: Optional[str]
    cluster: Optional[ResourceNode]
    missing: Tuple[str, ...] = ()
    nodes_found: int = 0
    unconfirmed: Tuple[str, ...] = ()
    cluster_id: Optional[str] = None

    @property
    def targets(self) -> Tuple[ResourceNode, ...]:
        return (*((self.cluster,) if self.cluster is not None else ()), *self.instances)


def _own(node: ResourceNode) -> Dict[str, Any]:
    """What a cluster says of what it runs on, as the node holds it; empty for any
    other node."""
    held: object = node.extra_fields.get(CLUSTER_FIELD)
    return held if node.resource_type == CLUSTER_TYPE and is_json_object(held) else {}


def _count(own: Mapping[str, object], name: str) -> int:
    value: object = own.get(name)
    return max(value, 0) if type(value) is int else 0


def _provider_and_ids(node: ResourceNode) -> Optional[Tuple[str, List[Tuple[str, int]]]]:
    """The cluster's provider and each instance ID it names with how many nodes
    stand on it; a count that is missing or malformed is one."""
    own = _own(node)
    provider: object = own.get(CLOUD_PROVIDER_FIELD)
    ids: object = own.get(CLOUD_NODE_IDS_FIELD)
    if not isinstance(provider, str) or provider not in PROVIDER_SOURCES:
        return None
    if not is_json_array(ids):
        return None
    held: object = own.get(CLOUD_NODE_COUNTS_FIELD)
    counts: Sequence[object] = held if is_json_array(held) and len(held) == len(ids) else ()
    named: List[Tuple[str, int]] = []
    for position, item in enumerate(ids):
        count: object = counts[position] if counts else 1
        if isinstance(item, str) and item:
            named.append((item, count if type(count) is int and count > 0 else 1))
    return provider, named


def _incomplete(node: ResourceNode, nodes_named: int) -> bool:
    """Whether the IDs a cluster names are not all of what it runs on: its nodes
    are more than the list held, or some name another provider."""
    own = _own(node)
    return (
        _count(own, CLOUD_NODES_ELSEWHERE_FIELD) > 0
        or _count(own, CLOUD_NODES_TOTAL_FIELD) > nodes_named
    )


def _tags(service: ManagedService, instance: ResourceNode) -> List[Mapping[str, object]]:
    held = [instance.extra_fields.get(name) for name in service.tag_fields]
    return [tags for tags in held if is_mapping(tags)]


def _cluster_name(service: ManagedService, instances: Sequence[ResourceNode]) -> Optional[str]:
    """The one managed cluster every instance's own mark names; None when one
    carries none or they disagree."""
    names = set[str]()
    for instance in instances:
        marks = set[str]()
        for tags in _tags(service, instance):
            for key in service.name_tags:
                value: object = tags.get(key)
                if isinstance(value, str) and value:
                    marks.add(value)
        if len(marks) != 1:
            return None
        names |= marks
    return names.pop() if len(names) == 1 else None


def _is_marked(
    service: ManagedService, instance: ResourceNode, clusters: Sequence[ResourceNode]
) -> bool:
    """Whether the inventory shows ``instance`` to be a managed cluster's node."""
    for tags in _tags(service, instance):
        if any(key in tags for key in (*service.name_tags, *service.mark_tags)):
            return True
    if not service.node_group:
        return False
    group = _lower(instance, "resource_group")
    return bool(group) and any(
        held_node_group(cluster.extra_fields) == group and service.same_place(instance, cluster)
        for cluster in clusters
    )


def _is_the_server(cluster: ResourceNode, server: str) -> bool:
    """Whether the managed cluster is the one read from ``server``: the inventory
    must hold that server among the cluster's addresses. One that holds none
    confirms nothing."""
    read_from = address(server)
    return bool(read_from) and read_from in held_endpoints(cluster.extra_fields)


def _managed_cluster(
    provider: str, instances: Sequence[ResourceNode], inventory: CloudInventory, server: str
) -> Tuple[bool, Optional[ResourceNode]]:
    """Whether the instances are a managed cluster's, and the one resource the
    inventory holds for that cluster once it is confirmed to be the cluster read
    from ``server``: matched by the provider's own identifier in the instances'
    own project, subscription or region, and by its address. Instances that
    disagree, two clusters that fit, a cluster the inventory lacks and one whose
    address is another server's or unknown confirm nothing."""
    service = MANAGED_SERVICES.get(provider)
    if service is None or not instances:
        return False, None
    clusters = inventory.managed_clusters(provider)
    if not any(_is_marked(service, instance, clusters) for instance in instances):
        return False, None
    near = [
        node
        for node in clusters
        if all(service.same_place(instance, node) for instance in instances)
    ]
    if service.node_group:
        groups = {_lower(instance, "resource_group") for instance in instances}
        found = [
            node
            for node in near
            if held_node_group(node.extra_fields) and {held_node_group(node.extra_fields)} == groups
        ]
    else:
        name = _cluster_name(service, instances)
        found = [node for node in near if service.identifier(node) == name]
    if len(found) == 1 and _is_the_server(found[0], server):
        return True, found[0]
    return True, None


def cloud_footing(node: ResourceNode, inventory: CloudInventory) -> Optional[CloudFooting]:
    """What the inventories hold of the cluster ``node``; None when it names no
    cloud instance or its provider's tree was not pushed this run."""
    named = _provider_and_ids(node)
    if named is None or named[0] not in inventory.index.providers:
        return None
    provider, ids = named
    held: Dict[str, ResourceNode] = {}
    found_ids: List[str] = []
    missing: List[str] = []
    nodes_found = 0
    for instance_id, count in ids:
        found = inventory.instance(provider, instance_id)
        if found is not None:
            held.setdefault(found.id, found)
            found_ids.append(instance_id)
            nodes_found += count
        else:
            missing.append(instance_id)
    instances = tuple(held[key] for key in sorted(held))
    server: object = node.extra_fields.get("server")
    managed, cluster = _managed_cluster(
        provider, instances, inventory, server if isinstance(server, str) else ""
    )
    if managed and cluster is None:
        return CloudFooting((), None, None, tuple(missing), 0, tuple(found_ids))
    service = MANAGED_SERVICES.get(provider)
    if service is None or cluster is None:
        return CloudFooting(instances, None, None, tuple(missing), nodes_found)
    identifier = service.identifier(cluster)
    name = held_name(cluster.extra_fields) if service.by_id else ""
    return CloudFooting(
        instances,
        name or identifier,
        cluster,
        tuple(missing),
        nodes_found,
        cluster_id=identifier if service.by_id else None,
    )


def _status(node: ResourceNode, footing: CloudFooting, linking: bool) -> str:
    if footing.unconfirmed:
        return NOT_CONFIRMED
    if not footing.targets:
        return NOT_IN_INVENTORY
    if not linking:
        return FOUND_NOT_LINKED
    if footing.cluster is None:
        return LINKED_ON_WORD
    nodes_named = footing.nodes_found if not footing.missing else -1
    whole = (
        not footing.missing
        and not _incomplete(node, nodes_named)
        and not _count(_own(node), CLOUD_NODES_UNNAMED_FIELD)
    )
    return LINKED if whole else PARTLY_LINKED


def stamp_cloud_footing(
    source: str, nodes: Sequence[ResourceNode], inventory: CloudInventory, linking: bool
) -> int:
    """Says on each cluster that names cloud instances whether this run's inventory
    holds them, on how many of its nodes' instances, and the managed cluster's
    name. ``linking`` says whether a reference type is set, so that a cluster is
    never said to be linked when no reference will be written. Returns how many
    clusters stand on something the inventory holds."""
    if source != KUBERNETES_SOURCE:
        return 0
    found = 0
    for node in nodes:
        if _provider_and_ids(node) is None:
            continue
        fields = _own(node)
        footing = cloud_footing(node, inventory)
        if footing is None:
            fields[CLOUD_LINK_STATUS_FIELD] = PROVIDER_NOT_READ
            continue
        fields[CLOUD_NODES_LINKED_FIELD] = footing.nodes_found
        fields[CLOUD_LINK_STATUS_FIELD] = _status(node, footing, linking)
        if footing.cluster_name is not None:
            fields[CLOUD_CLUSTER_NAME_FIELD] = footing.cluster_name
        if footing.cluster_id is not None:
            fields[CLOUD_CLUSTER_ID_FIELD] = footing.cluster_id
        found += bool(footing.targets)
    return found


def cloud_link_plans(
    nodes: Sequence[ResourceNode], inventory: CloudInventory, workspace_of: WorkspaceOf
) -> Dict[str, WorkspaceLinkPlan]:
    """The links each target workspace should hold: one plan for every workspace a
    provider's pushed tree went to, even an empty one, so the last links are
    removed once no cluster runs on its resources any more.

    A plan is whole only when every instance its clusters name was found. An ID
    the inventory lacks, and an instance of a managed cluster not confirmed to be
    this one, is unresolved in its provider's plan, and a cluster whose
    nodes name more than one provider, or more instances than its list holds, is
    unresolved in every plan, since its links may be in any; an unresolved plan
    deletes nothing."""
    plans: Dict[str, WorkspaceLinkPlan] = {}
    workspaces: Dict[str, str] = {}
    for provider in sorted(inventory.index.providers):
        source = PROVIDER_SOURCES[provider]
        workspace = workspace_of(source)
        if workspace is None:
            continue
        workspaces[provider] = workspace
        plans.setdefault(workspace, WorkspaceLinkPlan()).owners.add(source)
    for node in nodes:
        named = _provider_and_ids(node)
        nodes_named = sum(count for _, count in named[1]) if named is not None else 0
        if _incomplete(node, nodes_named):
            for plan in plans.values():
                plan.unresolved.append(f"{node.name}: not every node's instance is named")
        workspace = workspaces.get(named[0]) if named is not None else None
        footing = cloud_footing(node, inventory) if workspace is not None else None
        if workspace is None or footing is None:
            continue
        for target in footing.targets:
            plans[workspace].links.append(CrossWorkspaceLink(node, target))
        for instance_id in (*footing.missing, *footing.unconfirmed):
            plans[workspace].unresolved.append(f"{node.name} -> {instance_id}")
    return plans


@dataclass(frozen=True)
class KubernetesLinks:
    """Reconciles the clusters' cloud links through the run's link reconciler."""

    links: CrossWorkspaceLinkReconciler

    def _workspace_of(self, source: str) -> Optional[str]:
        connector = self.links.connector_named(source)
        return connector.get_ardoq_workspace_id() if connector is not None else None

    def reconcile(self, pushed: Pushed, index: RuntimeResourceIndex) -> int:
        """The links of this run, once the Kubernetes tree was pushed; returns how
        many did not resolve to a link between two components."""
        nodes = pushed.get(KUBERNETES_SOURCE)
        workspace = self._workspace_of(KUBERNETES_SOURCE)
        if nodes is None or workspace is None:
            return 0
        if not self.links.flags.is_enabled(FF_FEATURE_KUBERNETES_CLOUD_LINKS, default=False):
            return 0
        reference_type = self.links.settings.kubernetes_cloud_reference_type
        if reference_type is None:
            self.links.log.warning(
                "%s is enabled but KUBERNETES_CLOUD_REFERENCE_TYPE is not a numeric "
                "reference type - skipping.",
                FF_FEATURE_KUBERNETES_CLOUD_LINKS,
            )
            return 0
        plans = cloud_link_plans(nodes, CloudInventory(index, pushed), self._workspace_of)
        return self.links.push_link_targets(
            "Kubernetes cloud link reconciliation failed",
            workspace,
            plan_targets(plans, reference_type, RUNS_ON_DESCRIPTION),
        )
