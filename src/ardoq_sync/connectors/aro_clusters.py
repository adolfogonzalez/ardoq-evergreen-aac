"""What Azure holds of an Azure Red Hat OpenShift cluster (ADR 0063).

The cluster is a ``Microsoft.RedHatOpenShift/openShiftClusters`` resource, or,
with hosted control planes, a ``Microsoft.RedHatOpenShift/hcpOpenShiftClusters``
one. Azure Resource Graph lists both with the rest of a subscription, so the
Azure source reads them as it reads an AKS cluster and needs no further
permission. The property names are those of Microsoft's resource reference; a
classic cluster was read live, a hosted one never.

Only the named properties are taken. The cluster profile's pull secret and the
service principal profile's client secret are never read, kept or logged,
whether or not Azure returns them; neither are a hosted cluster's identities
or the key that encrypts its etcd.

A classic cluster's workers are read from ``workerProfilesStatus``, which
Microsoft's reference (API version 2023-11-22) marks read-only and gives one
entry for each machine set, where it holds a profile, and otherwise from
``workerProfiles``, the profiles the cluster was created with. Resource Graph
gave no status, and one profile for each machine set under ``workerProfiles``.
It gave no outbound type, FIPS setting or encryption at host either, which the
cluster's own record holds: those say ``Not reported``. Beyond the bound, the
profiles and pools kept are the first by name.

A cluster with hosted control planes says the same things under the same
fields where the meaning is the same. It has no master machines of its own, so
its master size says ``Not reported``. Its workers are node pools, resources
of their own (``hcpOpenShiftClusters/nodePools``) that Resource Graph lists in
the same table: the pools the query returned are summed onto their cluster,
and a cluster none was returned for says ``Not reported``.
"""

import logging
from typing import Any, Dict, List, Mapping, Optional, Sequence, cast

from ardoq_sync.connectors.kubernetes_nodes import MAX_FIELD_TEXT, safe_text
from ardoq_sync.connectors.managed_clusters import control_plane
from ardoq_sync.openshift_attributes import NOT_REPORTED, PLATFORM_FIELD
from ardoq_sync.utils.bounded_lists import joined_within
from ardoq_sync.utils.json_types import is_json_array, is_mapping

ARO_CLUSTER_TYPE = "microsoft.redhatopenshift/openshiftclusters"
ARO_HCP_CLUSTER_TYPE = "microsoft.redhatopenshift/hcpopenshiftclusters"
ARO_CLUSTER_TYPES = frozenset({ARO_CLUSTER_TYPE, ARO_HCP_CLUSTER_TYPE})
ARO_NODE_POOL_TYPE = "microsoft.redhatopenshift/hcpopenshiftclusters/nodepools"
# Where a node pool's facts wait, on its own record, until its cluster is found.
NODE_POOL_FIELD = "aro_node_pool"
_NODE_POOLS_SEGMENT = "/nodepools/"
TRUNCATED = "truncated"
ENABLED = "Enabled"
DISABLED = "Disabled"
# How a hosted cluster names its cryptographic restrictions, as the classic
# cluster names its FIPS setting.
_HCP_FIPS = {"FIPS": "Enabled", "None": "Disabled"}

VISIBILITY_PUBLIC = "Public"
VISIBILITY_PRIVATE = "Private"
MIXED = "Mixed"
MAX_PROFILES = 50

Row = Dict[str, Any]


def _mapping(container: object, key: str) -> Mapping[str, Any]:
    held: object = container.get(key) if is_mapping(container) else None
    return held if is_mapping(held) else {}


def _all_rows(container: object, key: str) -> List[Mapping[str, Any]]:
    """Every object of the list ``key`` names, by name: the bound then keeps
    the same profiles whatever order Azure answered in."""
    held: object = container.get(key) if is_mapping(container) else None
    found = [row for row in held if is_mapping(row)] if is_json_array(held) else []
    return sorted(found, key=lambda row: safe_text(row.get("name")))


def _rows(container: object, key: str) -> List[Mapping[str, Any]]:
    return _all_rows(container, key)[:MAX_PROFILES]


def _resource_group(resource_id: object) -> Optional[str]:
    """The resource group an ID of the form
    ``/subscriptions/{id}/resourceGroups/{name}`` names."""
    parts = resource_id.strip("/").split("/") if isinstance(resource_id, str) else []
    if len(parts) == 4 and parts[0].lower() == "subscriptions":
        return parts[3] if parts[2].lower() == "resourcegroups" else None
    return None


def aro_control_plane(properties: Mapping[str, Any]) -> Dict[str, Any]:
    """The cluster's API server address and the resource group it keeps its
    machines in, as the Kubernetes cloud links read them (ADR 0052)."""
    return control_plane(
        [_mapping(properties, "apiserverProfile").get("url")],
        _resource_group(_mapping(properties, "clusterProfile").get("resourceGroupId")),
    )


def _one_of(values: List[str]) -> str:
    """The value they all hold, ``Mixed`` when they differ."""
    found = sorted({value for value in values if value})
    if not found:
        return NOT_REPORTED
    return found[0] if len(found) == 1 else MIXED


def _truncated(text: str, total: int) -> str:
    """``text`` saying that it holds the first profiles or pools of ``total``,
    with one line in the log."""
    logging.getLogger(__name__).warning(
        "A cluster has %d worker profiles or pools; %d are kept and its workers are not counted.",
        total,
        MAX_PROFILES,
    )
    return f"{text} ({TRUNCATED}: {MAX_PROFILES} of {total})"


def aro_fields(properties: Mapping[str, Any]) -> Row:
    """The cluster's version and state, who can reach its API server and its
    ingress, its master and worker machines and its network."""
    cluster = _mapping(properties, "clusterProfile")
    master = _mapping(properties, "masterProfile")
    network = _mapping(properties, "networkProfile")
    # The status Azure keeps of the workers, where it holds a profile, before
    # the profiles the cluster was created with.
    current = "workerProfilesStatus" if _all_rows(properties, "workerProfilesStatus") else ""
    listed = _all_rows(properties, current or "workerProfiles")
    workers = listed[:MAX_PROFILES]
    left_out = len(listed) - len(workers)
    profiles: List[str] = []
    count = 0
    for worker in workers:
        held: object = worker.get("count")
        machines = max(held, 0) if type(held) is int else 0
        count += machines
        size = safe_text(worker.get("vmSize"))
        profiles.append(
            f"{safe_text(worker.get('name'))}: {machines}" + (f" {size}" if size else "")
        )
    encryption = [
        safe_text(profile.get("encryptionAtHost"))
        for profile in (master, *_rows(properties, "workerProfiles"))
    ]
    fields: Row = {
        "aro_version": safe_text(cluster.get("version")),
        "aro_provisioning_state": safe_text(properties.get("provisioningState")),
        "aro_api_visibility": safe_text(_mapping(properties, "apiserverProfile").get("visibility")),
        "aro_ingress_visibility": _one_of(
            [safe_text(row.get("visibility")) for row in _rows(properties, "ingressProfiles")]
        ),
        "aro_master_vm_size": safe_text(master.get("vmSize")),
        # Whole profiles: the field is masked as text (ADR 0061).
        "aro_worker_profiles": joined_within(profiles, MAX_FIELD_TEXT),
        "aro_pod_cidr": safe_text(network.get("podCidr")),
        "aro_service_cidr": safe_text(network.get("serviceCidr")),
        "aro_outbound_type": safe_text(network.get("outboundType")),
        "aro_fips": safe_text(cluster.get("fipsValidatedModules")),
        "aro_encryption_at_host": _one_of(encryption),
    }
    found: Row = {key: value or NOT_REPORTED for key, value in fields.items()}
    if left_out > 0:
        # A sum of some of the profiles is not the cluster's.
        found["aro_worker_profiles"] = _truncated(
            found["aro_worker_profiles"], len(workers) + left_out
        )
    elif workers:
        found["aro_worker_count"] = count
    return found


def aro_hcp_control_plane(properties: Mapping[str, Any]) -> Dict[str, Any]:
    """The same of a cluster with hosted control planes, which names the
    resource group of its machines by name."""
    return control_plane(
        [_mapping(properties, "api").get("url")],
        _mapping(properties, "platform").get("managedResourceGroup"),
    )


def aro_hcp_fields(properties: Mapping[str, Any]) -> Row:
    """What a cluster with hosted control planes says under the same fields.
    It has no master machines; its workers and their encryption at host are
    its node pools' to say (``with_node_pools``)."""
    network = _mapping(properties, "network")
    fields: Row = {
        "aro_version": safe_text(_mapping(properties, "version").get("id")),
        "aro_provisioning_state": safe_text(properties.get("provisioningState")),
        "aro_api_visibility": safe_text(_mapping(properties, "api").get("visibility")),
        "aro_ingress_visibility": safe_text(_mapping(properties, "ingress").get("type")),
        "aro_master_vm_size": "",
        # Filled from its node pools, where the query returned them.
        "aro_worker_profiles": "",
        "aro_pod_cidr": safe_text(network.get("podCidr")),
        "aro_service_cidr": safe_text(network.get("serviceCidr")),
        "aro_outbound_type": safe_text(_mapping(properties, "platform").get("outboundType")),
        "aro_fips": _HCP_FIPS.get(safe_text(properties.get("cryptoRestrictions")), ""),
        "aro_encryption_at_host": "",
    }
    return {key: value or NOT_REPORTED for key, value in fields.items()}


def cluster_fields(resource_type: str, properties: Mapping[str, Any]) -> Row:
    """The fields of a cluster of either kind; empty for any other resource."""
    if resource_type == ARO_CLUSTER_TYPE:
        return aro_fields(properties)
    return aro_hcp_fields(properties) if resource_type == ARO_HCP_CLUSTER_TYPE else {}


def cluster_control_plane(resource_type: str, properties: Mapping[str, Any]) -> Dict[str, Any]:
    """The control plane of a cluster of either kind."""
    if resource_type == ARO_CLUSTER_TYPE:
        return aro_control_plane(properties)
    return aro_hcp_control_plane(properties) if resource_type == ARO_HCP_CLUSTER_TYPE else {}


def _whole(value: object) -> Optional[int]:
    return value if type(value) is int and value >= 0 else None


def node_pool_facts(properties: Mapping[str, Any]) -> Row:
    """What a hosted cluster's node pool says of its machines: how many it has,
    or between how many it scales, their size and whether they are encrypted
    at host. A pool has a fixed number or scales, never both."""
    platform = _mapping(properties, "platform")
    scaling = _mapping(properties, "autoScaling")
    encrypted: object = platform.get("enableEncryptionAtHost")
    return {
        "replicas": _whole(properties.get("replicas")),
        "min": _whole(scaling.get("min")),
        "max": _whole(scaling.get("max")),
        "vm_size": safe_text(platform.get("vmSize")),
        "encryption": (ENABLED if encrypted else DISABLED) if type(encrypted) is bool else "",
    }


def _pool_text(name: str, pool: Mapping[str, Any]) -> str:
    if pool.get("replicas") is not None:
        machines = str(pool["replicas"])
    elif pool.get("min") is not None and pool.get("max") is not None:
        machines = f"{pool['min']} to {pool['max']} autoscaled"
    else:
        machines = NOT_REPORTED
    size = pool.get("vm_size") or ""
    return f"{name}: {machines}" + (f" {size}" if size else "")


def _parent_and_name(resource: Mapping[str, Any]) -> Optional[tuple[str, str]]:
    """The cluster a node pool belongs to and the pool's name, from its ID."""
    held: object = resource.get("id")
    if not isinstance(held, str):
        return None
    parent, found, name = held.lower().rstrip("/").rpartition(_NODE_POOLS_SEGMENT)
    name = safe_text(name)
    return (parent, name) if found and parent and name and "/" not in name else None


def with_node_pools(resources: Sequence[object]) -> None:
    """Sums each hosted cluster's node pools, as the same query returned them,
    onto the cluster's own fields, and takes the pools' facts off their
    records. A worker count is written only when every pool has a fixed
    number: a pool that scales has none to add."""
    found: Dict[str, Dict[str, Mapping[str, Any]]] = {}
    records = [
        cast(Dict[str, Any], resource) for resource in resources if isinstance(resource, dict)
    ]
    for resource in records:
        if NODE_POOL_FIELD not in resource:
            continue
        facts: object = resource.pop(NODE_POOL_FIELD)
        placed = _parent_and_name(resource)
        if placed is None or not is_mapping(facts):
            continue
        # A pool the query returned twice is one pool.
        found.setdefault(placed[0], {}).setdefault(placed[1], facts)
    # Bounded by name, so that the same pools are kept whatever order the
    # query returned them in.
    pools = {
        cluster: {name: named[name] for name in sorted(named)[:MAX_PROFILES]}
        for cluster, named in found.items()
    }
    listed = {cluster: len(named) for cluster, named in found.items()}
    for resource in records:
        if str(resource.get("type") or "").lower() != ARO_HCP_CLUSTER_TYPE:
            continue
        held: object = resource.get(PLATFORM_FIELD)
        own = pools.get(str(resource.get("id") or "").lower().rstrip("/"))
        if not is_mapping(held) or not own:
            continue
        fields: Row = dict(held)
        resource[PLATFORM_FIELD] = fields
        names = sorted(own)
        # Whole pools: the field is masked as text (ADR 0061).
        fields["aro_worker_profiles"] = joined_within(
            [_pool_text(name, own[name]) for name in names], MAX_FIELD_TEXT
        )
        fields["aro_encryption_at_host"] = _one_of([own[name]["encryption"] for name in names])
        fixed = [own[name]["replicas"] for name in names]
        total = listed.get(str(resource.get("id") or "").lower().rstrip("/"), len(own))
        if total > len(own):
            fields["aro_worker_profiles"] = _truncated(fields["aro_worker_profiles"], total)
        elif all(count is not None for count in fixed):
            fields["aro_worker_count"] = sum(count for count in fixed if count is not None)
