"""What a cluster's nodes say of the machines it runs on (ADR 0052).

A node names the cloud instance it is by ``spec.providerID``, the pool it
belongs to by a mark each managed service sets, and its kubelet, operating
system and architecture in ``status.nodeInfo``. All of it is in the node
listing the connector already reads, so nothing more is requested and the
read-only role needs nothing more.

Each provider writes the instance its own way; here it becomes the ID that
provider's inventory knows the instance by, so a cluster can be linked to the
machines, and through them to the managed cluster, a cloud source lists.

Everything here is what a node reports of itself, and a node is not trusted:
an ID is taken only in the form its provider writes an instance in, a text is
kept without control characters and never starts as a spreadsheet formula
would, and every list is bounded. Whether an ID is a machine of the cluster is
for the cloud's inventory to say (``sync/kubernetes_links.py``).
"""

import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.kubernetes_attributes import CLUSTER_FIELD
from ardoq_sync.utils.json_types import is_mapping
from ardoq_sync.utils.text import words_within

Row = Dict[str, Any]

CLOUD_PROVIDER_FIELD = "cloud_provider"
CLOUD_NODE_IDS_FIELD = "cloud_node_ids"
# How many nodes stand on each of those IDs, in the IDs' order: a scale set is
# one ID and many nodes.
CLOUD_NODE_COUNTS_FIELD = "cloud_node_counts"
# How many nodes name an instance of the cluster's provider, whether or not the
# list of IDs had room for it.
CLOUD_NODES_TOTAL_FIELD = "cloud_nodes_total"
# How many nodes name an instance of another provider than the cluster's: such a
# cluster's links are never taken as the whole of what it runs on.
CLOUD_NODES_ELSEWHERE_FIELD = "cloud_nodes_elsewhere"
# How many nodes of a cluster that names a provider name no instance this code
# can read: a node of no machine by design (Fargate, a virtual node) or one whose
# ID is written in no known form. Nothing but the node's word tells the two
# apart, so such a cluster is never said to be wholly linked.
CLOUD_NODES_UNNAMED_FIELD = "cloud_nodes_unnamed"
NODE_POOLS_FIELD = "node_pools"
KUBELET_VERSIONS_FIELD = "kubelet_versions"
NODE_OS_IMAGES_FIELD = "node_os_images"
NODE_ARCHITECTURES_FIELD = "node_architectures"
NODE_INSTANCE_TYPES_FIELD = "node_instance_types"

# A cluster of thousands of nodes names its first of each; the lists stay small
# enough for a field.
MAX_NODE_IDS = 500
MAX_VALUES = 50
MAX_TEXT = 256
MAX_PROVIDER_ID = 2048
# The most characters of one Ardoq text field's worth of values.
MAX_FIELD_TEXT = 2000
MAX_INSTANCE_ID = 512
# What a spreadsheet reads as the start of a formula.
_FORMULA_STARTS = ("=", "+", "-", "@")

# The label each managed service puts its pool's name in, as seen live on GKE,
# EKS and AKS.
POOL_LABELS: Tuple[str, ...] = (
    "cloud.google.com/gke-nodepool",
    "eks.amazonaws.com/nodegroup",
    "kubernetes.azure.com/agentpool",
)
# OKE names no pool on a node, as seen live: an annotation holds the pool's OCID.
POOL_ANNOTATION = "oci.oraclecloud.com/node-pool-id"
INSTANCE_TYPE_LABEL = "node.kubernetes.io/instance-type"

_GCE = re.compile(r"^gce://([a-z0-9.:-]+)/([a-z0-9-]+)/([a-z0-9-]+)$")
_AWS = re.compile(r"^aws://[a-z0-9-]*/[a-z0-9-]*/(i-[0-9a-f]{8,32})$")
# Only a virtual machine or a member of a scale set: any other resource ID is no
# machine a node can be.
_AZURE = re.compile(
    r"^azure://(/subscriptions/[a-z0-9-]+/resourcegroups/[a-z0-9._()-]+"
    r"/providers/microsoft\.compute/(?:virtualmachines/[a-z0-9._-]+"
    r"|virtualmachinescalesets/[a-z0-9._-]+(?:/virtualmachines/[a-z0-9._-]+)?))$",
    re.IGNORECASE,
)
_AZURE_SCALE_SET_MEMBER = re.compile(r"(/virtualmachinescalesets/[^/]+)/virtualmachines/[^/]+$")
# As seen live, the OCID of the instance alone. Oracle's cloud controller manager
# also takes it after its scheme, in its published source.
_OCI = re.compile(r"^(?:oci://)?(ocid1\.instance\.[a-z0-9._-]+)$")


def _gce(match: "re.Match[str]") -> str:
    project, zone, name = match.groups()
    return f"projects/{project}/zones/{zone}/instances/{name}"


def _azure(match: "re.Match[str]") -> str:
    # A scale set's member is no resource of the inventory; the scale set is.
    return _AZURE_SCALE_SET_MEMBER.sub(r"\1", match.group(1).lower())


# The runtime provider a node's ``providerID`` names, and how its inventory
# writes the instance.
_INSTANCES: Tuple[Tuple["re.Pattern[str]", str, Callable[["re.Match[str]"], str]], ...] = (
    (_GCE, "gcp", _gce),
    (_AWS, "aws", lambda match: match.group(1)),
    (_AZURE, "azure", _azure),
    (_OCI, "oci", lambda match: match.group(1)),
)


def cloud_instance(provider_id: object) -> Optional[Tuple[str, str]]:
    """The provider and the lower-cased inventory ID of the instance a node's
    ``providerID`` names; None for a node of no cloud this code knows, and for an
    ID that is not written as that cloud writes an instance."""
    if not isinstance(provider_id, str) or len(provider_id) > MAX_PROVIDER_ID:
        return None
    text = provider_id.strip()
    for pattern, provider, instance in _INSTANCES:
        match = pattern.match(text)
        if match:
            found = instance(match).lower()
            return (provider, found) if len(found) <= MAX_INSTANCE_ID else None
    return None


def _mapping(container: object, key: str) -> Mapping[str, Any]:
    value: object = container.get(key) if is_mapping(container) else None
    return value if is_mapping(value) else {}


def _shown(value: object) -> str:
    if not isinstance(value, str):
        return ""
    text = "".join(character for character in value if character.isprintable()).strip()
    return "'" + text if text.startswith(_FORMULA_STARTS) else text


def safe_text(value: object) -> str:
    """A text a node reports, as it may be shown: printable characters only,
    bounded, and never one a spreadsheet would run as a formula."""
    return _shown(value)[:MAX_TEXT]


def safe_words(value: object) -> str:
    """``safe_text`` for a value of several words, such as an image's name or
    a name people gave: one longer than is kept is cut between two words,
    never inside one, and is empty when its first word is longer (ADR 0067)."""
    return words_within(_shown(value), MAX_TEXT)


def _pool(node: Mapping[str, Any]) -> str:
    """The pool a node says it belongs to: its name, or the ID it has instead."""
    metadata = _mapping(node, "metadata")
    labels = _mapping(metadata, "labels")
    named = next((labels.get(key) for key in POOL_LABELS if labels.get(key)), None)
    return safe_text(named or _mapping(metadata, "annotations").get(POOL_ANNOTATION))


def _values(found: Sequence[str], limit: int = MAX_VALUES) -> List[str]:
    return sorted({value for value in found if value})[:limit]


def _majority(instances: Mapping[str, List[str]]) -> Optional[str]:
    """The provider more nodes name than any other; None when none leads."""
    ranked = sorted(instances, key=lambda provider: (-len(instances[provider]), provider))
    if not ranked:
        return None
    if len(ranked) > 1 and len(instances[ranked[0]]) == len(instances[ranked[1]]):
        return None
    return ranked[0]


def node_facts(nodes: Sequence[Mapping[str, Any]]) -> Row:
    """The pools, versions, operating systems, architectures and instance types of
    ``nodes``, the provider most of them name with the instances they are there,
    how many name another provider and how many name no instance at all. A field
    with nothing to say is left out."""
    pools: List[str] = []
    kubelets: List[str] = []
    images: List[str] = []
    architectures: List[str] = []
    types: List[str] = []
    instances: Dict[str, List[str]] = {}
    for node in nodes:
        labels = _mapping(_mapping(node, "metadata"), "labels")
        pools.append(_pool(node))
        types.append(safe_text(labels.get(INSTANCE_TYPE_LABEL)))
        info = _mapping(_mapping(node, "status"), "nodeInfo")
        kubelets.append(safe_text(info.get("kubeletVersion")))
        images.append(safe_words(info.get("osImage")))
        architectures.append(safe_text(info.get("architecture")))
        instance = cloud_instance(_mapping(node, "spec").get("providerID"))
        if instance is not None:
            instances.setdefault(instance[0], []).append(instance[1])
    facts: Row = {
        NODE_POOLS_FIELD: _values(pools),
        KUBELET_VERSIONS_FIELD: _values(kubelets),
        NODE_OS_IMAGES_FIELD: _values(images),
        NODE_ARCHITECTURES_FIELD: _values(architectures),
        NODE_INSTANCE_TYPES_FIELD: _values(types),
    }
    provider = _majority(instances)
    named = sum(len(ids) for ids in instances.values())
    if provider is not None:
        counts: Dict[str, int] = {}
        for instance_id in instances[provider]:
            counts[instance_id] = counts.get(instance_id, 0) + 1
        kept = sorted(counts)[:MAX_NODE_IDS]
        facts[CLOUD_PROVIDER_FIELD] = provider
        facts[CLOUD_NODE_IDS_FIELD] = kept
        facts[CLOUD_NODE_COUNTS_FIELD] = [counts[instance_id] for instance_id in kept]
        facts[CLOUD_NODES_TOTAL_FIELD] = len(instances[provider])
        facts[CLOUD_NODES_UNNAMED_FIELD] = len(nodes) - named
        named -= len(instances[provider])
    facts[CLOUD_NODES_ELSEWHERE_FIELD] = named
    return {key: value for key, value in facts.items() if value}


# The facts an Ardoq text field shows: each is written as one text.
_SHOWN_LISTS = (
    NODE_POOLS_FIELD,
    KUBELET_VERSIONS_FIELD,
    NODE_OS_IMAGES_FIELD,
    NODE_ARCHITECTURES_FIELD,
    NODE_INSTANCE_TYPES_FIELD,
)


def _joined(values: Sequence[str]) -> str:
    """The values as one text, in order, whole, and as many as fit a field."""
    kept: List[str] = []
    length = 0
    for value in values:
        length += len(value) + (2 if kept else 0)
        if length > MAX_FIELD_TEXT:
            break
        kept.append(value)
    return ", ".join(kept)


def cluster_fields(facts: Mapping[str, Any], nodes: Sequence[Mapping[str, Any]]) -> Row:
    """What a cluster gains from its node listing, all of it under
    ``CLUSTER_FIELD``: its version and distribution from ``facts`` with what its
    nodes say, each list an Ardoq field shows written as one text."""
    own: Row = {
        key: safe_text(facts[key])
        for key in ("kubernetes_version", "distribution")
        if safe_text(facts.get(key))
    }
    own.update(node_facts(nodes))
    for key in _SHOWN_LISTS:
        if key in own:
            own[key] = _joined(own[key])
    return {CLUSTER_FIELD: own}
