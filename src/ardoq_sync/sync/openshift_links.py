"""Which managed service an OpenShift cluster is, by what this run's cloud
inventory holds (ADR 0063).

A cluster cannot be asked whether it is Azure Red Hat OpenShift or Red Hat
OpenShift Service on AWS: both are OpenShift. The inventory can say. A cluster
whose machines the Azure tree holds in the resource group an Azure Red Hat
OpenShift resource keeps its machines in, read from that resource's own API
server address, is that cluster (the confirmation the Kubernetes cloud links
make, ADR 0052). A cluster on AWS all of whose instances carry the two tags
Red Hat reserves for its service is Red Hat OpenShift Service on AWS; AWS
lists no resource for the cluster itself, so a tag is all there is, and the
field says the service only where the inventory holds every instance the
cluster names and each of them agrees, and says that it is by instance tags:
a value of its own, which cannot be taken for Red Hat's record of the cluster
and does not contradict a cluster manager that does not list it.

Anything else stays ``Not confirmed``: a cluster built on its own, one whose
provider was not read this run, one whose instances disagree, and one that
names an instance the inventory lacks, which may carry no tag at all.

Where Red Hat's cluster manager was read and lists the cluster, the Kubernetes
source has already said the service, from the cluster's own record. Nothing
here takes that away or writes over it: such a cluster is passed by, whatever
the inventory holds.
"""

from typing import Mapping, Sequence

from ardoq_sync.connectors.aro_clusters import ARO_CLUSTER_TYPES
from ardoq_sync.models import ResourceNode
from ardoq_sync.openshift_attributes import (
    CLUSTER_MANAGER_RECORD_LEAF,
    PLATFORM_FIELD,
    ROSA_BY_TAGS,
    ROSA_SERVICE,
)
from ardoq_sync.sync.kubernetes_links import (
    CLUSTER_TYPE,
    KUBERNETES_SOURCE,
    CloudInventory,
    cloud_footing,
)
from ardoq_sync.utils.json_types import is_json_object, is_mapping

MANAGED_SERVICE_FIELD = "managed_service"
ARO = "Azure Red Hat OpenShift"
ROSA = ROSA_SERVICE
# Red Hat's own record of a cluster outranks anything the inventory infers.
RECORD_FOUND = "Found"
AWS_INSTANCE_TYPE = "aws-ec2-instance"
# The tags Red Hat reserves on what its service on AWS creates.
ROSA_TAGS: Mapping[str, str] = {"red-hat-managed": "true", "red-hat-clustertype": "rosa"}


def _is_rosa(instance: ResourceNode) -> bool:
    tags: object = instance.extra_fields.get("tags")
    return (
        instance.resource_type.lower() == AWS_INSTANCE_TYPE
        and is_mapping(tags)
        and all(tags.get(key) == value for key, value in ROSA_TAGS.items())
    )


def stamp_managed_service(
    source: str, nodes: Sequence[ResourceNode], inventory: CloudInventory
) -> int:
    """Says on each OpenShift cluster of the Kubernetes tree which managed
    service the inventory shows it to be; returns how many it named."""
    if source != KUBERNETES_SOURCE:
        return 0
    named = 0
    for node in nodes:
        held: object = node.extra_fields.get(PLATFORM_FIELD)
        if node.resource_type != CLUSTER_TYPE or not is_json_object(held):
            continue
        if held.get(CLUSTER_MANAGER_RECORD_LEAF) == RECORD_FOUND:
            continue
        footing = cloud_footing(node, inventory)
        if footing is None:
            continue
        managed = footing.cluster
        if managed is not None and managed.resource_type.lower() in ARO_CLUSTER_TYPES:
            held[MANAGED_SERVICE_FIELD] = ARO
        elif (
            managed is None
            and footing.instances
            and not footing.missing
            and all(map(_is_rosa, footing.instances))
        ):
            # Tags are evidence and not Red Hat's record: the value says which.
            held[MANAGED_SERVICE_FIELD] = ROSA_BY_TAGS
        else:
            continue
        named += 1
    return named
