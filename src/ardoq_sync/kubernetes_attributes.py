"""What a Kubernetes cluster says of itself and of the cloud it runs on, as the
default registries, the blueprint and the use cases take it (ADR 0052).

Kept in one module so the fields, their Ardoq types and the report and viewpoint
that show them are read, and changed, together. All of it belongs to one feature,
switched on like a ServiceNow product: with it off no workspace needs the fields,
the report or the viewpoint, and the sync writes none of them.
"""

from typing import Dict, Mapping, Tuple

# The product the feature's flag switches on, as the blueprint names it.
PRODUCT_KUBERNETES = "kubernetes"

# The one field of a cluster node everything below is held in. Each attribute is
# addressed by its path in it, and the mapper takes such a path from this field
# alone, so a tag or a label on any resource, whatever it is called, is never
# taken for one.
CLUSTER_FIELD = "kubernetes_cluster"
STRUCTURED_PATH_PREFIX = CLUSTER_FIELD + "."

# The attributes a cluster node carries that have a field in Ardoq. The instance
# IDs themselves are not among them: the links carry those. The fields are the
# feature's own: none is shared with another source, so that the feature being
# off leaves every other source's fields as they were.
_LEAF_FIELDS: Mapping[str, str] = {
    "kubernetes_version": "Kubernetes_Version",
    "distribution": "Kubernetes_Distribution",
    "node_pools": "Kubernetes_Node_Pools",
    "kubelet_versions": "Kubernetes_Kubelet_Versions",
    "node_os_images": "Kubernetes_Node_OS_Images",
    "node_architectures": "Kubernetes_Node_Architectures",
    "node_instance_types": "Kubernetes_Node_Instance_Types",
    "cloud_provider": "Kubernetes_Cloud_Provider",
    "cloud_link_status": "Kubernetes_Cloud_Link_Status",
    "cloud_cluster_name": "Kubernetes_Cloud_Cluster_Name",
    "cloud_nodes_linked": "Kubernetes_Cloud_Nodes_Linked",
    "cloud_nodes_total": "Kubernetes_Cloud_Nodes_Total",
}
KUBERNETES_ATTRIBUTE_FIELDS: Dict[str, str] = {
    STRUCTURED_PATH_PREFIX + leaf: name for leaf, name in _LEAF_FIELDS.items()
}
KUBERNETES_CLUSTER_ATTRIBUTES: Tuple[str, ...] = tuple(KUBERNETES_ATTRIBUTE_FIELDS)
KUBERNETES_FIELD_TYPES: Mapping[str, str] = {
    "Kubernetes_Distribution": "List",
    "Kubernetes_Cloud_Link_Status": "List",
    "Kubernetes_Cloud_Nodes_Linked": "Number",
    "Kubernetes_Cloud_Nodes_Total": "Number",
}
# Only the cluster carries them: no namespace or workload needs the fields.
KUBERNETES_FIELD_COMPONENT_TYPES: Mapping[str, Tuple[str, ...]] = {
    name: ("Kubernetes Cluster",) for name in KUBERNETES_ATTRIBUTE_FIELDS.values()
}

# (name, workspace role, columns): each cluster with its flavour, its versions and
# whether this run's cloud inventory holds what it runs on.
KUBERNETES_REPORTS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    (
        "Kubernetes Cluster Footing",
        "kubernetes",
        (
            "Kubernetes_Distribution",
            "Kubernetes_Version",
            "Kubernetes_Kubelet_Versions",
            "Kubernetes_Node_Pools",
            "Kubernetes_Cloud_Provider",
            "Kubernetes_Cloud_Link_Status",
            "Kubernetes_Cloud_Cluster_Name",
            "Kubernetes_Cloud_Nodes_Linked",
            "Kubernetes_Cloud_Nodes_Total",
        ),
    ),
)
# The use case the report and the viewpoint belong to, wanted only with the
# product on.
KUBERNETES_USE_CASE_NUMBER = 23
KUBERNETES_USE_CASE = f"UC-{KUBERNETES_USE_CASE_NUMBER:02d}"
KUBERNETES_USE_CASE_NAME = "Kubernetes Cluster Flavours, Versions and Cloud Footing"
# (name, use case, component types, reference types): from what reaches a
# workload (an Ingress, or an OpenShift route, and the Service behind it)
# through the workload's namespace and cluster to the cloud resources the
# cluster runs on.
KUBERNETES_VIEWPOINTS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    (
        "Kubernetes Workload to Cloud",
        KUBERNETES_USE_CASE,
        (
            "Ingress",
            "Service Endpoint",
            "Workload",
            "Namespace",
            "Kubernetes Cluster",
            "Infrastructure CI",
        ),
        ("contains", "connects", "kubernetesCloudLink"),
    ),
)
