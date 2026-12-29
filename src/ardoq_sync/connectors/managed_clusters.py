"""What a cloud inventory holds of a managed Kubernetes cluster's control plane
(ADR 0052).

A Kubernetes cluster is tied to the managed cluster a cloud lists only when the
server it was read from is an address that cloud holds for the cluster. Each
provider's source keeps those addresses, and the resource group an AKS cluster
keeps its nodes in, under one field of the managed cluster's own record, so the
links read them the same way for every provider.

The names are each provider's own: ``Endpoint`` of ``AWS::EKS::Cluster`` (Cloud
Control), ``properties.fqdn``, ``properties.privateFQDN`` and
``properties.nodeResourceGroup`` of a managed cluster in Azure Resource Graph
(``fqdn`` and ``nodeResourceGroup`` as read live), the endpoint fields of
Google's ``Cluster`` resource as Cloud Asset Inventory carries it, and
``endpoints`` of a cluster in Oracle's Container Engine API (as read live).
"""

from typing import Any, Dict, Iterable, List, Mapping, Sequence, Tuple
from urllib.parse import urlsplit

from ardoq_sync.utils.flag_keys import FF_FEATURE_KUBERNETES_CLOUD_LINKS
from ardoq_sync.utils.json_types import is_json_array, is_json_object, is_mapping

CONTROL_PLANE_FIELD = "control_plane"
ENDPOINTS_KEY = "endpoints"
NODE_GROUP_KEY = "node_resource_group"
# The cluster's own name, where its ID is no name (OCI).
NAME_KEY = "name"

AWS_CLUSTER_TYPE = "AWS::EKS::Cluster"
AZURE_CLUSTER_TYPE = "microsoft.containerservice/managedclusters"
GCP_CLUSTER_TYPE = "container.googleapis.com/Cluster"

OCI_CLUSTER_TYPE = "clusterscluster"

# Where Oracle Cloud says which cluster an instance is a node of (ADR 0087): a
# system tag, which no user can set. The field and the key it is kept under.
SYSTEM_TAGS_FIELD = "system_tags"
OCI_CLUSTER_TAG = "orcl-containerengine.Cluster"

MAX_ENDPOINTS = 8
MAX_ADDRESS = 512
_DEFAULT_PORTS = {"https": 443, "http": 80}

AWS_ENDPOINT_PROPERTY = "Endpoint"
AZURE_ENDPOINT_PROPERTIES = ("fqdn", "privateFQDN")
AZURE_NODE_GROUP_PROPERTY = "nodeResourceGroup"
# Every address Google's Cluster resource gives its control plane: the IP
# address, the private cluster's two, the DNS name and the two of the control
# plane's own configuration.
GCP_ENDPOINT_PATHS: Tuple[Tuple[str, ...], ...] = (
    ("endpoint",),
    ("privateClusterConfig", "privateEndpoint"),
    ("privateClusterConfig", "publicEndpoint"),
    ("controlPlaneEndpointsConfig", "dnsEndpointConfig", "endpoint"),
    ("controlPlaneEndpointsConfig", "ipEndpointsConfig", "publicEndpoint"),
    ("controlPlaneEndpointsConfig", "ipEndpointsConfig", "privateEndpoint"),
)

# The addresses of a cluster, by the attribute of Oracle's SDK that holds each.
OCI_ENDPOINT_ATTRIBUTES = (
    "kubernetes",
    "public_endpoint",
    "private_endpoint",
    "vcn_hostname_endpoint",
    "ipv6_endpoint",
)


def links_on(flags: Any) -> bool:
    """Whether this run links Kubernetes clusters to the cloud (ADR 0052): only
    then does a cloud source keep a managed cluster's control plane."""
    return flags is not None and bool(
        flags.is_enabled(FF_FEATURE_KUBERNETES_CLOUD_LINKS, default=False)
    )


def address(value: object) -> str:
    """``value`` as the host and port of an API server, so that one server
    written two ways is one address: the scheme is dropped, the host is lower
    case, and a port left out is the scheme's own (443 where no scheme is
    written, as a provider writes a bare host or IP address). "" for anything
    that is no such address, among them one with a path, a query or a user."""
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_ADDRESS:
        return ""
    text = value.strip()
    if "://" not in text:
        bare_ipv6 = text.count(":") > 1 and not text.startswith("[")
        text = "https://" + (f"[{text}]" if bare_ipv6 else text)
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return ""
    host = (parts.hostname or "").rstrip(".").lower()
    default = _DEFAULT_PORTS.get(parts.scheme)
    if not host or default is None or parts.username is not None:
        return ""
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return ""
    return f"{host}:{port or default}"


def control_plane(endpoints: Iterable[object], node_group: object = None) -> Dict[str, Any]:
    """The field's value: each endpoint as an address, and the node resource
    group lower-cased where the provider names one. Empty when it holds nothing."""
    addresses: List[str] = []
    for endpoint in endpoints:
        found = address(endpoint)
        if found and found not in addresses:
            addresses.append(found)
    held: Dict[str, Any] = {}
    if addresses:
        held[ENDPOINTS_KEY] = addresses[:MAX_ENDPOINTS]
    if isinstance(node_group, str) and node_group.strip():
        held[NODE_GROUP_KEY] = node_group.strip().lower()
    return held


def aws_control_plane(properties: Mapping[str, Any]) -> Dict[str, Any]:
    return control_plane([properties.get(AWS_ENDPOINT_PROPERTY)])


def azure_control_plane(properties: Mapping[str, Any]) -> Dict[str, Any]:
    return control_plane(
        [properties.get(name) for name in AZURE_ENDPOINT_PROPERTIES],
        properties.get(AZURE_NODE_GROUP_PROPERTY),
    )


def _at(document: object, path: Sequence[str]) -> object:
    current = document
    for key in path:
        current = current.get(key) if is_mapping(current) else None
    return current


def gcp_control_plane(document: Mapping[str, Any]) -> Dict[str, Any]:
    return control_plane([_at(document, path) for path in GCP_ENDPOINT_PATHS])


def oci_control_plane(cluster: object) -> Dict[str, Any]:
    """A listed cluster of Oracle's SDK: its addresses and its name."""
    endpoints = getattr(cluster, "endpoints", None)
    held = control_plane([getattr(endpoints, name, None) for name in OCI_ENDPOINT_ATTRIBUTES])
    name = getattr(cluster, "name", None)
    return {**held, NAME_KEY: name} if held and isinstance(name, str) and name else held


def oci_cluster_tag(system_tags: object) -> Dict[str, str]:
    """The system tag that names the cluster an instance is a node of, if it has one."""
    namespace, _, key = OCI_CLUSTER_TAG.partition(".")
    held = _at(system_tags, (namespace, key))
    return {OCI_CLUSTER_TAG: held} if isinstance(held, str) and held else {}


def held_endpoints(extra_fields: Mapping[str, Any]) -> Tuple[str, ...]:
    """The addresses a managed cluster's record holds for its control plane."""
    held: object = extra_fields.get(CONTROL_PLANE_FIELD)
    endpoints: object = held.get(ENDPOINTS_KEY) if is_json_object(held) else None
    if not is_json_array(endpoints):
        return ()
    return tuple(found for found in (address(item) for item in endpoints) if found)


def _held_text(extra_fields: Mapping[str, Any], key: str) -> str:
    held: object = extra_fields.get(CONTROL_PLANE_FIELD)
    text: object = held.get(key) if is_json_object(held) else None
    return text.strip() if isinstance(text, str) else ""


def held_node_group(extra_fields: Mapping[str, Any]) -> str:
    """The resource group a managed cluster's record says it keeps its nodes in."""
    return _held_text(extra_fields, NODE_GROUP_KEY).lower()


def held_name(extra_fields: Mapping[str, Any]) -> str:
    """The name a managed cluster's record holds beside its ID."""
    return _held_text(extra_fields, NAME_KEY)
