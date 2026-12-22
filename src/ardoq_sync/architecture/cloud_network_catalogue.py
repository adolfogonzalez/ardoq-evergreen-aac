"""The names of the cloud network model: its node fields, their Ardoq fields,
the component and reference types it brings, and the reports, viewpoints and
widgets built on them (ADR 0060).

One vocabulary for Azure, AWS, Google Cloud and OCI: a virtual network, a VPC
and a VCN are each a ``Network``, and a field means the same whichever cloud
wrote it, so one report, one viewpoint and one Gold view serve all four.

Plain data. The registries, the blueprint and the use-case catalogue each take
their part with one line, and the bootstrap reads those modules without the
engine, so this module imports the standard library and, of the package, only
the source descriptions (``ardoq_sync.source_descriptors``), which import the
standard library alone.
"""

from typing import Dict, Mapping, Tuple

from ardoq_sync.source_descriptors import TRAIT_CLOUD, sources_with, workspaces_with

# The clouds whose inventories are read for their network, and each one's
# workspace role, in the same order.
NETWORK_SOURCES: Tuple[str, ...] = sources_with(TRAIT_CLOUD)
NETWORK_ROLES: Tuple[str, ...] = workspaces_with(TRAIT_CLOUD)
_LABELS: Tuple[str, ...] = ("Azure", "AWS", "Google Cloud", "OCI")

# The network model is switched on like a ServiceNow product (ADR 0032): with
# its flag off the blueprint and the readiness check ask for nothing of it.
NETWORK_PRODUCT = "network"

# What a value says when the cloud was not read for it, or did not say.
NOT_REPORTED = "Not reported"

# --- What a component of the network is ------------------------------------

NETWORK_KIND = "network_kind"
KIND_NETWORK = "Network"
KIND_SUBNET = "Subnet"
KIND_ROUTE_TABLE = "Route table"
KIND_ROUTE = "Route"
KIND_PEERING = "Peering"
KIND_GATEWAY = "Gateway"
KIND_TRANSIT_HUB = "Transit hub"
KIND_FIREWALL = "Firewall"
KIND_RULE_SET = "Rule set"
KIND_LOAD_BALANCER = "Load balancer"
KIND_PRIVATE_ENDPOINT = "Private endpoint"
KIND_DNS_ZONE = "DNS zone"
NETWORK_KINDS: Tuple[str, ...] = (
    KIND_NETWORK,
    KIND_SUBNET,
    KIND_ROUTE_TABLE,
    KIND_ROUTE,
    KIND_PEERING,
    KIND_GATEWAY,
    KIND_TRANSIT_HUB,
    KIND_FIREWALL,
    KIND_RULE_SET,
    KIND_LOAD_BALANCER,
    KIND_PRIVATE_ENDPOINT,
    KIND_DNS_ZONE,
)

# The component type each kind takes in Ardoq. A route, a firewall, a rule set
# and a load balancer keep the type their cloud's resources have: they are on
# the paths network exposure draws (ADR 0049), which name that type.
KIND_COMPONENT_TYPES: Mapping[str, str] = {
    KIND_NETWORK: "Network",
    KIND_SUBNET: "Subnet",
    KIND_ROUTE_TABLE: "Route Table",
    KIND_PEERING: "Network Peering",
    KIND_GATEWAY: "Network Gateway",
    KIND_TRANSIT_HUB: "Transit Hub",
    KIND_PRIVATE_ENDPOINT: "Private Endpoint",
    KIND_DNS_ZONE: "DNS Zone",
}
NETWORK_COMPONENT_TYPES: Tuple[str, ...] = tuple(KIND_COMPONENT_TYPES.values())
_TYPE_KEY = "network:"


def network_type_key(source: str, kind: str) -> str:
    """The type registry key of a ``source`` node that states ``kind``. Only a
    node the network model stamped states one, so with the flag off every
    resource keeps the type it had."""
    return f"{source}_{_TYPE_KEY}{kind}"


NETWORK_TYPES: Dict[str, str] = {
    network_type_key(source, kind): component_type
    for source in NETWORK_SOURCES
    for kind, component_type in KIND_COMPONENT_TYPES.items()
}

# --- What a gateway is, and what a route leads to ----------------------------

GATEWAY_INTERNET = "Internet gateway"
GATEWAY_NAT = "NAT gateway"
GATEWAY_VPN = "VPN gateway"
GATEWAY_PRIVATE = "Private connectivity gateway"
GATEWAY_SERVICE = "Service gateway"
GATEWAY_TYPES: Tuple[str, ...] = (
    GATEWAY_INTERNET,
    GATEWAY_NAT,
    GATEWAY_VPN,
    GATEWAY_PRIVATE,
    GATEWAY_SERVICE,
)
HOP_TRANSIT_HUB = "Transit hub"
HOP_PEERING = "Peering"
HOP_APPLIANCE = "Virtual appliance"
HOP_PRIVATE_ENDPOINT = "Private endpoint"
HOP_LOCAL = "Local"
# The cloud's own routes apply: the subnet names no table of its own.
HOP_SYSTEM = "System route"
# The route is kept and leads nowhere: what it named is gone.
HOP_BLACKHOLE = "Blackhole"
HOP_NONE = "None"
HOP_OTHER = "Other"
# What a route's next hop is, and so where a subnet's default route leads.
NEXT_HOPS: Tuple[str, ...] = (
    *GATEWAY_TYPES,
    HOP_TRANSIT_HUB,
    HOP_PEERING,
    HOP_APPLIANCE,
    HOP_PRIVATE_ENDPOINT,
    HOP_LOCAL,
    HOP_SYSTEM,
    HOP_BLACKHOLE,
    HOP_NONE,
    HOP_OTHER,
    NOT_REPORTED,
)

STATE_CONNECTED = "Connected"
STATE_PENDING = "Pending"
STATE_DISCONNECTED = "Disconnected"
CONNECTION_STATES: Tuple[str, ...] = (
    STATE_CONNECTED,
    STATE_PENDING,
    STATE_DISCONNECTED,
    NOT_REPORTED,
)
SCOPE_SAME = "Same account"
SCOPE_OTHER = "Other account"
PEERING_SCOPES: Tuple[str, ...] = (SCOPE_SAME, SCOPE_OTHER, NOT_REPORTED)
CROSSES = "Crosses environments"
SAME_ENVIRONMENT = "Same environment"
NOT_KNOWN = "Not known"
ENVIRONMENT_CROSSINGS: Tuple[str, ...] = (CROSSES, SAME_ENVIRONMENT, NOT_KNOWN)
SCHEME_PUBLIC = "Internet-facing"
SCHEME_INTERNAL = "Internal"
LOAD_BALANCER_SCHEMES: Tuple[str, ...] = (SCHEME_PUBLIC, SCHEME_INTERNAL, NOT_REPORTED)
DNS_PUBLIC = "Public"
DNS_PRIVATE = "Private"
DNS_VISIBILITIES: Tuple[str, ...] = (DNS_PUBLIC, DNS_PRIVATE, NOT_REPORTED)
SHARING_HOST = "Shares its networks"
SHARING_USER = "Uses a shared network"
SHARINGS: Tuple[str, ...] = (SHARING_HOST, SHARING_USER)
READ_REPORTED = "Reported"
READ_PARTLY = "Partly reported"
READ_STATUSES: Tuple[str, ...] = (READ_REPORTED, READ_PARTLY, NOT_REPORTED)

# --- The fields ------------------------------------------------------------

# The address ranges of a network or a subnet, as CIDR blocks.
ADDRESS_RANGES = "network_address_ranges"
# The network a component belongs to, by name.
NETWORK_NAME = "network_name"
# The subnets a resource sits in, by name.
SUBNETS = "network_subnets"
SUBNET_COUNT = "network_subnet_count"
# The resources this run read that sit in a subnet, or in a network.
WORKLOAD_COUNT = "network_workload_count"
# The networks a network is peered with, by name, each with its state.
PEER_NETWORKS = "network_peer_networks"
CONNECTION_STATE = "network_connection_state"
PEERING_SCOPE = "network_peering_scope"
# Whether a peering joins networks that state different environments, and
# the peers that do.
ENVIRONMENT_CROSSING = "network_environment_crossing"
CROSS_ENVIRONMENT_PEERS = "network_cross_environment_peers"
ROUTE_TABLE = "network_route_table"
ROUTE_COUNT = "network_route_count"
# A route table's routes, each as "destination -> next hop", bounded.
ROUTES = "network_routes"
DEFAULT_ROUTE = "network_default_route"
GATEWAY_TYPE = "network_gateway_type"
RULE_SETS = "network_rule_sets"
INBOUND_RULE_COUNT = "network_inbound_rule_count"
OUTBOUND_RULE_COUNT = "network_outbound_rule_count"
LOAD_BALANCER_SCHEME = "network_load_balancer_scheme"
# The service a private endpoint leads to, by name.
PRIVATE_SERVICE = "network_private_service"
# The domain name of a DNS zone.
DNS_ZONE_NAME = "network_dns_zone_name"
DNS_VISIBILITY = "network_dns_visibility"
DNS_RECORD_COUNT = "network_dns_record_count"
# Whether a project lends its networks to others, or a resource sits in a
# network of another project.
SHARING = "network_sharing"
# On the root of a tree: whether the cloud's network was read whole, and the
# kinds that were not read or were cut short.
READ_STATUS = "network_read_status"
UNREAD = "network_unread"

NETWORK_FIELDS: Dict[str, str] = {
    NETWORK_KIND: "Network_Kind",
    ADDRESS_RANGES: "Network_Address_Ranges",
    NETWORK_NAME: "Network_Name",
    SUBNETS: "Network_Subnets",
    SUBNET_COUNT: "Network_Subnet_Count",
    WORKLOAD_COUNT: "Network_Workload_Count",
    PEER_NETWORKS: "Network_Peer_Networks",
    CONNECTION_STATE: "Network_Connection_State",
    PEERING_SCOPE: "Network_Peering_Scope",
    ENVIRONMENT_CROSSING: "Network_Environment_Crossing",
    CROSS_ENVIRONMENT_PEERS: "Network_Cross_Environment_Peers",
    ROUTE_TABLE: "Network_Route_Table",
    ROUTE_COUNT: "Network_Route_Count",
    ROUTES: "Network_Routes",
    DEFAULT_ROUTE: "Network_Default_Route",
    GATEWAY_TYPE: "Network_Gateway_Type",
    RULE_SETS: "Network_Rule_Sets",
    INBOUND_RULE_COUNT: "Network_Inbound_Rule_Count",
    OUTBOUND_RULE_COUNT: "Network_Outbound_Rule_Count",
    LOAD_BALANCER_SCHEME: "Network_Load_Balancer_Scheme",
    PRIVATE_SERVICE: "Network_Private_Service",
    DNS_ZONE_NAME: "Network_DNS_Zone_Name",
    DNS_VISIBILITY: "Network_DNS_Visibility",
    DNS_RECORD_COUNT: "Network_DNS_Record_Count",
    SHARING: "Network_Sharing",
    READ_STATUS: "Network_Read_Status",
    UNREAD: "Network_Unread",
}
NETWORK_ATTRIBUTES: Tuple[str, ...] = tuple(NETWORK_FIELDS)
NETWORK_FIELD_TYPES: Mapping[str, str] = {
    "Network_Kind": "List",
    "Network_Subnet_Count": "Number",
    "Network_Workload_Count": "Number",
    "Network_Connection_State": "List",
    "Network_Peering_Scope": "List",
    "Network_Environment_Crossing": "List",
    "Network_Route_Count": "Number",
    "Network_Default_Route": "List",
    "Network_Gateway_Type": "List",
    "Network_Inbound_Rule_Count": "Number",
    "Network_Outbound_Rule_Count": "Number",
    "Network_Load_Balancer_Scheme": "List",
    "Network_DNS_Visibility": "List",
    "Network_DNS_Record_Count": "Number",
    "Network_Sharing": "List",
    "Network_Read_Status": "List",
}
# The fields that hold an address range or a host name, for whoever must mask
# them outside production: nothing else of the model holds one.
ADDRESS_BEARING_ATTRIBUTES: Tuple[str, ...] = (ADDRESS_RANGES, ROUTES)
HOSTNAME_BEARING_ATTRIBUTES: Tuple[str, ...] = (DNS_ZONE_NAME, PRIVATE_SERVICE)
# The kinds whose component is named by a host name: a DNS zone is named by its
# domain, so the name itself is masked with the fields above.
HOSTNAME_NAMED_KINDS: Tuple[str, ...] = (KIND_DNS_ZONE,)

# --- The references ----------------------------------------------------------

# Each has a setting of its own, which holds the type's numeric ID or its label
# and defaults to the name here, and is sent only between two components of one
# cloud's tree: (blueprint key, name, setting).
REFERENCE_LOCATED_IN = "Located In"
REFERENCE_PEERS_WITH = "Peers With"
REFERENCE_ATTACHED_TO = "Attached To"
REFERENCE_ROUTES_THROUGH = "Routes Through"
REFERENCE_GOVERNED_BY = "Governed By"
NETWORK_REFERENCE_TYPES: Tuple[Tuple[str, str, str], ...] = (
    ("networkLocationLink", REFERENCE_LOCATED_IN, "cloud_network_reference_type_located_in"),
    ("networkPeeringLink", REFERENCE_PEERS_WITH, "cloud_network_reference_type_peers_with"),
    ("networkAttachmentLink", REFERENCE_ATTACHED_TO, "cloud_network_reference_type_attached_to"),
    (
        "networkRouteLink",
        REFERENCE_ROUTES_THROUGH,
        "cloud_network_reference_type_routes_through",
    ),
    ("networkRuleLink", REFERENCE_GOVERNED_BY, "cloud_network_reference_type_governed_by"),
)
NETWORK_REFERENCE_KEYS: Tuple[str, ...] = tuple(key for key, _, _ in NETWORK_REFERENCE_TYPES)
# Blueprint key to default name, blueprint key to setting, and default name to setting.
NETWORK_REFERENCE_NAMES: Mapping[str, str] = {key: name for key, name, _ in NETWORK_REFERENCE_TYPES}
NETWORK_REFERENCE_KEY_SETTINGS: Mapping[str, str] = {
    key: setting for key, _, setting in NETWORK_REFERENCE_TYPES
}
NETWORK_REFERENCE_SETTINGS: Mapping[str, str] = {
    name: setting for _, name, setting in NETWORK_REFERENCE_TYPES
}

# --- Reports, viewpoints and widgets ---------------------------------------

NETWORK_USE_CASE_NUMBER = 25
NETWORK_USE_CASE = f"UC-{NETWORK_USE_CASE_NUMBER:02d}"
NETWORK_USE_CASE_NAME = "Cloud Network Topology and Connectivity"
NETWORK_USE_CASE_SOLUTION = "Cloud Migration and Hosting"

_TOPOLOGY_COLUMNS: Tuple[str, ...] = (
    "Network_Kind",
    "Network_Name",
    "Network_Address_Ranges",
    "Network_Subnet_Count",
    "Network_Workload_Count",
    "Network_Peer_Networks",
    "Network_Connection_State",
    "Network_Default_Route",
    "Network_Gateway_Type",
    "Network_Read_Status",
    "Dog_Tag_APM",
)
_EMPTY_SUBNET_COLUMNS: Tuple[str, ...] = (
    "Network_Name",
    "Network_Address_Ranges",
    "Network_Workload_Count",
    "Network_Route_Table",
    "Network_Default_Route",
    "Network_Rule_Sets",
)
_CROSSING_COLUMNS: Tuple[str, ...] = (
    "Network_Kind",
    "Network_Peer_Networks",
    "Network_Cross_Environment_Peers",
    "Network_Connection_State",
    "Network_Peering_Scope",
    "Network_Address_Ranges",
    "Environment",
)
# (name, workspace role, columns, products, scope). For each cloud: every
# component of its network; the networks and subnets no resource read this run
# sits in; and
# the networks peered with a network that states another environment.
NETWORK_REPORTS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...], Tuple[str, ...]], ...] = (
    tuple(
        report
        for label, role in zip(_LABELS, NETWORK_ROLES, strict=True)
        for report in (
            (f"Network Topology - {label}", role, _TOPOLOGY_COLUMNS, (NETWORK_PRODUCT,), ()),
            (
                f"Networks and Subnets Without Workloads - {label}",
                role,
                _EMPTY_SUBNET_COLUMNS,
                (NETWORK_PRODUCT,),
                ("Network_Workload_Count", "is", "0"),
            ),
            (
                f"Peerings Across Environments - {label}",
                role,
                _CROSSING_COLUMNS,
                (NETWORK_PRODUCT,),
                ("Network_Environment_Crossing", "is", CROSSES),
            ),
        )
    )
)

_VIEWPOINT_TYPES: Tuple[str, ...] = (*NETWORK_COMPONENT_TYPES, "Infrastructure CI")
# (name, use case, component types, reference types, products): one for each
# cloud, from a workload through its subnet and network to what the network is
# joined to, and one that holds every cloud's, since the types and the
# references are the same in all four workspaces.
NETWORK_VIEWPOINTS: Tuple[
    Tuple[str, str, Tuple[str, ...], Tuple[str, ...], Tuple[str, ...]], ...
] = (
    *(
        (
            f"Network Topology - {label}",
            NETWORK_USE_CASE,
            _VIEWPOINT_TYPES,
            NETWORK_REFERENCE_KEYS,
            (NETWORK_PRODUCT,),
        )
        for label in _LABELS
    ),
    (
        "Cloud Network Topology",
        NETWORK_USE_CASE,
        (*_VIEWPOINT_TYPES, "Business Application"),
        (*NETWORK_REFERENCE_KEYS, "servicenowDiscoveryRuntimeLink", "servicenowDogTagAppLink"),
        (NETWORK_PRODUCT,),
    ),
)

# (workspace role, field, chart), for the technology dashboard.
NETWORK_WIDGETS: Tuple[Tuple[str, str, str], ...] = tuple(
    (role, field, chart)
    for field, chart in (
        ("Network_Kind", "bar"),
        ("Network_Environment_Crossing", "pie"),
        ("Network_Default_Route", "bar"),
    )
    for role in NETWORK_ROLES
)
