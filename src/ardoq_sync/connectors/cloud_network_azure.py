"""What Azure Resource Graph says of a resource's place in the network, as the
plain leaves ``cloud_network.part_of`` reads (ADR 0060).

One pure function over the properties document the inventory's own query
already returns: no request is made, no URL found in a payload is followed and
no secret is read. A subnet is not a resource of its own in Resource Graph; it
is read from its virtual network's document and handed on as a child. An
unexpected shape raises nothing and says nothing.
"""

from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from ardoq_sync.architecture import cloud_network_catalogue as names
from ardoq_sync.connectors.cloud_network import (
    MAX_KEYS,
    MAX_ROUTES,
    MAX_SUBNETS_PER_NETWORK,
    bounded,
    key_of,
    saying_cut,
    without_hosts,
)
from ardoq_sync.utils.json_types import is_json_array, is_mapping

Leaves = Dict[str, Any]

_SUBNET_TYPE = "microsoft.network/virtualnetworks/subnets"
_SUBNET_MARK = "/subnets/"
# A user-defined route may name a virtual network gateway only of type VPN.
_HOPS: Mapping[str, str] = {
    "internet": names.GATEWAY_INTERNET,
    "virtualappliance": names.HOP_APPLIANCE,
    "virtualnetworkgateway": names.GATEWAY_VPN,
    "vnetlocal": names.HOP_LOCAL,
    "none": names.HOP_NONE,
}
_PEERING_STATES: Mapping[str, str] = {
    "connected": names.STATE_CONNECTED,
    "initiated": names.STATE_PENDING,
    "disconnected": names.STATE_DISCONNECTED,
}
_ENDPOINT_STATES: Mapping[str, str] = {
    "approved": names.STATE_CONNECTED,
    "pending": names.STATE_PENDING,
    "rejected": names.STATE_DISCONNECTED,
    "disconnected": names.STATE_DISCONNECTED,
}
_CONNECTION_STATES: Mapping[str, str] = {
    "connected": names.STATE_CONNECTED,
    "connecting": names.STATE_PENDING,
    "notconnected": names.STATE_DISCONNECTED,
}
_CIRCUIT_STATES: Mapping[str, str] = {
    "provisioned": names.STATE_CONNECTED,
    "provisioning": names.STATE_PENDING,
    "notprovisioned": names.STATE_PENDING,
    "deprovisioning": names.STATE_DISCONNECTED,
}
_GATEWAY_KINDS: Mapping[str, str] = {
    "vpn": names.GATEWAY_VPN,
    "expressroute": names.GATEWAY_PRIVATE,
}


def _at(document: object, *path: str) -> object:
    current = document
    for name in path:
        if not is_mapping(current):
            return None
        current = current.get(name)
    return current


def _items(value: object, limit: int = MAX_KEYS) -> Sequence[Any]:
    return bounded(value, limit)


def _ids(values: object, *path: str) -> List[str]:
    """The text at ``path`` of each entry of ``values``, bounded."""
    found: List[str] = []
    for value in _items(values):
        text = _at(value, *path)
        if isinstance(text, str) and text:
            found.append(text)
    return found


def _texts(values: object) -> List[str]:
    return [value for value in _items(values) if isinstance(value, str) and value]


def _state(value: object, states: Mapping[str, str]) -> str:
    return states.get(key_of(value), names.NOT_REPORTED)


def _subscription(resource_id: object) -> str:
    parts = key_of(resource_id).split("/")
    return parts[2] if len(parts) > 2 and parts[1] == "subscriptions" else ""


def _last(resource_id: object) -> str:
    return resource_id.rstrip("/").rsplit("/", 1)[-1] if isinstance(resource_id, str) else ""


def _parent(resource_id: str) -> str:
    """The resource a child ID belongs to: what is before its last two segments."""
    parts = resource_id.rstrip("/").split("/")
    return "/".join(parts[:-2]) if len(parts) > 2 else ""


def _subnet(vnet_id: str, subnet: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    subnet_id, name = subnet.get("id"), subnet.get("name")
    properties = subnet.get("properties")
    if not isinstance(subnet_id, str) or not isinstance(name, str) or not is_mapping(properties):
        return None
    prefix = properties.get("addressPrefix")
    ranges = [prefix] if isinstance(prefix, str) else []
    ranges += _texts(properties.get("addressPrefixes"))
    leaves: Leaves = {"kind": names.KIND_SUBNET, "network": vnet_id, "ranges": ranges}
    table = _at(properties, "routeTable", "id")
    if isinstance(table, str):
        leaves["route_table"] = table
    rules = _at(properties, "networkSecurityGroup", "id")
    if isinstance(rules, str):
        leaves["rule_sets"] = [rules]
    # Where the subnet's traffic leaves when no route of its table says: through
    # its NAT gateway, and else by Azure's system route. A default route of the
    # table to an appliance or a gateway comes before either.
    leaves["default_hop"] = (
        names.GATEWAY_NAT
        if isinstance(_at(properties, "natGateway", "id"), str)
        else names.HOP_SYSTEM
    )
    return {"id": subnet_id, "name": name, "type": _SUBNET_TYPE, "leaves": leaves}


def _network(resource_id: str, properties: Mapping[str, Any]) -> Leaves:
    own = _subscription(resource_id)
    peers: List[Dict[str, str]] = []
    for peering in _items(properties.get("virtualNetworkPeerings")):
        remote = _at(peering, "properties", "remoteVirtualNetwork", "id")
        if not isinstance(remote, str) or not remote:
            continue
        theirs = _subscription(remote)
        peers.append(
            {
                "network": remote,
                "name": _last(remote),
                "state": _state(_at(peering, "properties", "peeringState"), _PEERING_STATES),
                "scope": (
                    names.NOT_REPORTED
                    if not own or not theirs
                    else names.SCOPE_SAME
                    if own == theirs
                    else names.SCOPE_OTHER
                ),
            }
        )
    subnets = properties.get("subnets")
    listed = _items(subnets, MAX_SUBNETS_PER_NETWORK)
    children = [
        child
        for child in (_subnet(resource_id, subnet) for subnet in listed if is_mapping(subnet))
        if child is not None
    ]
    over = is_json_array(subnets) and len(subnets) > MAX_SUBNETS_PER_NETWORK
    # A list that is not one, or an entry the tree cannot make a subnet of:
    # a subnet the document holds is missing from the tree, and is not gone.
    unusable = (subnets is not None and not is_json_array(subnets)) or len(children) < len(listed)
    leaves: Leaves = {
        "kind": names.KIND_NETWORK,
        "ranges": _texts(_at(properties, "addressSpace", "addressPrefixes")),
        "peers": peers,
        "children": children,
        "cut": over,
        "children_cut": over or unusable,
    }
    if over:
        # The subnet list itself past its bound: "cut" may say another list was.
        leaves["children_over"] = True
    if unusable:
        leaves["children_types"] = [_SUBNET_TYPE]
    return leaves


def _network_unread(_: str) -> Leaves:
    """A virtual network whose document Resource Graph gave no properties of:
    its subnets are not in the tree, and are not gone."""
    return {"kind": names.KIND_NETWORK, "children_cut": True, "children_types": [_SUBNET_TYPE]}


def _route_table(_: str, properties: Mapping[str, Any]) -> Leaves:
    listed = properties.get("routes")
    routes: List[Dict[str, str]] = []
    for route in _items(listed, MAX_ROUTES):
        destination = _at(route, "properties", "addressPrefix")
        hop = _HOPS.get(key_of(_at(route, "properties", "nextHopType")), names.HOP_OTHER)
        if isinstance(destination, str) and destination:
            routes.append({"destination": destination, "hop": hop})
    leaves: Leaves = {
        "kind": names.KIND_ROUTE_TABLE,
        "serves": _ids(properties.get("subnets"), "id"),
        # Where a table holds no default route, Azure's system route applies.
        "default_hop": names.HOP_SYSTEM,
    }
    if is_json_array(listed):
        # Only routes that were returned are counted: none is not "no route".
        leaves["routes"], leaves["route_count"] = without_hosts(routes), len(listed)
    return leaves


def _rule_set(_: str, properties: Mapping[str, Any]) -> Leaves:
    rules = properties.get("securityRules")
    leaves: Leaves = {
        "kind": names.KIND_RULE_SET,
        "serves": _ids(properties.get("subnets"), "id"),
    }
    if is_json_array(rules):
        directions = [key_of(_at(rule, "properties", "direction")) for rule in rules]
        leaves["inbound"] = directions.count("inbound")
        leaves["outbound"] = directions.count("outbound")
    return leaves


def _nat_gateway(_: str, properties: Mapping[str, Any]) -> Leaves:
    return {
        "kind": names.KIND_GATEWAY,
        "gateway": names.GATEWAY_NAT,
        "serves": _ids(properties.get("subnets"), "id"),
    }


def _network_gateway(_: str, properties: Mapping[str, Any]) -> Leaves:
    leaves: Leaves = {
        "kind": names.KIND_GATEWAY,
        "subnets": _ids(properties.get("ipConfigurations"), "properties", "subnet", "id"),
    }
    gateway = _GATEWAY_KINDS.get(key_of(properties.get("gatewayType")))
    if gateway:
        leaves["gateway"] = gateway
    return leaves


def _connection(_: str, properties: Mapping[str, Any]) -> Leaves:
    kind = key_of(properties.get("connectionType"))
    ends = [
        _at(properties, name, "id")
        for name in ("virtualNetworkGateway1", "virtualNetworkGateway2", "localNetworkGateway2")
    ]
    ends.append(_at(properties, "peer", "id"))
    return {
        "kind": names.KIND_GATEWAY,
        "gateway": names.GATEWAY_PRIVATE if kind == "expressroute" else names.GATEWAY_VPN,
        "state": _state(properties.get("connectionStatus"), _CONNECTION_STATES),
        "attaches": [end for end in ends if isinstance(end, str) and end],
    }


def _local_gateway(_: str, properties: Mapping[str, Any]) -> Leaves:
    return {
        "kind": names.KIND_GATEWAY,
        "gateway": names.GATEWAY_VPN,
        "ranges": _texts(_at(properties, "localNetworkAddressSpace", "addressPrefixes")),
    }


def _circuit(_: str, properties: Mapping[str, Any]) -> Leaves:
    return {
        "kind": names.KIND_GATEWAY,
        "gateway": names.GATEWAY_PRIVATE,
        "state": _state(properties.get("serviceProviderProvisioningState"), _CIRCUIT_STATES),
    }


def _hub_gateway(gateway: str) -> Callable[[str, Mapping[str, Any]], Leaves]:
    def leaves(_: str, properties: Mapping[str, Any]) -> Leaves:
        hub = _at(properties, "virtualHub", "id")
        return {
            "kind": names.KIND_GATEWAY,
            "gateway": gateway,
            "attaches": [hub] if isinstance(hub, str) else [],
        }

    return leaves


def _wan(_: str, __: Mapping[str, Any]) -> Leaves:
    return {"kind": names.KIND_TRANSIT_HUB}


def _hub(_: str, properties: Mapping[str, Any]) -> Leaves:
    wan = _at(properties, "virtualWan", "id")
    prefix = properties.get("addressPrefix")
    return {
        "kind": names.KIND_TRANSIT_HUB,
        "ranges": [prefix] if isinstance(prefix, str) else [],
        "attaches": [wan] if isinstance(wan, str) else [],
    }


def _hub_connection(resource_id: str, properties: Mapping[str, Any]) -> Leaves:
    """A virtual network's connection to a virtual hub: the hub is its parent."""
    network = _at(properties, "remoteVirtualNetwork", "id")
    hub = _parent(resource_id)
    return {"pairs": [[network, hub]]} if isinstance(network, str) and hub else {}


def _firewall(_: str, properties: Mapping[str, Any]) -> Leaves:
    hub = _at(properties, "virtualHub", "id")
    return {
        "kind": names.KIND_FIREWALL,
        "subnets": _ids(properties.get("ipConfigurations"), "properties", "subnet", "id"),
        "attaches": [hub] if isinstance(hub, str) else [],
    }


def _scheme(front_ends: object) -> str:
    listed = _items(front_ends)
    if not listed:
        return names.NOT_REPORTED
    public = any(is_mapping(_at(entry, "properties", "publicIPAddress")) for entry in listed)
    return names.SCHEME_PUBLIC if public else names.SCHEME_INTERNAL


def _load_balancer(_: str, properties: Mapping[str, Any]) -> Leaves:
    front_ends = properties.get("frontendIPConfigurations")
    return {
        "kind": names.KIND_LOAD_BALANCER,
        "scheme": _scheme(front_ends),
        "subnets": _ids(front_ends, "properties", "subnet", "id"),
    }


def _application_gateway(_: str, properties: Mapping[str, Any]) -> Leaves:
    return {
        "kind": names.KIND_LOAD_BALANCER,
        "scheme": _scheme(properties.get("frontendIPConfigurations")),
        "subnets": _ids(properties.get("gatewayIPConfigurations"), "properties", "subnet", "id"),
    }


def _private_endpoint(_: str, properties: Mapping[str, Any]) -> Leaves:
    subnet = _at(properties, "subnet", "id")
    connections = [
        *_items(properties.get("privateLinkServiceConnections")),
        *_items(properties.get("manualPrivateLinkServiceConnections")),
    ]
    first = connections[0] if connections else None
    return {
        "kind": names.KIND_PRIVATE_ENDPOINT,
        "subnets": [subnet] if isinstance(subnet, str) else [],
        "service": _last(_at(first, "properties", "privateLinkServiceId")),
        "state": _state(
            _at(first, "properties", "privateLinkServiceConnectionState", "status"),
            _ENDPOINT_STATES,
        ),
    }


def _zone(visibility: str) -> Callable[[str, Mapping[str, Any]], Leaves]:
    def leaves(resource_id: str, properties: Mapping[str, Any]) -> Leaves:
        found: Leaves = {
            "kind": names.KIND_DNS_ZONE,
            "dns_name": _last(resource_id),
            "visibility": visibility,
        }
        records = properties.get("numberOfRecordSets")
        if isinstance(records, int) and not isinstance(records, bool):
            found["records"] = records
        return found

    return leaves


def _zone_link(resource_id: str, properties: Mapping[str, Any]) -> Leaves:
    """A private zone's link to a virtual network: the zone is its parent."""
    network = _at(properties, "virtualNetwork", "id")
    zone = _parent(resource_id)
    return {"pairs": [[zone, network]]} if isinstance(network, str) and zone else {}


def _interface(_: str, properties: Mapping[str, Any]) -> Leaves:
    owner = _at(properties, "virtualMachine", "id") or _at(properties, "privateEndpoint", "id")
    rules = _at(properties, "networkSecurityGroup", "id")
    return {
        "attachment": True,
        "owner": owner if isinstance(owner, str) else "",
        "subnets": _ids(properties.get("ipConfigurations"), "properties", "subnet", "id"),
        "rule_sets": [rules] if isinstance(rules, str) else [],
    }


def _scale_set(_: str, properties: Mapping[str, Any]) -> Leaves:
    subnets: List[str] = []
    interfaces = _at(
        properties, "virtualMachineProfile", "networkProfile", "networkInterfaceConfigurations"
    )
    for interface in _items(interfaces):
        subnets += _ids(
            _at(interface, "properties", "ipConfigurations"), "properties", "subnet", "id"
        )
    return {"workload": True, "subnets": subnets}


def _cluster(_: str, properties: Mapping[str, Any]) -> Leaves:
    return {
        "workload": True,
        "subnets": _ids(properties.get("agentPoolProfiles"), "vnetSubnetID"),
    }


def _site(_: str, properties: Mapping[str, Any]) -> Leaves:
    subnet = properties.get("virtualNetworkSubnetId")
    return {"workload": True, "subnets": [subnet] if isinstance(subnet, str) and subnet else []}


def _machine(_: str, __: Mapping[str, Any]) -> Leaves:
    # It sits where its interfaces do; they name it.
    return {"workload": True}


_READERS: Mapping[str, Callable[[str, Mapping[str, Any]], Leaves]] = {
    "microsoft.network/virtualnetworks": _network,
    "microsoft.network/routetables": _route_table,
    "microsoft.network/networksecuritygroups": _rule_set,
    "microsoft.network/natgateways": _nat_gateway,
    "microsoft.network/virtualnetworkgateways": _network_gateway,
    "microsoft.network/connections": _connection,
    "microsoft.network/localnetworkgateways": _local_gateway,
    "microsoft.network/expressroutecircuits": _circuit,
    "microsoft.network/expressroutegateways": _hub_gateway(names.GATEWAY_PRIVATE),
    "microsoft.network/vpngateways": _hub_gateway(names.GATEWAY_VPN),
    "microsoft.network/p2svpngateways": _hub_gateway(names.GATEWAY_VPN),
    "microsoft.network/virtualwans": _wan,
    "microsoft.network/virtualhubs": _hub,
    "microsoft.network/virtualhubs/hubvirtualnetworkconnections": _hub_connection,
    "microsoft.network/azurefirewalls": _firewall,
    "microsoft.network/loadbalancers": _load_balancer,
    "microsoft.network/applicationgateways": _application_gateway,
    "microsoft.network/privateendpoints": _private_endpoint,
    "microsoft.network/dnszones": _zone(names.DNS_PUBLIC),
    "microsoft.network/privatednszones": _zone(names.DNS_PRIVATE),
    "microsoft.network/privatednszones/virtualnetworklinks": _zone_link,
    "microsoft.network/networkinterfaces": _interface,
    "microsoft.compute/virtualmachines": _machine,
    "microsoft.compute/virtualmachinescalesets": _scale_set,
    "microsoft.containerservice/managedclusters": _cluster,
    "microsoft.web/sites": _site,
}


@saying_cut
def azure_network_leaves(resource_type: object, resource_id: object, properties: object) -> Leaves:
    """The leaves of one Resource Graph record; empty for a type that has no
    place in the network model, and for a document that is not one, but for a
    virtual network, whose subnets the tree then lacks and says it lacks."""
    reader = _READERS.get(key_of(resource_type))
    if reader is None or not isinstance(resource_id, str):
        return {}
    if not is_mapping(properties):
        return _network_unread(resource_id) if reader is _network else {}
    return reader(resource_id, properties)
