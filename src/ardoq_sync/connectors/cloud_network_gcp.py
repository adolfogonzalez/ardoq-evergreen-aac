"""What Cloud Asset Inventory says of a resource's place in the network, as the
plain leaves ``cloud_network.part_of`` reads (ADR 0060).

One pure function over the resource document the inventory's own search page
already holds: no request is made, no URL found in a payload is followed and no
secret is read. A resource is named by its path from ``projects/``, which a
Cloud Asset full name and a self link both end in. An unexpected shape raises
nothing and says nothing.
"""

from typing import Any, Callable, Dict, List, Mapping, Sequence

from ardoq_sync.architecture import cloud_network_catalogue as names
from ardoq_sync.connectors.cloud_network import bounded, key_of, saying_cut, without_hosts
from ardoq_sync.utils.json_types import is_mapping

Leaves = Dict[str, Any]

# The top-level fields of a resource document the readers below use: only
# these are taken from a page, and nothing else of the document is kept.
GCP_NETWORK_FIELDS = (
    "selfLink",
    "IPv4Range",
    "peerings",
    "network",
    "ipCidrRange",
    "secondaryIpRanges",
    "ipv6CidrRange",
    "destRange",
    "priority",
    "tags",
    "nextHopGateway",
    "nextHopPeering",
    "nextHopInstance",
    "nextHopIp",
    "nextHopIlb",
    "nextHopVpnTunnel",
    "nextHopHub",
    "nextHopNetwork",
    "nextHopInterconnectAttachment",
    "direction",
    "nats",
    "interfaces",
    "status",
    "state",
    "operationalStatus",
    "vpnGateway",
    "targetVpnGateway",
    "router",
    "interconnect",
    "loadBalancingScheme",
    "subnetwork",
    "target",
    "pscConnectionStatus",
    "dnsName",
    "visibility",
    "privateVisibilityConfig",
    "networkInterfaces",
    "networkConfig",
    "xpnProjectStatus",
    "linkedVpcNetwork",
    "hub",
)
_PROJECTS = "/projects/"
# The next hop a route names by an address, which is one host's and is not kept.
_ADDRESS_HOP = "nextHopIp"
_RECORD_SETS = "/rrsets/"
_SERVICE_ATTACHMENTS = "/serviceattachments/"
_HOPS: Sequence[tuple[str, str]] = (
    ("nextHopGateway", names.GATEWAY_INTERNET),
    ("nextHopPeering", names.HOP_PEERING),
    ("nextHopVpnTunnel", names.GATEWAY_VPN),
    ("nextHopInterconnectAttachment", names.GATEWAY_PRIVATE),
    ("nextHopHub", names.HOP_TRANSIT_HUB),
    ("nextHopInstance", names.HOP_APPLIANCE),
    ("nextHopIlb", names.HOP_APPLIANCE),
    ("nextHopIp", names.HOP_APPLIANCE),
    ("nextHopNetwork", names.HOP_LOCAL),
)
_PEERING_STATES: Mapping[str, str] = {
    "active": names.STATE_CONNECTED,
    "inactive": names.STATE_DISCONNECTED,
}
_TUNNEL_STATES: Mapping[str, str] = {
    "established": names.STATE_CONNECTED,
    "provisioning": names.STATE_PENDING,
    "waiting_for_full_config": names.STATE_PENDING,
    "first_handshake": names.STATE_PENDING,
    "allocating_resources": names.STATE_PENDING,
}
_ATTACHMENT_STATES: Mapping[str, str] = {
    "active": names.STATE_CONNECTED,
    "os_active": names.STATE_CONNECTED,
    "pending_partner": names.STATE_PENDING,
    "pending_customer": names.STATE_PENDING,
    "partner_request_received": names.STATE_PENDING,
    "unprovisioned": names.STATE_PENDING,
    "defunct": names.STATE_DISCONNECTED,
    "os_unprovisioned": names.STATE_DISCONNECTED,
}
_ENDPOINT_STATES: Mapping[str, str] = {
    "accepted": names.STATE_CONNECTED,
    "pending": names.STATE_PENDING,
    "rejected": names.STATE_DISCONNECTED,
    "closed": names.STATE_DISCONNECTED,
    "needs_attention": names.STATE_DISCONNECTED,
}


def gcp_key(name: object) -> str:
    """A Google Cloud resource by its path from ``projects/``."""
    key = key_of(name)
    cut = key.find(_PROJECTS)
    return key[cut + 1 :] if cut >= 0 else key


def _project(key: str) -> str:
    parts = key.split("/")
    return parts[1] if len(parts) > 1 and parts[0] == "projects" else ""


def _items(value: object) -> Sequence[Any]:
    return bounded(value)


def _text(document: Mapping[str, Any], name: str) -> str:
    value = document.get(name)
    return value if isinstance(value, str) else ""


def _state(value: object, states: Mapping[str, str]) -> str:
    known = states.get(key_of(value))
    if known:
        return known
    return names.STATE_DISCONNECTED if key_of(value) else names.NOT_REPORTED


def _network(document: Mapping[str, Any], own: str) -> Leaves:
    peers: List[Dict[str, str]] = []
    project = _project(own)
    for peering in _items(document.get("peerings")):
        if not is_mapping(peering):
            continue
        remote = gcp_key(peering.get("network"))
        if not remote:
            continue
        theirs = _project(remote)
        peers.append(
            {
                "network": remote,
                "name": remote.rsplit("/", 1)[-1],
                "state": _state(peering.get("state"), _PEERING_STATES),
                "scope": (
                    names.NOT_REPORTED
                    if not project or not theirs
                    else names.SCOPE_SAME
                    if project == theirs
                    else names.SCOPE_OTHER
                ),
            }
        )
    legacy = _text(document, "IPv4Range")
    return {"kind": names.KIND_NETWORK, "ranges": [legacy] if legacy else [], "peers": peers}


def _subnet(document: Mapping[str, Any], _: str) -> Leaves:
    ranges = [_text(document, "ipCidrRange"), _text(document, "ipv6CidrRange")]
    for secondary in _items(document.get("secondaryIpRanges")):
        if is_mapping(secondary):
            ranges.append(_text(secondary, "ipCidrRange"))
    return {
        "kind": names.KIND_SUBNET,
        "network": gcp_key(document.get("network")),
        "ranges": [text for text in ranges if text],
    }


def _route(document: Mapping[str, Any], _: str) -> Leaves:
    hop, via = names.HOP_OTHER, ""
    for name, kind in _HOPS:
        value = _text(document, name)
        if value:
            hop, via = kind, "" if name == _ADDRESS_HOP else gcp_key(value)
            break
    destination = _text(document, "destRange")
    route: Dict[str, Any] = {"destination": destination, "hop": hop, "via": via}
    # Of two routes to one destination Google Cloud takes the lower priority,
    # and a route with tags applies to the instances that carry one alone.
    priority = document.get("priority")
    if isinstance(priority, int) and not isinstance(priority, bool):
        route["priority"] = priority
    if _items(document.get("tags")):
        route["tagged"] = True
    leaves: Leaves = {"kind": names.KIND_ROUTE, "network": gcp_key(document.get("network"))}
    if destination:
        # A route to one host is counted and its address is not kept.
        leaves["routes"], leaves["route_count"] = without_hosts([route]), 1
    else:
        leaves["routes"] = []
    return leaves


def _firewall(document: Mapping[str, Any], _: str) -> Leaves:
    # One firewall resource is one rule, in one direction.
    inbound = key_of(document.get("direction")) != "egress"
    network = gcp_key(document.get("network"))
    return {
        "kind": names.KIND_RULE_SET,
        "network": network,
        # A firewall rule is a rule of its whole network.
        "governs": network,
        "inbound": 1 if inbound else 0,
        "outbound": 0 if inbound else 1,
    }


def _router(document: Mapping[str, Any], _: str) -> Leaves:
    leaves: Leaves = {"kind": names.KIND_GATEWAY, "network": gcp_key(document.get("network"))}
    interfaces = _items(document.get("interfaces"))
    if _items(document.get("nats")):
        leaves["gateway"] = names.GATEWAY_NAT
    elif any(is_mapping(i) and i.get("linkedInterconnectAttachment") for i in interfaces):
        leaves["gateway"] = names.GATEWAY_PRIVATE
    elif any(is_mapping(i) and i.get("linkedVpnTunnel") for i in interfaces):
        leaves["gateway"] = names.GATEWAY_VPN
    return leaves


def _vpn_gateway(document: Mapping[str, Any], _: str) -> Leaves:
    return {
        "kind": names.KIND_GATEWAY,
        "gateway": names.GATEWAY_VPN,
        "network": gcp_key(document.get("network")),
    }


def _vpn_tunnel(document: Mapping[str, Any], _: str) -> Leaves:
    ends = [gcp_key(document.get(name)) for name in ("vpnGateway", "targetVpnGateway", "router")]
    return {
        "kind": names.KIND_GATEWAY,
        "gateway": names.GATEWAY_VPN,
        "state": _state(document.get("status"), _TUNNEL_STATES),
        "attaches": [end for end in ends if end],
    }


def _interconnect_attachment(document: Mapping[str, Any], _: str) -> Leaves:
    ends = [gcp_key(document.get(name)) for name in ("router", "interconnect")]
    return {
        "kind": names.KIND_GATEWAY,
        "gateway": names.GATEWAY_PRIVATE,
        "state": _state(document.get("state"), _ATTACHMENT_STATES),
        "attaches": [end for end in ends if end],
    }


def _interconnect(document: Mapping[str, Any], _: str) -> Leaves:
    return {
        "kind": names.KIND_GATEWAY,
        "gateway": names.GATEWAY_PRIVATE,
        "state": _state(document.get("operationalStatus"), _ATTACHMENT_STATES),
    }


def _forwarding_rule(document: Mapping[str, Any], _: str) -> Leaves:
    subnet = gcp_key(document.get("subnetwork"))
    placed: Leaves = {
        "network": gcp_key(document.get("network")),
        "subnets": [subnet] if subnet else [],
    }
    target = _text(document, "target")
    if _SERVICE_ATTACHMENTS in target.lower():
        # A Private Service Connect endpoint: it leads to a service attachment.
        return {
            **placed,
            "kind": names.KIND_PRIVATE_ENDPOINT,
            "service": target.rstrip("/").rsplit("/", 1)[-1],
            "state": _state(document.get("pscConnectionStatus"), _ENDPOINT_STATES),
        }
    scheme = key_of(document.get("loadBalancingScheme"))
    return {
        **placed,
        "kind": names.KIND_LOAD_BALANCER,
        "scheme": (
            names.SCHEME_PUBLIC
            if scheme.startswith("external")
            else names.SCHEME_INTERNAL
            if scheme.startswith("internal")
            else names.NOT_REPORTED
        ),
    }


def _zone(document: Mapping[str, Any], _: str) -> Leaves:
    visibility = key_of(document.get("visibility"))
    networks = document.get("privateVisibilityConfig")
    linked = [
        gcp_key(entry.get("networkUrl"))
        for entry in _items(networks.get("networks") if is_mapping(networks) else None)
        if is_mapping(entry)
    ]
    return {
        "kind": names.KIND_DNS_ZONE,
        "dns_name": _text(document, "dnsName").rstrip("."),
        "visibility": (
            names.DNS_PRIVATE
            if visibility == "private"
            else names.DNS_PUBLIC
            if visibility == "public"
            else names.NOT_REPORTED
        ),
        "attaches": [network for network in linked if network],
    }


def _record_set(_: Mapping[str, Any], own: str) -> Leaves:
    cut = own.find(_RECORD_SETS)
    return {"counts_for": own[:cut]} if cut > 0 else {}


def _sharing(own: str, subnets: Sequence[str]) -> Dict[str, str]:
    """A resource in a subnet of another project uses a Shared VPC."""
    project = _project(own)
    foreign = any(_project(subnet) not in ("", project) for subnet in subnets)
    return {"sharing": names.SHARING_USER} if project and foreign else {}


def _instance(document: Mapping[str, Any], own: str) -> Leaves:
    subnets = [
        gcp_key(interface.get("subnetwork"))
        for interface in _items(document.get("networkInterfaces"))
        if is_mapping(interface)
    ]
    subnets = [subnet for subnet in subnets if subnet]
    return {"workload": True, "subnets": subnets, **_sharing(own, subnets)}


def _cluster(document: Mapping[str, Any], own: str) -> Leaves:
    config = document.get("networkConfig")
    subnet = gcp_key(config.get("subnetwork")) if is_mapping(config) else ""
    subnets = [subnet] if subnet.startswith("projects/") else []
    return {"workload": True, "subnets": subnets, **_sharing(own, subnets)}


def _project_document(document: Mapping[str, Any], _: str) -> Leaves:
    if key_of(document.get("xpnProjectStatus")) == "host":
        return {"sharing": names.SHARING_HOST}
    return {}


def _hub(_: Mapping[str, Any], __: str) -> Leaves:
    return {"kind": names.KIND_TRANSIT_HUB}


def _spoke(document: Mapping[str, Any], _: str) -> Leaves:
    linked = document.get("linkedVpcNetwork")
    network = gcp_key(linked.get("uri")) if is_mapping(linked) else ""
    hub = gcp_key(document.get("hub"))
    return {"pairs": [[network, hub]]} if network and hub else {}


_READERS: Mapping[str, Callable[[Mapping[str, Any], str], Leaves]] = {
    "compute.googleapis.com/network": _network,
    "compute.googleapis.com/subnetwork": _subnet,
    "compute.googleapis.com/route": _route,
    "compute.googleapis.com/firewall": _firewall,
    "compute.googleapis.com/router": _router,
    "compute.googleapis.com/vpngateway": _vpn_gateway,
    "compute.googleapis.com/targetvpngateway": _vpn_gateway,
    "compute.googleapis.com/vpntunnel": _vpn_tunnel,
    "compute.googleapis.com/interconnectattachment": _interconnect_attachment,
    "compute.googleapis.com/interconnect": _interconnect,
    "compute.googleapis.com/forwardingrule": _forwarding_rule,
    "compute.googleapis.com/globalforwardingrule": _forwarding_rule,
    "dns.googleapis.com/managedzone": _zone,
    "dns.googleapis.com/resourcerecordset": _record_set,
    "compute.googleapis.com/instance": _instance,
    "container.googleapis.com/cluster": _cluster,
    "compute.googleapis.com/project": _project_document,
    "networkconnectivity.googleapis.com/hub": _hub,
    "networkconnectivity.googleapis.com/spoke": _spoke,
}


def gcp_network_fields(document: Mapping[str, Any]) -> Dict[str, Any]:
    """The top-level fields of ``document`` the readers use."""
    return {name: document[name] for name in GCP_NETWORK_FIELDS if name in document}


@saying_cut
def gcp_network_leaves(asset_type: object, document: object, name: object = None) -> Leaves:
    """The leaves of one asset; empty for a type that has no place in the
    network model. ``name`` is the asset's full name, and the leaves name the
    resource by it and by its self link."""
    reader = _READERS.get(key_of(asset_type))
    if reader is None:
        return {}
    fields: Mapping[str, Any] = document if is_mapping(document) else {}
    own = gcp_key(name)
    leaves = reader(fields, own)
    if not leaves:
        return {}
    link = gcp_key(fields.get("selfLink"))
    if link and link != own:
        leaves["keys"] = [link]
    return leaves
