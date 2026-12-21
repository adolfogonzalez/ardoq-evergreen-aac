"""What OCI resource search says of a resource's place in the network, as the
plain leaves ``cloud_network.part_of`` reads (ADR 0060).

The search of all resources returns no additional fields, and a query that
returns them names one type, so the connector searches once more for each type
in ``OCI_NETWORK_TYPES`` and hands each record's additional fields to the pure
functions here. Nothing in this module makes a request, and no secret is read.
A resource is named by its OCID. An interface names its instance by nothing
but a private address: the two are matched in memory by the connector, and
only the instance's OCID is handed on.
"""

from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.architecture import cloud_network_catalogue as names
from ardoq_sync.connectors.cloud_network import (
    MAX_KEYS,
    MAX_ROUTES,
    bounded,
    key_of,
    saying_cut,
    without_hosts,
)
from ardoq_sync.utils.json_types import is_json_array, is_mapping

Leaves = Dict[str, Any]

# The types searched for their additional fields, in the order they are read.
OCI_NETWORK_TYPES: Tuple[str, ...] = (
    "vcn",
    "subnet",
    "routetable",
    "securitylist",
    "networksecuritygroup",
    "internetgateway",
    "natgateway",
    "servicegateway",
    "localpeeringgateway",
    "remotepeeringconnection",
    "drg",
    "drgattachment",
    "ipsecconnection",
    "virtualcircuit",
    "cpe",
    "loadbalancer",
    "networkloadbalancer",
    "networkfirewall",
    "customerdnszone",
    "vnic",
    "instance",
)
# The part of an OCID that says what it names: "ocid1.<type>.<realm>...".
_HOPS: Mapping[str, str] = {
    "internetgateway": names.GATEWAY_INTERNET,
    "natgateway": names.GATEWAY_NAT,
    "servicegateway": names.GATEWAY_SERVICE,
    "localpeeringgateway": names.HOP_PEERING,
    "drg": names.HOP_TRANSIT_HUB,
    "privateip": names.HOP_APPLIANCE,
}
_PEERING_STATES: Mapping[str, str] = {
    "peered": names.STATE_CONNECTED,
    "pending": names.STATE_PENDING,
    "new": names.STATE_DISCONNECTED,
    "revoked": names.STATE_DISCONNECTED,
    "invalid": names.STATE_DISCONNECTED,
}
_CIRCUIT_STATES: Mapping[str, str] = {
    "provisioned": names.STATE_CONNECTED,
    "pending_provider": names.STATE_PENDING,
    "verifying": names.STATE_PENDING,
    "provisioning": names.STATE_PENDING,
    "failed": names.STATE_DISCONNECTED,
    "inactive": names.STATE_DISCONNECTED,
    "terminating": names.STATE_DISCONNECTED,
    "terminated": names.STATE_DISCONNECTED,
}


def _items(value: object, limit: int = MAX_KEYS) -> Sequence[Any]:
    return bounded(value, limit)


def _text(fields: Mapping[str, Any], name: str) -> str:
    value = fields.get(name)
    return value if isinstance(value, str) else ""


def _texts(value: object) -> List[str]:
    return [text for text in _items(value) if isinstance(text, str) and text]


def _ocid_type(ocid: str) -> str:
    parts = ocid.lower().split(".")
    return parts[1] if len(parts) > 2 and parts[0].startswith("ocid") else ""


def _state(value: object, states: Mapping[str, str]) -> str:
    return states.get(key_of(value), names.NOT_REPORTED)


def _in_network(kind: str, gateway: str = "") -> Callable[[Mapping[str, Any]], Leaves]:
    def leaves(fields: Mapping[str, Any]) -> Leaves:
        found: Leaves = {"kind": kind, "network": _text(fields, "vcnId")}
        if gateway:
            found["gateway"] = gateway
        return found

    return leaves


def _network(fields: Mapping[str, Any]) -> Leaves:
    ranges = _texts(fields.get("cidrBlocks")) or [_text(fields, "cidrBlock")]
    ranges += _texts(fields.get("ipv6CidrBlocks"))
    return {"kind": names.KIND_NETWORK, "ranges": [text for text in ranges if text]}


def _subnet(fields: Mapping[str, Any]) -> Leaves:
    ranges = [_text(fields, "cidrBlock"), _text(fields, "ipv6CidrBlock")]
    return {
        "kind": names.KIND_SUBNET,
        "network": _text(fields, "vcnId"),
        "ranges": [text for text in ranges if text],
        "route_table": _text(fields, "routeTableId"),
        "rule_sets": _texts(fields.get("securityListIds")),
    }


def _route_table(fields: Mapping[str, Any]) -> Leaves:
    leaves: Leaves = {"kind": names.KIND_ROUTE_TABLE, "network": _text(fields, "vcnId")}
    rules = fields.get("routeRules")
    if not is_json_array(rules):
        # The search returned the table and not its rules.
        return leaves
    routes: List[Dict[str, str]] = []
    for rule in _items(rules, MAX_ROUTES):
        if not is_mapping(rule):
            continue
        destination = _text(rule, "destination") or _text(rule, "cidrBlock")
        entity = _text(rule, "networkEntityId")
        if destination:
            routes.append(
                {
                    "destination": destination,
                    "hop": _HOPS.get(_ocid_type(entity), names.HOP_OTHER),
                    "via": entity,
                }
            )
    return {
        **leaves,
        "routes": without_hosts(routes),
        "route_count": len(rules),
        "cut": len(rules) > MAX_ROUTES,
    }


def _security_list(fields: Mapping[str, Any]) -> Leaves:
    leaves: Leaves = {"kind": names.KIND_RULE_SET, "network": _text(fields, "vcnId")}
    for name, rules in (
        ("inbound", fields.get("ingressSecurityRules")),
        ("outbound", fields.get("egressSecurityRules")),
    ):
        if is_json_array(rules):
            leaves[name] = len(rules)
    return leaves


def _local_peering(fields: Mapping[str, Any]) -> Leaves:
    cross = fields.get("isCrossTenancyPeering")
    return {
        "kind": names.KIND_PEERING,
        "network": _text(fields, "vcnId"),
        "peer_gateway": _text(fields, "peerId"),
        "state": _state(fields.get("peeringStatus"), _PEERING_STATES),
        "scope": (
            names.SCOPE_OTHER
            if cross is True
            else names.SCOPE_SAME
            if cross is False
            else names.NOT_REPORTED
        ),
    }


def _remote_peering(fields: Mapping[str, Any]) -> Leaves:
    cross = fields.get("isCrossTenancyPeering")
    drg = _text(fields, "drgId")
    return {
        "kind": names.KIND_PEERING,
        "peer_gateway": _text(fields, "peerId"),
        "attaches": [drg] if drg else [],
        "state": _state(fields.get("peeringStatus"), _PEERING_STATES),
        "scope": (
            names.SCOPE_OTHER
            if cross is True
            else names.SCOPE_SAME
            if cross is False
            else names.NOT_REPORTED
        ),
    }


def _hub(_: Mapping[str, Any]) -> Leaves:
    return {"kind": names.KIND_TRANSIT_HUB}


def _hub_attachment(fields: Mapping[str, Any]) -> Leaves:
    """A DRG attachment: the network it attaches, and the DRG it attaches to."""
    network = _text(fields, "attachedNetworkId") or _text(fields, "vcnId")
    hub = _text(fields, "drgId")
    return {"pairs": [[network, hub]]} if network and hub else {}


def _vpn(fields: Mapping[str, Any]) -> Leaves:
    ends = [_text(fields, "drgId"), _text(fields, "cpeId")]
    return {
        "kind": names.KIND_GATEWAY,
        "gateway": names.GATEWAY_VPN,
        "attaches": [end for end in ends if end],
    }


def _customer_equipment(_: Mapping[str, Any]) -> Leaves:
    return {"kind": names.KIND_GATEWAY, "gateway": names.GATEWAY_VPN}


def _circuit(fields: Mapping[str, Any]) -> Leaves:
    hub = _text(fields, "gatewayId")
    return {
        "kind": names.KIND_GATEWAY,
        "gateway": names.GATEWAY_PRIVATE,
        "attaches": [hub] if hub else [],
        "state": _state(fields.get("lifecycleState"), _CIRCUIT_STATES),
    }


def _load_balancer(fields: Mapping[str, Any]) -> Leaves:
    private = fields.get("isPrivate")
    subnets = _texts(fields.get("subnetIds")) or [_text(fields, "subnetId")]
    return {
        "kind": names.KIND_LOAD_BALANCER,
        "subnets": [subnet for subnet in subnets if subnet],
        "scheme": (
            names.SCHEME_INTERNAL
            if private is True
            else names.SCHEME_PUBLIC
            if private is False
            else names.NOT_REPORTED
        ),
    }


def _firewall(fields: Mapping[str, Any]) -> Leaves:
    subnet = _text(fields, "subnetId")
    return {"kind": names.KIND_FIREWALL, "subnets": [subnet] if subnet else []}


def _zone(fields: Mapping[str, Any]) -> Leaves:
    scope = key_of(fields.get("scope"))
    return {
        "kind": names.KIND_DNS_ZONE,
        "visibility": (
            names.DNS_PRIVATE
            if scope == "private"
            else names.DNS_PUBLIC
            if scope == "global"
            else names.NOT_REPORTED
        ),
    }


def _interface(fields: Mapping[str, Any]) -> Leaves:
    subnet = _text(fields, "subnetId")
    return {"attachment": True, "subnets": [subnet] if subnet else []}


def _instance(_: Mapping[str, Any]) -> Leaves:
    # It sits where its interfaces do; the connector ties them to it.
    return {"workload": True}


_READERS: Mapping[str, Callable[[Mapping[str, Any]], Leaves]] = {
    "vcn": _network,
    "subnet": _subnet,
    "routetable": _route_table,
    "securitylist": _security_list,
    # Resource search does not return a network security group's rules.
    "networksecuritygroup": _in_network(names.KIND_RULE_SET),
    "internetgateway": _in_network(names.KIND_GATEWAY, names.GATEWAY_INTERNET),
    "natgateway": _in_network(names.KIND_GATEWAY, names.GATEWAY_NAT),
    "servicegateway": _in_network(names.KIND_GATEWAY, names.GATEWAY_SERVICE),
    "localpeeringgateway": _local_peering,
    "remotepeeringconnection": _remote_peering,
    "drg": _hub,
    "drgattachment": _hub_attachment,
    "ipsecconnection": _vpn,
    "cpe": _customer_equipment,
    "virtualcircuit": _circuit,
    "loadbalancer": _load_balancer,
    "networkloadbalancer": _load_balancer,
    "networkfirewall": _firewall,
    "customerdnszone": _zone,
    "vnic": _interface,
    "instance": _instance,
}


@saying_cut
def oci_network_leaves(
    resource_type: object, fields: object, name: object = None, owner: str = ""
) -> Leaves:
    """The leaves of one search record; empty for a type that has no place in
    the network model. ``name`` is the record's display name, which is a DNS
    zone's domain; ``owner`` the instance an interface was matched to."""
    kind = key_of(resource_type)
    reader = _READERS.get(kind)
    if reader is None:
        return {}
    leaves = reader(fields if is_mapping(fields) else {})
    if kind == "customerdnszone" and isinstance(name, str):
        leaves["dns_name"] = name
    if owner and leaves.get("attachment") is True:
        leaves["owner"] = owner
    return leaves


def oci_interface_owners(
    instances: Sequence[Tuple[str, object, object]],
    interfaces: Sequence[Tuple[str, object, object]],
) -> Dict[str, str]:
    """Each interface's instance, by the interface's OCID.

    ``instances`` are (OCID, compartment, additional fields) and ``interfaces``
    the same. An instance lists its interfaces by private address and an
    interface states its own; the two are matched within one compartment, here
    and nowhere else, and no address is returned. An address two instances of
    a compartment state names neither.
    """
    by_place: Dict[Tuple[str, str], Optional[str]] = {}
    for ocid, compartment, fields in instances:
        attached = fields.get("attachedVnics") if is_mapping(fields) else None
        for vnic in _items(attached):
            address = vnic.get("privateIp") if is_mapping(vnic) else None
            if not isinstance(address, str) or not address:
                continue
            place = (str(vnic.get("compartmentId") or compartment or ""), address)
            by_place[place] = ocid if place not in by_place else None
    owners: Dict[str, str] = {}
    for ocid, compartment, fields in interfaces:
        address = fields.get("privateIp") if is_mapping(fields) else None
        if not isinstance(address, str) or not address:
            continue
        owner = by_place.get((str(compartment or ""), address))
        if owner:
            owners[ocid] = owner
    return owners
