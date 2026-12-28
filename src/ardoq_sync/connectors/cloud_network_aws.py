"""The network of one AWS region, read from EC2, Route 53, Direct Connect and
Network Firewall, as the plain leaves ``cloud_network.part_of`` reads (ADR 0060).

Cloud Control lists a network type one resource at a time and returns no more
than the service's own listing does, so the network is read with the services'
own read-only ``Describe`` and ``List`` operations: one bounded listing for
each kind. Each record is shaped as a Cloud Control record so the connector
places it in its tree as any other, and carries its leaves.

A listing the reader's role may not make is logged and left out, and the tree
says which; ``Gaps.types`` names its type, and that of a listing cut at its
bound, so that the components Ardoq holds of it are spared and not taken for
deleted. Any other failure fails the source, as for every type.
Metadata only: a rule is counted, an endpoint policy is not kept, and no key,
secret or address of a single host is read.
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.architecture import cloud_network_catalogue as names
from ardoq_sync.connectors.cloud_network import (
    LEAVES,
    MAX_KEYS,
    MAX_ROUTES,
    bounded,
    key_of,
    saying_cut,
    without_hosts,
)
from ardoq_sync.utils.dog_tag import normalize_tags
from ardoq_sync.utils.json_types import is_json_array, is_mapping
from ardoq_sync.utils.security import sanitize_for_log

Leaves = Dict[str, Any]
Record = Dict[str, Any]

# Bounds for one listing, against a paginator that never ends.
MAX_PAGES = 50
MAX_ITEMS = 5000
# Each private zone and each firewall is read once more for what its listing
# leaves out; no more than this many of either.
MAX_DETAIL_READS = 50
# What a service answers when the reader's role may not make the call, or the
# account or region does not offer the service.
NOT_READABLE = frozenset(
    {
        "UnauthorizedOperation",
        "AccessDenied",
        "AccessDeniedException",
        "OptInRequired",
        "UnsupportedOperation",
        "SubscriptionRequiredException",
    }
)
# The SDK's errors, by class name, when a service has no endpoint in a region.
# EC2 has one in every region, so for EC2 they stay failures.
NO_ENDPOINT = frozenset({"EndpointConnectionError", "UnknownEndpointError"})
ALWAYS_PRESENT_SERVICE = "ec2"
# What a detail read answers of a zone or a firewall deleted since its listing.
GONE = frozenset({"NoSuchHostedZone", "ResourceNotFoundException"})
# A peering in one of these states joins nothing and never will: EC2 goes on
# listing it for two hours to two days, and it is no component of the network.
ENDED_PEERINGS = frozenset({"deleted", "rejected", "failed", "expired"})
# Where a page that is not read through a paginator says there is another.
_NEXT_TOKENS = ("nextToken", "NextToken")
SECURITY_GROUP_TYPE = "AWS::EC2::SecurityGroup"
_ZONE_PREFIX = "/hostedzone/"

_PEERING_STATES: Mapping[str, str] = {
    "active": names.STATE_CONNECTED,
    "pending-acceptance": names.STATE_PENDING,
    "provisioning": names.STATE_PENDING,
    "initiating-request": names.STATE_PENDING,
}
_AVAILABILITY: Mapping[str, str] = {
    "available": names.STATE_CONNECTED,
    "pending": names.STATE_PENDING,
    "pendingacceptance": names.STATE_PENDING,
    "ordering": names.STATE_PENDING,
    "requested": names.STATE_PENDING,
}
# The key of a route that names its next hop, and what that hop is.
_ROUTE_HOPS: Sequence[Tuple[str, str]] = (
    ("NatGatewayId", names.GATEWAY_NAT),
    ("TransitGatewayId", names.HOP_TRANSIT_HUB),
    ("VpcPeeringConnectionId", names.HOP_PEERING),
    ("EgressOnlyInternetGatewayId", names.GATEWAY_INTERNET),
    ("NetworkInterfaceId", names.HOP_APPLIANCE),
    ("InstanceId", names.HOP_APPLIANCE),
)
_GATEWAY_PREFIXES: Sequence[Tuple[str, str]] = (
    ("igw-", names.GATEWAY_INTERNET),
    ("vgw-", names.GATEWAY_VPN),
    ("vpce-", names.HOP_PRIVATE_ENDPOINT),
    ("local", names.HOP_LOCAL),
)


def _items(value: object, limit: int = MAX_KEYS) -> Sequence[Any]:
    return bounded(value, limit)


def _text(item: Mapping[str, Any], name: str) -> str:
    value = item.get(name)
    return value if isinstance(value, str) else ""


def _ids(values: object, name: str) -> List[str]:
    return [
        value[name]
        for value in _items(values)
        if is_mapping(value) and isinstance(value.get(name), str) and value[name]
    ]


def _state(value: object, states: Mapping[str, str]) -> str:
    key = key_of(value)
    if not key:
        return names.NOT_REPORTED
    return states.get(key, names.STATE_DISCONNECTED)


def _vpc(item: Mapping[str, Any]) -> Leaves:
    ranges = _ids(item.get("CidrBlockAssociationSet"), "CidrBlock") or [_text(item, "CidrBlock")]
    ranges += _ids(item.get("Ipv6CidrBlockAssociationSet"), "Ipv6CidrBlock")
    return {"kind": names.KIND_NETWORK, "ranges": [text for text in ranges if text]}


def _subnet(item: Mapping[str, Any]) -> Leaves:
    ranges = [_text(item, "CidrBlock")]
    ranges += _ids(item.get("Ipv6CidrBlockAssociationSet"), "Ipv6CidrBlock")
    return {
        "kind": names.KIND_SUBNET,
        "network": _text(item, "VpcId"),
        "ranges": [text for text in ranges if text],
    }


def _route(route: Mapping[str, Any]) -> Optional[Dict[str, str]]:
    destination = (
        _text(route, "DestinationCidrBlock")
        or _text(route, "DestinationIpv6CidrBlock")
        or _text(route, "DestinationPrefixListId")
    )
    if not destination:
        return None
    if key_of(route.get("State")) == "blackhole":
        # What the route named is gone, and so it leads nowhere.
        return {"destination": destination, "hop": names.HOP_BLACKHOLE}
    for name, hop in _ROUTE_HOPS:
        via = _text(route, name)
        if via:
            return {"destination": destination, "hop": hop, "via": via}
    gateway = _text(route, "GatewayId")
    for prefix, hop in _GATEWAY_PREFIXES:
        if gateway.startswith(prefix):
            return {"destination": destination, "hop": hop, "via": gateway}
    return {"destination": destination, "hop": names.HOP_OTHER, "via": gateway}


def _route_table(item: Mapping[str, Any]) -> Leaves:
    listed = item.get("Routes")
    routes = [
        found
        for found in (_route(route) for route in _items(listed, MAX_ROUTES) if is_mapping(route))
        if found is not None
    ]
    associations = item.get("Associations")
    main = any(is_mapping(a) and a.get("Main") is True for a in _items(associations))
    leaves: Leaves = {
        "kind": names.KIND_ROUTE_TABLE,
        "network": _text(item, "VpcId"),
        "serves": _ids(associations, "SubnetId"),
        "main_for": _text(item, "VpcId") if main else "",
    }
    if is_json_array(listed):
        # Only routes that were returned are counted: none is not "no route".
        leaves["routes"], leaves["route_count"] = without_hosts(routes), len(listed)
    return leaves


def _peering_ended(item: Mapping[str, Any]) -> bool:
    status = item.get("Status")
    return is_mapping(status) and key_of(status.get("Code")) in ENDED_PEERINGS


def _peering(item: Mapping[str, Any]) -> Leaves:
    requester, accepter = item.get("RequesterVpcInfo"), item.get("AccepterVpcInfo")
    ends = [end for end in (requester, accepter) if is_mapping(end)]
    owners = {_text(end, "OwnerId") for end in ends}
    status = item.get("Status")
    return {
        "kind": names.KIND_PEERING,
        "joins": [_text(end, "VpcId") for end in ends if _text(end, "VpcId")],
        "state": _state(status.get("Code") if is_mapping(status) else None, _PEERING_STATES),
        # The two owners are compared here and neither is kept.
        "scope": (
            names.NOT_REPORTED
            if len(ends) < 2 or "" in owners
            else names.SCOPE_SAME
            if len(owners) == 1
            else names.SCOPE_OTHER
        ),
    }


def _internet_gateway(item: Mapping[str, Any]) -> Leaves:
    attached = _ids(item.get("Attachments"), "VpcId")
    return {
        "kind": names.KIND_GATEWAY,
        "gateway": names.GATEWAY_INTERNET,
        "network": attached[0] if attached else "",
    }


def _nat_gateway(item: Mapping[str, Any]) -> Leaves:
    subnet = _text(item, "SubnetId")
    return {
        "kind": names.KIND_GATEWAY,
        "gateway": names.GATEWAY_NAT,
        "network": _text(item, "VpcId"),
        "subnets": [subnet] if subnet else [],
        "state": _state(item.get("State"), _AVAILABILITY),
    }


def _transit_gateway(item: Mapping[str, Any]) -> Leaves:
    return {"kind": names.KIND_TRANSIT_HUB, "state": _state(item.get("State"), _AVAILABILITY)}


def _transit_attachment(item: Mapping[str, Any]) -> Leaves:
    """What a transit gateway is attached to: a VPC, a VPN, a Direct Connect
    gateway or another transit gateway."""
    attached, hub = _text(item, "ResourceId"), _text(item, "TransitGatewayId")
    return {"pairs": [[attached, hub]]} if attached and hub else {}


def _vpn_gateway(item: Mapping[str, Any]) -> Leaves:
    attached = _ids(item.get("VpcAttachments"), "VpcId")
    return {
        "kind": names.KIND_GATEWAY,
        "gateway": names.GATEWAY_VPN,
        "network": attached[0] if attached else "",
        "state": _state(item.get("State"), _AVAILABILITY),
    }


def _vpn_connection(item: Mapping[str, Any]) -> Leaves:
    ends = [_text(item, name) for name in ("VpnGatewayId", "TransitGatewayId", "CustomerGatewayId")]
    return {
        "kind": names.KIND_GATEWAY,
        "gateway": names.GATEWAY_VPN,
        "attaches": [end for end in ends if end],
        "state": _state(item.get("State"), _AVAILABILITY),
    }


def _customer_gateway(item: Mapping[str, Any]) -> Leaves:
    return {
        "kind": names.KIND_GATEWAY,
        "gateway": names.GATEWAY_VPN,
        "state": _state(item.get("State"), _AVAILABILITY),
    }


def _endpoint(item: Mapping[str, Any]) -> Leaves:
    return {
        "kind": names.KIND_PRIVATE_ENDPOINT,
        "network": _text(item, "VpcId"),
        "subnets": [text for text in _items(item.get("SubnetIds")) if isinstance(text, str)],
        "service": _text(item, "ServiceName"),
        "state": _state(item.get("State"), _AVAILABILITY),
    }


def _security_group(item: Mapping[str, Any]) -> Leaves:
    leaves: Leaves = {"kind": names.KIND_RULE_SET, "network": _text(item, "VpcId")}
    for name, rules in (
        ("inbound", item.get("IpPermissions")),
        ("outbound", item.get("IpPermissionsEgress")),
    ):
        if is_json_array(rules):
            leaves[name] = len(rules)
    return leaves


def _network_acl(item: Mapping[str, Any]) -> Leaves:
    leaves: Leaves = {
        "kind": names.KIND_RULE_SET,
        "network": _text(item, "VpcId"),
        "serves": _ids(item.get("Associations"), "SubnetId"),
    }
    entries = item.get("Entries")
    if is_json_array(entries):
        outbound = sum(1 for entry in entries if is_mapping(entry) and entry.get("Egress") is True)
        leaves["inbound"], leaves["outbound"] = len(entries) - outbound, outbound
    return leaves


def _zone(item: Mapping[str, Any]) -> Leaves:
    config = item.get("Config")
    private = config.get("PrivateZone") if is_mapping(config) else None
    leaves: Leaves = {
        "kind": names.KIND_DNS_ZONE,
        "dns_name": _text(item, "Name").rstrip("."),
        "visibility": (
            names.DNS_PRIVATE
            if private is True
            else names.DNS_PUBLIC
            if private is False
            else names.NOT_REPORTED
        ),
        "attaches": _ids(item.get("VPCs"), "VPCId"),
    }
    records = item.get("ResourceRecordSetCount")
    if isinstance(records, int) and not isinstance(records, bool):
        leaves["records"] = records
    return leaves


def _direct_connection(item: Mapping[str, Any]) -> Leaves:
    return {
        "kind": names.KIND_GATEWAY,
        "gateway": names.GATEWAY_PRIVATE,
        "state": _state(item.get("connectionState"), _AVAILABILITY),
    }


def _direct_gateway(item: Mapping[str, Any]) -> Leaves:
    return {
        "kind": names.KIND_GATEWAY,
        "gateway": names.GATEWAY_PRIVATE,
        "state": _state(item.get("directConnectGatewayState"), _AVAILABILITY),
    }


def _firewall(item: Mapping[str, Any]) -> Leaves:
    return {
        "kind": names.KIND_FIREWALL,
        "network": _text(item, "VpcId"),
        "subnets": _ids(item.get("SubnetMappings"), "SubnetId"),
    }


@dataclass(frozen=True)
class Listing:
    """One read-only listing: the service and operation, where a page holds its
    items, the type its records take and the key of an item's identifier.

    A record is named by its identifier, which never changes and no other
    resource shares. ``name`` is the service's own name for the item, never a
    tag: it names the record alone where the service keeps it unique, and with
    the identifier after it where ``qualified``. ``ended`` says of an item that
    it is listed though it is gone. ``between`` names the references an item
    states between two other resources, as a peering does of two VPCs: without
    the listing those are not known, though both resources were read."""

    service: str
    operation: str
    result: str
    type_name: str
    identifier: str
    leaves: Callable[[Mapping[str, Any]], Leaves]
    label: str
    name: str = ""
    account_wide: bool = False
    qualified: bool = False
    ended: Optional[Callable[[Mapping[str, Any]], bool]] = None
    between: Tuple[str, ...] = ()


LISTINGS: Tuple[Listing, ...] = (
    Listing("ec2", "describe_vpcs", "Vpcs", "AWS::EC2::VPC", "VpcId", _vpc, "VPCs"),
    Listing(
        "ec2", "describe_subnets", "Subnets", "AWS::EC2::Subnet", "SubnetId", _subnet, "subnets"
    ),
    Listing(
        "ec2",
        "describe_route_tables",
        "RouteTables",
        "AWS::EC2::RouteTable",
        "RouteTableId",
        _route_table,
        "route tables",
    ),
    Listing(
        "ec2",
        "describe_vpc_peering_connections",
        "VpcPeeringConnections",
        "AWS::EC2::VPCPeeringConnection",
        "VpcPeeringConnectionId",
        _peering,
        "VPC peering connections",
        ended=_peering_ended,
        between=(names.REFERENCE_PEERS_WITH,),
    ),
    Listing(
        "ec2",
        "describe_internet_gateways",
        "InternetGateways",
        "AWS::EC2::InternetGateway",
        "InternetGatewayId",
        _internet_gateway,
        "internet gateways",
    ),
    Listing(
        "ec2",
        "describe_nat_gateways",
        "NatGateways",
        "AWS::EC2::NatGateway",
        "NatGatewayId",
        _nat_gateway,
        "NAT gateways",
    ),
    Listing(
        "ec2",
        "describe_transit_gateways",
        "TransitGateways",
        "AWS::EC2::TransitGateway",
        "TransitGatewayId",
        _transit_gateway,
        "transit gateways",
    ),
    Listing(
        "ec2",
        "describe_transit_gateway_attachments",
        "TransitGatewayAttachments",
        "AWS::EC2::TransitGatewayAttachment",
        "TransitGatewayAttachmentId",
        _transit_attachment,
        "transit gateway attachments",
        between=(names.REFERENCE_ATTACHED_TO,),
    ),
    Listing(
        "ec2",
        "describe_vpn_gateways",
        "VpnGateways",
        "AWS::EC2::VPNGateway",
        "VpnGatewayId",
        _vpn_gateway,
        "VPN gateways",
    ),
    Listing(
        "ec2",
        "describe_vpn_connections",
        "VpnConnections",
        "AWS::EC2::VPNConnection",
        "VpnConnectionId",
        _vpn_connection,
        "VPN connections",
    ),
    Listing(
        "ec2",
        "describe_customer_gateways",
        "CustomerGateways",
        "AWS::EC2::CustomerGateway",
        "CustomerGatewayId",
        _customer_gateway,
        "customer gateways",
    ),
    Listing(
        "ec2",
        "describe_vpc_endpoints",
        "VpcEndpoints",
        "AWS::EC2::VPCEndpoint",
        "VpcEndpointId",
        _endpoint,
        "VPC endpoints",
    ),
    Listing(
        "ec2",
        "describe_security_groups",
        "SecurityGroups",
        SECURITY_GROUP_TYPE,
        "GroupId",
        _security_group,
        "security groups",
    ),
    Listing(
        "ec2",
        "describe_network_acls",
        "NetworkAcls",
        "AWS::EC2::NetworkAcl",
        "NetworkAclId",
        _network_acl,
        "network ACLs",
    ),
    Listing(
        "directconnect",
        "describe_connections",
        "connections",
        "AWS::DirectConnect::Connection",
        "connectionId",
        _direct_connection,
        "Direct Connect connections",
        name="connectionName",
        qualified=True,
    ),
    Listing(
        "directconnect",
        "describe_direct_connect_gateways",
        "directConnectGateways",
        "AWS::DirectConnect::DirectConnectGateway",
        "directConnectGatewayId",
        _direct_gateway,
        "Direct Connect gateways",
        name="directConnectGatewayName",
        account_wide=True,
        qualified=True,
    ),
    Listing(
        "route53",
        "list_hosted_zones",
        "HostedZones",
        "AWS::Route53::HostedZone",
        "Id",
        _zone,
        "Route 53 hosted zones",
        name="Name",
        account_wide=True,
        qualified=True,
    ),
    Listing(
        "network-firewall",
        "list_firewalls",
        "Firewalls",
        "AWS::NetworkFirewall::Firewall",
        "FirewallArn",
        _firewall,
        "Network Firewall firewalls",
        name="FirewallName",
    ),
)
# What is not of a region, which the primary region's reader lists for all.
ACCOUNT_WIDE_TYPES = frozenset(listing.type_name for listing in LISTINGS if listing.account_wide)
# The services a region's reader needs a client of, and the read-only actions
# its role needs: one for each listing, and one for each of the two detail reads.
SERVICES: Tuple[str, ...] = tuple(dict.fromkeys(listing.service for listing in LISTINGS))
REQUIRED_ACTIONS: Tuple[str, ...] = (
    "ec2:DescribeVpcs",
    "ec2:DescribeSubnets",
    "ec2:DescribeRouteTables",
    "ec2:DescribeVpcPeeringConnections",
    "ec2:DescribeInternetGateways",
    "ec2:DescribeNatGateways",
    "ec2:DescribeTransitGateways",
    "ec2:DescribeTransitGatewayAttachments",
    "ec2:DescribeVpnGateways",
    "ec2:DescribeVpnConnections",
    "ec2:DescribeCustomerGateways",
    "ec2:DescribeVpcEndpoints",
    "ec2:DescribeSecurityGroups",
    "ec2:DescribeNetworkAcls",
    "directconnect:DescribeConnections",
    "directconnect:DescribeDirectConnectGateways",
    "route53:ListHostedZones",
    "route53:GetHostedZone",
    "network-firewall:ListFirewalls",
    "network-firewall:DescribeFirewall",
)


def error_code(error: BaseException) -> str:
    """The AWS error code of an SDK client error; "" for any other exception."""
    response: object = getattr(error, "response", None)
    details = response.get("Error") if is_mapping(response) else None
    code = details.get("Code") if is_mapping(details) else None
    return code if isinstance(code, str) else ""


@dataclass
class Gaps:
    """What of a region's network was not read, and what was cut at a bound;
    ``types`` are the type names of the listings that were not read whole, and
    ``between`` the references those gaps may hide between two resources that
    were read."""

    unread: List[str]
    truncated: List[str]
    types: List[str]
    between: List[str] = field(default_factory=list[str])


class NetworkReader:
    """Reads one region's network through the clients it is handed.

    ``clients`` maps a service of ``SERVICES`` to its SDK client; a service
    without one is said to be unread. ``account_wide`` is whether this region
    also reads what is not of a region, so that it is read once.
    """

    def __init__(self, clients: Mapping[str, Any], account_wide: bool = True) -> None:
        self._clients = clients
        self._account_wide = account_wide
        self._log = logging.getLogger(f"{__name__}.NetworkReader")

    def read(self) -> Tuple[List[Record], Gaps]:
        """Every listing's records, and what could not be read. A listing the
        role may not make is left out; any other failure is raised."""
        records: List[Record] = []
        gaps = Gaps([], [], [])
        for listing in LISTINGS:
            if listing.account_wide and not self._account_wide:
                continue
            client = self._clients.get(listing.service)
            if client is None:
                gaps.unread.append(listing.label)
                gaps.types.append(listing.type_name)
                gaps.between.extend(listing.between)
                continue
            try:
                items, cut, malformed = self._list(client, listing)
            except Exception as e:
                reason = _unreadable(listing, e)
                if not reason:
                    raise
                # The code and not the message, which names the caller.
                self._log.warning(
                    "Network model: %s are not reported: %s",
                    listing.label,
                    sanitize_for_log(reason),
                )
                gaps.unread.append(listing.label)
                gaps.types.append(listing.type_name)
                gaps.between.extend(listing.between)
                continue
            if cut:
                self._log.warning(
                    "Network model: the listing of %s was truncated at %d.",
                    listing.label,
                    len(items),
                )
                gaps.truncated.append(listing.label)
                gaps.types.append(listing.type_name)
                gaps.between.extend(listing.between)
            if listing.ended is not None:
                items = [item for item in items if not listing.ended(item)]
            items = self._with_details(client, listing, items, gaps)
            kept = [record for record in (_record(listing, item) for item in items) if record]
            if malformed or len(kept) < len(items):
                # An item the tree cannot name is there and is not gone, and
                # neither is any reference it holds.
                self._log.warning(
                    "Network model: %s holds an item without an identifier.", listing.label
                )
                gaps.unread.append(f"{listing.label} without an identifier")
                gaps.types.append(listing.type_name)
                gaps.between.extend(listing.between)
            records.extend(kept)
        return records, gaps

    def _list(self, client: Any, listing: Listing) -> Tuple[List[Mapping[str, Any]], bool, bool]:
        """The items of one listing, at most ``MAX_ITEMS`` of them from at most
        ``MAX_PAGES`` pages, whether there were more, and whether an item was
        not an object."""
        items: List[Mapping[str, Any]] = []
        malformed = False
        for count, page in enumerate(self._pages(client, listing), 1):
            if count > MAX_PAGES:
                return items, True, malformed
            listed = page.get(listing.result) if is_mapping(page) else None
            for item in listed if is_json_array(listed) else ():
                if len(items) >= MAX_ITEMS:
                    return items, True, malformed
                if is_mapping(item):
                    items.append(item)
                else:
                    malformed = True
        return items, False, malformed

    @staticmethod
    def _pages(client: Any, listing: Listing) -> Iterator[Any]:
        """The pages of one listing: the SDK's paginator where it has one, and
        else the operation called again for as long as a page names a next
        one. The caller stops at its bound."""
        can_paginate = getattr(client, "can_paginate", None)
        if callable(can_paginate) and can_paginate(listing.operation):
            yield from client.get_paginator(listing.operation).paginate()
            return
        operation = getattr(client, listing.operation)
        following: Dict[str, str] = {}
        while True:
            page: object = operation(**following)
            yield page
            following = {
                name: page[name]
                for name in _NEXT_TOKENS
                if is_mapping(page) and isinstance(page.get(name), str) and page[name]
            }
            if not following:
                return

    def _with_details(
        self, client: Any, listing: Listing, items: List[Mapping[str, Any]], gaps: Gaps
    ) -> List[Mapping[str, Any]]:
        """A private zone with the VPCs it is associated with, and a firewall
        with its VPC and subnets: neither listing returns them. A read that is
        refused leaves the item as listed."""
        read = _DETAIL_READS.get(listing.service)
        if read is None:
            return items
        wanted = [item for item in items if listing.service != "route53" or _is_private(item)]
        if len(wanted) > MAX_DETAIL_READS:
            gaps.truncated.append(f"details of {listing.label}")
            # A resource listed without its details may lack any reference.
            gaps.between.extend(names.NETWORK_REFERENCE_SETTINGS)
        detailed: Dict[int, Mapping[str, Any]] = {}
        for item in wanted[:MAX_DETAIL_READS]:
            try:
                detailed[id(item)] = read(client, item)
            except Exception as e:
                if error_code(e) in GONE:
                    # Deleted since it was listed: it stays as listed this run.
                    continue
                reason = _unreadable(listing, e)
                if not reason:
                    raise
                self._log.warning(
                    "Network model: details of %s are not reported: %s",
                    listing.label,
                    sanitize_for_log(reason),
                )
                gaps.unread.append(f"details of {listing.label}")
                gaps.between.extend(names.NETWORK_REFERENCE_SETTINGS)
                break
        return [detailed.get(id(item), item) for item in items]


def _unreadable(listing: Listing, error: BaseException) -> str:
    """Why ``error`` leaves a listing unread and the source standing: the code
    of a refusal, or the class of an SDK error that says the service has no
    endpoint in the region. "" for any other error, which fails the source."""
    code = error_code(error)
    if code in NOT_READABLE:
        return code
    kind = type(error).__name__
    if listing.service != ALWAYS_PRESENT_SERVICE and kind in NO_ENDPOINT:
        return kind
    return ""


def _zone_details(client: Any, item: Mapping[str, Any]) -> Mapping[str, Any]:
    response: object = client.get_hosted_zone(Id=item.get("Id"))
    vpcs = response.get("VPCs") if is_mapping(response) else None
    return {**item, "VPCs": vpcs} if is_json_array(vpcs) else item


def _firewall_details(client: Any, item: Mapping[str, Any]) -> Mapping[str, Any]:
    response: object = client.describe_firewall(FirewallArn=item.get("FirewallArn"))
    firewall = response.get("Firewall") if is_mapping(response) else None
    if not is_mapping(firewall):
        return item
    return {
        **item,
        "VpcId": firewall.get("VpcId"),
        "SubnetMappings": firewall.get("SubnetMappings"),
        "Tags": firewall.get("Tags"),
    }


def _is_private(item: Mapping[str, Any]) -> bool:
    config = item.get("Config")
    return is_mapping(config) and config.get("PrivateZone") is True


_DETAIL_READS: Mapping[str, Callable[[Any, Mapping[str, Any]], Mapping[str, Any]]] = {
    "route53": _zone_details,
    "network-firewall": _firewall_details,
}


def _record(listing: Listing, item: Mapping[str, Any]) -> Optional[Record]:
    """``item`` as a Cloud Control record: its type, its identifier, the few
    properties a node is named and tagged by, and its leaves. Nothing else of
    the item is kept."""
    identifier = _text(item, listing.identifier)
    if identifier.startswith(_ZONE_PREFIX):
        identifier = identifier[len(_ZONE_PREFIX) :]
    if not identifier:
        return None
    own = (_text(item, listing.name) if listing.name else "").rstrip(".")
    name = f"{own} ({identifier})" if own and listing.qualified else own or identifier
    leaves = _leaves(listing, item)
    leaves["keys"] = [_text(item, listing.identifier)]
    return {
        "TypeName": listing.type_name,
        "Identifier": identifier,
        # A tag names nothing: it is a field of the node as any other tag.
        "Properties": {"Name": name, "Tags": normalize_tags(item.get("Tags"))},
        LEAVES: leaves,
    }


@saying_cut
def _leaves(listing: Listing, item: Mapping[str, Any]) -> Leaves:
    return listing.leaves(item)


def merge_records(results: List[Record], network: Sequence[Record], region_key: str) -> None:
    """Adds ``network`` to ``results``. A resource the inventory already listed
    in the same region, as a security group is with network exposure on, keeps
    its record and gains the leaves. ``region_key`` is where a record says
    which region it was read from, when not the primary one."""

    def key(record: Mapping[str, Any]) -> Tuple[str, str, str]:
        return (
            str(record.get(region_key) or ""),
            str(record.get("TypeName")),
            str(record.get("Identifier")),
        )

    by_key = {key(record): record for record in results}
    for record in network:
        held = by_key.get(key(record))
        if held is None:
            results.append(record)
            by_key[key(record)] = record
        else:
            held[LEAVES] = record[LEAVES]


# --- The resources the inventory itself lists ---------------------------------


def _config_subnets(properties: Mapping[str, Any], *path: str) -> List[str]:
    current: object = properties
    for name in path:
        current = current.get(name) if is_mapping(current) else None
    return [text for text in _items(current) if isinstance(text, str) and text]


@saying_cut
def aws_workload_leaves(resource_type: str, properties: Mapping[str, Any]) -> Leaves:
    """Where a resource the inventory lists sits, from the properties Cloud
    Control returned for it; empty when they name no subnet."""
    if resource_type == "AWS-ElasticLoadBalancingV2-LoadBalancer":
        subnets = _config_subnets(properties, "Subnets") or _ids(
            properties.get("SubnetMappings"), "SubnetId"
        )
        scheme = key_of(properties.get("Scheme"))
        return {
            "kind": names.KIND_LOAD_BALANCER,
            "subnets": subnets,
            "scheme": (
                names.SCHEME_PUBLIC
                if scheme == "internet-facing"
                else names.SCHEME_INTERNAL
                if scheme == "internal"
                else names.NOT_REPORTED
            ),
        }
    subnets = []
    if resource_type == "AWS-EC2-Instance":
        subnet = properties.get("SubnetId")
        subnets = [subnet] if isinstance(subnet, str) and subnet else []
    elif resource_type == "AWS-Lambda-Function":
        subnets = _config_subnets(properties, "VpcConfig", "SubnetIds")
    elif resource_type == "AWS-ECS-Service":
        subnets = _config_subnets(
            properties, "NetworkConfiguration", "AwsvpcConfiguration", "Subnets"
        )
    elif resource_type == "AWS-EKS-Cluster":
        subnets = _config_subnets(properties, "ResourcesVpcConfig", "SubnetIds")
    return {"workload": True, "subnets": subnets} if subnets else {}
