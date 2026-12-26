"""What Azure Resource Graph says of a resource's network, as plain leaves
(ADR 0049).

One pure function over the properties the connector already holds. A leaf that
closes a resource is written only on evidence: the part of the document that
would show a public address was there to read. Nothing here makes a request,
and no address is kept but that of a public address resource (ADR 0076): a rule
keeps its ports and whether its source is the whole internet. An unexpected
shape raises nothing and says nothing.
"""

from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.architecture.network_exposure_catalogue import (
    ROLE_ATTACHMENT,
    ROLE_ENTRY_POINT,
    ROLE_PUBLIC_ADDRESS,
    ROLE_RESOURCE,
    ROLE_RULE_SET,
)
from ardoq_sync.connectors.network_exposure import ALL_PORTS, key_of, public_address
from ardoq_sync.connectors.network_exposure_leaves import (
    ALL_PORTS_SPAN,
    PUBLIC,
    Leaves,
    leaf_at,
    leaf_cut,
    leaf_ids,
    leaf_items,
    open_rule,
    range_reach,
    read_sources,
)
from ardoq_sync.utils.json_types import is_json_array, is_mapping
from ardoq_sync.utils.numbers import ascii_int

_AZURE_INTERNET = ("*", "internet", "any")
_AZURE_PRIVATE = ("virtualnetwork", "azureloadbalancer")
# The most rules one network security group holds.
_AZURE_RULES_READ = 1000
_AZURE_PROVIDERS = "/providers/"
_AZURE_GATEWAYS = {
    "microsoft.network/loadbalancers": "load balancer",
    "microsoft.network/applicationgateways": "application gateway",
}
_AZURE_PROXIES = ("microsoft.network/applicationgateways",)
# Entry points whose back ends are configuration this does not read.
_AZURE_UNREAD_ENTRY_POINTS = {
    "microsoft.apimanagement/service": "API gateway",
    "microsoft.network/frontdoors": "front door",
    "microsoft.cdn/profiles": "front door or content delivery profile",
}
# Present on a public address whose document came back.
_AZURE_ADDRESS_EVIDENCE = (
    "publicIPAllocationMethod",
    "provisioningState",
    "ipAddress",
    "natGateway",
)


def azure_parent(resource_id: object) -> str:
    """The resource a child ID belongs to, whatever the child: an IP
    configuration's network interface, load balancer, firewall or bastion, and
    for a scale set's instances the scale set."""
    key = key_of(resource_id)
    start = key.rfind(_AZURE_PROVIDERS)
    if start < 0:
        return key
    parts = key[start + len(_AZURE_PROVIDERS) :].split("/")
    if len(parts) < 3:
        return key
    return key[: start + len(_AZURE_PROVIDERS)] + "/".join(parts[:3])


def _span(ports: str) -> Optional[Tuple[int, int]]:
    if ports == "*":
        return ALL_PORTS_SPAN
    low, _, high = ports.partition("-")
    first = ascii_int(low)
    last = ascii_int(high) if high else first
    return None if first is None or last is None else (first, last)


def _azure_destination(properties: Mapping[str, Any]) -> str:
    """``any`` for every destination, ``network`` for the whole virtual network,
    ``unsaid`` when the rule names none, ``public`` for public addresses alone,
    which is how a rule names the front end of a load balancer that passes
    traffic on without rewriting its destination, and ``part`` for anything else."""
    prefixes = [
        prefix
        for prefix in (
            properties.get("destinationAddressPrefix"),
            *leaf_items(properties.get("destinationAddressPrefixes")),
        )
        if isinstance(prefix, str) and prefix
    ]
    if leaf_items(properties.get("destinationApplicationSecurityGroups")):
        return "part"
    if not prefixes:
        return "unsaid"
    if len(prefixes) == 1:
        prefix = key_of(prefixes[0])
        if prefix in ("*", "any"):
            return "any"
        if prefix == "virtualnetwork":
            return "network"
    return "public" if all(range_reach(prefix) == PUBLIC for prefix in prefixes) else "part"


def _azure_inbound(rules: object) -> Tuple[List[Mapping[str, Any]], bool]:
    """The inbound rules in priority order, and whether all of them were read."""
    complete = is_json_array(rules) and not leaf_cut(rules, _AZURE_RULES_READ)
    inbound: List[Tuple[int, Mapping[str, Any]]] = []
    for rule in leaf_items(rules, _AZURE_RULES_READ):
        properties = leaf_at(rule, "properties")
        direction = key_of(leaf_at(properties, "direction"))
        if not is_mapping(properties) or direction not in ("inbound", "outbound"):
            complete = False
            continue
        priority = properties.get("priority")
        if direction == "outbound":
            continue
        if not isinstance(priority, int):
            complete = False
            continue
        inbound.append((priority, properties))
    # Azure gives each rule of a direction its own priority: two at one priority
    # are not a rule set as Azure holds it, and nothing says which is weighed first.
    if len({priority for priority, _ in inbound}) < len(inbound):
        complete = False
    return [properties for _, properties in sorted(inbound, key=lambda entry: entry[0])], complete


def _azure_any_source_port(properties: Mapping[str, Any]) -> bool:
    """Whether the rule applies whatever port the traffic comes from."""
    ports = [
        port
        for port in (
            properties.get("sourcePortRange"),
            *leaf_items(properties.get("sourcePortRanges")),
        )
        if isinstance(port, str) and port
    ]
    return not ports or any(_span(port) == ALL_PORTS_SPAN for port in ports)


def _azure_rules(rules: object) -> Tuple[List[Dict[str, str]], bool]:
    """The inbound rules that allow the whole internet, weighed in priority
    order, and whether what the rules open could be worked out whole.

    A deny from the whole of a family that names every destination closes its
    ports to the rules after it; one that names source ports closes nothing, for
    traffic from another port passes it. An allow that names no destination port
    opens something nobody can name. An allow to public addresses alone is kept: it
    opens its ports on whatever the rule set governs behind those addresses. A
    deny to part of the network, and an allow to a private part of it or from
    part of the internet, cannot be weighed for one resource: the rules they
    touch are left out and the rule set is marked as not read whole.
    """
    ordered, complete = _azure_inbound(rules)
    denied: List[Tuple[str, str, int, int]] = []
    shadowed: Set[str] = set()
    found: List[Dict[str, str]] = []
    for properties in ordered:
        access = key_of(properties.get("access"))
        sources = read_sources(
            [
                properties.get("sourceAddressPrefix"),
                *leaf_items(properties.get("sourceAddressPrefixes")),
            ],
            _AZURE_INTERNET,
            _AZURE_PRIVATE,
        )
        if access not in ("allow", "deny"):
            complete = False
            continue
        if access == "allow" and sources.narrowed:
            complete = False
        if not sources.families:
            continue
        named = [
            port
            for port in (
                properties.get("destinationPortRange"),
                *leaf_items(properties.get("destinationPortRanges")),
            )
            if isinstance(port, str) and port
        ]
        protocol = key_of(properties.get("protocol")) or "*"
        destination = _azure_destination(properties)
        if access == "deny" and not _azure_any_source_port(properties):
            continue
        if access == "allow" and not any(_span(port) is not None for port in named):
            complete = False
        if access == "deny":
            for family in sources.families:
                if destination != "any":
                    shadowed.add(family)
                    continue
                denied += [
                    (family, protocol, *span) for span in map(_span, named) if span is not None
                ]
            continue
        families = [family for family in sources.families if family not in shadowed]
        if destination == "part" or len(families) < len(sources.families):
            # To a private part of the network, or past a deny that names one.
            complete = False
        if destination == "part":
            continue
        for port in named:
            span = _span(port)
            family = next((f for f in families if not _azure_denied(denied, f, protocol, span)), "")
            if family:
                found.append(open_rule(protocol, ALL_PORTS if port == "*" else port, family))
    return found, complete


def _azure_denied(
    denied: Sequence[Tuple[str, str, int, int]],
    family: str,
    protocol: str,
    span: Optional[Tuple[int, int]],
) -> bool:
    """Whether a deny read earlier closes every port of ``span``."""
    if span is None:
        return False
    return any(
        family == denied_family
        and denied_protocol in ("*", protocol)
        and low <= span[0]
        and span[1] <= high
        for denied_family, denied_protocol, low, high in denied
    )


def _azure_public_access(properties: Mapping[str, Any]) -> Optional[bool]:
    """Whether a platform service's endpoint answers the whole internet: its
    public network access, narrowed by a firewall that denies by default. A
    firewall that denies by default and still lets address ranges in is not
    weighed: None."""
    access = properties.get("publicNetworkAccess") or leaf_at(
        properties, "network", "publicNetworkAccess"
    )
    acls = properties.get("networkAcls") or properties.get("networkRuleSet")
    default = leaf_at(acls, "defaultAction")
    if key_of(access) == "disabled":
        return False
    if key_of(default) == "deny":
        return None if leaf_items(leaf_at(acls, "ipRules")) else False
    if key_of(access) == "enabled" or key_of(default) == "allow":
        return True
    if leaf_at(properties, "apiServerAccessProfile", "enablePrivateCluster") is True:
        return False
    return None


def _azure_scale_set(properties: Mapping[str, Any]) -> Leaves:
    leaves: Leaves = {"role": ROLE_RESOURCE}
    groups: List[str] = []
    ruled_by: List[str] = []
    profile = leaf_at(properties, "virtualMachineProfile", "networkProfile")
    interfaces = leaf_at(profile, "networkInterfaceConfigurations")
    read = bool(leaf_items(interfaces)) and not leaf_cut(interfaces)
    for nic in leaf_items(interfaces):
        nsg = leaf_at(nic, "properties", "networkSecurityGroup", "id")
        if isinstance(nsg, str):
            ruled_by.append(nsg)
        configs = leaf_at(nic, "properties", "ipConfigurations")
        read = read and bool(leaf_items(configs)) and not leaf_cut(configs)
        for config in leaf_items(configs):
            subnet = leaf_at(config, "properties", "subnet", "id")
            if isinstance(subnet, str):
                groups.append(subnet)
            if is_mapping(leaf_at(config, "properties", "publicIPAddressConfiguration")):
                leaves["addressed"] = True
                leaves["label"] = "public IP address"
    # Closed only when its interfaces, where a public address would show, were read.
    leaves["closed"] = read
    leaves["groups"], leaves["ruled_by"] = groups, ruled_by
    return leaves


def _azure_interface(properties: Mapping[str, Any]) -> Leaves:
    machine = leaf_at(properties, "virtualMachine", "id")
    nsg = leaf_at(properties, "networkSecurityGroup", "id")
    configs = properties.get("ipConfigurations")
    return {
        "role": ROLE_ATTACHMENT,
        "fronts": [machine] if isinstance(machine, str) else [],
        "ruled_by": [nsg] if isinstance(nsg, str) else [],
        "groups": leaf_ids(configs, "properties", "subnet", "id"),
        "addressed": bool(leaf_ids(configs, "properties", "publicIPAddress", "id")),
        "closed": bool(leaf_items(configs)) and not leaf_cut(configs),
    }


def _azure_gateway(kind: str, properties: Mapping[str, Any]) -> Leaves:
    """A load balancer or an application gateway: the back ends it names by
    network interface, and whether it has others, named by address or by a pool
    of a scale set, that are not tied to a resource here."""
    fronts: List[str] = []
    pools = properties.get("backendAddressPools")
    nat_rules = properties.get("inboundNatRules")
    unread = (
        leaf_cut(pools)
        or leaf_cut(nat_rules)
        or bool(leaf_items(properties.get("inboundNatPools")))
    )
    for pool in leaf_items(pools):
        backends = leaf_at(pool, "properties", "backendIPConfigurations")
        unread = (
            unread
            or leaf_cut(backends)
            or bool(leaf_items(leaf_at(pool, "properties", "backendAddresses")))
        )
        fronts += [azure_parent(backend) for backend in leaf_ids(backends, "id")]
        for address in leaf_items(leaf_at(pool, "properties", "loadBalancerBackendAddresses")):
            if not leaf_at(address, "properties", "networkInterfaceIPConfiguration", "id"):
                unread = True
    for rule in leaf_items(nat_rules):
        backend = leaf_at(rule, "properties", "backendIPConfiguration", "id")
        if isinstance(backend, str):
            fronts.append(azure_parent(backend))
    frontends = properties.get("frontendIPConfigurations")
    return {
        "role": ROLE_ENTRY_POINT,
        # Its front ends, where a public address would show, were read.
        "closed": bool(leaf_items(frontends)) and not leaf_cut(frontends),
        "addressed": bool(leaf_ids(frontends, "properties", "publicIPAddress", "id")),
        "label": _AZURE_GATEWAYS[kind],
        "fronts": list(dict.fromkeys(fronts)),
        "proxy": kind in _AZURE_PROXIES,
        "targets_unread": unread,
    }


def _azure_address(properties: Mapping[str, Any]) -> Leaves:
    # The address itself, for the curated views alone (ADR 0076).
    held = public_address(properties.get("ipAddress"))
    address: Leaves = {"address": held} if held else {}
    attached = leaf_at(properties, "ipConfiguration", "id")
    if isinstance(attached, str) and attached:
        return {"role": ROLE_PUBLIC_ADDRESS, "fronts": [azure_parent(attached)], **address}
    if not any(name in properties for name in _AZURE_ADDRESS_EVIDENCE):
        return {}
    # Attached to nothing, or to a NAT gateway, which only sends traffic out.
    return {"role": ROLE_PUBLIC_ADDRESS, "fronts": [], **address}


def azure_leaves(resource_type: object, properties: object) -> Leaves:
    """What the Azure connector keeps of a resource's properties for exposure."""
    kind = key_of(resource_type)
    if not is_mapping(properties) or not properties:
        return {}
    if kind == "microsoft.network/publicipaddresses":
        return _azure_address(properties)
    if kind == "microsoft.network/networksecuritygroups":
        governs = [*leaf_ids(properties.get("subnets"), "id")]
        governs += [
            azure_parent(nic) for nic in leaf_ids(properties.get("networkInterfaces"), "id")
        ]
        rules, complete = _azure_rules(properties.get("securityRules"))
        return {
            "role": ROLE_RULE_SET,
            "governs": governs,
            "rules": rules,
            "rules_complete": complete,
        }
    if kind == "microsoft.network/networkinterfaces":
        return _azure_interface(properties)
    if kind in _AZURE_GATEWAYS:
        return _azure_gateway(kind, properties)
    if kind == "microsoft.compute/virtualmachines":
        interfaces = leaf_at(properties, "networkProfile", "networkInterfaces")
        needs = leaf_ids(interfaces, "id")
        if not needs or leaf_cut(interfaces):
            return {}
        # Closed only if each interface it names was read and holds no public address.
        return {"role": ROLE_RESOURCE, "closed": True, "needs": needs}
    if kind == "microsoft.compute/virtualmachinescalesets":
        return _azure_scale_set(properties)
    public = _azure_public_access(properties)
    if kind in _AZURE_UNREAD_ENTRY_POINTS:
        entry: Leaves = {
            "role": ROLE_ENTRY_POINT,
            "targets_unread": True,
            "label": _AZURE_UNREAD_ENTRY_POINTS[kind],
        }
        if public is not None:
            entry["public"] = public
        return entry
    if public is None:
        return {}
    leaves: Leaves = {"role": ROLE_RESOURCE, "public": public}
    if public:
        anonymous = properties.get("allowBlobPublicAccess") is True
        leaves["label"] = "public network access" + (
            ", anonymous blob access allowed" if anonymous else ""
        )
    return leaves
