"""What each cloud's inventory says of a resource's network, as plain leaves
(ADR 0049).

One pure function for each of AWS, Google Cloud and OCI (Azure has a module
of its own), taking what its connector already holds of a response and
returning the few leaves ``network_exposure.facts_of`` reads: the
resource's part on the way in, whether it states a public endpoint, what it
fronts, the networks it sits in and the rule sets that govern it. Nothing here
makes a request or follows a URL found in a payload, no secret is read, and no
address is kept but that of a public address resource (ADR 0076): a rule keeps
its ports and whether its source is the whole internet.

A leaf that closes a resource is written only on evidence: the part of the
document that would show a public address was there to read. A document that
is empty, cut short or not understood says nothing, and a rule whose source is
neither the whole internet nor private marks its rule set as not read whole.
An unexpected shape raises nothing.
"""

from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

from ardoq_sync.architecture.network_exposure_catalogue import (
    ROLE_ATTACHMENT,
    ROLE_ENTRY_POINT,
    ROLE_PUBLIC_ADDRESS,
    ROLE_RESOURCE,
    ROLE_RULE_SET,
)
from ardoq_sync.connectors.network_exposure import (
    ALL_PORTS,
    MAX_RULES,
    key_of,
    public_address,
)
from ardoq_sync.connectors.network_exposure_leaves import (
    ALL_PORTS_SPAN,
    Leaves,
    leaf_at,
    leaf_cut,
    leaf_ids,
    leaf_items,
    open_rule,
    read_sources,
)
from ardoq_sync.utils.json_types import is_json_array, is_mapping

# --- AWS -----------------------------------------------------------------

AWS_SECURITY_GROUP = "AWS::EC2::SecurityGroup"
AWS_API_GATEWAYS: Tuple[str, ...] = ("AWS::ApiGateway::RestApi", "AWS::ApiGatewayV2::Api")
# Listed only with exposure on: rule sets and the gateways that are entry points.
AWS_EXPOSURE_TYPES: Tuple[str, ...] = (AWS_SECURITY_GROUP, *AWS_API_GATEWAYS)
# Cloud Control lists these by identifier; what decides exposure needs a read.
AWS_EXPOSURE_DETAIL_TYPES = frozenset(AWS_EXPOSURE_TYPES)
_AWS_BLOCKS = ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets")
_AWS_ICMP = ("icmp", "icmpv6", "1", "58")
# Present on an instance whose network the handler returned.
_AWS_INSTANCE_EVIDENCE = ("PrivateIp", "PrivateIpAddress", "NetworkInterfaces", "SubnetId")


def _aws_ports(rule: Mapping[str, Any]) -> str:
    low, high = rule.get("FromPort"), rule.get("ToPort")
    if (
        not isinstance(low, int)
        or not isinstance(high, int)
        or low < 0
        or high < low
        or (low, high) == ALL_PORTS_SPAN
        or key_of(rule.get("IpProtocol")) in _AWS_ICMP
    ):
        return ALL_PORTS
    return str(low) if low == high else f"{low}-{high}"


def _aws_rules(ingress: object) -> Tuple[List[Dict[str, str]], bool]:
    """The rules open to the whole internet, and whether every rule was read and
    is open to nothing else of it. A prefix list is not read."""
    complete = is_json_array(ingress) and not leaf_cut(ingress, MAX_RULES)
    found: List[Dict[str, str]] = []
    for rule in leaf_items(ingress, MAX_RULES):
        if not is_mapping(rule):
            complete = False
            continue
        sources = read_sources([rule.get("CidrIp"), rule.get("CidrIpv6")])
        if sources.narrowed or rule.get("SourcePrefixListId"):
            complete = False
        protocol = rule.get("IpProtocol")
        for family in sources.families[:1]:
            found.append(
                open_rule(str(protocol) if protocol is not None else "", _aws_ports(rule), family)
            )
    return found, complete


def _aws_holds_ipv6(properties: object) -> bool:
    """Whether an instance, or one of its interfaces, states an IPv6 address."""
    count = leaf_at(properties, "Ipv6AddressCount")
    if isinstance(count, str):
        counted = count.strip() not in ("", "0")
    else:
        counted = isinstance(count, int) and not isinstance(count, bool) and count > 0
    return counted or bool(leaf_items(leaf_at(properties, "Ipv6Addresses")))


def _aws_instance(properties: Mapping[str, Any]) -> Leaves:
    groups = leaf_ids(properties.get("SecurityGroupIds"))
    interfaces = properties.get("NetworkInterfaces")
    addressed = bool(properties.get("PublicIp")) or _aws_holds_ipv6(properties)
    for interface in leaf_items(interfaces):
        groups += leaf_ids(leaf_at(interface, "GroupSet"))
        addressed = (
            addressed
            or _aws_holds_ipv6(interface)
            or leaf_at(interface, "AssociatePublicIpAddress") in (True, "true")
        )
    if not addressed and not any(properties.get(name) for name in _AWS_INSTANCE_EVIDENCE):
        # Nothing of its network came back: not a word on it.
        return {}
    # Never closed, and never closed by its rules alone: the document holds the
    # interfaces the instance was launched with, not one attached since, and
    # says nothing of an IPv6 address its subnet assigned.
    return {
        "role": ROLE_RESOURCE,
        "addressed": addressed,
        "label": "public IP address" if addressed else "",
        "ruled_by": groups,
        "rules_complete": False,
    }


def _aws_api(kind: str, properties: Mapping[str, Any]) -> Leaves:
    # What an API calls is its integrations, which are not read.
    leaves: Leaves = {"role": ROLE_ENTRY_POINT, "targets_unread": True, "label": "API gateway"}
    if kind == "AWS-ApiGateway-RestApi":
        types = {
            key_of(name)
            for name in leaf_items(leaf_at(properties, "EndpointConfiguration", "Types"))
        }
        types.discard("")
        if types == {"private"}:
            return {"role": ROLE_ENTRY_POINT, "public": False}
        if types:
            leaves["public"] = True
        return leaves
    # A custom domain may still answer a disabled endpoint; nothing read says.
    if properties.get("ProtocolType") and properties.get("DisableExecuteApiEndpoint") is not True:
        leaves["public"] = True
    return leaves


def aws_leaves(resource_type: str, properties: Mapping[str, Any]) -> Leaves:
    """What the AWS connector keeps of a resource's properties for exposure;
    ``resource_type`` as the connector writes it, with ``-`` for ``::``."""
    kind = resource_type.replace("::", "-")
    if kind == "AWS-EC2-SecurityGroup":
        rules, complete = _aws_rules(properties.get("SecurityGroupIngress"))
        return {
            "role": ROLE_RULE_SET,
            "keys": [properties.get("GroupId"), properties.get("Id")],
            "rules": rules,
            "rules_complete": complete,
        }
    if kind == "AWS-EC2-Instance":
        return _aws_instance(properties)
    if kind == "AWS-RDS-DBInstance":
        public = properties.get("PubliclyAccessible")
        if public is not True:
            return {"role": ROLE_RESOURCE, "public": False} if public is False else {}
        return {
            "role": ROLE_RESOURCE,
            "addressed": True,
            "label": "publicly accessible endpoint",
            "ruled_by": leaf_ids(properties.get("VPCSecurityGroups")),
        }
    if kind == "AWS-ElasticLoadBalancingV2-LoadBalancer":
        scheme = key_of(properties.get("Scheme"))
        if scheme != "internet-facing":
            # Unsaid, it may be open, and what it passes traffic to is not read.
            return (
                {"role": ROLE_ENTRY_POINT, "public": False}
                if scheme == "internal"
                else {"role": ROLE_ENTRY_POINT, "targets_unread": True}
            )
        return {
            "role": ROLE_ENTRY_POINT,
            "addressed": True,
            "label": "internet-facing load balancer",
            "ruled_by": leaf_ids(properties.get("SecurityGroups")),
            # Its target groups are not read: what it fronts cannot be closed.
            "targets_unread": True,
        }
    if kind == "AWS-S3-Bucket":
        blocks = properties.get("PublicAccessBlockConfiguration")
        blocked = is_mapping(blocks) and all(blocks.get(name) is True for name in _AWS_BLOCKS)
        # Without every block on, a policy or an ACL nobody read may open it.
        return {"role": ROLE_RESOURCE, "public": False} if blocked else {}
    if kind in ("AWS-ApiGateway-RestApi", "AWS-ApiGatewayV2-Api"):
        return _aws_api(kind, properties)
    return {}


# --- Google Cloud --------------------------------------------------------

# The fields of the resource document Cloud Asset already returns that say
# something of exposure; every other field is dropped as each page arrives.
GCP_FIELDS: Tuple[str, ...] = (
    "direction",
    "disabled",
    "sourceRanges",
    "allowed",
    "network",
    "targetTags",
    "targetServiceAccounts",
    "networkInterfaces",
    "tags",
    "loadBalancingScheme",
    "addressType",
    # Of an external address alone, for the curated views (ADR 0076).
    "address",
    "status",
    "users",
    "settings",
    "iamConfiguration",
    "privateClusterConfig",
)
_GCP_FIREWALL = "compute.googleapis.com/firewall"
_GCP_TYPES = {
    _GCP_FIREWALL,
    "compute.googleapis.com/instance",
    "compute.googleapis.com/forwardingrule",
    "compute.googleapis.com/globalforwardingrule",
    "compute.googleapis.com/address",
    "compute.googleapis.com/globaladdress",
    "sqladmin.googleapis.com/instance",
    "storage.googleapis.com/bucket",
    "container.googleapis.com/cluster",
}
_GCP_EXTERNAL = ("external", "external_managed")


def gcp_key(name: object) -> str:
    """A Google Cloud resource by its path from ``projects/``: a Cloud Asset full
    name and a self link name one resource two ways."""
    key = key_of(name)
    cut = key.find("/projects/")
    return key[cut + 1 :] if cut >= 0 else key


def _gcp_tag_group(network: str, tag: object) -> str:
    return f"{network}#tag:{key_of(tag)}"


def _gcp_firewall(document: Mapping[str, Any]) -> Leaves:
    leaves: Leaves = {"role": ROLE_RULE_SET}
    network = gcp_key(document.get("network"))
    if not network:
        # A rule that does not say its network may govern any instance.
        return {"role": ROLE_RULE_SET, "unplaced": True}
    tags = leaf_ids(document.get("targetTags"))
    by_account = bool(leaf_items(document.get("targetServiceAccounts")))
    leaves["governs"] = [_gcp_tag_group(network, tag) for tag in tags] if tags else [network]
    ranges = document.get("sourceRanges")
    allowed_protocols = document.get("allowed")
    sources = read_sources(leaf_items(ranges))
    complete = not (sources.narrowed or leaf_cut(ranges) or leaf_cut(allowed_protocols))
    rules: List[Dict[str, str]] = []
    ingress = key_of(document.get("direction")) in ("", "ingress")
    if not ingress or document.get("disabled") is True:
        leaves["rules"] = []
        return leaves
    for allowed in leaf_items(allowed_protocols):
        protocol = leaf_at(allowed, "IPProtocol")
        ports = leaf_at(allowed, "ports")
        complete = complete and not leaf_cut(ports)
        for port in leaf_ids(ports) or [ALL_PORTS]:
            for family in sources.families[:1]:
                rules.append(open_rule(protocol if isinstance(protocol, str) else "", port, family))
    if by_account and rules:
        # Which instances run as an account is not read: the rule may open any
        # instance of the network, and none can be said to be closed.
        leaves["governs"], rules, complete = [network], [], False
    leaves["rules"] = rules[:MAX_RULES]
    leaves["rules_complete"] = complete and len(rules) <= MAX_RULES
    return leaves


def _gcp_project(name: object) -> str:
    """The project a resource name or URL is of, or nothing."""
    parts = key_of(name).split("/")
    return parts[parts.index("projects") + 1] if "projects" in parts[:-1] else ""


def _gcp_instance(document: Mapping[str, Any], name: object = None) -> Leaves:
    interfaces = document.get("networkInterfaces")
    if not leaf_items(interfaces):
        # No interface came back: not a word on whether it holds an address.
        return {}
    groups: List[str] = []
    addressed = False
    project = _gcp_project(name)
    # A network of another project is a Shared VPC: what fronts the instance may
    # live in a project this tree does not hold. So may it when nothing says
    # which project the instance or its network is of.
    own_network = bool(project)
    tags = leaf_ids(leaf_at(document, "tags", "items"))
    for interface in leaf_items(interfaces):
        network = gcp_key(leaf_at(interface, "network"))
        own_network = own_network and _gcp_project(network) == project
        if network:
            groups.append(network)
            groups += [_gcp_tag_group(network, tag) for tag in tags]
        addressed = (
            addressed
            or bool(leaf_items(leaf_at(interface, "accessConfigs")))
            or bool(leaf_items(leaf_at(interface, "ipv6AccessConfigs")))
        )
    return {
        "role": ROLE_RESOURCE,
        "closed": own_network and not addressed and not leaf_cut(interfaces),
        "addressed": addressed,
        "label": "external IP address" if addressed else "",
        "groups": groups,
        # Firewall policies of the network, the folder and the organization are
        # not read, so no instance with an address is closed on these rules alone.
        "rules_complete": False,
    }


def _gcp_address(document: Mapping[str, Any]) -> Leaves:
    if key_of(document.get("addressType")) != "external":
        return {}
    users = [gcp_key(user) for user in leaf_ids(document.get("users"))]
    reserved = key_of(document.get("status")) == "reserved"
    # The address itself, for the curated views alone (ADR 0076).
    held = public_address(document.get("address"))
    return {
        "role": ROLE_PUBLIC_ADDRESS,
        "fronts": users,
        # In use, or not saying, without naming what uses it.
        "targets_unread": not users and not reserved,
        **({"address": held} if held else {}),
    }


def _gcp_sql(document: Mapping[str, Any]) -> Leaves:
    configuration = leaf_at(document, "settings", "ipConfiguration")
    enabled = leaf_at(configuration, "ipv4Enabled")
    if enabled is False:
        return {"role": ROLE_RESOURCE, "public": False}
    networks = leaf_at(configuration, "authorizedNetworks")
    if enabled is not True or leaf_cut(networks):
        return {}
    if read_sources(leaf_ids(networks, "value")).families:
        return {
            "role": ROLE_RESOURCE,
            "public": True,
            "label": "public IP address open to every network",
        }
    # A public address open to some networks, or to the authenticated connector
    # alone: neither open to the whole internet nor closed to it.
    return {"role": ROLE_RESOURCE}


def gcp_leaves(asset_type: object, document: object, name: object = None) -> Leaves:
    """What the GCP connector keeps of a resource document for exposure;
    ``name`` is the asset's full name, which says which project it is of."""
    kind = key_of(asset_type)
    if kind not in _GCP_TYPES:
        return {}
    if not is_mapping(document) or not document:
        return {"role": ROLE_RULE_SET, "unplaced": True} if kind == _GCP_FIREWALL else {}
    if kind == _GCP_FIREWALL:
        return _gcp_firewall(document)
    if kind == "compute.googleapis.com/instance":
        return _gcp_instance(document, name)
    if kind.endswith("forwardingrule"):
        scheme = key_of(document.get("loadBalancingScheme"))
        if scheme and scheme not in _GCP_EXTERNAL:
            return {"role": ROLE_ENTRY_POINT, "public": False}
        # Its target is not read: what it fronts cannot be said to be closed.
        entry: Leaves = {"role": ROLE_ENTRY_POINT, "targets_unread": True}
        if scheme:
            entry.update(public=True, label="external load balancer")
        return entry
    if kind.endswith("address"):
        return _gcp_address(document)
    if kind == "sqladmin.googleapis.com/instance":
        return _gcp_sql(document)
    if kind == "storage.googleapis.com/bucket":
        prevention = key_of(leaf_at(document, "iamConfiguration", "publicAccessPrevention"))
        # Without prevention enforced, an access grant nobody read may open it.
        return {"role": ROLE_RESOURCE, "public": False} if prevention == "enforced" else {}
    private = leaf_at(document, "privateClusterConfig", "enablePrivateEndpoint")
    return {"role": ROLE_RESOURCE, "public": False} if private is True else {}


# --- OCI -----------------------------------------------------------------

# The types whose additional fields resource search is asked for, each with one
# more query of the same search; every other type says nothing of exposure.
OCI_DETAIL_TYPES: Tuple[str, ...] = ("instance", "vnic", "subnet", "securitylist", "bucket")
OCI_QUERY = "query {type} resources return allAdditionalFields"
OCI_NETWORK_SECURITY_GROUP = "NetworkSecurityGroup"
# Entry points whose back ends search does not return.
OCI_UNREAD_ENTRY_POINTS = ("loadbalancer", "networkloadbalancer", "apigateway")
_OCI_PROTOCOLS = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6", "all": "all"}
_OCI_PUBLIC_BUCKETS = ("objectread", "objectreadwithoutlist")
_OCI_CLOSED_BUCKET = "nopublicaccess"

OciOwners = Dict[Tuple[str, str], str]
# The additional fields that hold an instance's and a VNIC's IPv6 addresses.
_OCI_INSTANCE_IPV6 = "attachedIpV6Vnics"
_OCI_VNIC_IPV6 = "assignedIpV6Addresses"


def _oci_place(compartment: object, vnic: object) -> Optional[Tuple[str, str]]:
    """Where a VNIC is, as both an instance and the VNIC itself name it: its
    compartment and its private address."""
    address = leaf_at(vnic, "privateIp")
    if not isinstance(address, str) or not address:
        return None
    return key_of(leaf_at(vnic, "compartmentId")) or key_of(compartment), address


def oci_owners(
    instances: Iterable[Tuple[str, object, object]],
    vnics: Iterable[Tuple[object, object]] = (),
) -> OciOwners:
    """Which instance holds each private address, from ``(identifier,
    compartment, additional fields)`` of every instance. Search ties a VNIC to
    its instance by nothing else. The index lives for one fetch and is never
    written: no address, and nothing derived from one, is kept on a record.

    An address names no instance when two instances hold it, or when two of
    ``vnics`` (``(compartment, additional fields)`` of every VNIC) do: two
    networks of a compartment may use the same private range, and nothing read
    says which VNIC is whose."""
    owners: OciOwners = {}
    twice: Set[Tuple[str, str]] = set()
    for identifier, compartment, details in instances:
        for vnic in leaf_items(leaf_at(details, "attachedVnics")):
            place = _oci_place(compartment, vnic)
            if place is not None and owners.setdefault(place, identifier) != identifier:
                twice.add(place)
    seen: Set[Tuple[str, str]] = set()
    for compartment, details in vnics:
        place = _oci_place(compartment, details)
        if place is None:
            continue
        if place in seen:
            twice.add(place)
        seen.add(place)
    for place in twice:
        owners.pop(place, None)
    return owners


def oci_owner(owners: Mapping[Tuple[str, str], str], compartment: object, details: object) -> str:
    """The instance the VNIC with these additional fields belongs to, or nothing."""
    place = _oci_place(compartment, details)
    return owners.get(place, "") if place is not None else ""


def _oci_ports(rule: Mapping[str, Any], protocol: str) -> str:
    options = rule.get("tcpOptions") if protocol == "tcp" else rule.get("udpOptions")
    low = leaf_at(options, "destinationPortRange", "min")
    high = leaf_at(options, "destinationPortRange", "max")
    if not isinstance(low, int) or not isinstance(high, int):
        return ALL_PORTS
    return str(low) if low == high else f"{low}-{high}"


def _oci_rules(ingress: object) -> Tuple[List[Dict[str, str]], bool]:
    complete = is_json_array(ingress) and not leaf_cut(ingress, MAX_RULES)
    found: List[Dict[str, str]] = []
    for rule in leaf_items(ingress, MAX_RULES):
        if not is_mapping(rule):
            complete = False
            continue
        sources = read_sources([rule.get("source")])
        if sources.narrowed or not rule.get("source"):
            # A service's ranges, part of the internet, or no source at all.
            complete = False
        protocol = _OCI_PROTOCOLS.get(key_of(rule.get("protocol")), key_of(rule.get("protocol")))
        for family in sources.families[:1]:
            found.append(open_rule(protocol, _oci_ports(rule, protocol), family))
    return found, complete


def oci_leaves(
    resource_type: object, details: object, rules_complete: bool = True, owner: str = ""
) -> Leaves:
    """What the OCI connector keeps of a search result's additional fields for
    exposure. ``rules_complete`` is False where the tenancy holds network security
    groups, whose rules search does not return; ``owner`` is the instance a VNIC
    belongs to, where the fetch found it."""
    kind = key_of(resource_type)
    if kind in OCI_UNREAD_ENTRY_POINTS:
        # Whether it is public and what it fronts are both unread.
        return {"role": ROLE_ENTRY_POINT, "targets_unread": True}
    if not is_mapping(details) or not details:
        return {}
    if kind == "securitylist":
        rules, complete = _oci_rules(details.get("ingressSecurityRules"))
        return {"role": ROLE_RULE_SET, "rules": rules, "rules_complete": complete}
    if kind == "subnet":
        return {"role": ROLE_ATTACHMENT, "ruled_by": leaf_ids(details.get("securityListIds"))}
    if kind == "vnic":
        subnet = details.get("subnetId")
        return {
            "role": ROLE_ATTACHMENT,
            "fronts": [owner] if owner else [],
            # Nothing ties it to an instance: any instance may be behind it.
            "targets_unread": not owner,
            "groups": [subnet] if isinstance(subnet, str) else [],
            "addressed": bool(details.get("publicIp")) or bool(details.get(_OCI_VNIC_IPV6)),
            "rules_complete": rules_complete,
        }
    if kind == "instance":
        attached = details.get("attachedVnics")
        vnics = [vnic for vnic in leaf_items(attached) if is_mapping(vnic)]
        if not vnics:
            # No VNIC came back: not a word on whether it holds an address.
            return {}
        addressed = any(vnic.get("publicIp") for vnic in vnics)
        # The address is its VNIC's to hold, and so are the rules that govern it:
        # the instance is judged through the VNICs tied to it, all of them.
        return {
            "role": ROLE_RESOURCE,
            "closed": not (addressed or details.get(_OCI_INSTANCE_IPV6) or leaf_cut(attached)),
            "expects": len(vnics),
            "label": "public IP address" if addressed else "",
            "rules_complete": rules_complete,
        }
    if kind == "bucket":
        access = key_of(details.get("publicAccessType"))
        if access in _OCI_PUBLIC_BUCKETS:
            return {"role": ROLE_RESOURCE, "public": True, "label": "public bucket"}
        return {"role": ROLE_RESOURCE, "public": False} if access == _OCI_CLOSED_BUCKET else {}
    return {}
