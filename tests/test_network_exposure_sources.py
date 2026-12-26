"""What each cloud's inventory says of a resource's network (ADR 0049).

A leaf that closes a resource is written only on evidence. Each cloud is tried
with its whole document, with an empty one and with one cut short: the last two
say nothing, so the resource is Unknown and never Not exposed. The payloads are
shaped as the four clouds answered on 2026-12-18.
"""

import json
import re
import unittest
from typing import Any, Dict, List, Mapping, Optional, Tuple

from ardoq_sync.architecture.network_exposure_catalogue import (
    EXPOSED,
    NOT_EXPOSED,
    ROLE_ATTACHMENT,
    ROLE_ENTRY_POINT,
    ROLE_PUBLIC_ADDRESS,
    ROLE_RESOURCE,
    ROLE_RULE_SET,
    UNKNOWN,
)
from ardoq_sync.connectors import network_exposure as nx
from ardoq_sync.connectors.network_exposure_azure import azure_leaves, azure_parent
from ardoq_sync.connectors.network_exposure_sources import (
    AWS_API_GATEWAYS,
    AWS_EXPOSURE_DETAIL_TYPES,
    AWS_EXPOSURE_TYPES,
    GCP_FIELDS,
    OCI_DETAIL_TYPES,
    OCI_QUERY,
    aws_leaves,
    gcp_key,
    gcp_leaves,
    oci_leaves,
    oci_owner,
    oci_owners,
)
from ardoq_sync.models import ResourceNode

ADDRESS = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b(?!/0)")
SUB = "/subscriptions/s/resourceGroups/rg/providers"
VM = f"{SUB}/Microsoft.Compute/virtualMachines/vm"
NIC = f"{SUB}/Microsoft.Network/networkInterfaces/nic"
NSG = f"{SUB}/Microsoft.Network/networkSecurityGroups/nsg"
PIP = f"{SUB}/Microsoft.Network/publicIPAddresses/pip"
SUBNET = f"{SUB}/Microsoft.Network/virtualNetworks/v/subnets/a"
GATEWAY = f"{SUB}/Microsoft.Network/applicationGateways/gw"
BALANCER = f"{SUB}/Microsoft.Network/loadBalancers/lb"
NETWORK = "https://www.googleapis.com/compute/v1/projects/p/global/networks/n"
NETWORK_KEY = "projects/p/global/networks/n"

# (name, leaves, the key other resources know it by).
Item = Tuple[str, Mapping[str, Any], str]


def states(*items: Item, entry_points_read: bool = True) -> Dict[str, Any]:
    """Each resource's state after the tree of ``items`` is judged."""
    nodes = [ResourceNode(id="root", name="root", depth=0, source="X")]
    assessment = nx.Assessment(True)
    if not entry_points_read:
        assessment.entry_points_unread()
    for name, leaves, key in items:
        nodes.append(ResourceNode(id=name, name=name, depth=2, source="X", parent_id="root"))
        assessment.note(name, leaves, key)
    assessment.finish(nodes, "root", "X")
    return {node.name: node.extra_fields.get("internet_exposure") for node in nodes}


def nsg_rule(order: int, access: str = "Allow", **properties: Any) -> Dict[str, Any]:
    return {
        "properties": {
            "direction": "Inbound",
            "access": access,
            "protocol": "Tcp",
            "priority": order,
            "sourceAddressPrefix": "Internet",
            "destinationAddressPrefix": "*",
            "destinationPortRange": "443",
            **properties,
        }
    }


def nsg(*rules: Dict[str, Any]) -> Dict[str, Any]:
    return azure_leaves(
        "Microsoft.Network/networkSecurityGroups",
        {"securityRules": list(rules), "networkInterfaces": [{"id": NIC}]},
    )


def open_rule(ports: str, source: str = "0.0.0.0/0") -> Dict[str, str]:
    return {"ports": ports, "source": source}


def interface(public: bool = False, **more: Any) -> Dict[str, Any]:
    config: Dict[str, Any] = {"subnet": {"id": SUBNET}}
    if public:
        config["publicIPAddress"] = {"id": PIP}
    return {
        "virtualMachine": {"id": VM},
        "networkSecurityGroup": {"id": NSG},
        "ipConfigurations": [{"properties": config}],
        **more,
    }


def machine(*rules: Dict[str, Any], public: bool = True) -> List[Item]:
    """A virtual machine, its interface, the interface's security group and,
    when ``public``, a public address on the interface."""
    items: List[Item] = [
        (
            "vm",
            azure_leaves(
                "Microsoft.Compute/virtualMachines",
                {"networkProfile": {"networkInterfaces": [{"id": NIC}]}},
            ),
            VM,
        ),
        ("nic", azure_leaves("Microsoft.Network/networkInterfaces", interface(public)), NIC),
        ("nsg", nsg(*rules), NSG),
    ]
    if public:
        address = {"ipConfiguration": {"id": f"{NIC}/ipConfigurations/c1"}}
        items.append(("pip", azure_leaves("Microsoft.Network/publicIPAddresses", address), PIP))
    return items


class AzureRulesTest(unittest.TestCase):
    def test_rules_open_to_the_whole_internet_are_kept_with_their_ports(self) -> None:
        leaves = nsg(
            nsg_rule(500, destinationPortRange="", destinationPortRanges=["80", "443"]),
            nsg_rule(510, sourceAddressPrefix="*", destinationPortRange="*", protocol="*"),
            nsg_rule(520, sourceAddressPrefix="::/0", destinationPortRange="22"),
            nsg_rule(530, sourceAddressPrefix="10.0.0.0/8", destinationPortRange="3389"),
            nsg_rule(540, sourceAddressPrefix="VirtualNetwork", destinationPortRange="1433"),
            nsg_rule(550, direction="Outbound", destinationPortRange="*"),
            nsg_rule(560, sourceAddressPrefix="", sourceAddressPrefixes=["0.0.0.0/0"]),
        )
        self.assertEqual(leaves["role"], ROLE_RULE_SET)
        self.assertEqual(leaves["governs"], [NIC.lower()])
        self.assertEqual(
            leaves["rules"],
            [
                open_rule("tcp/80"),
                open_rule("tcp/443"),
                open_rule("all"),
                open_rule("tcp/22", "::/0"),
                open_rule("tcp/443"),
            ],
        )
        self.assertIs(leaves["rules_complete"], True)

    def test_every_rule_is_weighed_in_priority_order_however_many(self) -> None:
        private = [
            nsg_rule(100 + n, sourceAddressPrefix="10.0.0.0/8", destinationPortRange="80")
            for n in range(700)
        ]
        last = nsg_rule(4000, destinationPortRange="3389")
        for rules in ([*private, last], [last, *private]):
            leaves = nsg(*rules)
            self.assertEqual(leaves["rules"], [open_rule("tcp/3389")])
            self.assertIs(leaves["rules_complete"], True)
            self.assertEqual(states(*machine(*rules))["vm"], EXPOSED)
        # A deny placed last in the array and first in priority still comes first.
        closed = [last, nsg_rule(50, "Deny", destinationPortRange="*", protocol="*")]
        self.assertEqual(nsg(*closed)["rules"], [])
        self.assertEqual(states(*machine(*closed))["vm"], NOT_EXPOSED)

    def test_more_rules_than_are_read_leave_the_rule_set_unread(self) -> None:
        private = [
            nsg_rule(100 + n, sourceAddressPrefix="10.0.0.0/8", destinationPortRange="80")
            for n in range(1001)
        ]
        leaves = nsg(*private)
        self.assertEqual(leaves["rules"], [])
        self.assertIs(leaves["rules_complete"], False)
        self.assertEqual(states(*machine(*private))["vm"], UNKNOWN)

    def test_a_deny_closes_only_what_it_covers(self) -> None:
        everything: Dict[str, Any] = {"destinationPortRange": "*", "protocol": "*"}
        cases: List[Tuple[str, List[Dict[str, Any]], List[Dict[str, str]], bool, str]] = [
            (
                "every destination, both families",
                [nsg_rule(100, "Deny", **everything), nsg_rule(200)],
                [],
                True,
                NOT_EXPOSED,
            ),
            (
                "one destination only",
                [
                    nsg_rule(100, "Deny", destinationAddressPrefix="10.0.9.9", **everything),
                    nsg_rule(200),
                ],
                [],
                False,
                UNKNOWN,
            ),
            (
                "the virtual network only",
                [
                    nsg_rule(100, "Deny", destinationAddressPrefix="VirtualNetwork", **everything),
                    nsg_rule(200),
                ],
                [],
                False,
                UNKNOWN,
            ),
            (
                "an application security group only",
                [
                    nsg_rule(
                        100,
                        "Deny",
                        destinationAddressPrefix="",
                        destinationApplicationSecurityGroups=[{"id": "/asg"}],
                        **everything,
                    ),
                    nsg_rule(200),
                ],
                [],
                False,
                UNKNOWN,
            ),
            (
                "IPv6 only, then IPv4 allowed",
                [
                    nsg_rule(100, "Deny", sourceAddressPrefix="::/0", **everything),
                    nsg_rule(200, sourceAddressPrefix="0.0.0.0/0", destinationPortRange="22"),
                ],
                [open_rule("tcp/22")],
                True,
                EXPOSED,
            ),
            (
                "IPv4 only, then both allowed",
                [
                    nsg_rule(100, "Deny", sourceAddressPrefix="0.0.0.0/0", **everything),
                    nsg_rule(200),
                ],
                [open_rule("tcp/443", "::/0")],
                True,
                EXPOSED,
            ),
            (
                "one port, another allowed",
                [nsg_rule(100, "Deny", destinationPortRange="22", protocol="*"), nsg_rule(200)],
                [open_rule("tcp/443")],
                True,
                EXPOSED,
            ),
            (
                "a range that covers the port allowed",
                [
                    nsg_rule(100, "Deny", destinationPortRange="400-500", protocol="*"),
                    nsg_rule(200),
                ],
                [],
                True,
                NOT_EXPOSED,
            ),
            (
                "another protocol",
                [nsg_rule(100, "Deny", destinationPortRange="*", protocol="Udp"), nsg_rule(200)],
                [open_rule("tcp/443")],
                True,
                EXPOSED,
            ),
            (
                "a port that is not a number",
                [nsg_rule(100, "Deny", destinationPortRange="http", protocol="*"), nsg_rule(200)],
                [open_rule("tcp/443")],
                True,
                EXPOSED,
            ),
            (
                "part of the internet",
                [nsg_rule(100, "Deny", sourceAddressPrefix="203.0.113.0/24", **everything)],
                [],
                True,
                NOT_EXPOSED,
            ),
        ]
        for name, rules, kept, complete, expected in cases:
            with self.subTest(deny=name):
                leaves = nsg(*rules)
                self.assertEqual(leaves["rules"], kept)
                self.assertIs(leaves["rules_complete"], complete)
                self.assertEqual(states(*machine(*rules))["vm"], expected)

    def test_a_deny_that_names_source_ports_closes_nothing(self) -> None:
        # Traffic from any other port passes it, so the allow after it stands.
        allow = nsg_rule(200, destinationPortRange="22")
        limited: List[Dict[str, Any]] = [
            {"sourcePortRange": "1024-65535"},
            {"sourcePortRange": "", "sourcePortRanges": ["80", "443"]},
        ]
        for ports in limited:
            with self.subTest(ports=ports):
                leaves = nsg(nsg_rule(100, "Deny", destinationPortRange="*", **ports), allow)
                self.assertEqual(leaves["rules"], [open_rule("tcp/22")])
                self.assertEqual(states(*machine(), ("nsg", leaves, NSG))["vm"], EXPOSED)
        whole: List[Dict[str, Any]] = [
            {},
            {"sourcePortRange": "*"},
            {"sourcePortRange": "0-65535"},
            {"sourcePortRanges": ["80", "*"]},
        ]
        for ports in whole:
            with self.subTest(ports=ports):
                leaves = nsg(nsg_rule(100, "Deny", destinationPortRange="*", **ports), allow)
                self.assertEqual((leaves["rules"], leaves["rules_complete"]), ([], True))
        # An allow from some source ports is still an allow from the internet.
        from_port = nsg(nsg_rule(100, sourcePortRange="443", destinationPortRange="22"))
        self.assertEqual(from_port["rules"], [open_rule("tcp/22")])

    def test_an_allow_that_names_no_port_leaves_the_rule_set_unread(self) -> None:
        unnamed: List[Dict[str, Any]] = [
            {"destinationPortRange": ""},
            {"destinationPortRange": None, "destinationPortRanges": []},
        ]
        for ports in unnamed:
            with self.subTest(ports=ports):
                leaves = nsg(nsg_rule(100, **ports))
                self.assertEqual((leaves["rules"], leaves["rules_complete"]), ([], False))
                found = states(*machine()[:2], ("nsg", leaves, NSG))
                self.assertEqual(found["vm"], UNKNOWN)
        # A private source that names no port opens nothing and hides nothing.
        private = nsg(nsg_rule(100, sourceAddressPrefix="10.0.0.0/8", destinationPortRange=""))
        self.assertEqual((private["rules"], private["rules_complete"]), ([], True))

    def test_two_rules_at_one_priority_leave_the_rule_set_unread(self) -> None:
        # Azure gives each inbound rule its own priority; which of two is weighed
        # first is not said, so neither order is taken.
        allow = nsg_rule(100, sourceAddressPrefix="*", destinationPortRange="22")
        deny = nsg_rule(100, "Deny", sourceAddressPrefix="*", destinationPortRange="*")
        for name, rules in (("allow first", [allow, deny]), ("deny first", [deny, allow])):
            with self.subTest(order=name):
                self.assertIs(nsg(*rules)["rules_complete"], False)
                found = states(*machine()[:2], ("nsg", nsg(*rules), NSG))
                self.assertNotEqual(found["vm"], NOT_EXPOSED)
        # An outbound rule at the same priority is another direction's.
        outbound = nsg_rule(100, direction="Outbound")
        self.assertIs(nsg(allow, outbound)["rules_complete"], True)

    def test_a_source_or_destination_that_is_part_of_something_is_not_closed(self) -> None:
        cases: List[Tuple[str, List[Dict[str, Any]], List[Dict[str, str]]]] = [
            (
                "two halves of the internet",
                [
                    nsg_rule(100, sourceAddressPrefix="0.0.0.0/1"),
                    nsg_rule(110, sourceAddressPrefix="128.0.0.0/1"),
                ],
                [],
            ),
            ("a public range", [nsg_rule(100, sourceAddressPrefix="203.0.113.0/24")], []),
            ("a service tag", [nsg_rule(100, sourceAddressPrefix="AzureFrontDoor.Backend")], []),
            (
                "the internet and a public range",
                [
                    nsg_rule(
                        100, sourceAddressPrefix="", sourceAddressPrefixes=["*", "198.51.100.7"]
                    )
                ],
                [open_rule("tcp/443")],
            ),
            ("one private destination", [nsg_rule(100, destinationAddressPrefix="10.0.0.4")], []),
            (
                "a private and a public destination",
                [
                    nsg_rule(
                        100,
                        destinationAddressPrefix="",
                        destinationAddressPrefixes=["10.0.0.4", "203.0.113.7"],
                    )
                ],
                [],
            ),
            ("a destination by tag", [nsg_rule(100, destinationAddressPrefix="Storage")], []),
            ("an access that is neither", [nsg_rule(100, "Audit")], []),
            ("a rule without properties", [{"name": "odd"}], []),
            ("a direction that is neither", [nsg_rule(100, direction="Sideways")], []),
            ("a priority that is no number", [nsg_rule(100, **{"priority": "first"})], []),
        ]
        for name, rules, kept in cases:
            with self.subTest(source=name):
                leaves = nsg(*rules)
                self.assertEqual(leaves["rules"], kept)
                self.assertIs(leaves["rules_complete"], False)
                expected = EXPOSED if kept else UNKNOWN
                self.assertEqual(states(*machine(*rules))["vm"], expected)

    def test_a_rule_to_a_public_front_end_opens_what_is_behind_it(self) -> None:
        # As a managed cluster writes them: the load balancer passes traffic on
        # with its public address still the destination, and the rule names it.
        rules = [
            nsg_rule(500, destinationAddressPrefix="203.0.113.7", destinationPortRange="80"),
            nsg_rule(
                501,
                destinationAddressPrefix="",
                destinationAddressPrefixes=["203.0.113.7", "2001:db8::7"],
            ),
        ]
        leaves = nsg(*rules)
        self.assertEqual(leaves["rules"], [open_rule("tcp/80"), open_rule("tcp/443")])
        self.assertIs(leaves["rules_complete"], True)
        self.assertIsNone(ADDRESS.search(json.dumps(leaves)))
        self.assertEqual(states(*machine(*rules))["vm"], EXPOSED)
        # A deny that names such an address cannot be weighed for one resource.
        denied = nsg_rule(
            400, "Deny", destinationAddressPrefix="203.0.113.7", destinationPortRange="*"
        )
        self.assertEqual(nsg(denied, *rules)["rules"], [])
        self.assertEqual(states(*machine(denied, *rules))["vm"], UNKNOWN)

    def test_a_whole_family_is_the_whole_family_however_it_is_written(self) -> None:
        for written, family in (
            ("0.0.0.0/0", "0.0.0.0/0"),
            ("0.0.0.0/0.0.0.0", "0.0.0.0/0"),
            (" 0.0.0.0/0 ", "0.0.0.0/0"),
            ("0::/0", "::/0"),
            ("0:0:0:0:0:0:0:0/0", "::/0"),
            ("::/0", "::/0"),
        ):
            with self.subTest(written=written):
                leaves = nsg(nsg_rule(100, sourceAddressPrefix=written))
                self.assertEqual(leaves["rules"], [open_rule("tcp/443", family)])
                self.assertIs(leaves["rules_complete"], True)

    def test_a_security_group_whose_rules_did_not_come_back_is_unread(self) -> None:
        leaves = azure_leaves(
            "Microsoft.Network/networkSecurityGroups", {"networkInterfaces": [{"id": NIC}]}
        )
        self.assertEqual(leaves["rules"], [])
        self.assertIs(leaves["rules_complete"], False)
        # A destination left unsaid opens what it says; it closes nothing.
        unsaid = nsg_rule(100)
        del unsaid["properties"]["destinationAddressPrefix"]
        self.assertEqual(nsg(unsaid)["rules"], [open_rule("tcp/443")])
        # A port that is no number is kept as written; no deny is taken to cover it.
        named = [nsg_rule(50, "Deny", protocol="*"), nsg_rule(100, destinationPortRange="http")]
        self.assertEqual(nsg(*named)["rules"], [open_rule("tcp/http")])
        self.assertIs(nsg(*named)["rules_complete"], False)
        denied = nsg_rule(50, "Deny", destinationPortRange="*", protocol="*")
        del denied["properties"]["destinationAddressPrefix"]
        self.assertIs(nsg(denied, nsg_rule(100))["rules_complete"], False)


class AzureLeavesTest(unittest.TestCase):
    """Properties as Resource Graph returned them for a live subscription."""

    def test_a_child_id_names_the_resource_it_belongs_to(self) -> None:
        scale_set = f"{SUB}/Microsoft.Compute/virtualMachineScaleSets/set1"
        firewall = f"{SUB}/Microsoft.Network/azureFirewalls/fw"
        bastion = f"{SUB}/Microsoft.Network/bastionHosts/b"
        cases = [
            (f"{NIC}/ipConfigurations/ipconfig1", NIC),
            (f"{BALANCER}/frontendIPConfigurations/front", BALANCER),
            (f"{BALANCER}/backendAddressPools/pool", BALANCER),
            (f"{scale_set}/virtualMachines/10/networkInterfaces/nic/ipConfigurations/c", scale_set),
            (f"{firewall}/azureFirewallIpConfigurations/c", firewall),
            (f"{bastion}/bastionHostIpConfigurations/c", bastion),
            (NIC, NIC),
            ("/subscriptions/s/resourceGroups/rg", "/subscriptions/s/resourceGroups/rg"),
            ("/providers/Microsoft.Network/short", "/providers/Microsoft.Network/short"),
            (None, ""),
        ]
        for child, parent in cases:
            self.assertEqual(azure_parent(child), parent.lower())

    def test_a_public_address_is_closed_only_when_attached_to_nothing(self) -> None:
        kind = "microsoft.network/publicipaddresses"
        attached = {
            "ipAddress": "203.0.113.7",
            "ipConfiguration": {"id": f"{BALANCER}/frontendIPConfigurations/f"},
        }
        self.assertEqual(
            azure_leaves(kind, attached),
            # The one address that is kept: that of the public address itself.
            {"role": ROLE_PUBLIC_ADDRESS, "fronts": [BALANCER.lower()], "address": "203.0.113.7"},
        )
        for unusable in ("not an address", "203.0.113.0/24", "", None, 7, "1" * 46):
            with self.subTest(address=unusable):
                held = azure_leaves(kind, {**attached, "ipAddress": unusable})
                self.assertNotIn("address", held)
        free: Dict[str, Any] = {"role": ROLE_PUBLIC_ADDRESS, "fronts": []}
        # One a NAT gateway holds carries no IP configuration: outbound only.
        self.assertEqual(azure_leaves(kind, {"natGateway": {"id": "/n"}}), free)
        self.assertEqual(azure_leaves(kind, {"publicIPAllocationMethod": "Static"}), free)
        # A document that did not come back says nothing.
        self.assertEqual(azure_leaves(kind, {}), {})
        self.assertEqual(azure_leaves(kind, {"sku": "x"}), {})
        self.assertEqual(states(("pip", free, PIP))["pip"], NOT_EXPOSED)

    def test_a_public_address_on_something_not_read_is_in_use(self) -> None:
        firewall = f"{SUB}/Microsoft.Network/azureFirewalls/fw"
        address = azure_leaves(
            "Microsoft.Network/publicIPAddresses",
            {"ipConfiguration": {"id": f"{firewall}/azureFirewallIpConfigurations/c"}},
        )
        self.assertEqual(address["fronts"], [firewall.lower()])
        closed = machine(public=False)
        self.assertEqual(states(*closed)["vm"], NOT_EXPOSED)
        for present in (True, False):
            with self.subTest(firewall_in_tree=present):
                items = [*closed, ("pip", address, PIP)]
                if present:
                    items.append(
                        ("fw", azure_leaves("Microsoft.Network/azureFirewalls", {}), firewall)
                    )
                found = states(*items)
                self.assertEqual(found["pip"], EXPOSED)
                # What the firewall passes on is not read: nothing behind it is closed.
                self.assertEqual(found["vm"], UNKNOWN)
                if present:
                    self.assertEqual(found["fw"], UNKNOWN)

    def test_a_machine_is_closed_only_when_its_interfaces_were_read(self) -> None:
        kind = "Microsoft.Compute/virtualMachines"
        named = {"networkProfile": {"networkInterfaces": [{"id": NIC}]}}
        self.assertEqual(
            azure_leaves(kind, named),
            {"role": ROLE_RESOURCE, "closed": True, "needs": [NIC]},
        )
        nothing: List[Dict[str, Any]] = [
            {},
            {"hardwareProfile": {}},
            {"networkProfile": {"networkInterfaces": []}},
        ]
        for unread in nothing:
            self.assertEqual(azure_leaves(kind, unread), {})
        many = {"networkProfile": {"networkInterfaces": [{"id": f"{NIC}{n}"} for n in range(201)]}}
        self.assertEqual(azure_leaves(kind, many), {})
        vm: Item = ("vm", azure_leaves(kind, named), VM)
        nic_kind = "Microsoft.Network/networkInterfaces"
        cases: List[Tuple[str, List[Item], str]] = [
            ("its interface is not in the result", [vm], UNKNOWN),
            (
                "its interface was read",
                [vm, ("nic", azure_leaves(nic_kind, interface()), NIC)],
                NOT_EXPOSED,
            ),
            (
                "its interface came back without configurations",
                [vm, ("nic", azure_leaves(nic_kind, {"virtualMachine": {"id": VM}}), NIC)],
                UNKNOWN,
            ),
            (
                "its interface does not name it",
                [vm, ("nic", azure_leaves(nic_kind, interface(virtualMachine=None)), NIC)],
                UNKNOWN,
            ),
            (
                "its interface came back empty",
                [vm, ("nic", azure_leaves(nic_kind, {}), NIC)],
                UNKNOWN,
            ),
            ("nothing of it came back", [("vm", azure_leaves(kind, {}), VM)], UNKNOWN),
        ]
        for name, items, expected in cases:
            with self.subTest(machine=name):
                self.assertEqual(states(*items)["vm"], expected)

    def test_a_machine_with_two_interfaces_is_judged_on_each(self) -> None:
        kind = "Microsoft.Compute/virtualMachines"
        nic_kind = "Microsoft.Network/networkInterfaces"
        first, second = f"{NIC}-a", f"{NIC}-b"
        two = {"networkProfile": {"networkInterfaces": [{"id": first}, {"id": second}]}}
        vm: Item = ("vm", azure_leaves(kind, two), VM)

        def nic(name: str, public: bool, governed: bool) -> Item:
            properties = interface(public)
            if not governed:
                del properties["networkSecurityGroup"]
                # Nor a security group on its subnet.
                properties["ipConfigurations"][0]["properties"].pop("subnet")
            return (name, azure_leaves(nic_kind, properties), name)

        closed: Item = ("nsg", nsg(nsg_rule(100, sourceAddressPrefix="10.0.0.0/8")), NSG)
        cases: List[Tuple[str, List[Item], str]] = [
            # The second interface may hold rules, or an address, nobody read.
            ("the second interface did not come back", [nic(first, True, True)], UNKNOWN),
            (
                "the public one has no security group, the private one a closed one",
                [nic(first, True, False), nic(second, False, True)],
                UNKNOWN,
            ),
            (
                "both are governed by the closed group",
                [nic(first, True, True), nic(second, False, True)],
                NOT_EXPOSED,
            ),
            (
                "neither holds an address",
                [nic(first, False, True), nic(second, False, True)],
                NOT_EXPOSED,
            ),
        ]
        for name, interfaces, expected in cases:
            with self.subTest(case=name):
                self.assertEqual(states(vm, closed, *interfaces)["vm"], expected)

    def test_an_interface_says_whether_it_holds_a_public_address(self) -> None:
        kind = "Microsoft.Network/networkInterfaces"
        self.assertEqual(
            azure_leaves(kind, interface(public=True)),
            {
                "role": ROLE_ATTACHMENT,
                "fronts": [VM],
                "ruled_by": [NSG],
                "groups": [SUBNET],
                "addressed": True,
                "closed": True,
            },
        )
        self.assertIs(azure_leaves(kind, interface())["addressed"], False)
        # The address itself in another subscription: the interface still says so.
        items = [item for item in machine(nsg_rule(100)) if item[0] != "pip"]
        self.assertEqual(states(*items)["vm"], EXPOSED)
        self.assertEqual(states(*machine(public=True))["vm"], NOT_EXPOSED)

    def test_a_balancer_names_its_back_ends_or_says_they_are_unread(self) -> None:
        kind = "Microsoft.Network/loadBalancers"
        scale_set = f"{SUB}/Microsoft.Compute/virtualMachineScaleSets/set"
        member = f"{scale_set}/virtualMachines"
        by_interface: Dict[str, Any] = {
            "frontendIPConfigurations": [{"properties": {"publicIPAddress": {"id": PIP}}}],
            "backendAddressPools": [
                {
                    "properties": {
                        "backendIPConfigurations": [
                            {"id": f"{member}/0/networkInterfaces/n/ipConfigurations/c"},
                            {"id": f"{member}/1/networkInterfaces/n/ipConfigurations/c"},
                        ],
                        "loadBalancerBackendAddresses": [
                            {"properties": {"networkInterfaceIPConfiguration": {"id": "/x"}}}
                        ],
                    }
                }
            ],
            "inboundNatRules": [
                {"properties": {"backendIPConfiguration": {"id": f"{NIC}/ipConfigurations/c"}}},
                {"properties": {}},
            ],
        }
        self.assertEqual(
            azure_leaves(kind, by_interface),
            {
                "role": ROLE_ENTRY_POINT,
                "closed": True,
                "addressed": True,
                "label": "load balancer",
                "fronts": [scale_set.lower(), NIC.lower()],
                "proxy": False,
                "targets_unread": False,
            },
        )
        internal = azure_leaves(
            kind, {"frontendIPConfigurations": [{"properties": dict[str, Any]()}]}
        )
        self.assertEqual((internal["closed"], internal["addressed"]), (True, False))
        self.assertIs(azure_leaves(kind, {"sku": "x"})["closed"], False)
        unread: List[Tuple[str, Dict[str, Any]]] = [
            (
                "a back end by address",
                {
                    "backendAddressPools": [
                        {"properties": {"loadBalancerBackendAddresses": [{"properties": {}}]}}
                    ]
                },
            ),
            ("a pool of a scale set", {"inboundNatPools": [{"id": "/pool"}]}),
            ("more pools than are read", {"backendAddressPools": [{}] * 201}),
            (
                "more back ends than are read",
                {
                    "backendAddressPools": [
                        {"properties": {"backendIPConfigurations": [{"id": NIC}] * 201}}
                    ]
                },
            ),
        ]
        for name, properties in unread:
            with self.subTest(balancer=name):
                self.assertIs(azure_leaves(kind, properties)["targets_unread"], True)

    def test_what_is_behind_a_public_application_gateway_is_exposed_through_it(self) -> None:
        kind = "Microsoft.Network/applicationGateways"
        pool = {"properties": {"backendIPConfigurations": [{"id": f"{NIC}/ipConfigurations/c"}]}}
        pools: Dict[str, Any] = {"backendAddressPools": [pool]}
        front = {"frontendIPConfigurations": [{"properties": {"publicIPAddress": {"id": PIP}}}]}
        gateway = azure_leaves(kind, {**front, **pools})
        self.assertEqual(
            (gateway["label"], gateway["proxy"], gateway["fronts"], gateway["targets_unread"]),
            ("application gateway", True, [NIC.lower()], False),
        )
        # The security group admits the gateway's subnet only; the gateway calls
        # the machine from there, for anybody on the internet.
        only_gateway = nsg_rule(100, sourceAddressPrefix="10.0.1.0/24")
        found = states(*machine(only_gateway, public=False), ("gw", gateway, GATEWAY))
        self.assertEqual((found["gw"], found["vm"]), (EXPOSED, EXPOSED))
        # The same gateway without a public front end exposes nothing.
        inner = azure_leaves(
            kind, {"frontendIPConfigurations": [{"properties": dict[str, Any]()}], **pools}
        )
        found = states(*machine(only_gateway, public=False), ("gw", inner, GATEWAY))
        self.assertEqual((found["gw"], found["vm"]), (NOT_EXPOSED, NOT_EXPOSED))
        # Back ends named by address are tied to no resource: nothing is closed.
        by_address = {"properties": {"backendAddresses": [{"ipAddress": "10.0.0.4"}]}}
        unread = azure_leaves(kind, {**front, "backendAddressPools": [by_address]})
        self.assertIs(unread["targets_unread"], True)
        self.assertNotIn("10.0.0.4", json.dumps(unread))
        found = states(*machine(only_gateway, public=False), ("gw", unread, GATEWAY))
        self.assertEqual((found["gw"], found["vm"]), (EXPOSED, UNKNOWN))

    def test_a_scale_set_is_closed_only_when_its_interfaces_were_read(self) -> None:
        kind = "Microsoft.Compute/virtualMachineScaleSets"

        def scale_set(*configs: Dict[str, Any]) -> Dict[str, Any]:
            nic = {
                "properties": {
                    "networkSecurityGroup": {"id": NSG},
                    "ipConfigurations": list(configs),
                }
            }
            return {
                "virtualMachineProfile": {
                    "networkProfile": {"networkInterfaceConfigurations": [nic]}
                }
            }

        private = {"properties": {"subnet": {"id": SUBNET}}}
        public = {"properties": {"subnet": {"id": SUBNET}, "publicIPAddressConfiguration": {}}}
        self.assertEqual(
            azure_leaves(kind, scale_set(private)),
            {"role": ROLE_RESOURCE, "closed": True, "groups": [SUBNET], "ruled_by": [NSG]},
        )
        addressed = azure_leaves(kind, scale_set(private, public))
        self.assertEqual((addressed["addressed"], addressed["label"]), (True, "public IP address"))
        unread: List[Tuple[str, Dict[str, Any]]] = [
            ("no profile", {"sku": "x"}),
            ("no interface", {"virtualMachineProfile": {"networkProfile": {}}}),
            ("an interface without configurations", scale_set()),
        ]
        for name, properties in unread:
            with self.subTest(scale_set=name):
                leaves = azure_leaves(kind, properties)
                self.assertIs(leaves["closed"], False)
                self.assertEqual(states(("set", leaves, "set"))["set"], UNKNOWN)

    def test_a_platform_service_says_whether_its_endpoint_is_public(self) -> None:
        cases: List[Tuple[Dict[str, Any], Optional[bool], str]] = [
            ({"publicNetworkAccess": "Enabled"}, True, "public network access"),
            ({"publicNetworkAccess": "Disabled"}, False, ""),
            ({"network": {"publicNetworkAccess": "Disabled"}}, False, ""),
            ({"networkAcls": {"defaultAction": "Deny"}}, False, ""),
            ({"networkRuleSet": {"defaultAction": "Deny", "ipRules": []}}, False, ""),
            ({"networkAcls": {"defaultAction": "Allow"}}, True, "public network access"),
            (
                {"publicNetworkAccess": "Enabled", "allowBlobPublicAccess": True},
                True,
                "public network access, anonymous blob access allowed",
            ),
            ({"apiServerAccessProfile": {"enablePrivateCluster": True}}, False, ""),
            # A firewall that still lets ranges in is neither open nor closed.
            (
                {
                    "publicNetworkAccess": "Enabled",
                    "networkAcls": {"defaultAction": "Deny", "ipRules": [{"value": "0.0.0.0/1"}]},
                },
                None,
                "",
            ),
            ({"provisioningState": "Succeeded"}, None, ""),
        ]
        for properties, public, label in cases:
            with self.subTest(properties=properties):
                leaves = azure_leaves("Microsoft.Storage/storageAccounts", properties)
                if public is None:
                    self.assertEqual(leaves, {})
                    continue
                self.assertEqual(leaves["public"], public)
                self.assertEqual(leaves.get("label", ""), label)

    def test_an_entry_point_whose_back_ends_are_not_read_closes_nothing(self) -> None:
        api = azure_leaves("Microsoft.ApiManagement/service", {"publicNetworkAccess": "Enabled"})
        self.assertEqual(
            api,
            {
                "role": ROLE_ENTRY_POINT,
                "targets_unread": True,
                "label": "API gateway",
                "public": True,
            },
        )
        unsaid = azure_leaves("Microsoft.Cdn/profiles", {"provisioningState": "Succeeded"})
        self.assertEqual(
            unsaid,
            {
                "role": ROLE_ENTRY_POINT,
                "targets_unread": True,
                "label": "front door or content delivery profile",
            },
        )
        closed = azure_leaves(
            "Microsoft.ApiManagement/service", {"publicNetworkAccess": "Disabled"}
        )
        expected = {
            "open": (api, UNKNOWN),
            "unsaid": (unsaid, UNKNOWN),
            "closed": (closed, NOT_EXPOSED),
        }
        for name, (leaves, state) in expected.items():
            with self.subTest(entry_point=name):
                found = states(*machine(public=False), ("entry", leaves, "entry"))
                self.assertEqual(found["vm"], state)

    def test_an_unexpected_shape_says_nothing(self) -> None:
        for kind in (
            "Microsoft.Compute/virtualMachines",
            "Microsoft.Network/publicIPAddresses",
            "Microsoft.Network/networkInterfaces",
            "Microsoft.Network/loadBalancers",
            "Microsoft.Network/networkSecurityGroups",
            "Microsoft.Storage/storageAccounts",
            None,
        ):
            shapes: List[Any] = [None, "text", [], {}]
            for properties in shapes:
                self.assertEqual(azure_leaves(kind, properties), {})


def group(*ingress: Dict[str, Any], name: str = "sg-1") -> Dict[str, Any]:
    return aws_leaves(
        "AWS-EC2-SecurityGroup", {"GroupId": name, "SecurityGroupIngress": list(ingress)}
    )


class AwsLeavesTest(unittest.TestCase):
    """Properties as Cloud Control returned them for a live account."""

    def test_a_security_group_keeps_the_rules_open_to_the_internet(self) -> None:
        leaves = group(
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "CidrIp": "0.0.0.0/0"},
            {"IpProtocol": "tcp", "FromPort": 8000, "ToPort": 8100, "CidrIpv6": "::/0"},
            {"IpProtocol": "-1", "CidrIp": "0.0.0.0/0"},
            {"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535, "CidrIp": "0.0.0.0/0"},
            {"IpProtocol": "icmp", "FromPort": 8, "ToPort": -1, "CidrIp": "0.0.0.0/0"},
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIp": "10.0.0.0/8"},
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "SourceSecurityGroupId": "sg-2"},
            {"FromPort": 53, "ToPort": 53, "CidrIp": "0.0.0.0/0"},
        )
        self.assertEqual(
            leaves,
            {
                "role": ROLE_RULE_SET,
                "keys": ["sg-1", None],
                "rules": [
                    open_rule("tcp/443"),
                    open_rule("tcp/8000-8100", "::/0"),
                    open_rule("all"),
                    open_rule("tcp/all"),
                    open_rule("icmp"),
                    open_rule("any/53"),
                ],
                "rules_complete": True,
            },
        )

    def test_a_source_that_is_part_of_the_internet_leaves_the_group_unread(self) -> None:
        tcp = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22}
        cases: List[Tuple[str, List[Any], List[Dict[str, str]]]] = [
            (
                "two halves",
                [{**tcp, "CidrIp": "0.0.0.0/1"}, {**tcp, "CidrIp": "128.0.0.0/1"}],
                [],
            ),
            ("a public range", [{**tcp, "CidrIp": "203.0.113.0/24"}], []),
            ("a prefix list", [{**tcp, "SourcePrefixListId": "pl-1"}], []),
            ("a range that is no range", [{**tcp, "CidrIp": "everyone"}], []),
            ("a range that is no text", [{**tcp, "CidrIp": 0}], []),
            ("a rule that is no mapping", ["tcp/22"], []),
            ("more rules than are read", [{**tcp, "CidrIp": "10.0.0.0/8"}] * 201, []),
            (
                "the whole of IPv6 written out",
                [{**tcp, "CidrIpv6": "0:0:0:0:0:0:0:0/0"}, {**tcp, "CidrIp": "198.51.100.0/24"}],
                [open_rule("tcp/22", "::/0")],
            ),
        ]
        for name, ingress, kept in cases:
            with self.subTest(source=name):
                leaves = group(*ingress)
                self.assertEqual(leaves["rules"], kept)
                self.assertIs(leaves["rules_complete"], False)
                instance = aws_leaves(
                    "AWS-EC2-Instance", {"PublicIp": "203.0.113.9", "SecurityGroupIds": ["sg-1"]}
                )
                found = states(("ec2", instance, "i-1"), ("sg", leaves, "sg-1"))
                self.assertEqual(found["ec2"], EXPOSED if kept else UNKNOWN)
        unread = aws_leaves("AWS-EC2-SecurityGroup", {"Id": "sg-1"})
        self.assertEqual((unread["rules"], unread["rules_complete"]), ([], False))

    def test_an_instance_is_never_closed_on_the_document_alone(self) -> None:
        # Cloud Control's document holds the interfaces an instance was launched
        # with, not one attached since, and lists no Classic Load Balancer.
        kind = "AWS::EC2::Instance"
        self.assertEqual(aws_leaves(kind, {}), {})
        self.assertEqual(aws_leaves(kind, {"InstanceId": "i-1", "ImageId": "ami-1"}), {})
        private = aws_leaves(kind, {"PrivateIp": "10.0.0.9", "SecurityGroupIds": ["sg-1"]})
        self.assertEqual(
            private,
            {
                "role": ROLE_RESOURCE,
                "addressed": False,
                "label": "",
                "ruled_by": ["sg-1"],
                "rules_complete": False,
            },
        )
        public = aws_leaves(
            kind,
            {
                "PublicIp": "203.0.113.9",
                "NetworkInterfaces": [{"GroupSet": ["sg-2"]}],
                "SecurityGroupIds": ["sg-1"],
            },
        )
        self.assertEqual(
            public,
            {
                "role": ROLE_RESOURCE,
                "addressed": True,
                "label": "public IP address",
                "ruled_by": ["sg-1", "sg-2"],
                "rules_complete": False,
            },
        )
        self.assertEqual(states(("ec2", aws_leaves(kind, {}), "i-1"))["ec2"], UNKNOWN)
        self.assertEqual(states(("ec2", private, "i-1"))["ec2"], UNKNOWN)
        # With an address and its security group not read, nothing is known.
        self.assertEqual(states(("ec2", public, "i-1"))["ec2"], UNKNOWN)
        closed_groups: List[Item] = [("sg1", group(), "sg-1"), ("sg2", group(name="sg-2"), "sg-2")]
        # Both groups read whole and closed: an interface attached since may
        # still sit behind another group.
        self.assertEqual(states(("ec2", public, "i-1"), *closed_groups)["ec2"], UNKNOWN)
        opened = group({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIp": "0.0.0.0/0"})
        found = states(("ec2", public, "i-1"), ("sg1", opened, "sg-1"), closed_groups[1])
        self.assertEqual(found["ec2"], EXPOSED)

    def test_an_ipv6_address_on_an_instance_or_its_interface_is_an_address(self) -> None:
        kind = "AWS::EC2::Instance"
        base = {"PrivateIp": "10.0.0.9", "SubnetId": "subnet-1", "SecurityGroupIds": ["sg-1"]}
        addressed: List[Tuple[str, Dict[str, Any]]] = [
            ("its own address", {"Ipv6Addresses": [{"Ipv6Address": "2001:db8::1"}]}),
            ("its own count", {"Ipv6AddressCount": 1}),
            ("its own count as text", {"Ipv6AddressCount": "2"}),
            (
                "an interface's address",
                {"NetworkInterfaces": [{"Ipv6Addresses": [{"Ipv6Address": "2001:db8::1"}]}]},
            ),
            ("an interface's count", {"NetworkInterfaces": [{"Ipv6AddressCount": 1}]}),
            (
                "a public address asked for at launch",
                {"NetworkInterfaces": [{"AssociatePublicIpAddress": True}]},
            ),
            (
                "the same, as text",
                {"NetworkInterfaces": [{"AssociatePublicIpAddress": "true"}]},
            ),
        ]
        open_v6 = group({"IpProtocol": "-1", "CidrIpv6": "::/0"})
        for name, more in addressed:
            with self.subTest(case=name):
                leaves = aws_leaves(kind, {**base, **more})
                self.assertIs(leaves["addressed"], True)
                found = states(("ec2", leaves, "i-1"), ("sg", open_v6, "sg-1"))
                self.assertEqual(found["ec2"], EXPOSED)
        none: List[Dict[str, Any]] = [
            {"Ipv6AddressCount": 0},
            {"Ipv6AddressCount": "0"},
            {"Ipv6AddressCount": True},
            {"Ipv6Addresses": []},
            {"NetworkInterfaces": [{"AssociatePublicIpAddress": False, "Ipv6AddressCount": 0}]},
        ]
        for more in none:
            with self.subTest(more=more):
                leaves = aws_leaves(kind, {**base, **more})
                self.assertIs(leaves["addressed"], False)
                # No address is stated, and that alone closes nothing.
                self.assertEqual(states(("ec2", leaves, "i-1"))["ec2"], UNKNOWN)

    def test_what_is_behind_an_internet_facing_load_balancer_is_not_closed(self) -> None:
        kind = "AWS-ElasticLoadBalancingV2-LoadBalancer"
        facing = aws_leaves(kind, {"Scheme": "internet-facing", "SecurityGroups": ["sg-1"]})
        self.assertEqual(
            facing,
            {
                "role": ROLE_ENTRY_POINT,
                "addressed": True,
                "label": "internet-facing load balancer",
                "ruled_by": ["sg-1"],
                "targets_unread": True,
            },
        )
        internal = aws_leaves(kind, {"Scheme": "internal"})
        self.assertEqual(internal, {"role": ROLE_ENTRY_POINT, "public": False})
        unsaid = aws_leaves(kind, {})
        self.assertEqual(unsaid, {"role": ROLE_ENTRY_POINT, "targets_unread": True})
        private = aws_leaves("AWS-EC2-Instance", {"PrivateIp": "10.0.0.9"})
        open_group = group(
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "CidrIp": "0.0.0.0/0"}
        )
        network = aws_leaves(kind, {"Scheme": "internet-facing"})
        cases: List[Tuple[str, List[Item], str, str]] = [
            (
                "its group open",
                [("lb", facing, "lb"), ("sg", open_group, "sg-1")],
                EXPOSED,
                UNKNOWN,
            ),
            (
                "its group closed",
                [("lb", facing, "lb"), ("sg", group(), "sg-1")],
                NOT_EXPOSED,
                UNKNOWN,
            ),
            # The group it names was not read: neither open nor closed.
            ("its group not read", [("lb", facing, "lb")], UNKNOWN, UNKNOWN),
            ("no group at all", [("lb", network, "lb")], EXPOSED, UNKNOWN),
            ("internal", [("lb", internal, "lb")], NOT_EXPOSED, UNKNOWN),
            ("unsaid", [("lb", unsaid, "lb")], UNKNOWN, UNKNOWN),
        ]
        for name, items, balancer, instance in cases:
            with self.subTest(balancer=name):
                found = states(*items, ("ec2", private, "i-1"))
                self.assertEqual((found["lb"], found["ec2"]), (balancer, instance))

    def test_a_database_and_a_bucket(self) -> None:
        kind = "AWS-RDS-DBInstance"
        self.assertEqual(
            aws_leaves(kind, {"PubliclyAccessible": True, "VPCSecurityGroups": ["sg-1"]}),
            {
                "role": ROLE_RESOURCE,
                "addressed": True,
                "label": "publicly accessible endpoint",
                "ruled_by": ["sg-1"],
            },
        )
        self.assertEqual(
            aws_leaves(kind, {"PubliclyAccessible": False}),
            {"role": ROLE_RESOURCE, "public": False},
        )
        self.assertEqual(aws_leaves(kind, {}), {})
        blocks = {
            "BlockPublicAcls": True,
            "BlockPublicPolicy": True,
            "IgnorePublicAcls": True,
            "RestrictPublicBuckets": True,
        }
        closed = aws_leaves("AWS-S3-Bucket", {"PublicAccessBlockConfiguration": blocks})
        self.assertEqual(closed, {"role": ROLE_RESOURCE, "public": False})
        partly = {"PublicAccessBlockConfiguration": {**blocks, "BlockPublicPolicy": False}}
        self.assertEqual(aws_leaves("AWS-S3-Bucket", partly), {})
        self.assertEqual(aws_leaves("AWS-S3-Bucket", {}), {})
        self.assertEqual(aws_leaves("AWS-Lambda-Function", {"FunctionName": "f"}), {})

    def test_an_api_gateway_is_public_only_when_it_says_so(self) -> None:
        unsaid = {"role": ROLE_ENTRY_POINT, "targets_unread": True, "label": "API gateway"}
        public = {**unsaid, "public": True}
        private = {"role": ROLE_ENTRY_POINT, "public": False}
        rest, http = AWS_API_GATEWAYS
        cases: List[Tuple[str, Dict[str, Any], Dict[str, Any]]] = [
            (rest, {}, unsaid),
            (rest, {"EndpointConfiguration": {"Types": []}}, unsaid),
            (rest, {"EndpointConfiguration": {"Types": ["REGIONAL"]}}, public),
            (rest, {"EndpointConfiguration": {"Types": ["EDGE", "PRIVATE"]}}, public),
            (rest, {"EndpointConfiguration": {"Types": ["PRIVATE"]}}, private),
            (http, {}, unsaid),
            (http, {"ProtocolType": "HTTP"}, public),
            (http, {"ProtocolType": "HTTP", "DisableExecuteApiEndpoint": True}, unsaid),
        ]
        instance = aws_leaves("AWS-EC2-Instance", {"PrivateIp": "10.0.0.9"})
        for kind, properties, expected in cases:
            with self.subTest(kind=kind, properties=properties):
                leaves = aws_leaves(kind, properties)
                self.assertEqual(leaves, expected)
                found = states(("api", leaves, "api"), ("ec2", instance, "i-1"))
                by_public: Dict[Any, str] = {True: EXPOSED, False: NOT_EXPOSED}
                state = by_public.get(expected.get("public"), UNKNOWN)
                self.assertEqual(found["api"], state)
                # An instance is closed by no entry point's word (ADR 0049).
                self.assertEqual(found["ec2"], UNKNOWN)
        # Each of the three types is read as well as listed: a listing gives
        # identifiers, and identifiers say nothing of exposure.
        self.assertEqual(AWS_EXPOSURE_DETAIL_TYPES, frozenset(AWS_EXPOSURE_TYPES))


def firewall(**document: Any) -> Dict[str, Any]:
    whole = {
        "network": NETWORK,
        "direction": "INGRESS",
        "sourceRanges": ["0.0.0.0/0"],
        "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
        **document,
    }
    return gcp_leaves("compute.googleapis.com/Firewall", whole)


GCE = "//compute.googleapis.com/projects/p/zones/z/instances/vm"


def instance(
    *interfaces: Dict[str, Any], tags: Tuple[str, ...] = (), name: object = GCE
) -> Dict[str, Any]:
    return gcp_leaves(
        "compute.googleapis.com/Instance",
        {"networkInterfaces": list(interfaces), "tags": {"items": list(tags)}},
        name,
    )


class GcpLeavesTest(unittest.TestCase):
    """Resource documents as Cloud Asset returned them for a live project."""

    def test_an_asset_name_and_a_self_link_name_one_resource(self) -> None:
        self.assertEqual(
            gcp_key("//compute.googleapis.com/projects/p/global/networks/n"), NETWORK_KEY
        )
        self.assertEqual(gcp_key(NETWORK), NETWORK_KEY)
        self.assertEqual(gcp_key("n"), "n")
        self.assertEqual(gcp_key(None), "")

    def test_a_firewall_keeps_what_it_allows_the_whole_internet(self) -> None:
        self.assertEqual(
            firewall(),
            {
                "role": ROLE_RULE_SET,
                "governs": [NETWORK_KEY],
                "rules": [open_rule("tcp/22")],
                "rules_complete": True,
            },
        )
        tagged = firewall(
            targetTags=["web"], allowed=[{"IPProtocol": "icmp"}, {"IPProtocol": "all"}]
        )
        self.assertEqual(tagged["governs"], [f"{NETWORK_KEY}#tag:web"])
        self.assertEqual(tagged["rules"], [open_rule("icmp"), open_rule("all")])
        for written, family in (("0::/0", "::/0"), ("0.0.0.0/0", "0.0.0.0/0")):
            self.assertEqual(
                firewall(sourceRanges=[written])["rules"], [open_rule("tcp/22", family)]
            )
        closed: List[Tuple[str, Dict[str, Any]]] = [
            ("egress", {"direction": "EGRESS"}),
            ("disabled", {"disabled": True}),
            ("a private range", {"sourceRanges": ["10.0.0.0/8"]}),
            ("no range, by source tag", {"sourceRanges": []}),
        ]
        for name, document in closed:
            with self.subTest(firewall=name):
                leaves = firewall(**document)
                self.assertEqual(leaves["rules"], [])
                self.assertIsNot(leaves.get("rules_complete"), False)

    def test_a_firewall_not_read_whole_closes_nothing(self) -> None:
        cases: List[Tuple[str, Dict[str, Any]]] = [
            ("two halves", {"sourceRanges": ["0.0.0.0/1", "128.0.0.0/1"]}),
            ("a public range", {"sourceRanges": ["203.0.113.0/24"]}),
            ("more ranges than are read", {"sourceRanges": ["10.0.0.0/8"] * 201}),
            ("more protocols than are read", {"allowed": [{"IPProtocol": "tcp"}] * 201}),
            (
                "more ports than are read",
                {"allowed": [{"IPProtocol": "tcp", "ports": ["1"] * 201}]},
            ),
            ("by service account", {"targetServiceAccounts": ["a@p.iam.gserviceaccount.com"]}),
        ]
        for name, document in cases:
            with self.subTest(firewall=name):
                leaves = firewall(**document)
                self.assertIs(leaves["rules_complete"], False)
                self.assertEqual(leaves["governs"], [NETWORK_KEY])
        by_account = firewall(targetServiceAccounts=["a@p.iam.gserviceaccount.com"])
        self.assertEqual(by_account["rules"], [])
        # A rule that does not say its network may govern any instance.
        unplaced = {"role": ROLE_RULE_SET, "unplaced": True}
        self.assertEqual(firewall(network=None), unplaced)
        self.assertEqual(gcp_leaves("compute.googleapis.com/Firewall", {}), unplaced)
        self.assertEqual(gcp_leaves("compute.googleapis.com/Firewall", None), unplaced)

    def test_an_instance_is_closed_only_when_its_interfaces_came_back(self) -> None:
        kind = "compute.googleapis.com/Instance"
        nothing: List[Optional[Dict[str, Any]]] = [
            {},
            None,
            {"networkInterfaces": []},
            {"name": "vm"},
        ]
        for unread in nothing:
            self.assertEqual(gcp_leaves(kind, unread), {})
            self.assertEqual(states(("gce", gcp_leaves(kind, unread), "gce"))["gce"], UNKNOWN)
        private = instance({"network": NETWORK}, tags=("web",))
        self.assertEqual(
            private,
            {
                "role": ROLE_RESOURCE,
                "closed": True,
                "addressed": False,
                "label": "",
                "groups": [NETWORK_KEY, f"{NETWORK_KEY}#tag:web"],
                "rules_complete": False,
            },
        )
        self.assertEqual(states(("gce", private, "gce"))["gce"], NOT_EXPOSED)
        many = gcp_leaves(kind, {"networkInterfaces": [{"network": NETWORK}] * 201}, GCE)
        self.assertIs(many["closed"], False)

    def test_an_instance_on_another_projects_network_is_not_closed(self) -> None:
        # A Shared VPC: the forwarding rule that fronts the instance may live in
        # the host project, which this tree does not hold.
        shared = "https://www.googleapis.com/compute/v1/projects/host/global/networks/n"
        cases: List[Tuple[str, Dict[str, Any], bool]] = [
            ("its own project's network", instance({"network": NETWORK}), True),
            ("the host project's network", instance({"network": shared}), False),
            ("one of each", instance({"network": NETWORK}, {"network": shared}), False),
            ("an interface that names no network", instance({"subnetwork": "s"}), False),
            (
                "no name to say which project it is of",
                instance({"network": NETWORK}, name=None),
                False,
            ),
            ("a name without a project", instance({"network": NETWORK}, name="vm"), False),
        ]
        for name, leaves, closed in cases:
            with self.subTest(case=name):
                self.assertIs(leaves["closed"], closed)
                expected = NOT_EXPOSED if closed else UNKNOWN
                self.assertEqual(states(("gce", leaves, "gce"))["gce"], expected)

    def test_an_external_address_of_either_family_is_an_address(self) -> None:
        v4 = instance({"network": NETWORK, "accessConfigs": [{"type": "ONE_TO_ONE_NAT"}]})
        v6 = instance({"network": NETWORK, "ipv6AccessConfigs": [{"type": "DIRECT_IPV6"}]})
        for name, leaves in (("IPv4", v4), ("IPv6 only", v6)):
            with self.subTest(address=name):
                self.assertEqual(
                    (leaves["addressed"], leaves["closed"], leaves["label"]),
                    (True, False, "external IP address"),
                )
                opened = states(
                    ("gce", leaves, "gce"), ("fw", firewall(sourceRanges=["::/0"]), "fw")
                )
                self.assertEqual(opened["gce"], EXPOSED)
                # Firewall policies are not read: these rules alone close nothing.
                private = firewall(sourceRanges=["10.0.0.0/8"])
                self.assertEqual(
                    states(("gce", leaves, "gce"), ("fw", private, "fw"))["gce"], UNKNOWN
                )

    def test_what_is_behind_an_external_forwarding_rule_is_not_closed(self) -> None:
        kind = "compute.googleapis.com/ForwardingRule"
        external = gcp_leaves(kind, {"loadBalancingScheme": "EXTERNAL_MANAGED"})
        self.assertEqual(
            external,
            {
                "role": ROLE_ENTRY_POINT,
                "targets_unread": True,
                "public": True,
                "label": "external load balancer",
            },
        )
        internal = gcp_leaves(kind, {"loadBalancingScheme": "INTERNAL"})
        self.assertEqual(internal, {"role": ROLE_ENTRY_POINT, "public": False})
        unsaid = gcp_leaves("compute.googleapis.com/GlobalForwardingRule", {"name": "rule"})
        self.assertEqual(unsaid, {"role": ROLE_ENTRY_POINT, "targets_unread": True})
        private = instance({"network": NETWORK})
        for name, rule, balancer, behind in (
            ("external", external, EXPOSED, UNKNOWN),
            ("internal", internal, NOT_EXPOSED, NOT_EXPOSED),
            ("unsaid", unsaid, UNKNOWN, UNKNOWN),
        ):
            with self.subTest(rule=name):
                found = states(("rule", rule, "rule"), ("gce", private, "gce"))
                self.assertEqual((found["rule"], found["gce"]), (balancer, behind))

    def test_an_external_address_names_what_uses_it(self) -> None:
        kind = "compute.googleapis.com/Address"
        user = "https://www.googleapis.com/compute/v1/projects/p/regions/r/forwardingRules/f"
        used = gcp_leaves(kind, {"addressType": "EXTERNAL", "status": "IN_USE", "users": [user]})
        self.assertEqual(
            used,
            {
                "role": ROLE_PUBLIC_ADDRESS,
                "fronts": ["projects/p/regions/r/forwardingrules/f"],
                "targets_unread": False,
            },
        )
        reserved = gcp_leaves(kind, {"addressType": "EXTERNAL", "status": "RESERVED"})
        self.assertEqual(
            reserved, {"role": ROLE_PUBLIC_ADDRESS, "fronts": [], "targets_unread": False}
        )
        self.assertEqual(states(("ip", reserved, "ip"))["ip"], NOT_EXPOSED)
        # In use by something it does not name: in use all the same.
        for document in (
            {"addressType": "EXTERNAL", "status": "IN_USE"},
            {"addressType": "EXTERNAL"},
        ):
            unnamed = gcp_leaves("compute.googleapis.com/GlobalAddress", document)
            self.assertIs(unnamed["targets_unread"], True)
            found = states(("ip", unnamed, "ip"), ("gce", instance({"network": NETWORK}), "gce"))
            self.assertEqual((found["ip"], found["gce"]), (EXPOSED, UNKNOWN))
        self.assertEqual(gcp_leaves(kind, {"addressType": "INTERNAL"}), {})
        # The address of an external one is kept, and of no other.
        self.assertIn("address", GCP_FIELDS)
        held = gcp_leaves(kind, {"addressType": "EXTERNAL", "address": " 2001:DB8::1 "})
        self.assertEqual(held["address"], "2001:db8::1")
        self.assertNotIn(
            "address", gcp_leaves(kind, {"addressType": "EXTERNAL", "address": "pending"})
        )
        self.assertEqual(gcp_leaves(kind, {"addressType": "INTERNAL", "address": "10.0.0.4"}), {})

    def test_a_database_a_bucket_and_a_cluster(self) -> None:
        kind = "sqladmin.googleapis.com/Instance"

        def sql(enabled: object, *networks: str) -> Dict[str, Any]:
            configuration = {
                "ipv4Enabled": enabled,
                "authorizedNetworks": [{"value": network} for network in networks],
            }
            return gcp_leaves(kind, {"settings": {"ipConfiguration": configuration}})

        opened = {
            "role": ROLE_RESOURCE,
            "public": True,
            "label": "public IP address open to every network",
        }
        self.assertEqual(sql(True, "0.0.0.0/0"), opened)
        self.assertEqual(sql(True, "10.0.0.0/8", "0::/0"), opened)
        self.assertEqual(sql(False, "0.0.0.0/0"), {"role": ROLE_RESOURCE, "public": False})
        # Halves of the internet, a public range, or the connector alone: Unknown.
        for networks in (("0.0.0.0/1", "128.0.0.0/1"), ("203.0.113.0/24",), ()):
            leaves = sql(True, *networks)
            self.assertEqual(leaves, {"role": ROLE_RESOURCE})
            self.assertEqual(states(("sql", leaves, "sql"))["sql"], UNKNOWN)
        self.assertEqual(sql(None), {})
        self.assertEqual(sql(True, *["10.0.0.0/8"] * 201), {})
        bucket = "storage.googleapis.com/Bucket"
        enforced = {"iamConfiguration": {"publicAccessPrevention": "enforced"}}
        self.assertEqual(gcp_leaves(bucket, enforced), {"role": ROLE_RESOURCE, "public": False})
        inherited = {"iamConfiguration": {"publicAccessPrevention": "inherited"}}
        self.assertEqual(gcp_leaves(bucket, inherited), {})
        cluster = "container.googleapis.com/Cluster"
        private = {"privateClusterConfig": {"enablePrivateEndpoint": True}}
        self.assertEqual(gcp_leaves(cluster, private), {"role": ROLE_RESOURCE, "public": False})
        self.assertEqual(gcp_leaves(cluster, {"privateClusterConfig": {}}), {})
        self.assertEqual(gcp_leaves("pubsub.googleapis.com/Topic", {"name": "t"}), {})
        self.assertIn("networkInterfaces", GCP_FIELDS)
        self.assertIn("status", GCP_FIELDS)


INSTANCE = "ocid1.instance.oc1..one"
COMPARTMENT = "ocid1.compartment.oc1..c"


class OciLeavesTest(unittest.TestCase):
    """Additional fields as resource search returned them for a live tenancy."""

    def test_a_security_list_keeps_the_rules_open_to_the_internet(self) -> None:
        rules = [
            {
                "protocol": "6",
                "source": "0.0.0.0/0",
                "tcpOptions": {"destinationPortRange": {"min": 22, "max": 22}},
            },
            {
                "protocol": "17",
                "source": "::/0",
                "udpOptions": {"destinationPortRange": {"min": 5000, "max": 5100}},
            },
            {"protocol": "1", "source": "0.0.0.0/0"},
            {"protocol": "all", "source": "0.0.0.0/0"},
            {"protocol": "6", "source": "10.0.0.0/16"},
            {"protocol": "47", "source": "0::/0"},
        ]
        leaves = oci_leaves("SecurityList", {"ingressSecurityRules": rules})
        self.assertEqual(
            leaves,
            {
                "role": ROLE_RULE_SET,
                "rules": [
                    open_rule("tcp/22"),
                    open_rule("udp/5000-5100", "::/0"),
                    open_rule("icmp"),
                    open_rule("all"),
                    open_rule("47/all", "::/0"),
                ],
                "rules_complete": True,
            },
        )
        cases: List[Tuple[str, Dict[str, Any]]] = [
            (
                "a service's ranges",
                {"ingressSecurityRules": [{"protocol": "6", "source": "all-services"}]},
            ),
            (
                "a public range",
                {"ingressSecurityRules": [{"protocol": "6", "source": "203.0.113.0/24"}]},
            ),
            ("a rule without a source", {"ingressSecurityRules": [{"protocol": "6"}]}),
            ("a rule that is no mapping", {"ingressSecurityRules": ["x"]}),
            (
                "more rules than are read",
                {"ingressSecurityRules": [{"source": "10.0.0.0/8"}] * 201},
            ),
            ("no rules came back", {"displayName": "list"}),
        ]
        for name, details in cases:
            with self.subTest(security_list=name):
                unread = oci_leaves("securitylist", details)
                self.assertEqual((unread["rules"], unread["rules_complete"]), ([], False))

    def test_an_interface_meets_its_instance_inside_the_fetch(self) -> None:
        attached = {"attachedVnics": [{"privateIp": "10.0.0.9", "publicIp": "203.0.113.9"}]}
        owners = oci_owners(
            [
                (INSTANCE, COMPARTMENT, attached),
                ("ocid1.instance.oc1..none", COMPARTMENT, None),
                ("ocid1.instance.oc1..odd", COMPARTMENT, {"attachedVnics": [{"privateIp": None}]}),
            ]
        )
        vnic = {"privateIp": "10.0.0.9", "publicIp": "203.0.113.9", "subnetId": "ocid1.subnet.s"}
        owner = oci_owner(owners, COMPARTMENT.upper(), vnic)
        self.assertEqual(owner, INSTANCE)
        self.assertEqual(oci_owner(owners, "another", vnic), "")
        self.assertEqual(oci_owner(owners, COMPARTMENT, {"privateIp": None}), "")
        self.assertEqual(oci_owner(owners, COMPARTMENT, None), "")
        leaves = oci_leaves("Vnic", vnic, True, owner)
        self.assertEqual(
            leaves,
            {
                "role": ROLE_ATTACHMENT,
                "fronts": [INSTANCE],
                "targets_unread": False,
                "groups": ["ocid1.subnet.s"],
                "addressed": True,
                "rules_complete": True,
            },
        )
        # The address is the interface's to hold: the instance counts its interfaces.
        instance_leaves = oci_leaves("Instance", attached, False)
        self.assertEqual(
            instance_leaves,
            {
                "role": ROLE_RESOURCE,
                "closed": False,
                "expects": 1,
                "label": "public IP address",
                "rules_complete": False,
            },
        )
        # No address, and nothing an address can be worked back from, is kept.
        kept = json.dumps([leaves, instance_leaves])
        self.assertIsNone(ADDRESS.search(kept))
        self.assertNotIn("vnic:", kept)
        unmatched = oci_leaves("Vnic", {"subnetId": 5}, True)
        self.assertEqual((unmatched["fronts"], unmatched["groups"]), ([], []))
        self.assertIs(unmatched["targets_unread"], True)
        # An address two instances of a compartment hold names neither.
        twice = oci_owners(
            [(INSTANCE, COMPARTMENT, attached), ("ocid1.instance.oc1..two", COMPARTMENT, attached)]
        )
        self.assertEqual(twice, {})
        self.assertEqual(oci_owners([(INSTANCE, COMPARTMENT, attached)] * 2), owners)
        # So does one two interfaces hold: two networks of a compartment may use
        # one private range, and nothing read says which interface is whose.
        other = {"privateIp": "10.0.0.9", "subnetId": "ocid1.subnet.other"}
        one = [(INSTANCE, COMPARTMENT, attached)]
        self.assertEqual(oci_owners(one, [(COMPARTMENT, vnic), (COMPARTMENT, other)]), {})
        self.assertEqual(oci_owners(one, [(COMPARTMENT, vnic), ("elsewhere", other)]), owners)
        self.assertEqual(oci_owners(one, [(COMPARTMENT, vnic), (COMPARTMENT, None)]), owners)
        # An interface is looked for in its own compartment, which an instance
        # of another compartment names.
        moved = {"attachedVnics": [{"privateIp": "10.0.0.9", "compartmentId": "network"}]}
        elsewhere = oci_owners([(INSTANCE, COMPARTMENT, moved)])
        self.assertEqual(oci_owner(elsewhere, "Network", vnic), INSTANCE)
        self.assertEqual(oci_owner(elsewhere, COMPARTMENT, vnic), "")

    def test_an_instance_is_closed_only_when_its_interfaces_came_back(self) -> None:
        nothing: List[Optional[Dict[str, Any]]] = [
            {},
            None,
            {"attachedVnics": []},
            {"attachedVnics": ["x"]},
            {"shape": "VM"},
        ]
        for unread in nothing:
            self.assertEqual(oci_leaves("Instance", unread), {})
            self.assertEqual(
                states(("oci", oci_leaves("Instance", unread), INSTANCE))["oci"], UNKNOWN
            )
        private = oci_leaves("Instance", {"attachedVnics": [{"privateIp": "10.0.0.9"}]})
        self.assertEqual((private["closed"], private["expects"]), (True, 1))
        subnet = oci_leaves("Subnet", {"securityListIds": ["list"]})
        self.assertEqual(subnet, {"role": ROLE_ATTACHMENT, "ruled_by": ["list"]})
        rest: List[Item] = [("subnet", subnet, "s")]
        own = oci_leaves("Vnic", {"privateIp": "10.0.0.9", "subnetId": "s"}, True, INSTANCE)
        # Its one interface was read, is tied to it and holds no public address.
        tied = states(("oci", private, INSTANCE), ("vnic", own, "vnic"), *rest)
        self.assertEqual(tied["oci"], NOT_EXPOSED)
        # The interface did not come back: it may hold an address of its own.
        self.assertEqual(states(("oci", private, INSTANCE))["oci"], UNKNOWN)
        many = oci_leaves("Instance", {"attachedVnics": [{"privateIp": "10.0.0.9"}] * 201})
        self.assertIs(many["closed"], False)
        # The interface's own public address counts when the instance shows none.
        vnic = oci_leaves("Vnic", {"publicIp": "203.0.113.9", "subnetId": "s"}, True, INSTANCE)
        opened = oci_leaves(
            "SecurityList", {"ingressSecurityRules": [{"protocol": "all", "source": "0.0.0.0/0"}]}
        )
        found = states(
            ("oci", private, INSTANCE), ("vnic", vnic, "vnic"), *rest, ("list", opened, "list")
        )
        self.assertEqual(found["oci"], EXPOSED)
        # A load balancer or a gateway of the tenancy may front it: its back ends
        # are not returned by search.
        for kind in ("LoadBalancer", "NetworkLoadBalancer", "ApiGateway"):
            balancer = oci_leaves(kind, None)
            self.assertEqual(balancer, {"role": ROLE_ENTRY_POINT, "targets_unread": True})
            found = states(
                ("oci", private, INSTANCE), ("vnic", own, "vnic"), ("lb", balancer, "lb")
            )
            self.assertEqual((found["oci"], found["lb"]), (UNKNOWN, UNKNOWN))

    def test_an_instance_is_judged_through_every_interface_tied_to_it(self) -> None:
        two = {"attachedVnics": [{"privateIp": "10.0.0.2"}, {"privateIp": "10.0.1.2"}]}
        machine = oci_leaves("Instance", {**two})
        self.assertEqual(machine["expects"], 2)
        closed = oci_leaves(
            "SecurityList", {"ingressSecurityRules": [{"protocol": "6", "source": "10.0.0.0/8"}]}
        )
        opened = oci_leaves(
            "SecurityList", {"ingressSecurityRules": [{"protocol": "all", "source": "0.0.0.0/0"}]}
        )
        private = oci_leaves("Vnic", {"privateIp": "10.0.0.2", "subnetId": "s1"}, True, INSTANCE)
        rest: List[Item] = [
            ("s1", oci_leaves("Subnet", {"securityListIds": ["l1"]}), "s1"),
            ("s2", oci_leaves("Subnet", {"securityListIds": ["l2"]}), "s2"),
            ("l1", closed, "l1"),
            ("l2", opened, "l2"),
        ]
        public = {"privateIp": "10.0.1.2", "publicIp": "203.0.113.9", "subnetId": "s2"}
        cases: List[Tuple[str, List[Item], str]] = [
            # The public interface is tied to nothing: its open list is not weighed,
            # and the closed list of the other interface closes nothing.
            (
                "the public interface is not tied to it",
                [("vb", oci_leaves("Vnic", public), "vb")],
                UNKNOWN,
            ),
            ("the public interface did not come back", [], UNKNOWN),
            (
                "both are tied to it",
                [("vb", oci_leaves("Vnic", public, True, INSTANCE), "vb")],
                EXPOSED,
            ),
        ]
        for name, more, expected in cases:
            with self.subTest(case=name):
                found = states(("oci", machine, INSTANCE), ("va", private, "va"), *rest, *more)
                self.assertEqual(found["oci"], expected)

    def test_an_ipv6_address_keeps_an_instance_open(self) -> None:
        # The names are those resource search returned for a live tenancy.
        v6 = oci_leaves(
            "Vnic",
            {"privateIp": "10.0.0.9", "assignedIpV6Addresses": ["2001:db8::1"], "subnetId": "s"},
            True,
            INSTANCE,
        )
        self.assertIs(v6["addressed"], True)
        none = oci_leaves(
            "Vnic", {"privateIp": "10.0.0.9", "assignedIpV6Addresses": None, "subnetId": "s"}
        )
        self.assertIs(none["addressed"], False)
        attached = {"attachedVnics": [{"privateIp": "10.0.0.9"}]}
        with_v6 = oci_leaves("Instance", {**attached, "attachedIpV6Vnics": [{"vnicId": "v"}]})
        self.assertIs(with_v6["closed"], False)
        without = oci_leaves("Instance", {**attached, "attachedIpV6Vnics": None})
        self.assertIs(without["closed"], True)
        subnet: Item = ("subnet", oci_leaves("Subnet", {"securityListIds": ["list"]}), "s")
        opened = oci_leaves(
            "SecurityList", {"ingressSecurityRules": [{"protocol": "all", "source": "::/0"}]}
        )
        found = states(
            ("oci", without, INSTANCE), ("vnic", v6, "vnic"), subnet, ("list", opened, "list")
        )
        self.assertEqual(found["oci"], EXPOSED)
        closed = oci_leaves("SecurityList", {"ingressSecurityRules": []})
        found = states(
            ("oci", with_v6, INSTANCE), ("vnic", none, "vnic"), subnet, ("list", closed, "list")
        )
        self.assertEqual(found["oci"], UNKNOWN)

    def test_a_bucket_and_what_says_nothing(self) -> None:
        public = {"role": ROLE_RESOURCE, "public": True, "label": "public bucket"}
        self.assertEqual(oci_leaves("Bucket", {"publicAccessType": "ObjectRead"}), public)
        self.assertEqual(
            oci_leaves("Bucket", {"publicAccessType": "ObjectReadWithoutList"}), public
        )
        self.assertEqual(
            oci_leaves("Bucket", {"publicAccessType": "NoPublicAccess"}),
            {"role": ROLE_RESOURCE, "public": False},
        )
        # A value this does not know is not taken for closed.
        self.assertEqual(oci_leaves("Bucket", {"publicAccessType": "Something"}), {})
        self.assertEqual(oci_leaves("Bucket", {"namespace": "n"}), {})
        self.assertEqual(oci_leaves("Vcn", {"cidrBlock": "10.0.0.0/16"}), {})
        self.assertEqual(oci_leaves(None, {"a": 1}), {})
        self.assertEqual(
            [OCI_QUERY.format(type=kind) for kind in OCI_DETAIL_TYPES][0],
            "query instance resources return allAdditionalFields",
        )


if __name__ == "__main__":
    unittest.main()
