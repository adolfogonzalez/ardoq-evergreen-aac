"""The cloud network model as each cloud connector reads it (ADR 0060).

Off, a connector asks for nothing more, adds no node and stamps no field. On,
Azure and Google Cloud read the response they already hold, OCI makes one more
search for each network type the tenancy holds, and AWS lists the network with
the services' own read-only operations; a read that is refused is said on the
root of the tree and never fails the source. The payloads are shaped as the
four clouds answered on 2026-12-20.
"""

import json
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Iterator, List, Mapping, Optional, Set, Tuple, cast
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags

from ardoq_sync.architecture import cloud_network_catalogue as names
from ardoq_sync.connectors import cloud_network, cloud_network_aws, cloud_network_oci_api
from ardoq_sync.connectors.aws import TARGET_RESOURCE_TYPES, AWSConnector
from ardoq_sync.connectors.azure import AzureConnector
from ardoq_sync.connectors.cloud_network_oci import OCI_NETWORK_TYPES
from ardoq_sync.connectors.gcp import SEARCH_READ_MASK, GCPConnector
from ardoq_sync.connectors.oci import RESOURCE_SEARCH_QUERY, OCIConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_FEATURE_CLOUD_NETWORK_MODEL

# An address of one host: bare, or as a range that holds only it.
HOST_ADDRESS = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b(?!/(?:[12]?\d|3[01])\b)")


def flags(on: bool) -> FakeFlags:
    return FakeFlags(**({FF_FEATURE_CLOUD_NETWORK_MODEL: True} if on else {}))


def network(node: ResourceNode) -> Dict[str, Any]:
    return {k: v for k, v in node.extra_fields.items() if k in names.NETWORK_ATTRIBUTES}


def named(nodes: List[ResourceNode]) -> Dict[str, ResourceNode]:
    return {node.name: node for node in nodes}


def references(nodes: List[ResourceNode], name: str) -> Set[Tuple[str, Any]]:
    by_id = {node.id: node.name for node in nodes}
    return {(by_id[target], kind) for target, kind in named(nodes)[name].relationships}


def peered(nodes: List[ResourceNode]) -> Set[Tuple[str, ...]]:
    """Each pair of networks tied by a peering reference, whichever end holds it."""
    by_id = {node.id: node.name for node in nodes}
    return {
        tuple(sorted((node.name, by_id[target])))
        for node in nodes
        for target, kind in node.relationships
        if kind == names.REFERENCE_PEERS_WITH
    }


def unchanged(nodes: List[ResourceNode]) -> List[Any]:
    """Everything the flag must not change on a node."""
    return [
        (
            node.id,
            node.name,
            node.parent_id,
            node.depth,
            node.resource_type,
            {k: v for k, v in node.extra_fields.items() if k not in names.NETWORK_ATTRIBUTES},
            node.connections,
        )
        for node in nodes
    ]


class FlagOffAndOn(ConfigSandbox):
    """What every cloud's tree must hold with the flag off and with it on."""

    def assert_off_is_untouched(self, off: List[ResourceNode], on: List[ResourceNode]) -> None:
        self.assertTrue(all(not network(node) for node in off))
        self.assertTrue(all(not node.relationships for node in off))
        ids = {node.id for node in off}
        # Every node the flag-off tree holds is in the flag-on tree, as it was.
        self.assertEqual(unchanged(off), unchanged([node for node in on if node.id in ids]))

    def assert_no_host_address_kept(self, records: List[Dict[str, Any]]) -> None:
        """No record holds a host's address in what was kept of the network."""
        leaves = [
            record[cloud_network.LEAVES] for record in records if cloud_network.LEAVES in record
        ]
        self.assertTrue(leaves)
        kept = json.dumps(leaves)
        self.assertIsNone(HOST_ADDRESS.search(kept), HOST_ADDRESS.search(kept))
        self.assertNotIn("2001:db8::9", kept)

    def assert_no_host_address(self, nodes: List[ResourceNode]) -> None:
        kept = json.dumps([network(node) for node in nodes])
        self.assertIsNone(HOST_ADDRESS.search(kept))


SUB = "/subscriptions/s1/resourceGroups/rg/providers"
VNET_A = f"{SUB}/Microsoft.Network/virtualNetworks/vnet-a"
VNET_B = f"{SUB}/Microsoft.Network/virtualNetworks/vnet-b"
HUB = "/subscriptions/s2/resourceGroups/hub/providers/Microsoft.Network/virtualNetworks/hub"
ROUTES = f"{SUB}/Microsoft.Network/routeTables/rt"
GROUP = f"{SUB}/Microsoft.Network/networkSecurityGroups/nsg"
MACHINE = f"{SUB}/Microsoft.Compute/virtualMachines/vm"
ZONE = f"{SUB}/Microsoft.Network/privateDnsZones/corp.internal"


def azure_resource(
    resource_id: str, kind: str, properties: Mapping[str, Any], tags: Optional[Any] = None
) -> Dict[str, Any]:
    return {
        "id": resource_id,
        "name": resource_id.rsplit("/", 1)[-1],
        "type": kind,
        "location": "eastus2",
        "tags": tags,
        "properties": dict(properties),
    }


def peering(remote: str, state: str) -> Dict[str, Any]:
    return {"properties": {"remoteVirtualNetwork": {"id": remote}, "peeringState": state}}


AZURE_PAGE: List[Dict[str, Any]] = [
    azure_resource(
        VNET_A,
        "microsoft.network/virtualnetworks",
        {
            "addressSpace": {"addressPrefixes": ["10.61.0.0/16"]},
            "subnets": [
                {
                    "id": f"{VNET_A}/subnets/app",
                    "name": "app",
                    "properties": {
                        "addressPrefix": "10.61.1.0/24",
                        "routeTable": {"id": ROUTES},
                        "networkSecurityGroup": {"id": GROUP},
                    },
                },
                {
                    "id": f"{VNET_A}/subnets/data",
                    "name": "data",
                    "properties": {"addressPrefix": "10.61.2.0/24"},
                },
            ],
            "virtualNetworkPeerings": [peering(VNET_B, "Connected"), peering(HUB, "Initiated")],
        },
        {"Environment": "dev"},
    ),
    azure_resource(
        VNET_B,
        "microsoft.network/virtualnetworks",
        {
            "addressSpace": {"addressPrefixes": ["10.62.0.0/16"]},
            "virtualNetworkPeerings": [peering(VNET_A, "Connected")],
        },
        {"environment": "prod"},
    ),
    azure_resource(
        ROUTES,
        "microsoft.network/routetables",
        {
            "routes": [
                {
                    "properties": {
                        "addressPrefix": "10.62.0.0/16",
                        "nextHopType": "VirtualAppliance",
                    }
                },
                {"properties": {"addressPrefix": "0.0.0.0/0", "nextHopType": "Internet"}},
            ],
            "subnets": [{"id": f"{VNET_A}/subnets/app"}],
        },
    ),
    azure_resource(
        GROUP,
        "microsoft.network/networksecuritygroups",
        {
            "securityRules": [
                {"properties": {"direction": "Inbound"}},
                {"properties": {"direction": "Inbound"}},
                {"properties": {"direction": "Outbound"}},
            ],
            "subnets": [{"id": f"{VNET_A}/subnets/app"}],
        },
    ),
    azure_resource(
        f"{SUB}/Microsoft.Network/networkInterfaces/nic",
        "microsoft.network/networkinterfaces",
        {
            "virtualMachine": {"id": MACHINE},
            "ipConfigurations": [
                {
                    "properties": {
                        "privateIPAddress": "10.61.1.4",
                        "subnet": {"id": f"{VNET_A}/subnets/app"},
                    }
                }
            ],
        },
    ),
    azure_resource(MACHINE, "microsoft.compute/virtualmachines", {"vmId": "v"}),
    azure_resource(
        f"{SUB}/Microsoft.Network/privateEndpoints/pe",
        "microsoft.network/privateendpoints",
        {
            "subnet": {"id": f"{VNET_A}/subnets/data"},
            "privateLinkServiceConnections": [
                {
                    "properties": {
                        "privateLinkServiceId": f"{SUB}/Microsoft.Storage/storageAccounts/stor",
                        "privateLinkServiceConnectionState": {"status": "Approved"},
                    }
                }
            ],
        },
    ),
    azure_resource(ZONE, "microsoft.network/privatednszones", {"numberOfRecordSets": 3}),
    azure_resource(
        f"{ZONE}/virtualNetworkLinks/link",
        "microsoft.network/privatednszones/virtualnetworklinks",
        {"virtualNetwork": {"id": VNET_A}},
    ),
    azure_resource(
        f"{SUB}/Microsoft.Network/dnszones/example.org",
        "microsoft.network/dnszones",
        {"numberOfRecordSets": 2, "zoneType": "Public"},
    ),
    azure_resource(f"{SUB}/Microsoft.Storage/storageAccounts/stor", "microsoft.storage/x", {}),
]


class _Request:
    def __init__(self, **kwargs: Any) -> None:
        self.__dict__.update(kwargs)


class AzureTest(FlagOffAndOn):
    """Two peered networks, one peered with a hub in another subscription, as
    Resource Graph returned them."""

    def fetch(
        self, on: bool, page: Optional[List[Dict[str, Any]]] = None
    ) -> Tuple[MagicMock, List[Dict[str, Any]], List[ResourceNode]]:
        client = MagicMock()
        client.resources.return_value = SimpleNamespace(
            data=json.loads(json.dumps(AZURE_PAGE if page is None else page)), skip_token=None
        )
        connector = AzureConnector(client, "s1", flags=flags(on))
        with (
            patch("ardoq_sync.connectors.azure.QueryRequest", _Request),
            patch("ardoq_sync.connectors.azure.QueryRequestOptions", _Request),
        ):
            data = connector.fetch_data()
        return client, data, connector.resource_tree_from(data)

    def test_off_nothing_is_kept_and_no_node_is_added_or_stamped(self) -> None:
        client, data, off = self.fetch(False)
        on_client, _, on = self.fetch(True)
        self.assertEqual(client.resources.call_count, 1)
        # On, the same one request: the network is in the page already read.
        self.assertEqual(on_client.resources.call_count, 1)
        self.assertTrue(all(cloud_network.LEAVES not in record for record in data))
        self.assert_off_is_untouched(off, on)
        self.assertEqual(len(on) - len(off), 2)

    def test_on_the_page_already_held_gives_the_networks_and_their_subnets(self) -> None:
        _, _, nodes = self.fetch(True)
        by_name = named(nodes)
        a = network(by_name["vnet-a"])
        self.assertEqual(a[names.NETWORK_KIND], names.KIND_NETWORK)
        self.assertEqual(a[names.ADDRESS_RANGES], "10.61.0.0/16")
        self.assertEqual((a[names.SUBNET_COUNT], a[names.WORKLOAD_COUNT]), (2, 2))
        self.assertEqual(a[names.PEER_NETWORKS], "hub (Pending), vnet-b (Connected)")
        self.assertEqual(a[names.CONNECTION_STATE], names.STATE_PENDING)
        self.assertEqual(a[names.PEERING_SCOPE], names.SCOPE_OTHER)
        self.assertEqual(a[names.ENVIRONMENT_CROSSING], names.CROSSES)
        self.assertEqual(a[names.CROSS_ENVIRONMENT_PEERS], "vnet-b (prod)")
        # One reference for the pair, though each network lists the other.
        self.assertEqual(peered(nodes), {("vnet-a", "vnet-b")})
        app = network(by_name["vnet-a/app"])
        self.assertEqual(app[names.NETWORK_NAME], "vnet-a")
        self.assertEqual(app[names.ADDRESS_RANGES], "10.61.1.0/24")
        self.assertEqual(app[names.ROUTE_TABLE], "rt")
        self.assertEqual(app[names.DEFAULT_ROUTE], names.GATEWAY_INTERNET)
        self.assertEqual(app[names.RULE_SETS], "nsg")
        self.assertEqual(app[names.WORKLOAD_COUNT], 1)
        self.assertEqual(
            references(nodes, "vnet-a/app"),
            {
                ("vnet-a", names.REFERENCE_LOCATED_IN),
                ("rt", names.REFERENCE_ROUTES_THROUGH),
                ("nsg", names.REFERENCE_GOVERNED_BY),
            },
        )
        # A subnet with no table of its own follows Azure's system routes.
        self.assertEqual(network(by_name["vnet-a/data"])[names.DEFAULT_ROUTE], names.HOP_SYSTEM)
        self.assertEqual(by_name["vnet-a/app"].parent_id, by_name["vnet-a"].parent_id)
        self.assert_no_host_address(nodes)

    def test_a_machine_sits_where_its_interface_does(self) -> None:
        _, _, nodes = self.fetch(True)
        machine = network(named(nodes)["vm"])
        self.assertEqual(
            (machine[names.SUBNETS], machine[names.NETWORK_NAME]), ("vnet-a/app", "vnet-a")
        )
        self.assertNotIn(names.NETWORK_KIND, machine)
        self.assertEqual(references(nodes, "vm"), {("vnet-a/app", names.REFERENCE_LOCATED_IN)})

    def test_the_rest_of_the_network_is_stated_in_the_same_words(self) -> None:
        _, _, nodes = self.fetch(True)
        by_name = named(nodes)
        table = network(by_name["rt"])
        self.assertEqual(table[names.ROUTE_COUNT], 2)
        self.assertEqual(
            table[names.ROUTES],
            f"10.62.0.0/16 -> {names.HOP_APPLIANCE}, 0.0.0.0/0 -> {names.GATEWAY_INTERNET}",
        )
        rules = network(by_name["nsg"])
        self.assertEqual(
            (rules[names.INBOUND_RULE_COUNT], rules[names.OUTBOUND_RULE_COUNT]), (2, 1)
        )
        endpoint = network(by_name["pe"])
        self.assertEqual(endpoint[names.NETWORK_KIND], names.KIND_PRIVATE_ENDPOINT)
        self.assertEqual(endpoint[names.PRIVATE_SERVICE], "stor")
        self.assertEqual(endpoint[names.CONNECTION_STATE], names.STATE_CONNECTED)
        self.assertEqual(endpoint[names.SUBNETS], "vnet-a/data")
        private = network(by_name["corp.internal"])
        self.assertEqual(private[names.DNS_VISIBILITY], names.DNS_PRIVATE)
        self.assertEqual(private[names.DNS_RECORD_COUNT], 3)
        self.assertEqual(
            references(nodes, "corp.internal"), {("vnet-a", names.REFERENCE_ATTACHED_TO)}
        )
        self.assertEqual(network(by_name["example.org"])[names.DNS_VISIBILITY], names.DNS_PUBLIC)
        self.assertEqual(network(by_name["stor"]), {})
        root = next(node for node in nodes if node.depth == 0)
        self.assertEqual(network(root), {names.READ_STATUS: names.READ_REPORTED})

    def routed(self, routes: Optional[List[Dict[str, Any]]], nat: bool) -> Dict[str, Any]:
        """The subnet and the table of a network whose one subnet has a table
        with ``routes``, and a NAT gateway or none."""
        subnet: Dict[str, Any] = {"addressPrefix": "10.61.1.0/24", "routeTable": {"id": ROUTES}}
        if nat:
            subnet["natGateway"] = {"id": f"{SUB}/Microsoft.Network/natGateways/nat"}
        page = [
            azure_resource(
                VNET_A,
                "microsoft.network/virtualnetworks",
                {"subnets": [{"id": f"{VNET_A}/subnets/app", "name": "app", "properties": subnet}]},
            ),
            azure_resource(
                ROUTES,
                "microsoft.network/routetables",
                {} if routes is None else {"routes": routes},
            ),
        ]
        _, _, nodes = self.fetch(True, page)
        by_name = named(nodes)
        return {"subnet": network(by_name["vnet-a/app"]), "table": network(by_name["rt"])}

    @staticmethod
    def route(prefix: str, hop: str) -> Dict[str, Any]:
        return {"properties": {"addressPrefix": prefix, "nextHopType": hop}}

    def test_a_route_somebody_wrote_comes_before_the_subnet_s_nat_gateway(self) -> None:
        # Azure sends 0.0.0.0/0 to an appliance a route names, past the NAT gateway.
        found = self.routed([self.route("0.0.0.0/0", "VirtualAppliance")], nat=True)
        self.assertEqual(found["subnet"][names.DEFAULT_ROUTE], names.HOP_APPLIANCE)
        # A route to the internet still leaves through the subnet's NAT gateway.
        found = self.routed([self.route("0.0.0.0/0", "Internet")], nat=True)
        self.assertEqual(found["subnet"][names.DEFAULT_ROUTE], names.GATEWAY_NAT)
        self.assertEqual(found["table"][names.DEFAULT_ROUTE], names.GATEWAY_INTERNET)
        found = self.routed([self.route("10.62.0.0/16", "VirtualAppliance")], nat=True)
        self.assertEqual(found["subnet"][names.DEFAULT_ROUTE], names.GATEWAY_NAT)

    def test_a_table_with_no_default_route_leaves_azure_s_system_route(self) -> None:
        found = self.routed([self.route("10.62.0.0/16", "VirtualAppliance")], nat=False)
        self.assertEqual(found["subnet"][names.DEFAULT_ROUTE], names.HOP_SYSTEM)
        self.assertEqual(found["table"][names.DEFAULT_ROUTE], names.HOP_SYSTEM)
        self.assertEqual(found["table"][names.ROUTE_COUNT], 1)
        found = self.routed([], nat=False)
        self.assertEqual(found["table"][names.ROUTE_COUNT], 0)
        self.assertEqual(found["subnet"][names.DEFAULT_ROUTE], names.HOP_SYSTEM)

    def test_a_table_that_came_without_its_routes_claims_no_default_route(self) -> None:
        found = self.routed(None, nat=True)
        self.assertEqual(found["table"][names.DEFAULT_ROUTE], names.NOT_REPORTED)
        self.assertNotIn(names.ROUTE_COUNT, found["table"])
        self.assertEqual(found["subnet"][names.DEFAULT_ROUTE], names.NOT_REPORTED)

    def test_a_route_to_one_host_is_counted_and_not_shown(self) -> None:
        found = self.routed(
            [self.route("10.9.9.9/32", "VirtualAppliance"), self.route("0.0.0.0/0", "Internet")],
            nat=False,
        )
        self.assertEqual(found["table"][names.ROUTE_COUNT], 2)
        self.assertEqual(found["table"][names.ROUTES], f"0.0.0.0/0 -> {names.GATEWAY_INTERNET}")

    def test_a_host_route_is_in_no_record_that_is_kept(self) -> None:
        routes = [
            self.route("10.9.9.9/32", "VirtualAppliance"),
            self.route("0.0.0.0/0", "Internet"),
        ]
        page = [azure_resource(ROUTES, "microsoft.network/routetables", {"routes": routes})]
        _, data, nodes = self.fetch(True, page)
        self.assert_no_host_address_kept(data)
        self.assertEqual(network(named(nodes)["rt"])[names.ROUTE_COUNT], 2)

    def connector_of(self, page: List[Dict[str, Any]], on: bool = True) -> AzureConnector:
        client = MagicMock()
        client.resources.return_value = SimpleNamespace(
            data=json.loads(json.dumps(page)), skip_token=None
        )
        connector = AzureConnector(client, "s1", flags=flags(on))
        with (
            patch("ardoq_sync.connectors.azure.QueryRequest", _Request),
            patch("ardoq_sync.connectors.azure.QueryRequestOptions", _Request),
        ):
            connector.fetch_resource_tree()
        return connector

    def test_a_network_with_more_subnets_than_are_kept_names_their_type_unread(self) -> None:
        subnet_type = "microsoft.network/virtualnetworks/subnets"
        whole = self.connector_of(AZURE_PAGE)
        self.assertEqual(whole.read_report().unread_resource_types, frozenset())
        self.assertEqual(
            whole.read_report().owned_reference_types, tuple(names.NETWORK_REFERENCE_SETTINGS)
        )
        self.assertEqual(
            self.connector_of(AZURE_PAGE, on=False).read_report().owned_reference_types, ()
        )
        subnets: List[Dict[str, Any]] = [
            {"id": f"{VNET_A}/subnets/s{n}", "name": f"s{n}", "properties": {}}
            for n in range(cloud_network.MAX_SUBNETS_PER_NETWORK + 1)
        ]

        # As many as Azure allows one virtual network: every one is a
        # component, nothing is cut and nothing is unread.
        self.assertEqual(cloud_network.MAX_SUBNETS_PER_NETWORK, 3000)
        full = self.connector_of(
            [azure_resource(VNET_A, "microsoft.network/virtualnetworks", {"subnets": subnets[:-1]})]
        )
        self.assertEqual(full.read_report().unread_resource_types, frozenset())
        self.assertEqual(
            full.read_report().owned_reference_types, tuple(names.NETWORK_REFERENCE_SETTINGS)
        )
        page = [azure_resource(VNET_A, "microsoft.network/virtualnetworks", {"subnets": subnets})]
        cut = self.connector_of(page)
        # A subnet beyond the bound is no node, and is not gone: the aligner
        # spares what Ardoq holds of the type, and no reference is taken as gone.
        self.assertEqual(cut.read_report().unread_resource_types, {subnet_type})
        self.assertEqual(cut.read_report().owned_reference_types, ())
        # The network states the subnets that were kept, and the root says the
        # list was cut short; at the bound it says nothing of the kind.
        for held, status in ((subnets[:-1], names.READ_REPORTED), (subnets, names.READ_PARTLY)):
            page = [azure_resource(VNET_A, "microsoft.network/virtualnetworks", {"subnets": held})]
            _, _, nodes = self.fetch(True, page)
            (root,) = [node for node in nodes if node.parent_id is None]
            self.assertEqual(network(root)[names.READ_STATUS], status)
            said = str(network(root).get(names.UNREAD))
            self.assertEqual(f"{names.KIND_SUBNET} of a network" in said, held is subnets)
            self.assertNotIn(cloud_network.UNREAD_SUBNETS, said)
            self.assertEqual(network(named(nodes)["vnet-a"])[names.SUBNET_COUNT], 3000)
            made = [node for node in nodes if node.resource_type == subnet_type]
            self.assertEqual(len(made), 3000)

    def test_a_subnet_the_tree_cannot_keep_leaves_its_type_unread(self) -> None:
        subnet_type = "microsoft.network/virtualnetworks/subnets"
        kept: Dict[str, Any] = {"id": f"{VNET_A}/subnets/a", "name": "a", "properties": {}}
        documents: Dict[str, Any] = {
            "an entry without its ID": {"subnets": [kept, {"name": "b", "properties": {}}]},
            "an entry that is no object": {"subnets": [kept, "b"]},
            "a list that is none": {"subnets": "a"},
            "no document at all": None,
        }
        for label, properties in documents.items():
            with self.subTest(document=label):
                record = azure_resource(VNET_A, "microsoft.network/virtualnetworks", {})
                record["properties"] = properties
                connector = self.connector_of([record])
                # The subnet the document holds and the tree lacks is not gone,
                # and no reference is taken as gone with it.
                self.assertEqual(connector.read_report().unread_resource_types, {subnet_type})
                self.assertEqual(connector.read_report().owned_reference_types, ())
                # Not read whole, and not cut at a bound: the root says which.
                _, _, nodes = self.fetch(True, [record])
                (root,) = [node for node in nodes if node.parent_id is None]
                said = str(network(root).get(names.UNREAD))
                self.assertIn(cloud_network.UNREAD_SUBNETS, said)
                self.assertNotIn("cut short", said)
                self.assertEqual(network(root)[names.READ_STATUS], names.READ_PARTLY)
        # Beside another list cut at its bound, the subnets are still said to
        # be unread, not cut: the subnet list was not past its own bound.
        peers = [peering(f"{VNET_B}{n}", "Connected") for n in range(cloud_network.MAX_KEYS + 1)]
        record = azure_resource(
            VNET_A,
            "microsoft.network/virtualnetworks",
            {"subnets": [kept, {"name": "b", "properties": {}}], "virtualNetworkPeerings": peers},
        )
        self.assertEqual(
            self.connector_of([record]).read_report().unread_resource_types, {subnet_type}
        )
        _, _, nodes = self.fetch(True, [record])
        (root,) = [node for node in nodes if node.parent_id is None]
        said = str(network(root).get(names.UNREAD))
        self.assertIn(cloud_network.UNREAD_SUBNETS, said)
        self.assertNotIn(f"{names.KIND_SUBNET} of a network", said)
        # A network that holds no subnet says so, and nothing is unread.
        whole = self.connector_of(
            [azure_resource(VNET_A, "microsoft.network/virtualnetworks", {"subnets": [kept]})]
        )
        self.assertEqual(whole.read_report().unread_resource_types, frozenset())
        empty = self.connector_of(
            [azure_resource(VNET_A, "microsoft.network/virtualnetworks", {"subnets": []})]
        )
        self.assertEqual(empty.read_report().unread_resource_types, frozenset())

    def test_the_subnets_of_a_network_are_not_kept_in_its_own_record(self) -> None:
        # Each subnet is a record of its own in the tree. Kept inside the
        # network's record too, 3,000 of them make it longer than a catalogue
        # line may be (1 MiB), and the catalogue would hold a marker for it.
        subnets: List[Dict[str, Any]] = [
            {
                "id": f"{VNET_A}/subnets/snet-application-tier-{n:04d}",
                "name": f"snet-application-tier-{n:04d}",
                "properties": {
                    "addressPrefix": f"10.{n // 256}.{n % 256}.0/24",
                    "routeTable": {"id": ROUTES},
                    "networkSecurityGroup": {"id": f"{SUB}/Microsoft.Network/x/nsg-{n}"},
                },
            }
            for n in range(cloud_network.MAX_SUBNETS_PER_NETWORK)
        ]
        page = [azure_resource(VNET_A, "microsoft.network/virtualnetworks", {"subnets": subnets})]
        self.assertGreater(len(json.dumps(page)), 1024 * 1024)
        connector = self.connector_of(page)
        with (
            patch("ardoq_sync.connectors.azure.QueryRequest", _Request),
            patch("ardoq_sync.connectors.azure.QueryRequestOptions", _Request),
        ):
            data = connector.fetch_data()
        (record,) = data
        self.assertNotIn("children", record[cloud_network.LEAVES])
        self.assertLess(len(json.dumps(record)), 4096)
        # The tree built from those records holds every subnet, and each
        # record of it is small.
        nodes = connector.resource_tree_from(data)
        made = [n for n in nodes if n.resource_type.endswith("/subnets")]
        self.assertEqual(len(made), cloud_network.MAX_SUBNETS_PER_NETWORK)
        self.assertLess(max(len(json.dumps(n.extra_fields, default=str)) for n in nodes), 4096)
        self.assertEqual(connector.read_report().unread_resource_types, frozenset())
        # The read lets the subnets go with that tree: a second tree from it
        # would lack every one, so it is refused rather than built.
        self.assertEqual(connector._subnets, {})
        with self.assertRaises(APIError):
            connector.resource_tree_from(data)
        # The next read forgets what the last one held.
        connector.client.resources.return_value = SimpleNamespace(data=[], skip_token=None)
        with (
            patch("ardoq_sync.connectors.azure.QueryRequest", _Request),
            patch("ardoq_sync.connectors.azure.QueryRequestOptions", _Request),
        ):
            self.assertEqual(connector.fetch_data(), [])
        nodes = connector.resource_tree_from(data)
        self.assertEqual([n for n in nodes if n.resource_type.endswith("/subnets")], [])

    def test_a_hub_with_more_peerings_than_are_kept_says_its_list_was_cut(self) -> None:
        spokes = [
            peering(f"{SUB}/Microsoft.Network/virtualNetworks/spoke-{n}", "Connected")
            for n in range(cloud_network.MAX_KEYS + 100)
        ]
        page = [
            azure_resource(
                VNET_A, "microsoft.network/virtualnetworks", {"virtualNetworkPeerings": spokes}
            )
        ]
        _, _, nodes = self.fetch(True, page)
        hub = network(named(nodes)["vnet-a"])
        self.assertIn(
            f"(+{cloud_network.MAX_KEYS - cloud_network.MAX_SHOWN} more)", hub[names.PEER_NETWORKS]
        )
        root = network(next(node for node in nodes if node.depth == 0))
        self.assertEqual(
            root,
            {
                names.READ_STATUS: names.READ_PARTLY,
                names.UNREAD: "lists of 1 resources (cut short)",
            },
        )
        # The next read starts afresh: one long list marks no other resource.
        _, _, nodes = self.fetch(True)
        root = network(next(node for node in nodes if node.depth == 0))
        self.assertEqual(root, {names.READ_STATUS: names.READ_REPORTED})

    def test_two_reads_of_the_same_page_give_the_same_tree(self) -> None:
        _, _, first = self.fetch(True)
        _, _, second = self.fetch(True)
        self.assertEqual(
            [(n.id, n.extra_fields, n.relationships) for n in first],
            [(n.id, n.extra_fields, n.relationships) for n in second],
        )


PROJECT = "https://www.googleapis.com/compute/v1/projects/proj"
NET_A = f"{PROJECT}/global/networks/net-a"
NET_B = f"{PROJECT}/global/networks/net-b"
SUBNET = f"{PROJECT}/regions/us-central1/subnetworks/app"


def asset(
    name: str, asset_type: str, document: Mapping[str, Any], service: str = "compute"
) -> SimpleNamespace:
    return SimpleNamespace(
        name=f"//{service}.googleapis.com/projects/proj/{name}",
        asset_type=asset_type,
        display_name=name.rsplit("/", 1)[-1],
        location="us-central1",
        labels={},
        state="",
        versioned_resources=[SimpleNamespace(resource=dict(document))],
    )


GCP_ASSETS = [
    asset(
        "global/networks/net-a",
        "compute.googleapis.com/Network",
        {"selfLink": NET_A, "peerings": [{"network": NET_B, "state": "ACTIVE"}]},
    ),
    asset(
        "global/networks/net-b",
        "compute.googleapis.com/Network",
        {"selfLink": NET_B, "peerings": [{"network": NET_A, "state": "ACTIVE"}]},
    ),
    asset(
        "regions/us-central1/subnetworks/app",
        "compute.googleapis.com/Subnetwork",
        {
            "selfLink": SUBNET,
            "network": NET_A,
            "ipCidrRange": "10.61.1.0/24",
            "secondaryIpRanges": [{"rangeName": "pods", "ipCidrRange": "10.161.0.0/20"}],
        },
    ),
    asset(
        "global/routes/default-route",
        "compute.googleapis.com/Route",
        {
            "network": NET_A,
            "destRange": "0.0.0.0/0",
            "priority": 1000,
            "nextHopGateway": f"{PROJECT}/global/gateways/default-internet-gateway",
        },
    ),
    asset(
        "global/firewalls/allow-ssh",
        "compute.googleapis.com/Firewall",
        {"network": NET_A, "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"]},
    ),
    asset(
        "zones/us-central1-a/instances/vm",
        "compute.googleapis.com/Instance",
        {"networkInterfaces": [{"network": NET_A, "subnetwork": SUBNET, "networkIP": "10.61.1.9"}]},
    ),
    asset(
        "managedZones/corp",
        "dns.googleapis.com/ManagedZone",
        {
            "dnsName": "corp.internal.",
            "visibility": "private",
            "privateVisibilityConfig": {"networks": [{"networkUrl": NET_A}]},
        },
        service="dns",
    ),
    asset(
        "managedZones/corp/rrsets/corp.internal./NS",
        "dns.googleapis.com/ResourceRecordSet",
        {},
        service="dns",
    ),
    asset(
        "managedZones/corp/rrsets/corp.internal./SOA",
        "dns.googleapis.com/ResourceRecordSet",
        {},
        service="dns",
    ),
    asset("topics/events", "pubsub.googleapis.com/Topic", {"name": "events"}, service="pubsub"),
]


class GcpTest(FlagOffAndOn):
    """Two peered networks, as Cloud Asset search returned them."""

    def fetch(
        self, on: bool, more: Tuple[SimpleNamespace, ...] = ()
    ) -> Tuple[MagicMock, MagicMock, List[Dict[str, Any]], Any]:
        client = MagicMock()
        client.search_all_resources.return_value = [*GCP_ASSETS, *more]
        connector = GCPConnector(client, "proj", flags=flags(on))
        mask = MagicMock()
        with patch("ardoq_sync.connectors.gcp.field_mask_pb2", mask):
            data = connector.fetch_data()
        return client, mask, data, connector.resource_tree_from(data)

    def test_off_nothing_is_kept_and_no_node_is_stamped(self) -> None:
        client, mask, data, off = self.fetch(False)
        on_client, on_mask, _, on = self.fetch(True)
        self.assertEqual(client.search_all_resources.call_count, 1)
        self.assertEqual(on_client.search_all_resources.call_count, 1)
        # On, the same fields of the same page are asked for.
        self.assertEqual(mask.FieldMask.call_args.kwargs["paths"], list(SEARCH_READ_MASK))
        self.assertEqual(on_mask.FieldMask.call_args.kwargs["paths"], list(SEARCH_READ_MASK))
        self.assertTrue(all(cloud_network.LEAVES not in record for record in data))
        self.assert_off_is_untouched(off, on)
        self.assertEqual(len(on), len(off))

    @staticmethod
    def default_route(name: str, priority: int, **document: Any) -> SimpleNamespace:
        return asset(
            f"global/routes/{name}",
            "compute.googleapis.com/Route",
            {"network": NET_A, "destRange": "0.0.0.0/0", "priority": priority, **document},
        )

    def test_the_default_route_is_the_one_google_cloud_takes_and_not_the_first_listed(
        self,
    ) -> None:
        tunnel = f"{PROJECT}/regions/us-central1/vpnTunnels/home"
        # Listed after the internet route, and of a lower priority: it is taken.
        _, _, _, nodes = self.fetch(
            True, (self.default_route("home", 100, nextHopVpnTunnel=tunnel),)
        )
        self.assertEqual(network(named(nodes)["app"])[names.DEFAULT_ROUTE], names.GATEWAY_VPN)
        self.assertEqual(network(named(nodes)["net-a"])[names.ROUTE_COUNT], 2)
        # One for tagged instances alone is not the route of the whole subnet.
        _, _, _, nodes = self.fetch(
            True, (self.default_route("proxied", 10, nextHopIp="10.61.1.7", tags=["proxied"]),)
        )
        self.assertEqual(network(named(nodes)["app"])[names.DEFAULT_ROUTE], names.GATEWAY_INTERNET)

    def test_a_next_hop_named_by_an_address_is_an_appliance_and_the_address_is_not_kept(
        self,
    ) -> None:
        route = self.default_route("inspect", 5, nextHopIp="10.61.1.7")
        _, _, data, nodes = self.fetch(True, (route,))
        self.assertEqual(network(named(nodes)["app"])[names.DEFAULT_ROUTE], names.HOP_APPLIANCE)
        kept = json.dumps([record[cloud_network.LEAVES] for record in data])
        self.assertNotIn("10.61.1.7", kept)
        self.assertIsNone(HOST_ADDRESS.search(kept))

    def test_a_route_to_one_host_is_counted_and_not_shown(self) -> None:
        host = asset(
            "global/routes/one-host",
            "compute.googleapis.com/Route",
            {"network": NET_A, "destRange": "10.9.9.9/32", "nextHopInstance": "i"},
        )
        _, _, data, nodes = self.fetch(True, (host,))
        self.assertEqual(network(named(nodes)["net-a"])[names.ROUTE_COUNT], 2)
        self.assertEqual(network(named(nodes)["one-host"])[names.ROUTE_COUNT], 1)
        self.assertNotIn(names.ROUTES, network(named(nodes)["one-host"]))
        self.assert_no_host_address(nodes)
        self.assert_no_host_address_kept(data)

    def test_of_two_default_routes_ranked_alike_the_order_listed_does_not_decide(self) -> None:
        def default(name: str, hop: str) -> SimpleNamespace:
            document = {"network": NET_A, "destRange": "0.0.0.0/0", "priority": 1000, hop: "x"}
            return asset(f"global/routes/{name}", "compute.googleapis.com/Route", document)

        pair = (default("by-vpn", "nextHopVpnTunnel"), default("by-appliance", "nextHopInstance"))
        taken = set[Any]()
        for more in (pair, pair[::-1]):
            _, _, _, nodes = self.fetch(True, more)
            taken.add(network(named(nodes)["net-a"])[names.DEFAULT_ROUTE])
        self.assertEqual(len(taken), 1)

    def test_a_tree_read_whole_owns_the_network_s_references_and_off_none(self) -> None:
        for on, owned in ((True, tuple(names.NETWORK_REFERENCE_SETTINGS)), (False, ())):
            client = MagicMock()
            client.search_all_resources.return_value = list(GCP_ASSETS)
            connector = GCPConnector(client, "proj", flags=flags(on))
            with patch("ardoq_sync.connectors.gcp.field_mask_pb2", MagicMock()):
                connector.fetch_resource_tree()
            self.assertEqual(connector.read_report().owned_reference_types, owned)

    def test_on_the_document_already_held_gives_the_network(self) -> None:
        _, _, _, nodes = self.fetch(True)
        by_name = named(nodes)
        a = network(by_name["net-a"])
        self.assertEqual((a[names.SUBNET_COUNT], a[names.WORKLOAD_COUNT]), (1, 1))
        # A network of Google Cloud has no range of its own: its subnets' are shown.
        self.assertEqual(a[names.ADDRESS_RANGES], "10.61.1.0/24, 10.161.0.0/20")
        self.assertEqual(a[names.PEER_NETWORKS], "net-b (Connected)")
        self.assertEqual(a[names.PEERING_SCOPE], names.SCOPE_SAME)
        self.assertEqual(a[names.ENVIRONMENT_CROSSING], names.NOT_KNOWN)
        self.assertEqual(
            (a[names.ROUTE_COUNT], a[names.DEFAULT_ROUTE]), (1, names.GATEWAY_INTERNET)
        )
        self.assertEqual(peered(nodes), {("net-a", "net-b")})
        self.assertIn(("allow-ssh", names.REFERENCE_GOVERNED_BY), references(nodes, "net-a"))
        subnet = network(by_name["app"])
        self.assertEqual(subnet[names.NETWORK_NAME], "net-a")
        self.assertEqual(subnet[names.DEFAULT_ROUTE], names.GATEWAY_INTERNET)
        self.assertEqual(subnet[names.WORKLOAD_COUNT], 1)
        machine = network(by_name["vm"])
        self.assertEqual((machine[names.SUBNETS], machine[names.NETWORK_NAME]), ("app", "net-a"))
        self.assertEqual(references(nodes, "vm"), {("app", names.REFERENCE_LOCATED_IN)})
        rule = network(by_name["allow-ssh"])
        self.assertEqual((rule[names.INBOUND_RULE_COUNT], rule[names.OUTBOUND_RULE_COUNT]), (1, 0))
        zone = network(by_name["corp"])
        self.assertEqual(zone[names.DNS_ZONE_NAME], "corp.internal")
        self.assertEqual(zone[names.DNS_VISIBILITY], names.DNS_PRIVATE)
        # A zone states no count: its record sets are assets of their own.
        self.assertEqual(zone[names.DNS_RECORD_COUNT], 2)
        self.assertEqual(references(nodes, "corp"), {("net-a", names.REFERENCE_ATTACHED_TO)})
        self.assertEqual(network(by_name["events"]), {})
        self.assert_no_host_address(nodes)


OCI_DETAILS: Dict[str, Dict[str, Any]] = {
    "ocid1.vcn.a": {"cidrBlocks": ["10.61.0.0/16"], "cidrBlock": "10.61.0.0/16"},
    "ocid1.vcn.b": {"cidrBlocks": ["10.62.0.0/16"]},
    "ocid1.subnet.s": {
        "vcnId": "ocid1.vcn.a",
        "cidrBlock": "10.61.1.0/24",
        "routeTableId": "ocid1.routetable.r",
        "securityListIds": ["ocid1.securitylist.l"],
        "virtualRouterIp": "10.61.1.1",
    },
    "ocid1.routetable.r": {
        "vcnId": "ocid1.vcn.a",
        "routeRules": [
            {"destination": "0.0.0.0/0", "networkEntityId": "ocid1.internetgateway.g"},
            {"destination": "10.62.0.0/16", "networkEntityId": "ocid1.localpeeringgateway.la"},
        ],
    },
    "ocid1.securitylist.l": {
        "vcnId": "ocid1.vcn.a",
        "ingressSecurityRules": [{"protocol": "6"}, {"protocol": "1"}],
        "egressSecurityRules": [{"protocol": "all"}],
    },
    "ocid1.internetgateway.g": {"vcnId": "ocid1.vcn.a"},
    # As the search answered live: no additional field of a peering gateway.
    "ocid1.localpeeringgateway.la": {},
    "ocid1.localpeeringgateway.lb": {},
    "ocid1.drgattachment.d": {"drgId": "ocid1.drg.h", "attachedNetworkId": "ocid1.vcn.a"},
    "ocid1.instance.i": {"attachedVnics": [{"privateIp": "10.61.1.5", "compartmentId": "c1"}]},
    "ocid1.vnic.v": {"privateIp": "10.61.1.5", "subnetId": "ocid1.subnet.s"},
}
# What the Networking API lists of the two gateways. The advertised range and
# the route table are there to be left behind.
OCI_PEERINGS = [
    SimpleNamespace(
        id=f"ocid1.localpeeringgateway.l{own}",
        vcn_id=f"ocid1.vcn.{own}",
        peer_id=f"ocid1.localpeeringgateway.l{peer}",
        peering_status="PEERED",
        is_cross_tenancy_peering=False,
        peer_advertised_cidr="10.9.9.9/32",
        route_table_id="ocid1.routetable.x",
    )
    for own, peer in (("a", "b"), ("b", "a"))
]


class _OciRefusal(Exception):
    """An SDK service error: a status, a code and a message that is not to be logged."""

    def __init__(self) -> None:
        super().__init__("Authorization failed for ocid1.user.oc1..secretuser")
        self.status = 404
        self.code = "NotAuthorizedOrNotFound"


class _OciApi:
    """Stands in for the Networking and DNS clients: what each listing was
    called with, and one page, an error or pages without end in answer."""

    def __init__(self, refused: Tuple[str, ...] = (), endless: Tuple[str, ...] = ()) -> None:
        self.calls: List[Tuple[str, str, Dict[str, Any]]] = []
        self._refused = refused
        self._endless = endless

    def _answer(self, operation: str, place: str, rows: List[Any], **given: Any) -> Any:
        self.calls.append((operation, place, given))
        if operation in self._refused:
            raise _OciRefusal()
        more = operation in self._endless
        return SimpleNamespace(data=rows, has_next_page=more, next_page="p" if more else None)

    def list_local_peering_gateways(self, place: str, **given: Any) -> Any:
        return self._answer("list_local_peering_gateways", place, OCI_PEERINGS, **given)

    def list_zones(self, place: str, **given: Any) -> Any:
        rows = [SimpleNamespace(id="ocid1.customerdnszone.z", scope="PRIVATE")]
        private = given.get("scope") == "PRIVATE"
        return self._answer("list_zones", place, rows if private else [], **given)


OCI_ITEMS: List[Tuple[str, str, str]] = [
    ("ocid1.vcn.a", "Vcn", "vcn-a"),
    ("ocid1.vcn.b", "Vcn", "vcn-b"),
    ("ocid1.subnet.s", "Subnet", "app"),
    ("ocid1.routetable.r", "RouteTable", "rt"),
    ("ocid1.securitylist.l", "SecurityList", "list"),
    ("ocid1.internetgateway.g", "InternetGateway", "igw"),
    ("ocid1.localpeeringgateway.la", "LocalPeeringGateway", "lpg-a"),
    ("ocid1.localpeeringgateway.lb", "LocalPeeringGateway", "lpg-b"),
    ("ocid1.drg.h", "Drg", "drg"),
    ("ocid1.drgattachment.d", "DrgAttachment", "drg-att"),
    ("ocid1.instance.i", "Instance", "vm"),
    ("ocid1.vnic.v", "Vnic", "vnic"),
    ("ocid1.customerdnszone.z", "CustomerDnsZone", "corp.example.org"),
    ("ocid1.bucket.b", "Bucket", "bucket"),
]
OCI_HELD = [kind for kind in OCI_NETWORK_TYPES if kind in {k.lower() for _, k, _ in OCI_ITEMS}]


def found(
    identifier: str, kind: str, name: str, details: Optional[Mapping[str, Any]] = None
) -> SimpleNamespace:
    return SimpleNamespace(
        identifier=identifier,
        resource_type=kind,
        display_name=name,
        availability_domain=None,
        compartment_id="c1",
        freeform_tags={},
        defined_tags=None,
        lifecycle_state="AVAILABLE",
        additional_details=dict(details) if details is not None else {},
    )


# What a bucket states of its resilience is read with any flag off (ADR 0087).
BUCKET_DETAILS = "query bucket resources return allAdditionalFields"


class OciTest(FlagOffAndOn):
    """Two VCNs joined by local peering gateways, one attached to a DRG: the
    search of all resources returns no additional field, and a search of one
    type returns them."""

    def fetch(
        self,
        on: bool,
        failing: Tuple[str, ...] = (),
        endless: Tuple[str, ...] = (),
        api: Optional[_OciApi] = None,
        clients: bool = True,
    ) -> Tuple[List[str], List[Dict[str, Any]], List[ResourceNode]]:
        queries: List[str] = []
        self.api = api or _OciApi()

        def details(query: str, **_: Any) -> SimpleNamespace:
            return SimpleNamespace(query=query)

        def search(search_details: Any, page: Optional[str] = None) -> SimpleNamespace:
            query: str = search_details.query
            if page is None:
                queries.append(query)
            if query == RESOURCE_SEARCH_QUERY:
                rows = [found(identifier, kind, name) for identifier, kind, name in OCI_ITEMS]
                return SimpleNamespace(
                    data=SimpleNamespace(items=rows), has_next_page=False, next_page=None
                )
            wanted = query.split()[1]
            if wanted in failing:
                raise RuntimeError("NotAuthorizedOrNotFound")
            rows = [
                found(identifier, kind, name, OCI_DETAILS.get(identifier))
                for identifier, kind, name in OCI_ITEMS
                if kind.lower() == wanted
            ]
            more = wanted in endless
            return SimpleNamespace(
                data=SimpleNamespace(items=rows),
                has_next_page=more,
                next_page="p" if more else None,
            )

        client = MagicMock()
        client.search_resources.side_effect = search
        connector = OCIConnector(client, "ocid1.tenancy.oc1..t", flags=flags(on), region="iad")
        if clients:
            connector.network_clients = {"core": self.api, "dns": self.api}
        with (
            patch("ardoq_sync.connectors.oci.StructuredSearchDetails", details),
            patch("ardoq_sync.connectors.oci.MAX_PAGES", 3),
        ):
            data = connector.fetch_data()
        nodes = connector.resource_tree_from(data)
        self.owned = connector.read_report().owned_reference_types
        return queries, data, nodes

    def test_a_tree_read_whole_owns_the_network_s_references_and_a_gap_none(self) -> None:
        self.fetch(True)
        self.assertEqual(self.owned, tuple(names.NETWORK_REFERENCE_SETTINGS))
        self.fetch(False)
        self.assertEqual(self.owned, ())
        with self.assertLogs("ardoq_sync.connectors.oci.OCIConnector", "WARNING"):
            self.fetch(True, failing=("subnet",))
        self.assertEqual(self.owned, ())

    def test_off_one_search_and_no_node_is_stamped(self) -> None:
        queries, data, off = self.fetch(False)
        _, _, on = self.fetch(True)
        self.assertEqual(queries, [RESOURCE_SEARCH_QUERY, BUCKET_DETAILS])
        self.assertTrue(all(cloud_network.LEAVES not in record for record in data))
        self.assert_off_is_untouched(off, on)
        self.assertEqual(len(on), len(off))

    def test_off_no_api_is_asked(self) -> None:
        self.fetch(False)
        self.assertEqual(self.api.calls, [])

    def test_what_the_search_leaves_out_is_listed_once_in_each_compartment(self) -> None:
        _, _, nodes = self.fetch(True)
        self.assertEqual(
            self.api.calls,
            [
                ("list_local_peering_gateways", "c1", {"limit": 100}),
                ("list_zones", "c1", {"limit": 100, "scope": "GLOBAL"}),
                ("list_zones", "c1", {"limit": 100, "scope": "PRIVATE"}),
            ],
        )
        by_name = named(nodes)
        gateway = network(by_name["lpg-a"])
        self.assertEqual(gateway[names.CONNECTION_STATE], names.STATE_CONNECTED)
        self.assertEqual(gateway[names.PEERING_SCOPE], names.SCOPE_SAME)
        self.assertEqual(network(by_name["vcn-a"])[names.PEER_NETWORKS], "vcn-b (Connected)")
        self.assertEqual(peered(nodes), {("vcn-a", "vcn-b")})

    def test_only_the_fields_the_model_reads_are_kept_of_a_listing(self) -> None:
        _, data, _ = self.fetch(True)
        kept = json.dumps([record.get(cloud_network.LEAVES) for record in data])
        self.assertNotIn("10.9.9.9", kept)
        self.assertNotIn("ocid1.routetable.x", kept)

    def test_a_refused_listing_leaves_the_peering_not_reported_and_fails_nothing(self) -> None:
        api = _OciApi(refused=("list_local_peering_gateways",))
        with self.assertLogs("ardoq_sync.connectors.oci.OCIConnector", "WARNING") as logged:
            _, _, nodes = self.fetch(True, api=api)
        self.assertIn("404 NotAuthorizedOrNotFound", "\n".join(logged.output))
        self.assertNotIn("secretuser", "\n".join(logged.output))
        root = next(node for node in nodes if node.depth == 0)
        self.assertEqual(
            network(root),
            {
                names.READ_STATUS: names.READ_PARTLY,
                names.UNREAD: "details of local peering gateways",
            },
        )
        gateway = network(named(nodes)["lpg-a"])
        self.assertEqual(gateway[names.CONNECTION_STATE], names.NOT_REPORTED)
        self.assertEqual(peered(nodes), set())
        # The zones were still read.
        self.assertEqual(
            network(named(nodes)["corp.example.org"])[names.DNS_VISIBILITY], names.DNS_PRIVATE
        )

    def test_without_the_clients_what_they_would_say_is_unread(self) -> None:
        _, _, nodes = self.fetch(True, clients=False)
        root = next(node for node in nodes if node.depth == 0)
        self.assertEqual(
            network(root)[names.UNREAD], "details of local peering gateways, scope of DNS zones"
        )

    def test_a_listing_without_end_stops_at_its_bound_and_says_so(self) -> None:
        api = _OciApi(endless=("list_zones",))
        with self.assertLogs("ardoq_sync.connectors.oci.OCIConnector", "WARNING"):
            _, _, nodes = self.fetch(True, api=api)
        zones = [call for call in api.calls if call[0] == "list_zones"]
        self.assertEqual(len(zones), 2 * cloud_network_oci_api.MAX_PAGES)
        root = next(node for node in nodes if node.depth == 0)
        self.assertEqual(network(root)[names.UNREAD], "scope of DNS zones (cut short)")

    def test_on_one_more_search_for_each_network_type_the_tenancy_holds(self) -> None:
        queries, _, nodes = self.fetch(True)
        self.assertEqual(
            queries,
            [
                RESOURCE_SEARCH_QUERY,
                BUCKET_DETAILS,
                *(f"query {kind} resources return allAdditionalFields" for kind in OCI_HELD),
            ],
        )
        # A type the tenancy holds none of is not searched.
        self.assertLess(len(OCI_HELD), len(OCI_NETWORK_TYPES))
        by_name = named(nodes)
        a = network(by_name["vcn-a"])
        self.assertEqual(a[names.ADDRESS_RANGES], "10.61.0.0/16")
        self.assertEqual((a[names.SUBNET_COUNT], a[names.WORKLOAD_COUNT]), (1, 1))
        self.assertEqual(a[names.PEER_NETWORKS], "vcn-b (Connected)")
        self.assertEqual(a[names.PEERING_SCOPE], names.SCOPE_SAME)
        self.assertEqual(peered(nodes), {("vcn-a", "vcn-b")})
        self.assertIn(("drg", names.REFERENCE_ATTACHED_TO), references(nodes, "vcn-a"))
        subnet = network(by_name["app"])
        self.assertEqual(subnet[names.ROUTE_TABLE], "rt")
        self.assertEqual(subnet[names.DEFAULT_ROUTE], names.GATEWAY_INTERNET)
        self.assertEqual(subnet[names.RULE_SETS], "list")
        table = network(by_name["rt"])
        self.assertEqual(
            table[names.ROUTES],
            f"0.0.0.0/0 -> {names.GATEWAY_INTERNET}, 10.62.0.0/16 -> {names.HOP_PEERING}",
        )
        self.assertEqual(
            references(nodes, "rt"),
            {
                ("vcn-a", names.REFERENCE_LOCATED_IN),
                ("igw", names.REFERENCE_ROUTES_THROUGH),
                ("lpg-a", names.REFERENCE_ROUTES_THROUGH),
            },
        )
        rules = network(by_name["list"])
        self.assertEqual(
            (rules[names.INBOUND_RULE_COUNT], rules[names.OUTBOUND_RULE_COUNT]), (2, 1)
        )
        gateway = network(by_name["lpg-a"])
        self.assertEqual(gateway[names.NETWORK_KIND], names.KIND_PEERING)
        self.assertEqual(gateway[names.PEER_NETWORKS], "vcn-a, vcn-b")
        self.assertEqual(network(by_name["drg"])[names.NETWORK_KIND], names.KIND_TRANSIT_HUB)
        self.assertEqual(network(by_name["igw"])[names.GATEWAY_TYPE], names.GATEWAY_INTERNET)
        zone = network(by_name["corp.example.org"])
        self.assertEqual(zone[names.DNS_ZONE_NAME], "corp.example.org")
        self.assertEqual(zone[names.DNS_VISIBILITY], names.DNS_PRIVATE)
        self.assertEqual(network(by_name["bucket"]), {})
        root = next(node for node in nodes if node.depth == 0)
        self.assertEqual(network(root), {names.READ_STATUS: names.READ_REPORTED})
        self.assert_no_host_address(nodes)

    def test_an_instance_sits_where_the_interface_with_its_address_does(self) -> None:
        _, data, nodes = self.fetch(True)
        machine = network(named(nodes)["vm"])
        self.assertEqual((machine[names.SUBNETS], machine[names.NETWORK_NAME]), ("app", "vcn-a"))
        self.assertEqual(references(nodes, "vm"), {("app", names.REFERENCE_LOCATED_IN)})
        # The address that matched the two is kept on no record.
        self.assertIsNone(
            HOST_ADDRESS.search(json.dumps([r.get(cloud_network.LEAVES) for r in data]))
        )

    def test_a_type_that_cannot_be_searched_is_said_to_be_unread(self) -> None:
        with self.assertLogs("ardoq_sync.connectors.oci.OCIConnector", "WARNING") as logged:
            _, _, nodes = self.fetch(True, failing=("subnet", "routetable"))
        self.assertIn("Network model: OCI subnet resources are not reported", logged.output[0])
        root = next(node for node in nodes if node.depth == 0)
        self.assertEqual(
            network(root),
            {names.READ_STATUS: names.READ_PARTLY, names.UNREAD: "routetable, subnet"},
        )
        # The subnet is still a subnet; what search did not return is not stated.
        subnet = network(named(nodes)["app"])
        self.assertEqual(subnet[names.NETWORK_KIND], names.KIND_SUBNET)
        self.assertNotIn(names.NETWORK_NAME, subnet)
        self.assertEqual(network(named(nodes)["vcn-a"])[names.SUBNET_COUNT], 0)

    def test_a_search_cut_at_its_last_page_is_said_to_be_cut_short(self) -> None:
        _, _, nodes = self.fetch(True, endless=("vcn",))
        root = next(node for node in nodes if node.depth == 0)
        self.assertEqual(
            network(root),
            {names.READ_STATUS: names.READ_PARTLY, names.UNREAD: "vcn (cut short)"},
        )


def _pages(answer: object) -> List[object]:
    """``answer`` as a paginator's pages: a list as it is, anything else as one page."""
    return list(cast(List[object], answer)) if isinstance(answer, list) else [answer]


class _ClientError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(f"An error occurred ({code}): User arn:aws:iam::123456789012:user/x")
        self.response = {"Error": {"Code": code, "Message": "not authorized"}}


class _Service:
    """An SDK client of one service: each operation answers its listing, in
    pages where the operation paginates, or raises what it was given.

    As the SDK does, a paginator makes no request until its pages are read, and
    a page that is an exception is raised when the reader reaches it. An
    operation that does not paginate answers the page its ``nextToken`` names,
    and refuses an argument it does not know."""

    def __init__(
        self,
        answers: Mapping[str, Any],
        errors: Optional[Mapping[str, Exception]] = None,
        paged: Tuple[str, ...] = (),
    ) -> None:
        self._answers = answers
        self._errors = errors or {}
        self._paged = paged
        self.calls: List[str] = []
        self.tokens: List[str] = []
        self.closed = False

    def can_paginate(self, operation: str) -> bool:
        return operation in self._paged

    def get_paginator(self, operation: str) -> Any:
        return SimpleNamespace(paginate=lambda: self._iterate(operation))

    def _iterate(self, operation: str) -> Iterator[Any]:
        for page in _pages(self._answer(operation)):
            if isinstance(page, Exception):
                raise page
            yield page

    def _answer(self, operation: str, **given: Any) -> Any:
        self.calls.append(operation)
        if operation in self._errors:
            raise self._errors[operation]
        answer: Any = self._answers.get(operation, {})
        if operation in self._paged or not isinstance(answer, list):
            if set(given) - {"Id", "FirewallArn"}:
                raise TypeError(f"{operation} takes no {sorted(given)}")
            return answer
        # Not paginated by the SDK: the page the token names, the first without one.
        if set(given) - {"nextToken"}:
            raise TypeError(f"{operation} takes no {sorted(given)}")
        token = str(given.get("nextToken", "0"))
        self.tokens.append(token)
        return _pages(cast(object, answer))[int(token)]

    def __getattr__(self, operation: str) -> Any:
        def call(**kwargs: Any) -> Any:
            return self._answer(operation, **kwargs)

        return call

    def close(self) -> None:
        self.closed = True


def tagged(name: str, environment: str = "") -> List[Dict[str, str]]:
    tags = [{"Key": "Name", "Value": name}]
    return [*tags, {"Key": "Environment", "Value": environment}] if environment else tags


EC2_ANSWERS: Dict[str, Any] = {
    "describe_vpcs": {
        "Vpcs": [
            {
                "VpcId": "vpc-a",
                "CidrBlock": "10.61.0.0/16",
                "CidrBlockAssociationSet": [{"CidrBlock": "10.61.0.0/16"}],
                "OwnerId": "123456789012",
                "Tags": tagged("net-a", "dev"),
            },
            {"VpcId": "vpc-b", "CidrBlock": "10.62.0.0/16", "Tags": tagged("net-b", "prod")},
        ]
    },
    "describe_subnets": {
        "Subnets": [
            {
                "SubnetId": "subnet-1",
                "VpcId": "vpc-a",
                "CidrBlock": "10.61.1.0/24",
                "Tags": tagged("app"),
            },
            {"SubnetId": "subnet-2", "VpcId": "vpc-a", "CidrBlock": "10.61.2.0/24"},
        ]
    },
    "describe_route_tables": {
        "RouteTables": [
            {
                "RouteTableId": "rtb-main",
                "VpcId": "vpc-a",
                "Associations": [{"Main": True}],
                "Routes": [
                    {"DestinationCidrBlock": "10.61.0.0/16", "GatewayId": "local"},
                    # The NAT gateway it named was deleted: EC2 keeps the route.
                    {
                        "DestinationCidrBlock": "0.0.0.0/0",
                        "NatGatewayId": "nat-gone",
                        "State": "blackhole",
                    },
                ],
            },
            {
                "RouteTableId": "rtb-app",
                "VpcId": "vpc-a",
                "Associations": [{"Main": False, "SubnetId": "subnet-1"}],
                "Routes": [
                    {"DestinationCidrBlock": "10.61.0.0/16", "GatewayId": "local"},
                    {"DestinationCidrBlock": "10.62.0.0/16", "VpcPeeringConnectionId": "pcx-1"},
                    {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1"},
                    {"DestinationPrefixListId": "pl-1", "GatewayId": "vpce-1"},
                    # A route to one host: counted, and never shown.
                    {"DestinationCidrBlock": "10.9.9.9/32", "NetworkInterfaceId": "eni-9"},
                    {"DestinationIpv6CidrBlock": "2001:db8::9/128", "InstanceId": "i-9"},
                ],
            },
        ]
    },
    "describe_vpc_peering_connections": {
        "VpcPeeringConnections": [
            {
                "VpcPeeringConnectionId": "pcx-1",
                "Status": {"Code": "active"},
                "RequesterVpcInfo": {"VpcId": "vpc-a", "OwnerId": "123456789012"},
                "AccepterVpcInfo": {"VpcId": "vpc-b", "OwnerId": "123456789012"},
            },
            # To a VPC of another account, which this account does not list.
            {
                "VpcPeeringConnectionId": "pcx-far",
                "Status": {"Code": "active"},
                "RequesterVpcInfo": {"VpcId": "vpc-a", "OwnerId": "123456789012"},
                "AccepterVpcInfo": {"VpcId": "vpc-far", "OwnerId": "999999999999"},
            },
            # Asked for and not yet accepted.
            {
                "VpcPeeringConnectionId": "pcx-asked",
                "Status": {"Code": "pending-acceptance"},
                "RequesterVpcInfo": {"VpcId": "vpc-b", "OwnerId": "123456789012"},
                "AccepterVpcInfo": {"VpcId": "vpc-asked", "OwnerId": "999999999999"},
            },
            # Deleted, and listed for a while yet.
            {
                "VpcPeeringConnectionId": "pcx-gone",
                "Status": {"Code": "deleted"},
                "RequesterVpcInfo": {"VpcId": "vpc-a", "OwnerId": "123456789012"},
                "AccepterVpcInfo": {"VpcId": "vpc-b", "OwnerId": "123456789012"},
            },
        ]
    },
    "describe_internet_gateways": {
        "InternetGateways": [{"InternetGatewayId": "igw-1", "Attachments": [{"VpcId": "vpc-a"}]}]
    },
    "describe_vpc_endpoints": {
        "VpcEndpoints": [
            {
                "VpcEndpointId": "vpce-1",
                "VpcId": "vpc-a",
                "ServiceName": "com.amazonaws.us-east-2.s3",
                "State": "available",
                "SubnetIds": [],
                "PolicyDocument": '{"Statement": "never kept"}',
            }
        ]
    },
    "describe_security_groups": {
        "SecurityGroups": [
            {
                "GroupId": "sg-1",
                "GroupName": "default",
                "VpcId": "vpc-a",
                "IpPermissions": [{"IpProtocol": "-1"}],
                "IpPermissionsEgress": [{"IpProtocol": "-1"}, {"IpProtocol": "tcp"}],
            }
        ]
    },
    "describe_network_acls": {
        "NetworkAcls": [
            {
                "NetworkAclId": "acl-1",
                "VpcId": "vpc-a",
                "Associations": [{"SubnetId": "subnet-1"}, {"SubnetId": "subnet-2"}],
                "Entries": [{"Egress": True}, {"Egress": False}, {"Egress": False}],
            }
        ]
    },
}
ROUTE53_ANSWERS: Dict[str, Any] = {
    "list_hosted_zones": {
        "HostedZones": [
            {
                "Id": "/hostedzone/Z1",
                "Name": "corp.internal.",
                "Config": {"PrivateZone": True},
                "ResourceRecordSetCount": 2,
            },
            {
                "Id": "/hostedzone/Z2",
                "Name": "example.org.",
                "Config": {"PrivateZone": False},
                "ResourceRecordSetCount": 5,
            },
        ]
    },
    "get_hosted_zone": {"VPCs": [{"VPCRegion": "us-east-2", "VPCId": "vpc-a"}]},
}


def described(identifier: str, **properties: Any) -> Dict[str, Any]:
    return {"Identifier": identifier, "Properties": json.dumps(properties)}


def cloud_control(resources: Mapping[str, List[Dict[str, Any]]]) -> MagicMock:
    client = MagicMock()

    def paginate(TypeName: str, PaginationConfig: Any) -> List[Dict[str, Any]]:
        return [{"TypeName": TypeName, "ResourceDescriptions": resources.get(TypeName, [])}]

    client.get_paginator.return_value.paginate.side_effect = paginate
    return client


def services(
    ec2_errors: Optional[Mapping[str, Exception]] = None,
    ec2: Optional[Mapping[str, Any]] = None,
    paged: Tuple[str, ...] = (),
) -> Dict[str, _Service]:
    denied = _ClientError("AccessDeniedException")
    return {
        "ec2": _Service(EC2_ANSWERS if ec2 is None else ec2, ec2_errors, paged),
        "route53": _Service(ROUTE53_ANSWERS),
        # As the reader's role answered: neither service may be read.
        "directconnect": _Service(
            {}, {"describe_connections": denied, "describe_direct_connect_gateways": denied}
        ),
        "network-firewall": _Service({}, {"list_firewalls": denied}),
    }


class AwsTest(FlagOffAndOn):
    """Two peered VPCs with a private zone, read with EC2's and Route 53's own
    listings beside the inventory Cloud Control returns."""

    INVENTORY = {"AWS::EC2::Instance": [described("i-1", InstanceId="i-1", SubnetId="subnet-1")]}

    def tree(
        self, on: bool, clients: Optional[Dict[str, _Service]] = None
    ) -> Tuple[MagicMock, Dict[str, _Service], List[ResourceNode]]:
        client = cloud_control(self.INVENTORY)
        connector = AWSConnector(client, "us-east-2", flags=flags(on))
        held = services() if clients is None else clients
        connector.network_clients = {"us-east-2": dict(held)}
        nodes = connector.fetch_resource_tree()
        connector.close()
        return client, held, nodes

    def test_off_no_service_is_asked_and_no_node_is_added_or_stamped(self) -> None:
        client, held, off = self.tree(False)
        _, _, on = self.tree(True)
        calls = client.get_paginator.return_value.paginate.call_args_list
        self.assertEqual([call.kwargs["TypeName"] for call in calls], list(TARGET_RESOURCE_TYPES))
        self.assertEqual([service.calls for service in held.values()], [[], [], [], []])
        self.assert_off_is_untouched(off, on)
        self.assertGreater(len(on), len(off))

    def test_on_each_listing_is_made_once_and_only_read_operations_are_called(self) -> None:
        client, held, _ = self.tree(True)
        calls = client.get_paginator.return_value.paginate.call_args_list
        # The inventory lists what it listed: no type more through Cloud Control.
        self.assertEqual([call.kwargs["TypeName"] for call in calls], list(TARGET_RESOURCE_TYPES))
        made = [call for service in held.values() for call in service.calls]
        self.assertEqual(
            sorted(made),
            sorted(
                [*(listing.operation for listing in cloud_network_aws.LISTINGS), "get_hosted_zone"]
            ),
        )
        for call in made:
            self.assertTrue(call.startswith(("describe_", "list_", "get_")), call)
        self.assertTrue(all(service.closed for service in held.values()))

    def test_on_the_network_is_in_the_tree_in_the_same_words(self) -> None:
        _, _, nodes = self.tree(True)
        by_name = named(nodes)
        a = network(by_name["vpc-a"])
        self.assertEqual(a[names.ADDRESS_RANGES], "10.61.0.0/16")
        self.assertEqual((a[names.SUBNET_COUNT], a[names.WORKLOAD_COUNT]), (2, 1))
        self.assertEqual(a[names.ENVIRONMENT_CROSSING], names.CROSSES)
        self.assertEqual(a[names.CROSS_ENVIRONMENT_PEERS], "vpc-b (prod)")
        self.assertEqual(peered(nodes), {("vpc-a", "vpc-b")})
        app = network(by_name["subnet-1"])
        self.assertEqual(app[names.ROUTE_TABLE], "rtb-app")
        self.assertEqual(app[names.DEFAULT_ROUTE], names.GATEWAY_INTERNET)
        self.assertEqual(app[names.RULE_SETS], "acl-1")
        self.assertEqual(
            references(nodes, "rtb-app"),
            {
                ("vpc-a", names.REFERENCE_LOCATED_IN),
                ("pcx-1", names.REFERENCE_ROUTES_THROUGH),
                ("igw-1", names.REFERENCE_ROUTES_THROUGH),
                ("vpce-1", names.REFERENCE_ROUTES_THROUGH),
            },
        )
        endpoint = network(by_name["vpce-1"])
        self.assertEqual(endpoint[names.PRIVATE_SERVICE], "com.amazonaws.us-east-2.s3")
        self.assertEqual(endpoint[names.CONNECTION_STATE], names.STATE_CONNECTED)
        group = network(by_name["sg-1"])
        self.assertEqual(
            (group[names.INBOUND_RULE_COUNT], group[names.OUTBOUND_RULE_COUNT]), (1, 2)
        )
        acl = network(by_name["acl-1"])
        self.assertEqual((acl[names.INBOUND_RULE_COUNT], acl[names.OUTBOUND_RULE_COUNT]), (2, 1))
        private = network(by_name["corp.internal (Z1)"])
        self.assertEqual(private[names.DNS_ZONE_NAME], "corp.internal")
        self.assertEqual(private[names.DNS_VISIBILITY], names.DNS_PRIVATE)
        self.assertEqual(private[names.DNS_RECORD_COUNT], 2)
        self.assertEqual(
            references(nodes, "corp.internal (Z1)"), {("vpc-a", names.REFERENCE_ATTACHED_TO)}
        )
        public = network(by_name["example.org (Z2)"])
        self.assertEqual(public[names.DNS_VISIBILITY], names.DNS_PUBLIC)
        instance = network(by_name["i-1"])
        self.assertEqual(
            (instance[names.SUBNETS], instance[names.NETWORK_NAME]), ("subnet-1", "vpc-a")
        )
        self.assert_no_host_address(nodes)

    def test_a_component_is_named_by_its_identifier_and_never_by_a_tag(self) -> None:
        # A tag can change, and can be the name of a bucket or a queue: a name
        # that follows it would rename both components.
        _, _, nodes = self.tree(True)
        by_name = named(nodes)
        for tag in ("net-a", "net-b", "app", "default"):
            self.assertNotIn(tag, by_name)
        self.assertEqual(by_name["vpc-a"].extra_fields["tags"]["Name"], "net-a")
        # A security group has the name the inventory gives it with exposure on.
        self.assertEqual(by_name["sg-1"].resource_type, "AWS-EC2-SecurityGroup")
        # A zone's domain is not its own alone, as its identifier is.
        self.assertEqual(by_name["corp.internal (Z1)"].extra_fields["identifier"], "Z1")
        twice = {"HostedZones": [{"Id": f"/hostedzone/Z{n}", "Name": "corp."} for n in (1, 2)]}
        clients = services()
        clients["route53"] = _Service({"list_hosted_zones": twice})
        _, _, nodes = self.tree(True, clients)
        self.assertLessEqual({"corp (Z1)", "corp (Z2)"}, set(named(nodes)))

    def test_a_peer_of_another_account_is_listed_and_the_scope_says_so(self) -> None:
        _, _, nodes = self.tree(True)
        by_name = named(nodes)
        a = network(by_name["vpc-a"])
        self.assertEqual(a[names.PEER_NETWORKS], "vpc-b (Connected), vpc-far (Connected)")
        self.assertEqual(a[names.PEERING_SCOPE], names.SCOPE_OTHER)
        far = network(by_name["pcx-far"])
        self.assertEqual(far[names.PEER_NETWORKS], "vpc-a, vpc-far")
        self.assertEqual(far[names.PEERING_SCOPE], names.SCOPE_OTHER)
        self.assertEqual(far[names.ENVIRONMENT_CROSSING], names.NOT_KNOWN)
        # Neither account is kept: the two were compared and no more.
        kept = json.dumps([node.extra_fields for node in nodes])
        self.assertNotIn("999999999999", kept)

    def test_a_peering_not_yet_accepted_is_pending_and_one_deleted_is_no_component(self) -> None:
        _, _, nodes = self.tree(True)
        by_name = named(nodes)
        b = network(by_name["vpc-b"])
        self.assertEqual(b[names.PEER_NETWORKS], "vpc-a (Connected), vpc-asked (Pending)")
        self.assertEqual(b[names.CONNECTION_STATE], names.STATE_PENDING)
        self.assertEqual(network(by_name["pcx-asked"])[names.CONNECTION_STATE], names.STATE_PENDING)
        self.assertNotIn("pcx-gone", by_name)
        for code in sorted(cloud_network_aws.ENDED_PEERINGS):
            ended = {
                "VpcPeeringConnections": [
                    {
                        "VpcPeeringConnectionId": "pcx-1",
                        "Status": {"Code": code},
                        "RequesterVpcInfo": {"VpcId": "vpc-a", "OwnerId": "1"},
                        "AccepterVpcInfo": {"VpcId": "vpc-b", "OwnerId": "1"},
                    }
                ]
            }
            with self.subTest(code=code):
                clients = services(ec2={**EC2_ANSWERS, "describe_vpc_peering_connections": ended})
                _, _, nodes = self.tree(True, clients)
                self.assertEqual(peered(nodes), set())
                self.assertNotIn(names.PEER_NETWORKS, network(named(nodes)["vpc-a"]))
                self.assertNotIn(names.ENVIRONMENT_CROSSING, network(named(nodes)["vpc-a"]))

    def test_a_route_whose_target_is_gone_is_a_blackhole_and_no_working_hop(self) -> None:
        _, _, nodes = self.tree(True)
        by_name = named(nodes)
        # A subnet with no table of its own follows its VPC's main one.
        other = network(by_name["subnet-2"])
        self.assertEqual(
            (other[names.ROUTE_TABLE], other[names.DEFAULT_ROUTE]),
            ("rtb-main", names.HOP_BLACKHOLE),
        )
        self.assertEqual(other[names.WORKLOAD_COUNT], 0)
        main = network(by_name["rtb-main"])
        self.assertEqual(main[names.DEFAULT_ROUTE], names.HOP_BLACKHOLE)
        self.assertIn(f"0.0.0.0/0 -> {names.HOP_BLACKHOLE}", main[names.ROUTES])
        self.assertEqual(references(nodes, "rtb-main"), {("vpc-a", names.REFERENCE_LOCATED_IN)})

    def test_a_route_to_one_host_is_counted_and_not_shown(self) -> None:
        _, _, nodes = self.tree(True)
        table = network(named(nodes)["rtb-app"])
        self.assertEqual(table[names.ROUTE_COUNT], 6)
        self.assertEqual(table[names.ROUTES].count("->"), 4)
        kept = json.dumps([node.extra_fields for node in nodes])
        self.assertNotIn("10.9.9.9", kept)
        self.assertNotIn("2001:db8::9", kept)
        connector = AWSConnector(cloud_control(self.INVENTORY), "us-east-2", flags=flags(True))
        connector.network_clients = {"us-east-2": dict(services())}
        self.assert_no_host_address_kept(connector.fetch_data())

    def test_a_table_that_came_without_its_routes_claims_no_default_route(self) -> None:
        tables = {
            "RouteTables": [
                {
                    "RouteTableId": "rtb-app",
                    "VpcId": "vpc-a",
                    "Associations": [{"SubnetId": "subnet-1"}],
                }
            ]
        }
        _, _, nodes = self.tree(
            True, services(ec2={**EC2_ANSWERS, "describe_route_tables": tables})
        )
        table = network(named(nodes)["rtb-app"])
        self.assertEqual(table[names.DEFAULT_ROUTE], names.NOT_REPORTED)
        self.assertNotIn(names.ROUTE_COUNT, table)
        self.assertEqual(network(named(nodes)["subnet-1"])[names.DEFAULT_ROUTE], names.NOT_REPORTED)

    def test_a_list_inside_a_resource_longer_than_its_bound_is_said_to_be_cut(self) -> None:
        many = [{"SubnetId": f"subnet-{n}"} for n in range(cloud_network.MAX_KEYS + 60)]
        tables = {
            "RouteTables": [{"RouteTableId": "rtb-wide", "VpcId": "vpc-a", "Associations": many}]
        }
        _, _, nodes = self.tree(
            True, services(ec2={**EC2_ANSWERS, "describe_route_tables": tables})
        )
        root = network(next(node for node in nodes if node.depth == 0))
        self.assertEqual(root[names.READ_STATUS], names.READ_PARTLY)
        self.assertIn("lists of 1 resources (cut short)", root[names.UNREAD])

    def test_a_record_keeps_a_name_tags_and_leaves_and_nothing_else_of_the_answer(self) -> None:
        _, _, nodes = self.tree(True)
        kept = json.dumps([node.extra_fields for node in nodes])
        self.assertNotIn("never kept", kept)
        self.assertNotIn("123456789012", kept)
        self.assertEqual(named(nodes)["vpc-a"].resource_type, "AWS-EC2-VPC")

    def test_what_the_role_may_not_list_is_said_on_the_root_and_fails_nothing(self) -> None:
        denied = {
            listing.operation: _ClientError("UnauthorizedOperation")
            for listing in cloud_network_aws.LISTINGS
            if listing.service == "ec2"
        }
        clients = services(denied)
        clients["route53"] = _Service({}, {"list_hosted_zones": _ClientError("AccessDenied")})
        with self.assertLogs(
            "ardoq_sync.connectors.cloud_network_aws.NetworkReader", "WARNING"
        ) as logged:
            _, _, off = self.tree(False)
            _, _, nodes = self.tree(True, clients)
        # The code is logged and not the message, which names the caller.
        self.assertNotIn("123456789012", "\n".join(logged.output))
        self.assertIn("VPCs are not reported: UnauthorizedOperation", logged.output[0])
        self.assertEqual(len(nodes), len(off))
        root = next(node for node in nodes if node.depth == 0)
        stated = network(root)
        self.assertEqual(stated[names.READ_STATUS], names.NOT_REPORTED)
        self.assertEqual(
            sorted(stated[names.UNREAD].replace(" (+0 more)", "").split(", ")),
            sorted(listing.label for listing in cloud_network_aws.LISTINGS),
        )

    def test_with_part_of_it_denied_the_read_is_partial(self) -> None:
        _, _, nodes = self.tree(True)
        root = next(node for node in nodes if node.depth == 0)
        self.assertEqual(
            network(root),
            {
                names.READ_STATUS: names.READ_PARTLY,
                names.UNREAD: (
                    "Direct Connect connections, Direct Connect gateways, "
                    "Network Firewall firewalls"
                ),
            },
        )

    def test_any_other_failure_fails_the_source(self) -> None:
        clients = services({"describe_subnets": _ClientError("RequestLimitExceeded")})
        with self.assertRaises(APIError) as raised:
            self.tree(True, clients)
        self.assertIn("AWS Fetch Failed for the network of us-east-2", str(raised.exception))
        # By its code alone: the message AWS sends names the caller.
        self.assertIn("RequestLimitExceeded", str(raised.exception))
        self.assertNotIn("arn:aws", str(raised.exception))
        # Nor does the SDK's error stand behind it, for a traceback to print.
        self.assertIsNone(raised.exception.__cause__)
        self.assertTrue(raised.exception.__suppress_context__)

    def unread_types(self, clients: Dict[str, _Service]) -> Tuple[Any, List[ResourceNode]]:
        connector = AWSConnector(cloud_control(self.INVENTORY), "us-east-2", flags=flags(True))
        connector.network_clients = {"us-east-2": dict(clients)}
        nodes = connector.fetch_resource_tree()
        # Said of the region's own tree, and of no other.
        self.assertEqual(connector.read_report().unread_resource_types, frozenset())
        by_root = connector.read_report().unread_resource_types_by_root
        self.assertLessEqual(set(by_root), {"aws-us-east-2"})
        return by_root.get("aws-us-east-2", frozenset()), nodes

    def test_a_type_that_was_not_listed_whole_is_named_so_its_components_are_spared(
        self,
    ) -> None:
        refused = {"AWS-DirectConnect-Connection", "AWS-DirectConnect-DirectConnectGateway"}
        refused.add("AWS-NetworkFirewall-Firewall")
        types, nodes = self.unread_types(services())
        self.assertEqual(types, refused)
        # A listing the role is refused after a run that read it.
        types, nodes = self.unread_types(
            services({"describe_subnets": _ClientError("UnauthorizedOperation")})
        )
        self.assertEqual(types, refused | {"AWS-EC2-Subnet"})
        # The types are named as the tree's own nodes name theirs.
        self.assertIn("AWS-EC2-VPC", {node.resource_type for node in nodes})
        self.assertNotIn("AWS-EC2-Subnet", {node.resource_type for node in nodes})
        # A listing cut at its bound: what lies beyond the cut is not gone.
        page = {"Vpcs": [{"VpcId": f"vpc-{n}"} for n in range(3)]}
        endless = [page] * (cloud_network_aws.MAX_PAGES + 2)
        clients = services(ec2={**EC2_ANSWERS, "describe_vpcs": endless}, paged=("describe_vpcs",))
        types, _ = self.unread_types(clients)
        self.assertEqual(types, refused | {"AWS-EC2-VPC"})
        # A region read whole is named too, with no type: the run then keeps
        # the record its Bronze copy is judged by when a gap comes.
        whole = {
            **services(),
            "directconnect": _Service(
                {
                    "describe_connections": {"connections": []},
                    "describe_direct_connect_gateways": {},
                }
            ),
            "network-firewall": _Service({"list_firewalls": {"Firewalls": []}}),
        }
        connector = AWSConnector(cloud_control(self.INVENTORY), "us-east-2", flags=flags(True))
        connector.network_clients = {"us-east-2": dict(whole)}
        connector.fetch_resource_tree()
        self.assertEqual(
            connector.read_report().unread_resource_types_by_root, {"aws-us-east-2": frozenset()}
        )
        connector = AWSConnector(cloud_control(self.INVENTORY), "us-east-2", flags=flags(False))
        connector.network_clients = {"us-east-2": dict(whole)}
        connector.fetch_resource_tree()
        self.assertEqual(connector.read_report().unread_resource_types_by_root, {})
        # With no client of a region nothing was listed.
        connector = AWSConnector(cloud_control(self.INVENTORY), "us-east-2", flags=flags(True))
        connector.fetch_resource_tree()
        self.assertEqual(
            connector.read_report().unread_resource_types_by_root,
            {
                "aws-us-east-2": {
                    listing.type_name.replace("::", "-") for listing in cloud_network_aws.LISTINGS
                }
            },
        )

    def test_what_is_of_no_region_and_was_refused_is_unread_everywhere(self) -> None:
        connector = AWSConnector(
            cloud_control(self.INVENTORY),
            "us-east-2",
            flags=flags(True),
            additional_clients={"eu-west-1": cloud_control({})},
        )
        zones = _Service({}, {"list_hosted_zones": _ClientError("AccessDenied")})
        subnets = {"describe_subnets": _ClientError("UnauthorizedOperation")}
        connector.network_clients = {
            "us-east-2": {**services(subnets), "route53": zones},
            "eu-west-1": services(),
        }
        connector.fetch_resource_tree()
        report = connector.read_report()
        self.assertTrue(report.may_lack_everywhere("AWS-Route53-HostedZone"))
        # One refused in a region alone was listed whole in the other.
        self.assertTrue(report.may_lack("AWS-EC2-Subnet"))
        self.assertFalse(report.may_lack_everywhere("AWS-EC2-Subnet"))

    def owned(self, clients: Dict[str, _Service], on: bool = True) -> Tuple[Any, ...]:
        connector = AWSConnector(cloud_control(self.INVENTORY), "us-east-2", flags=flags(on))
        connector.network_clients = {"us-east-2": dict(clients)}
        connector.fetch_resource_tree()
        return connector.read_report().owned_reference_types

    def test_the_references_a_read_stated_whole_are_owned_and_no_other(self) -> None:
        every = tuple(names.NETWORK_REFERENCE_SETTINGS)
        # A listing that states nothing between two other resources hides none.
        self.assertEqual(self.owned(services()), every)
        self.assertEqual(self.owned(services(), on=False), ())
        refusal = _ClientError("UnauthorizedOperation")
        for operation, hidden in (
            ("describe_subnets", ()),
            ("describe_vpc_peering_connections", (names.REFERENCE_PEERS_WITH,)),
            ("describe_transit_gateway_attachments", (names.REFERENCE_ATTACHED_TO,)),
        ):
            with self.subTest(operation=operation):
                self.assertEqual(
                    self.owned(services({operation: refusal})),
                    tuple(name for name in every if name not in hidden),
                )
        # A list cut inside a resource may hide any of them.
        many = [{"SubnetId": f"subnet-{n}"} for n in range(cloud_network.MAX_KEYS + 60)]
        tables = {
            "RouteTables": [{"RouteTableId": "rtb-wide", "VpcId": "vpc-a", "Associations": many}]
        }
        clients = services(ec2={**EC2_ANSWERS, "describe_route_tables": tables})
        self.assertEqual(self.owned(clients), ())

    def test_a_peering_the_tree_cannot_name_leaves_peers_with_unowned(self) -> None:
        listed = EC2_ANSWERS["describe_vpc_peering_connections"]["VpcPeeringConnections"]
        unnamed = {**listed[0], "VpcPeeringConnectionId": ""}
        answers = {"VpcPeeringConnections": [*listed, unnamed]}
        clients = services(ec2={**EC2_ANSWERS, "describe_vpc_peering_connections": answers})
        with self.assertLogs(cloud_network_aws.__name__, "WARNING"):
            owned = self.owned(clients)
        # The peering it holds may join two networks the tree holds: no
        # reference of the kind is taken as gone, and those read are kept.
        self.assertNotIn(names.REFERENCE_PEERS_WITH, owned)
        self.assertEqual(
            owned,
            tuple(n for n in names.NETWORK_REFERENCE_SETTINGS if n != names.REFERENCE_PEERS_WITH),
        )
        with self.assertLogs(cloud_network_aws.__name__, "WARNING"):
            _, _, nodes = self.tree(True, clients)
        self.assertEqual(peered(nodes), {("vpc-a", "vpc-b")})

    def test_a_refusal_in_the_middle_of_the_pages_leaves_the_listing_unread(self) -> None:
        page = {"Subnets": [{"SubnetId": "subnet-1", "VpcId": "vpc-a"}]}
        halfway = [page, _ClientError("UnauthorizedOperation")]
        clients = services(
            ec2={**EC2_ANSWERS, "describe_subnets": halfway}, paged=("describe_subnets",)
        )
        types, nodes = self.unread_types(clients)
        self.assertIn("AWS-EC2-Subnet", types)
        # Half a listing is no listing: what it held is spared with the rest.
        self.assertNotIn("subnet-1", named(nodes))
        root = network(next(node for node in nodes if node.depth == 0))
        self.assertIn("subnets", root[names.UNREAD])

    def test_any_other_failure_in_the_middle_of_the_pages_fails_the_source(self) -> None:
        halfway: List[Any] = [{"Subnets": []}, _ClientError("InternalError")]
        clients = services(
            ec2={**EC2_ANSWERS, "describe_subnets": halfway}, paged=("describe_subnets",)
        )
        with self.assertRaises(APIError) as raised:
            self.tree(True, clients)
        self.assertIn("InternalError", str(raised.exception))

    def test_a_listing_the_sdk_does_not_paginate_is_followed_by_its_token(self) -> None:
        def connections(first: int, token: Optional[str]) -> Dict[str, Any]:
            page: Dict[str, Any] = {
                "connections": [
                    {"connectionId": f"dxcon-{n}", "connectionName": "link"}
                    for n in range(first, first + 2)
                ]
            }
            return {**page, "nextToken": token} if token else page

        clients = services()
        direct = _Service(
            {"describe_connections": [connections(0, "1"), connections(2, "2"), connections(4, "")]}
        )
        clients["directconnect"] = direct
        _, _, nodes = self.tree(True, clients)
        self.assertEqual(direct.tokens, ["0", "1", "2"])
        self.assertEqual(
            sorted(node.name for node in nodes if node.name.startswith("link (")),
            [f"link (dxcon-{n})" for n in range(6)],
        )
        # A token that never ends is cut at the bound, and said to be.
        endless = _Service({"describe_connections": [connections(0, "0")]})
        clients = services()
        clients["directconnect"] = endless
        types, nodes = self.unread_types(clients)
        self.assertEqual(len(endless.tokens), cloud_network_aws.MAX_PAGES + 1)
        self.assertIn("AWS-DirectConnect-Connection", types)
        root = network(next(node for node in nodes if node.depth == 0))
        self.assertIn("Direct Connect connections (cut short)", root[names.UNREAD])

    def test_a_service_with_no_endpoint_in_a_region_is_unread_and_fails_nothing(self) -> None:
        class EndpointConnectionError(Exception):
            """Named as the SDK names it; the reader tells it by the name."""

        missing = EndpointConnectionError("Could not connect to https://directconnect.x")
        clients = services()
        clients["directconnect"] = _Service({}, {"describe_connections": missing})
        with self.assertLogs(
            "ardoq_sync.connectors.cloud_network_aws.NetworkReader", "WARNING"
        ) as logged:
            types, nodes = self.unread_types(clients)
        self.assertIn("AWS-DirectConnect-Connection", types)
        self.assertNotIn("https://", "\n".join(logged.output))
        root = network(next(node for node in nodes if node.depth == 0))
        self.assertIn("Direct Connect connections", root[names.UNREAD])
        # EC2 is in every region: the same error of it is a failure.
        with self.assertRaises(APIError):
            self.tree(True, services({"describe_vpcs": missing}))

    def test_a_zone_deleted_since_it_was_listed_is_kept_as_listed(self) -> None:
        clients = services()
        clients["route53"] = _Service(
            ROUTE53_ANSWERS, {"get_hosted_zone": _ClientError("NoSuchHostedZone")}
        )
        _, _, nodes = self.tree(True, clients)
        zone = named(nodes)["corp.internal (Z1)"]
        self.assertEqual(network(zone)[names.DNS_VISIBILITY], names.DNS_PRIVATE)
        self.assertEqual(zone.relationships, [])
        root = network(next(node for node in nodes if node.depth == 0))
        self.assertNotIn("details", root[names.UNREAD])

    def test_a_listing_longer_than_its_bound_is_cut_and_said_to_be(self) -> None:
        page = {"Vpcs": [{"VpcId": f"vpc-{n}"} for n in range(3)]}
        endless = [page] * (cloud_network_aws.MAX_PAGES + 2)
        clients = services(ec2={**EC2_ANSWERS, "describe_vpcs": endless}, paged=("describe_vpcs",))
        _, _, nodes = self.tree(True, clients)
        root = network(next(node for node in nodes if node.depth == 0))
        self.assertEqual(root[names.READ_STATUS], names.READ_PARTLY)
        self.assertIn("VPCs (cut short)", root[names.UNREAD])
        with patch.object(cloud_network_aws, "MAX_ITEMS", 1):
            reader = cloud_network_aws.NetworkReader(services())
            records, gaps = reader.read()
        self.assertIn("VPCs", gaps.truncated)
        self.assertEqual(sum(1 for r in records if r["TypeName"] == "AWS::EC2::VPC"), 1)

    def test_an_item_the_tree_cannot_name_leaves_its_type_unread(self) -> None:
        held = {"VpcId": "vpc-9", "CidrBlock": "10.9.0.0/16"}
        for label, item in (("no identifier", {"CidrBlock": "10.8.0.0/16"}), ("no object", "x")):
            with self.subTest(item=label):
                clients = services(ec2={**EC2_ANSWERS, "describe_vpcs": {"Vpcs": [held, item]}})
                with self.assertLogs(cloud_network_aws.__name__, "WARNING"):
                    types, nodes = self.unread_types(clients)
                # The VPC the listing holds and the tree lacks is not gone.
                self.assertIn("AWS-EC2-VPC", types)
                self.assertIn("vpc-9", named(nodes))
                root = network(next(node for node in nodes if node.depth == 0))
                self.assertIn("VPCs without an identifier", root[names.UNREAD])
        types, _ = self.unread_types(
            services(ec2={**EC2_ANSWERS, "describe_vpcs": {"Vpcs": [held]}})
        )
        self.assertNotIn("AWS-EC2-VPC", types)

    def test_a_region_beside_the_primary_reads_its_own_network_and_no_account_wide_one(
        self,
    ) -> None:
        client = cloud_control(self.INVENTORY)
        connector = AWSConnector(
            client,
            "us-east-2",
            flags=flags(True),
            additional_clients={"eu-west-1": cloud_control({})},
        )
        primary, second = services(), services()
        connector.network_clients = {"us-east-2": dict(primary), "eu-west-1": dict(second)}
        nodes = connector.fetch_resource_tree()
        self.assertEqual(second["route53"].calls, [])
        self.assertNotIn("describe_direct_connect_gateways", second["directconnect"].calls)
        self.assertIn("describe_vpcs", second["ec2"].calls)
        roots = {node.id: network(node) for node in nodes if node.depth == 0}
        self.assertEqual(set(roots), {"aws-us-east-2", "aws-eu-west-1"})
        self.assertNotIn("Direct Connect gateways", roots["aws-eu-west-1"][names.UNREAD])
        # The same VPC IDs under each region's own root, each tied within its tree.
        self.assertEqual(
            sum(1 for node in nodes if node.extra_fields.get("identifier") == "vpc-a"), 2
        )
        by_id = {node.id: node for node in nodes}
        for node in nodes:
            for target, _ in node.relationships:
                self.assertEqual(by_id[target].id.split("#")[0], node.id.split("#")[0])

    def test_a_region_with_no_client_says_everything_is_unread(self) -> None:
        connector = AWSConnector(cloud_control(self.INVENTORY), "us-east-2", flags=flags(True))
        nodes = connector.fetch_resource_tree()
        root = network(next(node for node in nodes if node.depth == 0))
        self.assertEqual(root[names.READ_STATUS], names.NOT_REPORTED)

    def test_the_reader_needs_only_read_only_actions(self) -> None:
        self.assertEqual(len(cloud_network_aws.REQUIRED_ACTIONS), 20)
        for action in cloud_network_aws.REQUIRED_ACTIONS:
            service, operation = action.split(":")
            self.assertIn(service, cloud_network_aws.SERVICES)
            self.assertTrue(operation.startswith(("Describe", "List", "Get")), action)

    def test_the_shipped_reader_policy_holds_every_action_the_reader_needs(self) -> None:
        path = Path(__file__).resolve().parent.parent / "examples/sample-estate/aws"
        policy: Dict[str, Any] = json.loads((path / "reader-policy.json").read_text("utf-8"))
        allowed = {action for statement in policy["Statement"] for action in statement["Action"]}
        self.assertLessEqual(set(cloud_network_aws.REQUIRED_ACTIONS), allowed)
