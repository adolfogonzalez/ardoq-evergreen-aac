"""The cloud network model: one tree's leaves worked out into fields and
references, in one vocabulary for every cloud (ADR 0060).

The model makes no request. These tests hand it leaves as the four connectors
keep them and read what it stamps: where each resource sits, what is peered
with what, where a subnet's default route leads, and what was not read.
"""

import json
import re
import unittest
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

from _testsupport import FakeFlags, make_node

from ardoq_sync.architecture import cloud_network_catalogue as names
from ardoq_sync.architecture.ardoq_blueprint import (
    REFERENCE_TYPES,
    build_blueprint,
    workspace_requirements,
)
from ardoq_sync.architecture.ardoq_use_cases import (
    REPORTS,
    SERVICENOW_PRODUCTS,
    USE_CASES,
    VIEWPOINTS,
)
from ardoq_sync.connectors import cloud_network
from ardoq_sync.connectors.cloud_network import (
    Model,
    bounded,
    part_of,
    reference_types,
    saying_cut,
    shown,
)
from ardoq_sync.default_registries import (
    DEFAULT_ATTRIBUTE_REGISTRY,
    DEFAULT_TYPE_REGISTRY,
    PRODUCT_ATTRIBUTES,
    PRODUCT_NETWORK,
    PRODUCT_TYPE_NAMES,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.registries import RegistryManager
from ardoq_sync.sync.ardoq_readiness import PRODUCT_FLAGS, REFERENCE_TYPE_SETTINGS
from ardoq_sync.sync.gated_defaults import GATED_DEFAULTS, ardoq_settings
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.tree_references import OWNED_REFERENCE_SETTINGS, is_owned, owned_types
from ardoq_sync.utils.flag_keys import FF_FEATURE_CLOUD_NETWORK_MODEL

# An address of one host: bare, or as a range that holds only it.
HOST_ADDRESS = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b(?!/(?:[12]?\d|3[01])\b)")

Leaves = Dict[str, Any]


def build(
    parts: Mapping[str, Leaves],
    tags: Optional[Mapping[str, Mapping[str, str]]] = None,
    unread: Tuple[str, ...] = (),
    truncated: Tuple[str, ...] = (),
    references: Optional[Mapping[str, Any]] = None,
) -> Tuple[Dict[str, ResourceNode], int]:
    """A tree of a root and one node for each of ``parts``, named by its key,
    worked out by the model."""
    nodes: List[ResourceNode] = [make_node("root", "root", 0, "AWS")]
    model = Model(True, references)
    for key, leaves in parts.items():
        nodes.append(
            make_node(
                f"id-{key}",
                key,
                2,
                "AWS",
                parent_id="root",
                extra_fields={"tags": dict((tags or {}).get(key, {}))},
            )
        )
        model.note(f"id-{key}", leaves, key)
    for what in unread:
        model.unread(what)
    for what in truncated:
        model.truncated(what)
    count = model.finish(nodes, "root")
    return {node.name: node for node in nodes}, count


def fields(node: ResourceNode) -> Dict[str, Any]:
    return {k: v for k, v in node.extra_fields.items() if k.startswith("network_")}


def references(nodes: Mapping[str, ResourceNode], name: str) -> Set[Tuple[str, Any]]:
    by_id = {node.id: node.name for node in nodes.values()}
    return {(by_id[target], kind) for target, kind in nodes[name].relationships}


ESTATE: Dict[str, Leaves] = {
    "vpc-a": {"kind": names.KIND_NETWORK, "ranges": ["10.1.0.0/16"]},
    "vpc-b": {"kind": names.KIND_NETWORK, "ranges": ["10.2.0.0/16"]},
    "subnet-app": {"kind": names.KIND_SUBNET, "network": "vpc-a", "ranges": ["10.1.1.0/24"]},
    "subnet-data": {"kind": names.KIND_SUBNET, "network": "vpc-a", "ranges": ["10.1.2.0/24"]},
    "rtb-main": {
        "kind": names.KIND_ROUTE_TABLE,
        "network": "vpc-a",
        "main_for": "vpc-a",
        "routes": [{"destination": "10.1.0.0/16", "hop": names.HOP_LOCAL, "via": "local"}],
        "route_count": 1,
    },
    "rtb-app": {
        "kind": names.KIND_ROUTE_TABLE,
        "network": "vpc-a",
        "serves": ["subnet-app"],
        "routes": [
            {"destination": "10.2.0.0/16", "hop": names.HOP_PEERING, "via": "pcx-1"},
            {"destination": "0.0.0.0/0", "hop": names.GATEWAY_INTERNET, "via": "igw-1"},
        ],
        "route_count": 2,
    },
    "igw-1": {"kind": names.KIND_GATEWAY, "gateway": names.GATEWAY_INTERNET, "network": "vpc-a"},
    "pcx-1": {
        "kind": names.KIND_PEERING,
        "joins": ["vpc-a", "vpc-b"],
        "state": names.STATE_CONNECTED,
        "scope": names.SCOPE_SAME,
    },
    "acl-1": {
        "kind": names.KIND_RULE_SET,
        "network": "vpc-a",
        "serves": ["subnet-app"],
        "inbound": 2,
        "outbound": 1,
    },
    "instance-1": {"workload": True, "subnets": ["subnet-app"]},
    "eni-1": {"attachment": True, "owner": "instance-2", "subnets": ["subnet-app"]},
    "instance-2": {"workload": True},
    "zone-1": {
        "kind": names.KIND_DNS_ZONE,
        "dns_name": "corp.internal",
        "visibility": names.DNS_PRIVATE,
        "records": 4,
        "attaches": ["vpc-a"],
    },
}
TAGS = {"vpc-a": {"Environment": "Dev"}, "vpc-b": {"env": "prod"}}


NETWORK_FIELD_NAMES = frozenset(
    {
        "Network_Address_Ranges",
        "Network_Connection_State",
        "Network_Cross_Environment_Peers",
        "Network_DNS_Record_Count",
        "Network_DNS_Visibility",
        "Network_DNS_Zone_Name",
        "Network_Default_Route",
        "Network_Environment_Crossing",
        "Network_Gateway_Type",
        "Network_Inbound_Rule_Count",
        "Network_Kind",
        "Network_Load_Balancer_Scheme",
        "Network_Name",
        "Network_Outbound_Rule_Count",
        "Network_Peer_Networks",
        "Network_Peering_Scope",
        "Network_Private_Service",
        "Network_Read_Status",
        "Network_Route_Count",
        "Network_Route_Table",
        "Network_Routes",
        "Network_Rule_Sets",
        "Network_Sharing",
        "Network_Subnet_Count",
        "Network_Subnets",
        "Network_Unread",
        "Network_Workload_Count",
    }
)


NETWORK_REPORT_NAMES = frozenset(
    {
        "Network Topology - AWS",
        "Network Topology - Azure",
        "Network Topology - Google Cloud",
        "Network Topology - OCI",
        "Networks and Subnets Without Workloads - AWS",
        "Networks and Subnets Without Workloads - Azure",
        "Networks and Subnets Without Workloads - Google Cloud",
        "Networks and Subnets Without Workloads - OCI",
        "Peerings Across Environments - AWS",
        "Peerings Across Environments - Azure",
        "Peerings Across Environments - Google Cloud",
        "Peerings Across Environments - OCI",
    }
)


class PlacementTest(unittest.TestCase):
    nodes: Dict[str, ResourceNode]
    count: int

    @classmethod
    def setUpClass(cls) -> None:
        cls.nodes, cls.count = build(ESTATE, TAGS)

    def test_every_component_states_its_kind_and_a_workload_states_none(self) -> None:
        self.assertEqual(self.count, 10)
        self.assertEqual(fields(self.nodes["vpc-a"])[names.NETWORK_KIND], names.KIND_NETWORK)
        self.assertNotIn(names.NETWORK_KIND, fields(self.nodes["instance-1"]))

    def test_a_network_counts_its_subnets_and_the_workloads_in_them(self) -> None:
        network = fields(self.nodes["vpc-a"])
        self.assertEqual(network[names.SUBNET_COUNT], 2)
        # The instance in the subnet, and the one its interface places there:
        # the interface itself is counted as its owner, once.
        self.assertEqual(network[names.WORKLOAD_COUNT], 2)
        self.assertEqual(network[names.ADDRESS_RANGES], "10.1.0.0/16")
        self.assertEqual(fields(self.nodes["subnet-app"])[names.WORKLOAD_COUNT], 2)
        self.assertEqual(fields(self.nodes["subnet-data"])[names.WORKLOAD_COUNT], 0)
        self.assertEqual(fields(self.nodes["vpc-b"])[names.SUBNET_COUNT], 0)

    def test_a_workload_names_its_subnet_and_network_and_is_tied_to_the_subnet(self) -> None:
        for name in ("instance-1", "instance-2"):
            with self.subTest(name=name):
                stated = fields(self.nodes[name])
                self.assertEqual(stated[names.SUBNETS], "subnet-app")
                self.assertEqual(stated[names.NETWORK_NAME], "vpc-a")
                self.assertEqual(
                    references(self.nodes, name), {("subnet-app", names.REFERENCE_LOCATED_IN)}
                )

    def test_a_subnet_follows_the_table_that_serves_it_or_its_network_s_main(self) -> None:
        app, data = fields(self.nodes["subnet-app"]), fields(self.nodes["subnet-data"])
        self.assertEqual(app[names.ROUTE_TABLE], "rtb-app")
        self.assertEqual(app[names.DEFAULT_ROUTE], names.GATEWAY_INTERNET)
        self.assertEqual(data[names.ROUTE_TABLE], "rtb-main")
        self.assertEqual(data[names.DEFAULT_ROUTE], names.HOP_NONE)
        self.assertIn(
            ("rtb-app", names.REFERENCE_ROUTES_THROUGH), references(self.nodes, "subnet-app")
        )
        self.assertIn(("vpc-a", names.REFERENCE_LOCATED_IN), references(self.nodes, "subnet-app"))

    def test_a_route_table_summarises_its_routes_and_names_what_they_lead_through(self) -> None:
        table = fields(self.nodes["rtb-app"])
        self.assertEqual(table[names.ROUTE_COUNT], 2)
        self.assertEqual(
            table[names.ROUTES],
            f"10.2.0.0/16 -> {names.HOP_PEERING}, 0.0.0.0/0 -> {names.GATEWAY_INTERNET}",
        )
        self.assertEqual(
            references(self.nodes, "rtb-app"),
            {
                ("vpc-a", names.REFERENCE_LOCATED_IN),
                ("pcx-1", names.REFERENCE_ROUTES_THROUGH),
                ("igw-1", names.REFERENCE_ROUTES_THROUGH),
            },
        )

    def test_a_rule_set_is_counted_and_governs_the_subnets_it_serves(self) -> None:
        rules = fields(self.nodes["acl-1"])
        self.assertEqual(
            (rules[names.INBOUND_RULE_COUNT], rules[names.OUTBOUND_RULE_COUNT]), (2, 1)
        )
        self.assertEqual(fields(self.nodes["subnet-app"])[names.RULE_SETS], "acl-1")
        self.assertIn(("acl-1", names.REFERENCE_GOVERNED_BY), references(self.nodes, "subnet-app"))
        self.assertNotIn(names.RULE_SETS, fields(self.nodes["subnet-data"]))

    def test_a_peering_joins_two_networks_once_and_says_they_cross_environments(self) -> None:
        a, b = fields(self.nodes["vpc-a"]), fields(self.nodes["vpc-b"])
        self.assertEqual(a[names.PEER_NETWORKS], "vpc-b (Connected)")
        self.assertEqual(a[names.CONNECTION_STATE], names.STATE_CONNECTED)
        self.assertEqual(a[names.PEERING_SCOPE], names.SCOPE_SAME)
        self.assertEqual(a[names.ENVIRONMENT_CROSSING], names.CROSSES)
        self.assertEqual(a[names.CROSS_ENVIRONMENT_PEERS], "vpc-b (prod)")
        self.assertEqual(b[names.CROSS_ENVIRONMENT_PEERS], "vpc-a (dev)")
        peered = [
            name
            for name in ("vpc-a", "vpc-b")
            for _, kind in references(self.nodes, name)
            if kind == names.REFERENCE_PEERS_WITH
        ]
        self.assertEqual(len(peered), 1)
        peering = fields(self.nodes["pcx-1"])
        self.assertEqual(peering[names.PEER_NETWORKS], "vpc-a, vpc-b")
        self.assertEqual(peering[names.ENVIRONMENT_CROSSING], names.CROSSES)
        self.assertEqual(
            references(self.nodes, "pcx-1"),
            {("vpc-a", names.REFERENCE_ATTACHED_TO), ("vpc-b", names.REFERENCE_ATTACHED_TO)},
        )

    def test_a_zone_states_its_name_visibility_and_records_and_its_networks(self) -> None:
        zone = fields(self.nodes["zone-1"])
        self.assertEqual(zone[names.DNS_ZONE_NAME], "corp.internal")
        self.assertEqual(zone[names.DNS_VISIBILITY], names.DNS_PRIVATE)
        self.assertEqual(zone[names.DNS_RECORD_COUNT], 4)
        self.assertEqual(references(self.nodes, "zone-1"), {("vpc-a", names.REFERENCE_ATTACHED_TO)})

    def test_a_whole_read_says_so_on_the_root(self) -> None:
        self.assertEqual(fields(self.nodes["root"]), {names.READ_STATUS: names.READ_REPORTED})

    def test_every_value_is_of_the_catalogue_and_no_host_address_is_kept(self) -> None:
        allowed = {
            names.NETWORK_KIND: names.NETWORK_KINDS,
            names.CONNECTION_STATE: names.CONNECTION_STATES,
            names.PEERING_SCOPE: (*names.PEERING_SCOPES, names.NOT_REPORTED),
            names.ENVIRONMENT_CROSSING: names.ENVIRONMENT_CROSSINGS,
            names.DEFAULT_ROUTE: (*names.NEXT_HOPS, names.NOT_REPORTED),
            names.GATEWAY_TYPE: names.GATEWAY_TYPES,
            names.DNS_VISIBILITY: names.DNS_VISIBILITIES,
            names.READ_STATUS: names.READ_STATUSES,
        }
        for node in self.nodes.values():
            stated = fields(node)
            self.assertLessEqual(set(stated), set(names.NETWORK_ATTRIBUTES))
            for name, value in stated.items():
                if name in allowed:
                    self.assertIn(value, allowed[name], (node.name, name))
            self.assertIsNone(HOST_ADDRESS.search(json.dumps(stated)), node.name)

    def test_the_same_leaves_give_the_same_tree(self) -> None:
        again, _ = build(ESTATE, TAGS)
        self.assertEqual(
            [(n.id, n.extra_fields, n.relationships) for n in self.nodes.values()],
            [(n.id, n.extra_fields, n.relationships) for n in again.values()],
        )


class DegradedTest(unittest.TestCase):
    def test_off_the_model_keeps_nothing_and_changes_no_node(self) -> None:
        nodes = [make_node("root", "root", 0, "AWS"), make_node("n", "vpc", 2, "AWS")]
        model = Model(False)
        model.note("n", {"kind": names.KIND_NETWORK}, "vpc")
        model.unread("VPCs")
        self.assertEqual(model.finish(nodes, "root"), 0)
        self.assertEqual([node.extra_fields for node in nodes], [{}, {}])
        self.assertEqual([node.relationships for node in nodes], [[], []])

    def test_nothing_read_is_not_reported_and_says_what_was_not_read(self) -> None:
        nodes, count = build({}, unread=("VPCs", "subnets"))
        self.assertEqual(count, 0)
        self.assertEqual(
            fields(nodes["root"]),
            {names.READ_STATUS: names.NOT_REPORTED, names.UNREAD: "VPCs, subnets"},
        )

    def test_a_part_not_read_or_cut_short_leaves_the_read_partial(self) -> None:
        nodes, _ = build(
            {"vpc-a": {"kind": names.KIND_NETWORK}}, unread=("zones",), truncated=("subnets",)
        )
        root = fields(nodes["root"])
        self.assertEqual(root[names.READ_STATUS], names.READ_PARTLY)
        self.assertEqual(root[names.UNREAD], "subnets (cut short), zones")

    def test_a_list_longer_than_its_bound_is_cut_and_said_to_be(self) -> None:
        many = [
            {"destination": f"10.{n // 250}.{n % 250}.0/24", "hop": names.HOP_LOCAL}
            for n in range(cloud_network.MAX_ROUTES + 5)
        ]
        nodes, _ = build({"rtb": {"kind": names.KIND_ROUTE_TABLE, "routes": many}})
        table = fields(nodes["rtb"])
        self.assertEqual(table[names.ROUTE_COUNT], cloud_network.MAX_ROUTES)
        self.assertIn(
            f"(+{cloud_network.MAX_ROUTES - cloud_network.MAX_SHOWN} more)", table[names.ROUTES]
        )
        self.assertLessEqual(len(table[names.ROUTES]), cloud_network.MAX_FIELD_CHARS)
        root = fields(nodes["root"])
        self.assertEqual(root[names.READ_STATUS], names.READ_PARTLY)
        self.assertEqual(root[names.UNREAD], "lists of 1 resources (cut short)")

    def test_a_route_table_whose_routes_did_not_come_back_says_not_reported(self) -> None:
        nodes, _ = build(
            {
                "vcn": {"kind": names.KIND_NETWORK},
                "subnet": {"kind": names.KIND_SUBNET, "network": "vcn", "route_table": "rt"},
                "rt": {"kind": names.KIND_ROUTE_TABLE, "network": "vcn"},
            }
        )
        self.assertEqual(fields(nodes["rt"])[names.DEFAULT_ROUTE], names.NOT_REPORTED)
        self.assertNotIn(names.ROUTE_COUNT, fields(nodes["rt"]))

    def test_a_peer_outside_the_tree_is_named_and_its_environment_is_not_known(self) -> None:
        nodes, _ = build(
            {
                "vnet": {
                    "kind": names.KIND_NETWORK,
                    "peers": [
                        {
                            "network": "/subscriptions/other/vnet-hub",
                            "name": "vnet-hub",
                            "state": names.STATE_PENDING,
                            "scope": names.SCOPE_OTHER,
                        }
                    ],
                }
            },
            {"vnet": {"environment": "prod"}},
        )
        stated = fields(nodes["vnet"])
        self.assertEqual(stated[names.PEER_NETWORKS], "vnet-hub (Pending)")
        self.assertEqual(stated[names.CONNECTION_STATE], names.STATE_PENDING)
        self.assertEqual(stated[names.PEERING_SCOPE], names.SCOPE_OTHER)
        self.assertEqual(stated[names.ENVIRONMENT_CROSSING], names.NOT_KNOWN)
        self.assertEqual(nodes["vnet"].relationships, [])

    def test_a_key_two_resources_answer_to_names_neither(self) -> None:
        nodes, _ = build(
            {
                "a": {"kind": names.KIND_NETWORK, "keys": ["shared"]},
                "b": {"kind": names.KIND_NETWORK, "keys": ["shared"]},
                "subnet": {"kind": names.KIND_SUBNET, "network": "shared"},
            }
        )
        self.assertNotIn(names.NETWORK_NAME, fields(nodes["subnet"]))
        self.assertEqual(nodes["subnet"].relationships, [])

    def test_leaves_of_the_wrong_shape_are_read_as_nothing(self) -> None:
        self.assertIsNone(part_of(None))
        self.assertIsNone(part_of({}))
        self.assertIsNone(part_of("vpc"))
        part = part_of(
            {
                "kind": "Mainframe",
                "ranges": "10.0.0.0/8",
                "subnets": [1, None, " S1 "],
                "routes": [{"hop": names.HOP_LOCAL}, "x", {"destination": "0.0.0.0/0", "hop": "?"}],
                "peers": [{"name": "nameless"}, 3],
                "pairs": [["a"], ["a", "b"], "ab"],
                "inbound": -1,
                "outbound": True,
                "state": "Up",
            },
            ("Own", None),
        )
        assert part is not None
        self.assertEqual((part.kind, part.ranges, part.subnets), ("", (), ("s1",)))
        self.assertEqual(part.keys, ("own",))
        self.assertEqual(
            [(r.destination, r.hop) for r in part.routes], [("0.0.0.0/0", names.HOP_OTHER)]
        )
        self.assertEqual((part.peers, part.pairs), ((), (("a", "b"),)))
        self.assertEqual((part.inbound, part.outbound, part.state), (None, None, ""))

    def test_a_field_shows_the_first_values_and_how_many_more(self) -> None:
        self.assertEqual(shown(["a", "", "a", "b"]), "a, b")
        many = shown(f"n{n}" for n in range(cloud_network.MAX_SHOWN + 3))
        self.assertTrue(many.endswith("(+3 more)"))


class RoutesNotReturnedTest(unittest.TestCase):
    def test_a_subnet_whose_table_came_without_its_routes_does_not_say_none(self) -> None:
        nodes, _ = build(
            {
                "vpc": {"kind": names.KIND_NETWORK},
                "subnet": {"kind": names.KIND_SUBNET, "network": "vpc"},
                "rtb": {"kind": names.KIND_ROUTE_TABLE, "network": "vpc", "serves": ["subnet"]},
            }
        )
        self.assertEqual(fields(nodes["rtb"])[names.DEFAULT_ROUTE], names.NOT_REPORTED)
        self.assertEqual(fields(nodes["subnet"])[names.DEFAULT_ROUTE], names.NOT_REPORTED)
        self.assertEqual(fields(nodes["subnet"])[names.ROUTE_TABLE], "rtb")


class HostRouteTest(unittest.TestCase):
    """A route to one host is of the count and is kept nowhere."""

    ROUTES = [
        {"destination": "10.9.9.9/32", "hop": names.HOP_APPLIANCE, "via": "eni-1"},
        {"destination": "2001:db8::1/128", "hop": names.HOP_APPLIANCE},
        {"destination": "10.8.8.8", "hop": names.HOP_APPLIANCE},
        {"destination": "0.0.0.0/0", "hop": names.GATEWAY_INTERNET},
        {"destination": "pl-1", "hop": names.HOP_PRIVATE_ENDPOINT},
        {"destination": "::/0", "hop": names.GATEWAY_INTERNET},
    ]

    def test_the_guard_sees_a_host_however_it_is_written(self) -> None:
        for text in ("10.9.9.9", "10.9.9.9/32", "to 10.9.9.9, and"):
            self.assertIsNotNone(HOST_ADDRESS.search(text), text)
        for text in ("10.9.9.0/24", "0.0.0.0/0", "10.0.0.0/8", "10.9.9.8/31"):
            self.assertIsNone(HOST_ADDRESS.search(text), text)

    def test_a_host_route_is_counted_and_not_shown_with_or_without_a_count(self) -> None:
        for given in ({}, {"route_count": 6}):
            with self.subTest(given=given):
                leaves = {"kind": names.KIND_ROUTE_TABLE, "routes": self.ROUTES, **given}
                part = part_of(leaves)
                assert part is not None
                self.assertEqual(
                    [route.destination for route in part.routes], ["0.0.0.0/0", "pl-1", "::/0"]
                )
                nodes, _ = build({"rtb": leaves, "eni-1": {"attachment": True}})
                table = fields(nodes["rtb"])
                self.assertEqual(table[names.ROUTE_COUNT], 6)
                self.assertEqual(table[names.ROUTES].count("->"), 3)
                self.assertEqual(table[names.DEFAULT_ROUTE], names.GATEWAY_INTERNET)
                # Nor is a reference drawn to what a host route leads through.
                self.assertEqual(nodes["rtb"].relationships, [])
                kept = json.dumps(fields(nodes["rtb"]))
                self.assertIsNone(HOST_ADDRESS.search(kept))
                self.assertNotIn("2001:db8::1", kept)

    def test_a_table_of_host_routes_alone_shows_no_routes_field(self) -> None:
        hosts = [{"destination": "10.9.9.9/32", "hop": names.HOP_APPLIANCE}]
        nodes, _ = build({"rtb": {"kind": names.KIND_ROUTE_TABLE, "routes": hosts}})
        table = fields(nodes["rtb"])
        self.assertEqual(table[names.ROUTE_COUNT], 1)
        self.assertNotIn(names.ROUTES, table)
        # As one a reader already emptied, which states the count itself.
        nodes, _ = build({"rtb": {"kind": names.KIND_ROUTE_TABLE, "routes": [], "route_count": 1}})
        self.assertNotIn(names.ROUTES, fields(nodes["rtb"]))

    def test_a_reader_drops_a_host_route_before_it_keeps_a_record(self) -> None:
        kept = cloud_network.without_hosts(self.ROUTES)
        self.assertEqual([route["destination"] for route in kept], ["0.0.0.0/0", "pl-1", "::/0"])
        self.assertEqual(
            cloud_network.without_hosts([{"hop": names.HOP_OTHER}]), [{"hop": names.HOP_OTHER}]
        )

    def test_a_route_of_its_own_to_one_host_is_of_its_network_s_count(self) -> None:
        nodes, _ = build(
            {
                "net": {"kind": names.KIND_NETWORK},
                "one-host": {
                    "kind": names.KIND_ROUTE,
                    "network": "net",
                    "routes": [{"destination": "10.9.9.9/32", "hop": names.HOP_APPLIANCE}],
                },
            }
        )
        self.assertEqual(fields(nodes["net"])[names.ROUTE_COUNT], 1)
        self.assertEqual(fields(nodes["net"])[names.DEFAULT_ROUTE], names.HOP_NONE)


class PeeringEndsTest(unittest.TestCase):
    """What a peering joins when the tree does not hold both ends, and what it
    joins when it is no longer a peering."""

    def peering(self, state: str, *joins: str, scope: str = names.SCOPE_SAME) -> Leaves:
        return {"kind": names.KIND_PEERING, "joins": list(joins), "state": state, "scope": scope}

    def test_an_end_the_tree_does_not_hold_is_listed_by_what_the_source_called_it(self) -> None:
        nodes, _ = build(
            {
                "vpc-a": {"kind": names.KIND_NETWORK},
                "vpc-b": {"kind": names.KIND_NETWORK},
                "pcx-near": self.peering(names.STATE_CONNECTED, "vpc-a", "vpc-b"),
                "pcx-far": self.peering(
                    names.STATE_CONNECTED, "vpc-a", "VPC-Far", scope=names.SCOPE_OTHER
                ),
            },
            {"vpc-a": {"env": "dev"}, "vpc-b": {"env": "dev"}},
        )
        a = fields(nodes["vpc-a"])
        self.assertEqual(a[names.PEER_NETWORKS], "vpc-b (Connected), vpc-far (Connected)")
        # One peer of another account is enough for the network to say so.
        self.assertEqual(a[names.PEERING_SCOPE], names.SCOPE_OTHER)
        # And a peer nobody read leaves the crossing not known.
        self.assertEqual(a[names.ENVIRONMENT_CROSSING], names.NOT_KNOWN)
        self.assertEqual(fields(nodes["vpc-b"])[names.PEERING_SCOPE], names.SCOPE_SAME)
        far = fields(nodes["pcx-far"])
        self.assertEqual(far[names.PEER_NETWORKS], "vpc-a, vpc-far")
        self.assertEqual(far[names.ENVIRONMENT_CROSSING], names.NOT_KNOWN)
        self.assertEqual(references(nodes, "pcx-far"), {("vpc-a", names.REFERENCE_ATTACHED_TO)})

    def test_a_peering_whose_other_end_is_a_gateway_elsewhere_is_another_network(self) -> None:
        nodes, _ = build(
            {
                "vcn": {"kind": names.KIND_NETWORK},
                "lpg": {
                    "kind": names.KIND_PEERING,
                    "network": "vcn",
                    "peer_gateway": "ocid1.localpeeringgateway.elsewhere",
                    "state": names.STATE_CONNECTED,
                    "scope": names.SCOPE_OTHER,
                },
            }
        )
        vcn = fields(nodes["vcn"])
        self.assertEqual(vcn[names.PEER_NETWORKS], "another network (Connected)")
        self.assertEqual(vcn[names.PEERING_SCOPE], names.SCOPE_OTHER)
        self.assertEqual(fields(nodes["lpg"])[names.PEER_NETWORKS], "another network, vcn")

    def test_only_a_peering_that_joins_draws_a_reference_or_a_crossing(self) -> None:
        tags = {"vpc-a": {"env": "dev"}, "vpc-b": {"env": "prod"}}
        for state, joins in (
            (names.STATE_CONNECTED, True),
            (names.STATE_PENDING, True),
            (names.NOT_REPORTED, True),
            (names.STATE_DISCONNECTED, False),
        ):
            with self.subTest(state=state):
                nodes, _ = build(
                    {
                        "vpc-a": {"kind": names.KIND_NETWORK},
                        "vpc-b": {"kind": names.KIND_NETWORK},
                        "pcx": self.peering(state, "vpc-a", "vpc-b"),
                    },
                    tags,
                )
                drawn = [
                    kind
                    for name in ("vpc-a", "vpc-b")
                    for _, kind in references(nodes, name)
                    if kind == names.REFERENCE_PEERS_WITH
                ]
                self.assertEqual(len(drawn), 1 if joins else 0)
                for name in ("vpc-a", "vpc-b", "pcx"):
                    self.assertEqual(
                        fields(nodes[name])[names.ENVIRONMENT_CROSSING],
                        names.CROSSES if joins else names.NOT_KNOWN,
                        name,
                    )
                    self.assertEqual(
                        names.CROSS_ENVIRONMENT_PEERS in fields(nodes[name]), joins, name
                    )
                # It is still listed, with the state it is in.
                self.assertEqual(fields(nodes["vpc-a"])[names.PEER_NETWORKS], f"vpc-b ({state})")

    def test_a_pair_one_side_says_is_disconnected_is_tied_once_by_the_other(self) -> None:
        def peer(key: str, state: str) -> Dict[str, str]:
            return {"network": key, "state": state, "scope": names.SCOPE_SAME}

        for first, second, drawn in (
            (names.STATE_CONNECTED, names.STATE_DISCONNECTED, 1),
            (names.STATE_DISCONNECTED, names.STATE_CONNECTED, 1),
            (names.STATE_DISCONNECTED, names.STATE_DISCONNECTED, 0),
            (names.STATE_CONNECTED, names.STATE_CONNECTED, 1),
        ):
            with self.subTest(first=first, second=second):
                nodes, _ = build(
                    {
                        "a": {"kind": names.KIND_NETWORK, "peers": [peer("b", first)]},
                        "b": {"kind": names.KIND_NETWORK, "peers": [peer("a", second)]},
                    }
                )
                tied = [
                    kind
                    for name in ("a", "b")
                    for _, kind in references(nodes, name)
                    if kind == names.REFERENCE_PEERS_WITH
                ]
                self.assertEqual(len(tied), drawn)


class DefaultRouteTest(unittest.TestCase):
    """Where a subnet's default route leads: a route of its table first, then
    what its source says of the subnet, and "None" only of routes that were read."""

    def subnet(self, routes: Optional[List[Leaves]], own: str = "", table: str = "") -> str:
        served: Leaves = {"kind": names.KIND_ROUTE_TABLE, "serves": ["subnet"]}
        if routes is not None:
            served["routes"], served["route_count"] = routes, len(routes)
        if table:
            served["default_hop"] = table
        leaves: Leaves = {"kind": names.KIND_SUBNET}
        if own:
            leaves["default_hop"] = own
        nodes, _ = build({"subnet": leaves, "rtb": served})
        found: str = fields(nodes["subnet"])[names.DEFAULT_ROUTE]
        return found

    def test_a_route_of_the_table_comes_before_what_the_subnet_says_of_itself(self) -> None:
        appliance = [{"destination": "0.0.0.0/0", "hop": names.HOP_APPLIANCE}]
        self.assertEqual(self.subnet(appliance, own=names.GATEWAY_NAT), names.HOP_APPLIANCE)
        internet = [{"destination": "0.0.0.0/0", "hop": names.GATEWAY_INTERNET}]
        # What the table sends to the internet leaves through the subnet's NAT gateway.
        self.assertEqual(self.subnet(internet, own=names.GATEWAY_NAT), names.GATEWAY_NAT)
        self.assertEqual(self.subnet(internet), names.GATEWAY_INTERNET)

    def test_without_a_default_route_what_the_subnet_says_applies_and_else_none(self) -> None:
        local = [{"destination": "10.0.0.0/16", "hop": names.HOP_LOCAL}]
        self.assertEqual(self.subnet(local, own=names.HOP_SYSTEM), names.HOP_SYSTEM)
        self.assertEqual(self.subnet(local), names.HOP_NONE)
        self.assertEqual(self.subnet([]), names.HOP_NONE)

    def test_routes_that_were_not_read_are_not_reported_whatever_the_subnet_says(self) -> None:
        self.assertEqual(self.subnet(None, own=names.GATEWAY_NAT), names.NOT_REPORTED)
        self.assertEqual(self.subnet(None), names.NOT_REPORTED)

    def test_a_table_says_what_applies_where_it_holds_no_default_route(self) -> None:
        local = [{"destination": "10.0.0.0/16", "hop": names.HOP_LOCAL}]
        for table, said in ((names.HOP_SYSTEM, names.HOP_SYSTEM), ("", names.HOP_NONE)):
            leaves: Leaves = {"kind": names.KIND_ROUTE_TABLE, "routes": local, "route_count": 1}
            if table:
                leaves["default_hop"] = table
            nodes, _ = build({"rtb": leaves})
            self.assertEqual(fields(nodes["rtb"])[names.DEFAULT_ROUTE], said)

    def test_a_blackhole_is_a_hop_of_its_own(self) -> None:
        self.assertIn(names.HOP_BLACKHOLE, names.NEXT_HOPS)
        gone = [{"destination": "0.0.0.0/0", "hop": names.HOP_BLACKHOLE}]
        self.assertEqual(self.subnet(gone), names.HOP_BLACKHOLE)

    def test_of_several_default_routes_the_source_s_own_choice_is_taken(self) -> None:
        def default(hop: str, **more: Any) -> Leaves:
            return {"destination": "0.0.0.0/0", "hop": hop, **more}

        internet, vpn = names.GATEWAY_INTERNET, names.GATEWAY_VPN
        for routes, taken in (
            # Ranked alike, the hop's own name decides and the listing's order never.
            ([default(internet), default(vpn)], internet),
            ([default(vpn), default(internet)], internet),
            ([default(vpn, priority=1000), default(internet, priority=1000)], internet),
            ([default(internet, priority=1000), default(vpn, priority=100)], vpn),
            # A route for tagged resources alone is not the subnet's.
            ([default(vpn, priority=1, tagged=True), default(internet, priority=1000)], internet),
            ([default(vpn, priority=1, tagged=True)], vpn),
        ):
            self.assertEqual(self.subnet(routes), taken)


class BoundedListTest(unittest.TestCase):
    """A list a reader takes from a source is bounded, and one that held more
    is said to have been cut."""

    @staticmethod
    @saying_cut
    def read(values: object) -> Leaves:
        served = [text for text in bounded(values) if isinstance(text, str)]
        return {"kind": names.KIND_ROUTE_TABLE, "serves": served} if served else {}

    def test_a_list_within_its_bound_is_whole_and_one_beyond_it_is_cut_and_said(self) -> None:
        whole = self.read([f"s{n}" for n in range(cloud_network.MAX_KEYS)])
        self.assertNotIn("cut", whole)
        self.assertEqual(len(whole["serves"]), cloud_network.MAX_KEYS)
        long = self.read([f"s{n}" for n in range(cloud_network.MAX_KEYS + 1)])
        self.assertEqual(len(long["serves"]), cloud_network.MAX_KEYS)
        self.assertIs(long["cut"], True)
        # What one record's list did marks no other record.
        self.assertNotIn("cut", self.read(["s1"]))
        self.assertEqual(self.read("s1"), {})
        self.assertEqual(bounded(None), ())

    def test_the_tree_says_a_list_was_cut_short(self) -> None:
        long = self.read([f"s{n}" for n in range(cloud_network.MAX_KEYS + 1)])
        nodes, _ = build({"rtb": long})
        root = fields(nodes["root"])
        self.assertEqual(root[names.READ_STATUS], names.READ_PARTLY)
        self.assertEqual(root[names.UNREAD], "lists of 1 resources (cut short)")


class StatedWholeTest(unittest.TestCase):
    """Which of the network's references a tree stated whole: those a later
    run may take a missing one of to be gone."""

    ALL = tuple(names.NETWORK_REFERENCE_SETTINGS)

    def model(self, leaves: Optional[Leaves] = None, on: bool = True) -> Model:
        model = Model(on)
        model.note("id-net", leaves or {"kind": names.KIND_NETWORK}, "net")
        return model

    def finished(self, model: Model) -> Tuple[Any, ...]:
        model.finish(
            [make_node("root", "root", 0, "AWS"), make_node("id-net", "net", 2, "AWS")], "root"
        )
        return model.stated_whole()

    def test_a_tree_read_whole_states_every_reference_and_an_unfinished_one_none(self) -> None:
        model = self.model()
        self.assertEqual(model.stated_whole(), ())
        self.assertEqual(self.finished(model), self.ALL)
        self.assertEqual(self.finished(self.model(on=False)), ())

    def test_the_types_are_those_the_references_are_sent_with(self) -> None:
        model = Model(True, {names.REFERENCE_PEERS_WITH: 7})
        self.assertEqual(self.finished(model)[1], 7)

    def test_a_gap_leaves_unstated_what_it_may_hide(self) -> None:
        peers = (names.REFERENCE_PEERS_WITH,)
        for say in ("unread", "truncated"):
            with self.subTest(say=say):
                model = self.model()
                # A listing that states nothing between two other resources.
                getattr(model, say)("subnets", ())
                self.assertEqual(self.finished(model), self.ALL)
                model = self.model()
                getattr(model, say)("peerings", peers)
                self.assertEqual(self.finished(model), tuple(n for n in self.ALL if n not in peers))
                # One that does not say what it states may hide any.
                model = self.model()
                getattr(model, say)("something")
                self.assertEqual(self.finished(model), ())

    def test_a_list_cut_inside_a_resource_leaves_every_reference_unstated(self) -> None:
        wide = {
            "kind": names.KIND_NETWORK,
            "subnets": [f"s-{n}" for n in range(cloud_network.MAX_KEYS + 1)],
        }
        self.assertEqual(self.finished(self.model(wide)), ())

    def test_children_cut_at_the_bound_name_their_type(self) -> None:
        child = {
            "id": "/v/subnets/a",
            "name": "a",
            "type": "x/subnets",
            "leaves": {"kind": names.KIND_SUBNET},
        }
        model = self.model({"kind": names.KIND_NETWORK, "children": [child]})
        self.assertEqual(model.cut_types, frozenset())
        model = self.model({"kind": names.KIND_NETWORK, "children": [child], "children_cut": True})
        self.assertEqual(model.cut_types, {"x/subnets"})
        self.assertEqual(self.finished(model), ())

    def test_children_a_network_holds_and_the_tree_lacks_name_their_type(self) -> None:
        said = {"kind": names.KIND_NETWORK, "children_cut": True, "children_types": ["x/subnets"]}
        model = self.model(said)
        self.assertEqual(model.cut_types, {"x/subnets"})
        self.assertEqual(self.finished(model), ())
        # Said only of a network that lacks some: a type alone cuts nothing.
        model = self.model({"kind": names.KIND_NETWORK, "children_types": ["x/subnets"]})
        self.assertEqual(model.cut_types, frozenset())


class ChildrenTest(unittest.TestCase):
    """A subnet an Azure network holds in its own document becomes a node."""

    def tree(self) -> Dict[str, ResourceNode]:
        nodes = [
            make_node("sub", "sub", 0, "Azure"),
            make_node("sub#eastus", "eastus", 1, "Azure", parent_id="sub"),
            make_node(
                "sub#eastus#v",
                "vnet",
                2,
                "Azure",
                parent_id="sub#eastus",
                extra_fields={"location": "eastus"},
            ),
        ]
        model = Model(True)
        model.note(
            "sub#eastus#v",
            {
                "kind": names.KIND_NETWORK,
                "ranges": ["10.0.0.0/16"],
                "children": [
                    {
                        "id": "/vnet/subnets/app",
                        "name": "app",
                        "type": "microsoft.network/virtualnetworks/subnets",
                        "leaves": {
                            "kind": names.KIND_SUBNET,
                            "network": "/vnet",
                            "ranges": ["10.0.1.0/24"],
                        },
                    },
                    {"id": "/vnet/subnets/nameless", "leaves": {"kind": names.KIND_SUBNET}},
                    "not a subnet",
                ],
            },
            "/vnet",
        )
        model.finish(nodes, "sub")
        return {node.name: node for node in nodes}

    def test_the_subnet_is_a_node_beside_its_network_named_after_both(self) -> None:
        nodes = self.tree()
        self.assertEqual(set(nodes), {"sub", "eastus", "vnet", "vnet/app"})
        subnet = nodes["vnet/app"]
        self.assertEqual((subnet.parent_id, subnet.depth), ("sub#eastus", 2))
        self.assertEqual(subnet.resource_type, "microsoft.network/virtualnetworks/subnets")
        self.assertTrue(subnet.id.startswith("sub#eastus#v#"))
        self.assertEqual(subnet.extra_fields["location"], "eastus")
        self.assertEqual(fields(subnet)[names.NETWORK_NAME], "vnet")
        self.assertEqual(fields(nodes["vnet"])[names.SUBNET_COUNT], 1)

    def test_the_subnet_s_id_is_the_same_on_every_run(self) -> None:
        self.assertEqual(self.tree()["vnet/app"].id, self.tree()["vnet/app"].id)


class ReferenceTypeTest(unittest.TestCase):
    """Each reference has a setting; the mapper sends a labelled one by the ID
    the workspace's model gives the label."""

    def nodes(self, settings: EngineSettings) -> List[ResourceNode]:
        found, _ = build(
            {
                "vpc": {"kind": names.KIND_NETWORK},
                "subnet": {"kind": names.KIND_SUBNET, "network": "vpc"},
            },
            references=reference_types(settings),
        )
        return list(found.values())

    def reference_types_sent(
        self, mapper: ArdoqModelMapper, nodes: List[ResourceNode]
    ) -> List[Any]:
        ops = mapper.build_ops(nodes, "ws")
        return [
            op["data"]["type"]
            for op in ops
            if op["type"] == "reference" and op["data"]["description"] != "Contains"
        ]

    def test_every_reference_has_a_setting_that_defaults_to_its_name(self) -> None:
        settings = EngineSettings()
        self.assertEqual(
            reference_types(settings), {name: name for name in names.NETWORK_REFERENCE_SETTINGS}
        )
        for key, setting in names.NETWORK_REFERENCE_KEY_SETTINGS.items():
            self.assertEqual(REFERENCE_TYPE_SETTINGS[key], setting)
            self.assertEqual(getattr(settings, setting), names.NETWORK_REFERENCE_NAMES[key])

    def test_a_numeric_setting_is_sent_as_it_is(self) -> None:
        settings = EngineSettings(cloud_network_reference_type_located_in=41)
        mapper = ArdoqModelMapper(settings)
        self.assertEqual(self.reference_types_sent(mapper, self.nodes(settings)), [41])

    def test_a_label_is_sent_by_the_id_the_model_gives_it(self) -> None:
        settings = EngineSettings()
        for model in (
            {"referenceTypes": {"7": {"id": 7, "name": "Located In"}, "2": {"name": "Other"}}},
            {"referenceTypes": [{"type": 7, "name": "Located In"}, {"type": True}, "x"]},
        ):
            with self.subTest(model=model):
                mapper = ArdoqModelMapper(settings)
                mapper.set_metamodel(model)
                self.assertEqual(self.reference_types_sent(mapper, self.nodes(settings)), [7])

    def test_a_label_the_model_does_not_hold_is_left_out_and_said(self) -> None:
        settings = EngineSettings()
        mapper = ArdoqModelMapper(settings)
        mapper.set_metamodel({"referenceTypes": [{"type": 1, "name": "Contains"}]})
        with self.assertLogs("ardoq_sync.sync.mapper.ArdoqModelMapper", "WARNING") as logged:
            self.assertEqual(self.reference_types_sent(mapper, self.nodes(settings)), [])
        self.assertIn("1 reference(s) of the cloud network model", "\n".join(logged.output))

    def test_a_label_two_types_answer_to_is_not_resolved(self) -> None:
        settings = EngineSettings()
        mapper = ArdoqModelMapper(settings)
        mapper.set_metamodel(
            {
                "referenceTypes": [
                    {"type": 7, "name": "Located In"},
                    {"type": 8, "name": "Located In"},
                ]
            }
        )
        self.assertEqual(self.reference_types_sent(mapper, self.nodes(settings)), ["Located In"])

    def test_with_no_model_to_ask_the_label_is_sent_as_any_labelled_setting_is(self) -> None:
        settings = EngineSettings()
        sent = self.reference_types_sent(ArdoqModelMapper(settings), self.nodes(settings))
        self.assertEqual(sent, [names.REFERENCE_LOCATED_IN])

    def test_another_relationship_of_the_same_name_is_not_touched(self) -> None:
        settings = EngineSettings(cloud_network_reference_type_located_in=41)
        mapper = ArdoqModelMapper(settings)
        mapper.set_metamodel({"referenceTypes": [{"type": 1, "name": "Contains"}]})
        node = make_node("a", "a", 0, "ArchitectureAsCode", relationships=[("b", "Located In")])
        other = make_node("b", "b", 0, "ArchitectureAsCode")
        self.assertEqual(self.reference_types_sent(mapper, [node, other]), ["Located In"])

    def test_a_reference_of_the_model_says_that_the_sync_wrote_it(self) -> None:
        settings = EngineSettings()
        mapper = ArdoqModelMapper(settings)
        said = {
            op["data"]["type"]: op["data"]["description"]
            for op in mapper.build_ops(self.nodes(settings), "ws")
            if op["type"] == "reference"
        }
        # The model's own reference ends with the line of the sync; the tree's
        # parent reference is as it always was.
        self.assertEqual(
            said,
            {
                "Located In": "Located In\n\nSource: AWS | Synced reference",
                settings.ardoq_reference_type_contains: "Contains",
            },
        )
        self.assertTrue(is_owned(said["Located In"], "AWS"))
        # A relationship of another name is as it always was, whoever states it.
        node = make_node("a", "a", 0, "AWS", relationships=[("b", "Depends On")])
        (other,) = [
            op["data"]["description"]
            for op in mapper.build_ops([node, make_node("b", "b", 0, "AWS")], "ws")
            if op["type"] == "reference"
        ]
        self.assertEqual(other, "Depends On")

    def test_only_a_source_that_may_own_the_type_says_the_sync_wrote_it(self) -> None:
        # Another source's relationship of the very type is written as it
        # always was: no tree of that source ever removes a reference.
        mapper = ArdoqModelMapper(EngineSettings())
        self.assertEqual(
            {
                setting: owners
                for setting, owners in OWNED_REFERENCE_SETTINGS.items()
                if setting in names.NETWORK_REFERENCE_SETTINGS.values()
            },
            dict.fromkeys(
                names.NETWORK_REFERENCE_SETTINGS.values(), ("AWS", "Azure", "GCP", "OCI")
            ),
        )
        for source, owns in (
            ("AWS", True),
            ("Azure", True),
            ("GCP", True),
            ("OCI", True),
            ("ArchitectureAsCode", False),
            ("ServiceNow", False),
        ):
            node = make_node("a", "a", 0, source, relationships=[("b", "Peers With")])
            (said,) = [
                op["data"]["description"]
                for op in mapper.build_ops([node, make_node("b", "b", 0, source)], "ws")
                if op["type"] == "reference"
            ]
            with self.subTest(source=source):
                self.assertEqual(is_owned(said, source), owns)
                self.assertEqual(said == "Peers With", not owns)
                self.assertEqual("Peers With" in owned_types(EngineSettings(), source), owns)

    def test_what_a_tree_states_is_every_reference_pushed_for_it(self) -> None:
        settings = EngineSettings(ardoq_reference_type_conforms_to="ConformsTo")
        mapper = ArdoqModelMapper(settings)
        nodes = self.nodes(settings)
        by_name = {node.name: node for node in nodes}
        vpc, subnet = by_name["vpc"].id, by_name["subnet"].id
        (root,) = [node.id for node in nodes if node.parent_id is None]
        by_name["subnet"].connections = [vpc, "elsewhere"]
        contains = str(settings.ardoq_reference_type_contains)
        stated = mapper.stated_references(nodes)
        pushed = {
            (op["data"]["source"], op["data"]["target"], str(op["data"]["type"]))
            for op in mapper.build_ops(nodes, "ws")
            if op["type"] == "reference"
        }
        self.assertEqual(len(stated), len(pushed))
        self.assertEqual(
            stated,
            {
                (subnet, vpc, "Located In"),
                (root, vpc, contains),
                (root, subnet, contains),
                (subnet, vpc, str(settings.ardoq_reference_type_connects)),
            },
        )
        # Asking counts nothing: a label the model lacks is reported by the
        # push alone, once.
        mapper.set_metamodel({"referenceTypes": [{"type": 1, "name": "Contains"}]})
        self.assertNotIn((subnet, vpc, "Located In"), mapper.stated_references(nodes))
        with self.assertLogs("ardoq_sync.sync.mapper.ArdoqModelMapper", "WARNING") as logged:
            mapper.stated_references(nodes)
            mapper.build_ops(nodes, "ws")
        self.assertIn("1 reference(s) of the cloud network model", "\n".join(logged.output))


class TypeTest(unittest.TestCase):
    def test_a_node_of_the_model_takes_its_kind_s_type_in_every_cloud(self) -> None:
        for source in names.NETWORK_SOURCES:
            node = make_node(
                "n",
                "n",
                2,
                source,
                resource_type="whatever/the/cloud/calls/it",
                extra_fields={names.NETWORK_KIND: names.KIND_SUBNET},
            )
            keys = ArdoqModelMapper.type_registry_keys(node)
            self.assertEqual(keys[0], names.network_type_key(source, names.KIND_SUBNET))
            self.assertEqual(DEFAULT_TYPE_REGISTRY[keys[0]], "Subnet")

    def test_a_kind_with_no_type_of_its_own_keeps_the_type_it_had(self) -> None:
        for kind in (
            names.KIND_ROUTE,
            names.KIND_FIREWALL,
            names.KIND_RULE_SET,
            names.KIND_LOAD_BALANCER,
        ):
            self.assertNotIn(names.network_type_key("Azure", kind), DEFAULT_TYPE_REGISTRY)

    def typed(self, model_types: Mapping[str, str], kind: str = names.KIND_NETWORK) -> str:
        """The type a virtual network is sent with, by a workspace model that
        holds ``model_types`` (ID to name)."""
        registry = {**DEFAULT_TYPE_REGISTRY, "Azure_2": "Infrastructure CI"}
        settings = EngineSettings(
            type_registry=registry,
            ardoq_component_type_id="general",
            ardoq_fallback_component_type_id="fallback",
        )
        mapper = ArdoqModelMapper(settings)
        mapper.set_metamodel(
            {"componentTypes": {key: {"name": name} for key, name in model_types.items()}}
        )
        node = make_node(
            "n",
            "vnet",
            2,
            "Azure",
            resource_type="microsoft.network/virtualnetworks",
            extra_fields={names.NETWORK_KIND: kind} if kind else {},
        )
        return mapper.type_id_for(node)

    def test_a_workspace_without_the_new_types_leaves_a_component_the_type_it_had(self) -> None:
        # The flag turned on before the workspace was given the types.
        before = {"t1": "Infrastructure CI"}
        self.assertEqual(self.typed(before, kind=""), "t1")
        with self.assertNoLogs("ardoq_sync.sync.mapper.ArdoqModelMapper", "WARNING"):
            self.assertEqual(self.typed(before), "t1")
        # Once the workspace holds the type, the component takes it.
        self.assertEqual(self.typed({**before, "t2": "Network"}), "t2")
        self.assertEqual(self.typed({**before, "t2": "Network"}, kind=names.KIND_SUBNET), "t1")

    def test_a_workspace_that_holds_no_type_of_the_node_s_keys_falls_back_as_before(self) -> None:
        with self.assertLogs("ardoq_sync.sync.mapper.ArdoqModelMapper", "WARNING"):
            self.assertEqual(self.typed({"t9": "Something else"}), "fallback")

    def test_a_node_the_model_did_not_stamp_has_the_keys_it_had(self) -> None:
        node = make_node("n", "n", 2, "Azure", resource_type="microsoft.network/virtualnetworks")
        self.assertEqual(
            ArdoqModelMapper.type_registry_keys(node),
            [
                "Azure_microsoft.network/virtualnetworks_2",
                "Azure_2",
                "Azure_microsoft.network/virtualnetworks",
            ],
        )


class CatalogueTest(unittest.TestCase):
    FIELDS = {DEFAULT_ATTRIBUTE_REGISTRY[name] for name in names.NETWORK_ATTRIBUTES}

    def settings(self) -> EngineSettings:
        registry, defaults = RegistryManager.merged_attributes({})
        return EngineSettings(attribute_registry=registry, attribute_registry_defaults=defaults)

    def owned(self, settings: EngineSettings) -> Set[str]:
        mapper = ArdoqModelMapper
        return mapper.owned_fields(settings) | mapper.default_owned_fields("Azure", settings)

    def test_with_the_flag_off_the_sync_owns_none_of_the_model_s_fields(self) -> None:
        self.assertIn((FF_FEATURE_CLOUD_NETWORK_MODEL, names.NETWORK_ATTRIBUTES), GATED_DEFAULTS)
        self.assertEqual(self.FIELDS, NETWORK_FIELD_NAMES)
        full = self.settings()
        self.assertLessEqual(self.FIELDS, self.owned(full))
        off = ardoq_settings(FakeFlags(), full)
        self.assertEqual(self.owned(off) & self.FIELDS, set())
        self.assertEqual(set(off.attribute_registry.values()) & self.FIELDS, set())
        on = ardoq_settings(FakeFlags(**{FF_FEATURE_CLOUD_NETWORK_MODEL: True}), full)
        self.assertLessEqual(self.FIELDS, self.owned(on))

    def test_every_field_is_the_product_s_and_typed_where_it_is_not_text(self) -> None:
        self.assertIn(PRODUCT_NETWORK, SERVICENOW_PRODUCTS)
        self.assertIn((PRODUCT_NETWORK, FF_FEATURE_CLOUD_NETWORK_MODEL), PRODUCT_FLAGS)
        for name in names.NETWORK_ATTRIBUTES:
            self.assertEqual(PRODUCT_ATTRIBUTES[name], (PRODUCT_NETWORK,))
            self.assertTrue(DEFAULT_ATTRIBUTE_REGISTRY[name].startswith("Network_"))
        self.assertLessEqual(set(names.NETWORK_FIELD_TYPES), self.FIELDS)
        self.assertEqual(PRODUCT_TYPE_NAMES[PRODUCT_NETWORK], names.NETWORK_COMPONENT_TYPES)

    def test_the_fields_that_hold_an_address_or_a_host_name_are_named(self) -> None:
        self.assertEqual(names.ADDRESS_BEARING_ATTRIBUTES, (names.ADDRESS_RANGES, names.ROUTES))
        self.assertEqual(
            names.HOSTNAME_BEARING_ATTRIBUTES, (names.DNS_ZONE_NAME, names.PRIVATE_SERVICE)
        )
        for name in (*names.ADDRESS_BEARING_ATTRIBUTES, *names.HOSTNAME_BEARING_ATTRIBUTES):
            self.assertNotIn(DEFAULT_ATTRIBUTE_REGISTRY[name], names.NETWORK_FIELD_TYPES)
        # A DNS zone is named by its domain: its name is a host name too.
        self.assertEqual(names.HOSTNAME_NAMED_KINDS, (names.KIND_DNS_ZONE,))
        self.assertLessEqual(set(names.HOSTNAME_NAMED_KINDS), set(names.NETWORK_KINDS))

    def test_a_workspace_is_asked_for_the_model_only_with_the_product_on(self) -> None:
        def needs(products: Tuple[str, ...]) -> Tuple[Set[str], Set[str], Set[str]]:
            requirement = next(
                r for r in workspace_requirements(products=products) if r.role == "aws"
            )
            return (
                {field.name for field in requirement.fields} & self.FIELDS,
                set(requirement.component_types) & set(names.NETWORK_COMPONENT_TYPES),
                {entry.key for entry in requirement.reference_types}
                & set(names.NETWORK_REFERENCE_KEYS),
            )

        self.assertEqual(needs(()), (set(), set(), set()))
        self.assertEqual(
            needs((PRODUCT_NETWORK,)),
            (self.FIELDS, set(names.NETWORK_COMPONENT_TYPES), set(names.NETWORK_REFERENCE_KEYS)),
        )
        architecture = next(
            r
            for r in workspace_requirements(products=(PRODUCT_NETWORK,))
            if r.role == "architecture"
        )
        self.assertFalse({f.name for f in architecture.fields} & self.FIELDS)

    def test_the_reference_types_are_named_ones_of_the_four_cloud_workspaces(self) -> None:
        by_key = {entry.key: entry for entry in REFERENCE_TYPES}
        for key, name in names.NETWORK_REFERENCE_NAMES.items():
            self.assertEqual(
                (by_key[key].numeric, by_key[key].roles, by_key[key].expected_name),
                (False, names.NETWORK_ROLES, name),
            )

    def test_the_use_case_has_three_reports_for_each_cloud_and_five_viewpoints(self) -> None:
        use_case = next(u for u in USE_CASES if u.id == names.NETWORK_USE_CASE)
        self.assertEqual(use_case.name, names.NETWORK_USE_CASE_NAME)
        self.assertEqual(use_case.products, (PRODUCT_NETWORK,))
        self.assertEqual(use_case.workspaces, names.NETWORK_ROLES)
        reports = [report for report in REPORTS if report.products == (PRODUCT_NETWORK,)]
        self.assertEqual(sorted(r.name for r in reports), sorted(NETWORK_REPORT_NAMES))
        self.assertEqual(use_case.reports, tuple(report.name for report in reports))
        for report in reports:
            self.assertLessEqual(set(report.columns), self.FIELDS | {"Dog_Tag_APM", "Environment"})
        empty = next(r for r in reports if r.name == "Networks and Subnets Without Workloads - AWS")
        self.assertEqual(empty.scope, ("Network_Workload_Count", "is", "0"))
        crossing = next(r for r in reports if r.name == "Peerings Across Environments - OCI")
        self.assertEqual(crossing.scope, ("Network_Environment_Crossing", "is", names.CROSSES))
        viewpoints = [v for v in VIEWPOINTS if v.use_case == names.NETWORK_USE_CASE]
        self.assertEqual(
            [v.name for v in viewpoints],
            [
                "Network Topology - Azure",
                "Network Topology - AWS",
                "Network Topology - Google Cloud",
                "Network Topology - OCI",
                "Cloud Network Topology",
            ],
        )
        for viewpoint in viewpoints:
            self.assertLessEqual(set(names.NETWORK_REFERENCE_KEYS), set(viewpoint.reference_types))
            self.assertLessEqual(set(names.NETWORK_COMPONENT_TYPES), set(viewpoint.component_types))

    def test_the_blueprint_holds_the_model_only_with_the_product_on(self) -> None:
        without = json.dumps(build_blueprint(products=()))
        with_it = json.dumps(build_blueprint(products=(PRODUCT_NETWORK,)))
        self.assertNotIn("Network_Kind", without)
        self.assertNotIn("Network Topology - AWS", without)
        self.assertIn("Network_Kind", with_it)
        self.assertIn("Cloud Network Topology", with_it)
        self.assertIn("networkPeeringLink", with_it)


if __name__ == "__main__":
    unittest.main()
