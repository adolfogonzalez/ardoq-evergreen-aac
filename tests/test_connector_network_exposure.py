"""Network exposure as each cloud connector reads it (ADR 0049).

Off, a connector asks for nothing more and no node carries a field. On, Azure
and Google Cloud read the response they already hold, AWS lists three more
types and OCI makes one more search for each of five types; a type or a search
that cannot be read leaves its resources unjudged and never fails the source.
The payloads are shaped as the four clouds answered on 2026-12-18.
"""

import json
import re
from types import SimpleNamespace
from typing import Any, Dict, List, Mapping, Optional, Tuple
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags

from ardoq_sync.architecture.network_exposure_catalogue import (
    EXPOSED,
    EXPOSURE_PUBLIC_ADDRESS,
    NETWORK_EXPOSURE_ATTRIBUTES,
    NOT_EXPOSED,
    UNKNOWN,
)
from ardoq_sync.connectors import network_exposure as nx
from ardoq_sync.connectors.aws import TARGET_RESOURCE_TYPES, AWSConnector
from ardoq_sync.connectors.azure import RESOURCE_GRAPH_QUERY, AzureConnector
from ardoq_sync.connectors.gcp import SEARCH_READ_MASK, GCPConnector
from ardoq_sync.connectors.network_exposure_sources import (
    AWS_API_GATEWAYS,
    AWS_EXPOSURE_TYPES,
    OCI_DETAIL_TYPES,
)
from ardoq_sync.connectors.oci import RESOURCE_SEARCH_QUERY, OCIConnector
from ardoq_sync.default_registries import DEFAULT_ATTRIBUTE_REGISTRY
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_FEATURE_NETWORK_EXPOSURE

ADDRESS = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b(?!/0)")
SUB = "/subscriptions/s/resourceGroups/rg/providers"


def flags(on: bool) -> FakeFlags:
    return FakeFlags(**({FF_FEATURE_NETWORK_EXPOSURE: True} if on else {}))


def exposure(node: ResourceNode) -> Dict[str, Any]:
    return {k: v for k, v in node.extra_fields.items() if k in NETWORK_EXPOSURE_ATTRIBUTES}


def without_exposure(nodes: List[ResourceNode]) -> List[Any]:
    """Everything the flag must not change on the nodes both runs hold."""
    return [
        (
            node.id,
            node.parent_id,
            node.depth,
            node.resource_type,
            {
                k: v
                for k, v in node.extra_fields.items()
                if k not in (*NETWORK_EXPOSURE_ATTRIBUTES, EXPOSURE_PUBLIC_ADDRESS)
            },
        )
        for node in nodes
        if node.resource_type != "InternetBoundary"
    ]


def named(nodes: List[ResourceNode]) -> Dict[str, ResourceNode]:
    return {node.name: node for node in nodes}


def targets(nodes: List[ResourceNode], name: str) -> List[str]:
    by_id = {node.id: node.name for node in nodes}
    return [by_id[target] for target in named(nodes)[name].connections]


def no_address(case: ConfigSandbox, nodes: List[ResourceNode]) -> None:
    kept = json.dumps([exposure(node) for node in nodes])
    case.assertIsNone(ADDRESS.search(kept))


class _Request:
    def __init__(self, **kwargs: Any) -> None:
        self.__dict__.update(kwargs)


class AzureTest(ConfigSandbox):
    """A load balancer with a public address in front of a scale set whose
    security group lets the internet in on two ports, as a live subscription had."""

    def fetch(self, on: bool) -> Tuple[MagicMock, List[Dict[str, Any]], List[ResourceNode]]:
        balancer = f"{SUB}/Microsoft.Network/loadBalancers/kubernetes"
        scale_set = f"{SUB}/Microsoft.Compute/virtualMachineScaleSets/nodes"
        group = f"{SUB}/Microsoft.Network/networkSecurityGroups/nodes-nsg"
        page: List[Dict[str, Any]] = [
            {
                "id": f"{SUB}/Microsoft.Network/publicIPAddresses/front",
                "name": "front",
                "type": "microsoft.network/publicipaddresses",
                "location": "eastus2",
                "properties": {
                    "ipAddress": "203.0.113.7",
                    "ipConfiguration": {"id": f"{balancer}/frontendIPConfigurations/f"},
                },
            },
            {
                "id": balancer,
                "name": "kubernetes",
                "type": "microsoft.network/loadbalancers",
                "location": "eastus2",
                "tags": {"dog-tag": "apm12345"},
                "properties": {
                    "backendAddressPools": [
                        {
                            "properties": {
                                "backendIPConfigurations": [
                                    {
                                        "id": f"{scale_set}/virtualMachines/0/networkInterfaces"
                                        "/nic/ipConfigurations/c"
                                    }
                                ]
                            }
                        }
                    ]
                },
            },
            {
                "id": scale_set,
                "name": "nodes",
                "type": "microsoft.compute/virtualmachinescalesets",
                "location": "eastus2",
                "properties": {
                    "virtualMachineProfile": {
                        "networkProfile": {
                            "networkInterfaceConfigurations": [
                                {"properties": {"networkSecurityGroup": {"id": group}}}
                            ]
                        },
                        "osProfile": {"adminUsername": "dropped"},
                    }
                },
            },
            {
                "id": group,
                "name": "nodes-nsg",
                "type": "microsoft.network/networksecuritygroups",
                "location": "eastus2",
                "properties": {
                    "securityRules": [
                        {
                            "properties": {
                                "direction": "Inbound",
                                "access": "Allow",
                                "protocol": "Tcp",
                                "priority": 500,
                                "sourceAddressPrefix": "Internet",
                                "destinationPortRanges": ["80", "443"],
                            }
                        }
                    ]
                },
            },
            {
                "id": f"{SUB}/Microsoft.KeyVault/vaults/kv",
                "name": "kv",
                "type": "microsoft.keyvault/vaults",
                "location": "eastus2",
                "properties": {"publicNetworkAccess": "Disabled"},
            },
            {
                "id": f"{SUB}/Microsoft.Sql/servers/sql",
                "name": "sql",
                "type": "microsoft.sql/servers",
                "location": "eastus2",
                "properties": {"version": "12.0"},
            },
        ]
        client = MagicMock()
        client.resources.return_value = MagicMock(data=page, skip_token=None)
        connector = AzureConnector(client, "sub-12345678", flags=flags(on))
        with (
            patch("ardoq_sync.connectors.azure.QueryRequest", _Request),
            patch("ardoq_sync.connectors.azure.QueryRequestOptions", _Request),
        ):
            data = connector.fetch_data()
        return client, data, connector.resource_tree_from(data)

    def test_off_nothing_is_kept_and_no_node_carries_a_field(self) -> None:
        client, data, nodes = self.fetch(False)
        self.assertEqual(client.resources.call_count, 1)
        self.assertTrue(all(nx.LEAVES not in record for record in data))
        self.assertTrue(all(not exposure(node) for node in nodes))
        self.assertTrue(all(not node.connections for node in nodes))
        self.assertNotIn("Internet", named(nodes))

    def test_on_the_same_request_says_what_the_internet_reaches(self) -> None:
        off_client, _, off_nodes = self.fetch(False)
        on_client, data, nodes = self.fetch(True)
        self.assertEqual(on_client.resources.call_count, off_client.resources.call_count)
        self.assertEqual(on_client.resources.call_args.args[0].query, RESOURCE_GRAPH_QUERY)
        self.assertEqual(without_exposure(nodes), without_exposure(off_nodes))
        # The properties themselves are still dropped at the fetch.
        self.assertNotIn("virtualMachineProfile", data[2]["properties"])
        self.assertNotIn("ipAddress", json.dumps(data))
        by_name = named(nodes)
        self.assertEqual(
            exposure(by_name["nodes"]),
            {
                "internet_exposure": EXPOSED,
                "exposure_role": "Resource",
                "exposure_path": "Internet -> kubernetes -> nodes",
                "exposure_entry_points": ["kubernetes"],
                "exposure_open_ports": "tcp/443, tcp/80",
                "exposure_source_range": "0.0.0.0/0",
            },
        )
        self.assertEqual(
            exposure(by_name["kubernetes"]),
            {
                "internet_exposure": EXPOSED,
                "exposure_role": "Entry point",
                "exposure_path": "Internet -> front -> kubernetes",
                "exposure_entry_points": ["front"],
                "application_internet_exposure": EXPOSED,
            },
        )
        self.assertEqual(exposure(by_name["kv"])["internet_exposure"], NOT_EXPOSED)
        self.assertEqual(exposure(by_name["sql"])["internet_exposure"], UNKNOWN)
        internet = by_name["Internet"]
        self.assertEqual(internet.id, "sub-12345678#internet")
        self.assertEqual((internet.parent_id, internet.depth), ("sub-12345678", 1))
        self.assertEqual(targets(nodes, "Internet"), ["front"])
        self.assertEqual(targets(nodes, "front"), ["kubernetes"])
        self.assertEqual(targets(nodes, "kubernetes"), ["nodes"])
        no_address(self, nodes)
        # The address of the public address resource is kept on that node alone,
        # in a field no registry maps, so no field of Ardoq holds it.
        self.assertNotIn(EXPOSURE_PUBLIC_ADDRESS, NETWORK_EXPOSURE_ATTRIBUTES)
        self.assertNotIn(EXPOSURE_PUBLIC_ADDRESS, DEFAULT_ATTRIBUTE_REGISTRY)
        holders = {
            node.name: node.extra_fields[EXPOSURE_PUBLIC_ADDRESS]
            for node in nodes
            if EXPOSURE_PUBLIC_ADDRESS in node.extra_fields
        }
        self.assertEqual(holders, {"front": "203.0.113.7"})
        self.assertTrue(all(EXPOSURE_PUBLIC_ADDRESS not in n.extra_fields for n in off_nodes))
        self.assertEqual(len({node.id for node in nodes}), len(nodes))


NETWORK = "https://www.googleapis.com/compute/v1/projects/proj/global/networks/default"


def asset(name: str, asset_type: str, document: Mapping[str, Any]) -> SimpleNamespace:
    return SimpleNamespace(
        name=f"//compute.googleapis.com/projects/proj/{name}",
        asset_type=asset_type,
        display_name=name.rsplit("/", 1)[-1],
        location="us-central1-a",
        labels={},
        state="RUNNING",
        versioned_resources=[SimpleNamespace(resource=dict(document))],
    )


class GcpTest(ConfigSandbox):
    """A node with an external address in a network whose default rules open
    SSH to the internet, beside an instance with no external address."""

    def fetch(self, on: bool) -> Tuple[MagicMock, MagicMock, List[Dict[str, Any]], Any]:
        interface = {"network": NETWORK, "networkIP": "10.128.0.2"}
        results = [
            asset(
                "zones/us-central1-a/instances/node",
                "compute.googleapis.com/Instance",
                {
                    "networkInterfaces": [
                        {**interface, "accessConfigs": [{"natIP": "203.0.113.4"}]}
                    ],
                    "tags": {"items": ["gke-node"]},
                    "metadata": {"items": [{"key": "startup-script", "value": "dropped"}]},
                },
            ),
            asset(
                "zones/us-central1-a/instances/inner",
                "compute.googleapis.com/Instance",
                {"networkInterfaces": [interface]},
            ),
            asset(
                "global/firewalls/default-allow-ssh",
                "compute.googleapis.com/Firewall",
                {
                    "direction": "INGRESS",
                    "sourceRanges": ["0.0.0.0/0"],
                    "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
                    "network": NETWORK,
                },
            ),
            asset("topics/events", "pubsub.googleapis.com/Topic", {"name": "events"}),
        ]
        client = MagicMock()
        client.search_all_resources.return_value = results
        connector = GCPConnector(client, "proj", flags=flags(on))
        mask = MagicMock()
        with patch("ardoq_sync.connectors.gcp.field_mask_pb2", mask):
            data = connector.fetch_data()
        return client, mask, data, connector.resource_tree_from(data)

    def test_off_nothing_is_kept_and_no_node_carries_a_field(self) -> None:
        client, mask, data, nodes = self.fetch(False)
        self.assertEqual(client.search_all_resources.call_count, 1)
        self.assertEqual(mask.FieldMask.call_args.kwargs["paths"], list(SEARCH_READ_MASK))
        self.assertTrue(all(nx.LEAVES not in record for record in data))
        self.assertTrue(all(not exposure(node) for node in nodes))

    def test_on_the_document_already_held_says_what_the_internet_reaches(self) -> None:
        _, _, _, off_nodes = self.fetch(False)
        client, mask, data, nodes = self.fetch(True)
        # No request and no field more: the document is in the page already.
        self.assertEqual(client.search_all_resources.call_count, 1)
        self.assertEqual(mask.FieldMask.call_args.kwargs["paths"], list(SEARCH_READ_MASK))
        self.assertEqual(without_exposure(nodes), without_exposure(off_nodes))
        self.assertNotIn("startup-script", json.dumps(data))
        self.assertNotIn("natIP", json.dumps(data))
        by_name = named(nodes)
        self.assertEqual(
            exposure(by_name["node"]),
            {
                "internet_exposure": EXPOSED,
                "exposure_role": "Resource",
                "exposure_path": "Internet -> node (external IP address)",
                "exposure_open_ports": "tcp/22",
                "exposure_source_range": "0.0.0.0/0",
            },
        )
        self.assertEqual(exposure(by_name["inner"])["internet_exposure"], NOT_EXPOSED)
        self.assertEqual(exposure(by_name["events"])["internet_exposure"], UNKNOWN)
        self.assertEqual(exposure(by_name["default-allow-ssh"])["exposure_role"], "Rule set")
        self.assertEqual(by_name["Internet"].id, "proj#internet")
        self.assertEqual(targets(nodes, "Internet"), ["node"])
        no_address(self, nodes)


def found(
    identifier: str, resource_type: str, name: str, details: Optional[Mapping[str, Any]] = None
) -> SimpleNamespace:
    return SimpleNamespace(
        identifier=identifier,
        resource_type=resource_type,
        display_name=name,
        availability_domain=None,
        compartment_id="c1",
        freeform_tags={},
        defined_tags=None,
        lifecycle_state="AVAILABLE",
        additional_details=dict(details) if details is not None else {},
    )


OCI_DETAILS: Dict[str, Dict[str, Any]] = {
    "ocid1.instance.i": {
        "attachedVnics": [{"privateIp": "10.0.0.5", "publicIp": "203.0.113.8", "isPrimary": True}]
    },
    "ocid1.vnic.v": {
        "privateIp": "10.0.0.5",
        "publicIp": "203.0.113.8",
        "subnetId": "ocid1.subnet.s",
    },
    "ocid1.subnet.s": {"securityListIds": ["ocid1.securitylist.l"], "vcnId": "ocid1.vcn.n"},
    "ocid1.securitylist.l": {
        "ingressSecurityRules": [
            {
                "protocol": "6",
                "source": "0.0.0.0/0",
                "tcpOptions": {"destinationPortRange": {"min": 22, "max": 22}},
            }
        ]
    },
    "ocid1.bucket.b": {"publicAccessType": "NoPublicAccess"},
}
OCI_ITEMS: List[Tuple[str, str, str]] = [
    ("ocid1.instance.i", "Instance", "vm"),
    ("ocid1.vnic.v", "Vnic", "vnic"),
    ("ocid1.subnet.s", "Subnet", "subnet"),
    ("ocid1.securitylist.l", "SecurityList", "list"),
    ("ocid1.bucket.b", "Bucket", "bucket"),
    ("ocid1.vcn.n", "Vcn", "vcn"),
]


# What a bucket states of its resilience is read with any flag off (ADR 0087).
BUCKET_DETAILS = "query bucket resources return allAdditionalFields"


class OciTest(ConfigSandbox):
    """An instance with a public address in a subnet whose security list opens
    SSH to the internet: the search of all resources returns no additional
    field, and a search of one type returns them."""

    def fetch(
        self,
        on: bool,
        items: Optional[List[Tuple[str, str, str]]] = None,
        failing: Tuple[str, ...] = (),
        pages: bool = False,
    ) -> Tuple[List[str], List[Dict[str, Any]], List[ResourceNode]]:
        listed = OCI_ITEMS if items is None else items
        queries: List[str] = []

        def details(query: str, **_: Any) -> SimpleNamespace:
            return SimpleNamespace(query=query)

        def search(search_details: Any, page: Optional[str] = None) -> SimpleNamespace:
            query: str = search_details.query
            queries.append(query if page is None else f"{query} page {page}")
            if query == RESOURCE_SEARCH_QUERY:
                rows = [found(identifier, kind, name) for identifier, kind, name in listed]
            else:
                kind = query.split()[1]
                if kind in failing:
                    raise RuntimeError("NotAuthorizedOrNotFound")
                rows = [
                    found(identifier, listed_kind, name, OCI_DETAILS.get(identifier))
                    for identifier, listed_kind, name in listed
                    if listed_kind.lower() == kind
                ]
                if pages and kind == "instance" and page is None:
                    return SimpleNamespace(
                        data=SimpleNamespace(items=[]), has_next_page=True, next_page="p2"
                    )
            return SimpleNamespace(
                data=SimpleNamespace(items=rows), has_next_page=False, next_page=None
            )

        client = MagicMock()
        client.search_resources.side_effect = search
        connector = OCIConnector(client, "ocid1.tenancy.oc1..t", flags=flags(on), region="phx")
        with patch("ardoq_sync.connectors.oci.StructuredSearchDetails", details):
            data = connector.fetch_data()
        return queries, data, connector.resource_tree_from(data)

    def test_off_one_search_and_no_node_carries_a_field(self) -> None:
        queries, data, nodes = self.fetch(False)
        self.assertEqual(queries, [RESOURCE_SEARCH_QUERY, BUCKET_DETAILS])
        self.assertTrue(all(nx.LEAVES not in record for record in data))
        self.assertTrue(all(not exposure(node) for node in nodes))

    def test_on_one_more_search_for_each_type_says_what_the_internet_reaches(self) -> None:
        _, _, off_nodes = self.fetch(False)
        queries, data, nodes = self.fetch(True)
        self.assertEqual(
            queries,
            [
                RESOURCE_SEARCH_QUERY,
                BUCKET_DETAILS,
                *(
                    f"query {kind} resources return allAdditionalFields"
                    for kind in OCI_DETAIL_TYPES
                    if kind != "bucket"
                ),
            ],
        )
        self.assertEqual(without_exposure(nodes), without_exposure(off_nodes))
        # The raw records, which are written as they are, hold no address and
        # nothing an address can be worked back from: the interface names its
        # instance by the instance's own identifier.
        self.assertIsNone(ADDRESS.search(json.dumps(data)))
        kept: Dict[str, Any] = {record["identifier"]: record.get(nx.LEAVES) for record in data}
        self.assertEqual(kept["ocid1.vnic.v"]["fronts"], ["ocid1.instance.i"])
        self.assertNotIn("keys", kept["ocid1.instance.i"])
        self.assertIsNone(re.search(r"[0-9a-f]{16}", json.dumps(list(kept.values()))))
        self.assertIsNone(kept["ocid1.vcn.n"])
        by_name = named(nodes)
        self.assertEqual(
            exposure(by_name["vm"]),
            {
                "internet_exposure": EXPOSED,
                "exposure_role": "Resource",
                "exposure_path": "Internet -> vm (public IP address)",
                "exposure_open_ports": "tcp/22",
                "exposure_source_range": "0.0.0.0/0",
            },
        )
        self.assertEqual(exposure(by_name["bucket"])["internet_exposure"], NOT_EXPOSED)
        self.assertEqual(exposure(by_name["vcn"])["internet_exposure"], UNKNOWN)
        self.assertEqual(
            exposure(by_name["list"]),
            {
                "exposure_role": "Rule set",
                "exposure_open_ports": "tcp/22",
                "exposure_source_range": "0.0.0.0/0",
            },
        )
        self.assertEqual(by_name["Internet"].id, "ocid1.tenancy.oc1..t#internet")
        self.assertEqual(targets(nodes, "Internet"), ["vm"])
        no_address(self, nodes)

    def test_a_search_of_one_type_is_followed_to_its_last_page(self) -> None:
        queries, _, nodes = self.fetch(True, pages=True)
        self.assertIn("query instance resources return allAdditionalFields page p2", queries)
        self.assertEqual(exposure(named(nodes)["vm"])["internet_exposure"], EXPOSED)

    def test_a_type_that_cannot_be_searched_leaves_its_resources_unjudged(self) -> None:
        with self.assertLogs("ardoq_sync.connectors.oci.OCIConnector", "WARNING") as logged:
            _, _, nodes = self.fetch(True, failing=("securitylist", "bucket"))
        self.assertEqual(len(logged.records), 3)
        self.assertIn("bucket", logged.output[0])
        self.assertIn("securitylist resources are not reported", logged.output[1])
        by_name = named(nodes)
        # The subnet names a list nobody read: the instance cannot be judged.
        self.assertEqual(exposure(by_name["vm"])["internet_exposure"], UNKNOWN)
        self.assertEqual(exposure(by_name["bucket"])["internet_exposure"], UNKNOWN)
        self.assertNotIn("Internet", by_name)

    def test_a_network_security_group_leaves_a_closed_instance_unknown(self) -> None:
        closed_list = dict(OCI_DETAILS)
        closed_list["ocid1.securitylist.l"] = {"ingressSecurityRules": []}
        group = ("ocid1.networksecuritygroup.g", "NetworkSecurityGroup", "group")
        with patch.dict(OCI_DETAILS, closed_list):
            _, _, without = self.fetch(True)
            _, _, with_group = self.fetch(True, items=[*OCI_ITEMS, group])
        self.assertEqual(exposure(named(without)["vm"])["internet_exposure"], NOT_EXPOSED)
        # Search does not return a group's rules, so nothing says it is closed.
        self.assertEqual(exposure(named(with_group)["vm"])["internet_exposure"], UNKNOWN)

    def test_a_load_balancer_nobody_read_leaves_a_private_instance_unknown(self) -> None:
        private = dict(OCI_DETAILS)
        private["ocid1.instance.i"] = {"attachedVnics": [{"privateIp": "10.0.0.5"}]}
        private["ocid1.vnic.v"] = {"privateIp": "10.0.0.5", "subnetId": "ocid1.subnet.s"}
        balancer = ("ocid1.loadbalancer.b", "LoadBalancer", "balancer")
        with patch.dict(OCI_DETAILS, private):
            _, _, without = self.fetch(True)
            _, _, with_balancer = self.fetch(True, items=[*OCI_ITEMS, balancer])
        self.assertEqual(exposure(named(without)["vm"])["internet_exposure"], NOT_EXPOSED)
        # Search returns neither whether it is public nor what it fronts.
        by_name = named(with_balancer)
        self.assertEqual(exposure(by_name["vm"])["internet_exposure"], UNKNOWN)
        self.assertEqual(
            exposure(by_name["balancer"]),
            {"internet_exposure": UNKNOWN, "exposure_role": "Entry point"},
        )

    def test_an_instance_whose_fields_did_not_come_back_is_unknown(self) -> None:
        with self.assertLogs("ardoq_sync.connectors.oci.OCIConnector", "WARNING"):
            _, data, nodes = self.fetch(True, failing=("instance",))
        self.assertEqual(exposure(named(nodes)["vm"])["internet_exposure"], UNKNOWN)
        kept: Dict[str, Any] = {record["identifier"]: record.get(nx.LEAVES) for record in data}
        # Without the instances, the interface is tied to none.
        self.assertEqual(kept["ocid1.vnic.v"]["fronts"], [])


class _ClientError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"An error occurred ({code}): {message}")
        self.response = {"Error": {"Code": code, "Message": message}}


def cloud_control(
    resources: Mapping[str, List[Dict[str, Any]]],
    details: Optional[Mapping[str, Dict[str, Any]]] = None,
    errors: Optional[Mapping[str, Exception]] = None,
) -> MagicMock:
    """A Cloud Control client that lists ``resources`` by type name, reads
    ``details`` by identifier and raises ``errors`` by type name."""
    client = MagicMock()

    def paginate(TypeName: str, PaginationConfig: Any) -> List[Dict[str, Any]]:
        if errors and TypeName in errors:
            raise errors[TypeName]
        return [{"TypeName": TypeName, "ResourceDescriptions": resources.get(TypeName, [])}]

    def get_resource(TypeName: str, Identifier: str) -> Dict[str, Any]:
        properties = (details or {}).get(Identifier, {})
        return {
            "ResourceDescription": {"Identifier": Identifier, "Properties": json.dumps(properties)}
        }

    client.get_paginator.return_value.paginate.side_effect = paginate
    client.get_resource.side_effect = get_resource
    return client


def described(identifier: str, **properties: Any) -> Dict[str, Any]:
    return {"Identifier": identifier, "Properties": json.dumps(properties)}


AWS_RESOURCES: Dict[str, List[Dict[str, Any]]] = {
    "AWS::EC2::Instance": [
        described("i-1", PublicIp="203.0.113.9", SecurityGroupIds=["sg-open"]),
        described("i-2", PrivateIp="10.0.0.7", SecurityGroupIds=["sg-open"]),
        # As listed when the handler returns nothing of the network.
        described("i-3", InstanceId="i-3"),
    ],
    # Cloud Control lists a security group by its ID alone.
    "AWS::EC2::SecurityGroup": [described("sg-open", Id="sg-open")],
    "AWS::S3::Bucket": [described("bucket-1", BucketName="bucket-1")],
    "AWS::ApiGatewayV2::Api": [described("api-1", ApiId="api-1", ProtocolType="HTTP")],
}
AWS_DETAILS: Dict[str, Dict[str, Any]] = {
    "sg-open": {
        "GroupId": "sg-open",
        "Id": "sg-open",
        "SecurityGroupIngress": [
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "CidrIp": "0.0.0.0/0"}
        ],
    },
    "api-1": {"ApiId": "api-1", "ProtocolType": "HTTP"},
    "bucket-1": {
        "BucketName": "bucket-1",
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "BlockPublicPolicy": True,
            "IgnorePublicAcls": True,
            "RestrictPublicBuckets": True,
        },
    },
}


class AwsTest(ConfigSandbox):
    def tree(
        self,
        on: bool,
        errors: Optional[Mapping[str, Exception]] = None,
        without: Tuple[str, ...] = (),
    ) -> Tuple[MagicMock, List[ResourceNode]]:
        resources = {kind: rows for kind, rows in AWS_RESOURCES.items() if kind not in without}
        client = cloud_control(resources, AWS_DETAILS, errors)
        return client, AWSConnector(client, "us-east-2", flags=flags(on)).fetch_resource_tree()

    @staticmethod
    def listed(client: MagicMock) -> List[str]:
        calls = client.get_paginator.return_value.paginate.call_args_list
        return [call.kwargs["TypeName"] for call in calls]

    def test_off_no_type_more_is_listed_and_no_node_carries_a_field(self) -> None:
        client, nodes = self.tree(False)
        self.assertEqual(self.listed(client), list(TARGET_RESOURCE_TYPES))
        self.assertTrue(set(AWS_EXPOSURE_TYPES).isdisjoint(TARGET_RESOURCE_TYPES))
        self.assertTrue(all(not exposure(node) for node in nodes))
        self.assertNotIn("Internet", named(nodes))

    def test_on_three_more_types_say_what_the_internet_reaches(self) -> None:
        _, off_nodes = self.tree(False)
        client, nodes = self.tree(True)
        self.assertEqual(self.listed(client), [*TARGET_RESOURCE_TYPES, *AWS_EXPOSURE_TYPES])
        # A listing gives identifiers: the rules of a security group and the
        # endpoint of an API come from their own read.
        read = [call.kwargs for call in client.get_resource.call_args_list]
        self.assertIn({"TypeName": "AWS::EC2::SecurityGroup", "Identifier": "sg-open"}, read)
        self.assertIn({"TypeName": "AWS::ApiGatewayV2::Api", "Identifier": "api-1"}, read)
        kept = {node.id for node in off_nodes}
        self.assertEqual(
            without_exposure([node for node in nodes if node.id in kept]),
            without_exposure(off_nodes),
        )
        by_name = named(nodes)
        self.assertEqual(
            exposure(by_name["i-1"]),
            {
                "internet_exposure": EXPOSED,
                "exposure_role": "Resource",
                "exposure_path": "Internet -> i-1 (public IP address)",
                "exposure_open_ports": "tcp/443",
                "exposure_source_range": "0.0.0.0/0",
            },
        )
        # What the public API calls is not read: an instance without an address
        # may be behind it. One whose network did not come back says nothing.
        self.assertEqual(exposure(by_name["i-2"])["internet_exposure"], UNKNOWN)
        self.assertEqual(exposure(by_name["i-3"])["internet_exposure"], UNKNOWN)
        self.assertEqual(exposure(by_name["bucket-1"])["internet_exposure"], NOT_EXPOSED)
        self.assertEqual(exposure(by_name["api-1"])["internet_exposure"], EXPOSED)
        self.assertEqual(exposure(by_name["sg-open"])["exposure_open_ports"], "tcp/443")
        self.assertEqual(by_name["Internet"].id, "aws-us-east-2#internet")
        self.assertEqual(sorted(targets(nodes, "Internet")), ["api-1", "i-1"])
        no_address(self, nodes)

    def test_an_instance_without_an_address_is_never_closed(self) -> None:
        # A Classic Load Balancer, an accelerator and a distribution's origin are
        # entry points this fetch does not list: no address is no evidence.
        _, nodes = self.tree(True, without=tuple(AWS_API_GATEWAYS))
        by_name = named(nodes)
        self.assertEqual(exposure(by_name["i-2"])["internet_exposure"], UNKNOWN)
        self.assertEqual(exposure(by_name["i-3"])["internet_exposure"], UNKNOWN)
        self.assertEqual(exposure(by_name["bucket-1"])["internet_exposure"], NOT_EXPOSED)
        self.assertEqual(targets(nodes, "Internet"), ["i-1"])

    def test_an_entry_point_type_that_cannot_be_listed_closes_no_instance(self) -> None:
        refused = _ClientError("AccessDeniedException", "You are not authorized.")
        for kind in AWS_API_GATEWAYS:
            with self.subTest(kind=kind):
                client = cloud_control(AWS_RESOURCES, AWS_DETAILS, {kind: refused})
                connector = AWSConnector(client, "us-east-2", flags=flags(True))
                with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING"):
                    data = connector.fetch_data()
                by_name = named(connector.resource_tree_from(data))
                self.assertEqual(exposure(by_name["i-2"])["internet_exposure"], UNKNOWN)
                self.assertEqual(exposure(by_name["bucket-1"])["internet_exposure"], NOT_EXPOSED)

    def test_a_type_the_role_may_not_list_leaves_its_resources_unjudged(self) -> None:
        # As Cloud Control answered a read-only user without the permissions.
        errors: Dict[str, Exception] = {
            "AWS::EC2::SecurityGroup": _ClientError(
                "AccessDeniedException", "You are not authorized to perform this operation."
            ),
            "AWS::ApiGateway::RestApi": _ClientError(
                "GeneralServiceException",
                "User: arn:aws:iam::123456789012:user/reader is not authorized to perform:"
                " apigateway:GET on resource: arn:aws:apigateway:us-east-2::/restapis",
            ),
            "AWS::ApiGatewayV2::Api": _ClientError("UnsupportedActionException", "not supported"),
        }
        with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING") as logged:
            _, nodes = self.tree(True, errors)
        self.assertEqual(
            sum("is not reported" in line for line in logged.output), len(AWS_EXPOSURE_TYPES)
        )
        by_name = named(nodes)
        # The instance names a security group nobody read.
        self.assertEqual(exposure(by_name["i-1"])["internet_exposure"], UNKNOWN)
        self.assertEqual(exposure(by_name["bucket-1"])["internet_exposure"], NOT_EXPOSED)
        self.assertNotIn("sg-open", by_name)
        self.assertNotIn("Internet", by_name)

    def test_any_other_failure_fails_the_source_as_for_every_type(self) -> None:
        for error in (
            _ClientError("ThrottlingException", "Rate exceeded"),
            _ClientError("GeneralServiceException", "The handler failed"),
            RuntimeError("connection reset"),
        ):
            with self.subTest(error=str(error)):
                with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "ERROR"):
                    with self.assertRaises(APIError):
                        self.tree(True, {"AWS::EC2::SecurityGroup": error})

    def test_a_refused_permission_on_an_inventory_type_still_fails_the_source(self) -> None:
        denied = _ClientError("AccessDeniedException", "You are not authorized.")
        with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "ERROR"):
            with self.assertRaises(APIError):
                self.tree(True, {"AWS::EC2::Instance": denied})


if __name__ == "__main__":
    import unittest

    unittest.main()
