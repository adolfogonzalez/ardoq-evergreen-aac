"""Where each resource is active, as each connector reads it (ADR 0033).

The extractors are pure; the connectors call them only with the flag on, from
the responses they already hold, and change no node's ID, parent or depth.
"""

import json
import unittest
from types import SimpleNamespace
from typing import Any, Dict, List, Mapping, Optional
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags

from ardoq_sync.connectors import active_placement as placement
from ardoq_sync.connectors.ace import ACEConnector
from ardoq_sync.connectors.ansible import AnsibleConnector
from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.azure import RESOURCE_GRAPH_QUERY, AzureConnector
from ardoq_sync.connectors.gcp import SEARCH_READ_MASK, GCPConnector
from ardoq_sync.connectors.oci import RESOURCE_SEARCH_QUERY, OCIConnector
from ardoq_sync.connectors.vmware import VMwareConnector
from ardoq_sync.csdm import ACTIVE, ACTIVE_STATES, STANDBY, STOPPED, UNKNOWN
from ardoq_sync.default_registries import HOSTING_UNIT
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_AWS, FF_FEATURE_SITE_ROTATION_ATTESTATION

ON = {FF_FEATURE_SITE_ROTATION_ATTESTATION: True}
FIELDS = ("active_state", "hosting_site", "hosting_unit")


def flags(on: bool = True) -> FakeFlags:
    return FakeFlags(**(ON if on else {}))


def shape(nodes: List[ResourceNode]) -> List[Any]:
    """What must not change with the flag: each node's ID, parent, depth and links."""
    return [(n.id, n.parent_id, n.depth, n.resource_type, list(n.connections)) for n in nodes]


def placed(node: ResourceNode) -> Dict[str, Any]:
    return {key: node.extra_fields[key] for key in FIELDS if key in node.extra_fields}


def azure_resource(location: str = "eastus2", **leaves: Any) -> Dict[str, Any]:
    return {"location": location, placement.LEAVES: leaves}


class ExtractorTest(unittest.TestCase):
    def test_azure_states(self) -> None:
        cases: List[Any] = [
            ({"extended.instanceView.powerState.code": "PowerState/running"}, ACTIVE),
            ({"powerState.code": "PowerState/deallocated"}, STOPPED),
            ({"powerState.code": "PowerState/stopped"}, STOPPED),
            ({"state": "Ready"}, ACTIVE),
            ({"status": "Online"}, ACTIVE),
            # As Resource Graph answered for a container group and a Service Bus
            # namespace in a live subscription on 2026-12-17.
            ({"instanceView.state": "Running"}, ACTIVE),
            ({"instanceView.state": "Stopped"}, STOPPED),
            ({"status": "Active"}, ACTIVE),
            ({"state": "Paused"}, STOPPED),
            ({"state": "Running", "enabled": False}, STOPPED),
            ({"status": "Online", "replicationRole": "GeoAsyncReplica"}, STANDBY),
            ({"status": "Online", "secondaryType": "Geo"}, STANDBY),
            ({"replicationRole": "Primary"}, ACTIVE),
            # A stopped replica is not standing by.
            ({"state": "Stopped", "replicationRole": "Secondary"}, STOPPED),
            ({"enabled": True}, UNKNOWN),
            ({"state": "Provisioning"}, UNKNOWN),
            ({}, UNKNOWN),
        ]
        for leaves, expected in cases:
            with self.subTest(leaves=leaves):
                self.assertEqual(
                    placement.azure(azure_resource(**leaves))["active_state"], expected
                )

    def test_azure_site_and_zones(self) -> None:
        found = placement.azure({"location": "EastUS2", "zones": ["2", "1"], placement.LEAVES: {}})
        self.assertEqual(found["hosting_site"], "eastus2")
        self.assertEqual(found["hosting_unit"], "eastus2-1,eastus2-2")
        single = placement.azure(azure_resource(availabilityZone="3"))
        self.assertEqual(single["hosting_unit"], "eastus2-3")
        # Azure SQL names no zone as "NoPreference"; that is no zone to rotate through.
        for unzoned in ("NoPreference", "nopreference"):
            self.assertNotIn(
                "hosting_unit", placement.azure(azure_resource(availabilityZone=unzoned))
            )
        cosmos = placement.azure(azure_resource(**{"writeLocations.locationName": "West US 2"}))
        self.assertEqual(cosmos["hosting_site"], "westus2")
        self.assertNotIn("hosting_unit", placement.azure(azure_resource()))
        self.assertEqual(placement.azure({}), {"active_state": UNKNOWN})

    def test_azure_keeps_only_the_named_leaves(self) -> None:
        properties = {
            "extended": {"instanceView": {"powerState": {"code": "PowerState/running"}, "x": 1}},
            "osProfile": {"adminPassword": "never kept"},
            "state": "Ready",
            "enabled": False,
            "highAvailability": {"standbyAvailabilityZone": "2", "mode": "ZoneRedundant"},
            "writeLocations": [{"locationName": "East US", "documentEndpoint": "https://x"}],
            "status": {"nested": "dropped"},
        }
        self.assertEqual(
            placement.azure_leaves(properties),
            {
                "extended.instanceView.powerState.code": "PowerState/running",
                "state": "Ready",
                "enabled": False,
                "highAvailability.standbyAvailabilityZone": "2",
                "writeLocations.locationName": "East US",
            },
        )
        odd_documents: List[Any] = [
            None,
            "text",
            [],
            {"writeLocations": "x"},
            {"writeLocations": [None]},
        ]
        for odd in odd_documents:
            self.assertEqual(placement.azure_leaves(odd), {})

    def test_aws_states_and_zones(self) -> None:
        cases: List[Any] = [
            ({"State": {"Name": "running"}}, ACTIVE),
            ({"State": "stopped"}, STOPPED),
            ({"State": {"Name": "shutting-down"}}, STOPPED),
            ({"DBInstanceStatus": "available"}, ACTIVE),
            (
                {"DBInstanceStatus": "available", "ReadReplicaSourceDBInstanceIdentifier": "p"},
                STANDBY,
            ),
            ({"DBInstanceStatus": "available", "SourceDBInstanceIdentifier": "p"}, STANDBY),
            ({"DBInstanceStatus": "stopped", "SourceDBInstanceIdentifier": "p"}, STOPPED),
            ({"AgentStatus": "PREPARED"}, ACTIVE),
            ({"Status": "Disabled"}, STOPPED),
            ({"State": {"Code": 16}}, UNKNOWN),
            ({"BucketName": "b"}, UNKNOWN),
        ]
        for properties, expected in cases:
            with self.subTest(properties=properties):
                self.assertEqual(placement.aws(properties, "us-east-1")["active_state"], expected)
        self.assertEqual(
            placement.aws({"AvailabilityZone": "us-east-1a"}, "us-east-1"),
            {"active_state": UNKNOWN, "hosting_site": "us-east-1", "hosting_unit": "us-east-1a"},
        )
        nested = placement.aws({"Placement": {"AvailabilityZone": "us-east-1b"}}, "us-east-1")
        self.assertEqual(nested["hosting_unit"], "us-east-1b")
        many = placement.aws({"AvailabilityZones": [f"z{n:02d}" for n in range(12)]}, "r")
        self.assertEqual(len(many["hosting_unit"].split(",")), 10)

    def test_gcp_states_and_zones(self) -> None:
        def asset(
            location: str = "us-central1-a", state: Any = None, **leaves: Any
        ) -> Dict[str, Any]:
            return {"location": location, "state": state, placement.LEAVES: leaves}

        cases: List[Any] = [
            (asset(state="RUNNING"), ACTIVE),
            (asset(status="TERMINATED"), STOPPED),
            (asset(state="RUNNABLE"), ACTIVE),
            (asset(state="RUNNABLE", **{"settings.activationPolicy": "NEVER"}), STOPPED),
            (asset(state="RUNNABLE", instanceType="READ_REPLICA_INSTANCE"), STANDBY),
            (asset(state="RUNNABLE", masterInstanceName="p:primary"), STANDBY),
            (asset(state="READY", role="SECONDARY"), STANDBY),
            (asset(state="SUSPENDED", role="SECONDARY"), STOPPED),
            (asset(), UNKNOWN),
        ]
        for record, expected in cases:
            with self.subTest(record=record):
                self.assertEqual(placement.gcp(record)["active_state"], expected)
        zonal = placement.gcp(asset())
        self.assertEqual(
            (zonal["hosting_site"], zonal["hosting_unit"]), ("us-central1", "us-central1-a")
        )
        regional = placement.gcp(asset("europe-west4", gceZone="europe-west4-b"))
        self.assertEqual(
            (regional["hosting_site"], regional["hosting_unit"]), ("europe-west4", "europe-west4-b")
        )
        by_url = placement.gcp(asset("us-east1", zone="https://example.invalid/zones/us-east1-c"))
        self.assertEqual(by_url["hosting_unit"], "us-east1-c")
        self.assertNotIn("hosting_unit", placement.gcp(asset("global")))
        self.assertNotIn("hosting_site", placement.gcp(asset("")))

    def test_oci_states(self) -> None:
        def result(state: Any, **details: Any) -> Dict[str, Any]:
            return {
                "availability_domain": "Uocm:PHX-AD-1",
                placement.LEAVES: placement.oci_leaves(state, details or None),
            }

        cases: List[Any] = [
            (result("RUNNING"), ACTIVE),
            (result("AVAILABLE"), ACTIVE),
            (result("AVAILABLE", role="STANDBY"), STANDBY),
            (result("AVAILABLE", dataguardRole="DISABLED_STANDBY"), STANDBY),
            (result("STANDBY"), STANDBY),
            (result("STOPPED", role="STANDBY"), STOPPED),
            (result("TERMINATING"), STOPPED),
            (result("PROVISIONING"), UNKNOWN),
            (result(None), UNKNOWN),
        ]
        for record, expected in cases:
            with self.subTest(record=record):
                self.assertEqual(placement.oci(record, "us-phoenix-1")["active_state"], expected)
        found = placement.oci(result("RUNNING", faultDomain="FAULT-DOMAIN-2"), "us-phoenix-1")
        self.assertEqual(found["hosting_site"], "us-phoenix-1")
        self.assertEqual(found["hosting_unit"], "Uocm:PHX-AD-1")
        self.assertNotIn("hosting_site", placement.oci(result("RUNNING"), None))

    def test_vmware_states_and_unit(self) -> None:
        up = {"connection_state": "CONNECTED", "power_state": "POWERED_ON"}
        self.assertEqual(placement.vmware_host_state(up), ACTIVE)
        self.assertEqual(placement.vmware_host_state({**up, "power_state": "STANDBY"}), STANDBY)
        self.assertEqual(placement.vmware_host_state({**up, "power_state": "POWERED_OFF"}), STOPPED)
        for state in ("DISCONNECTED", "NOT_RESPONDING"):
            self.assertEqual(
                placement.vmware_host_state({**up, "connection_state": state}), STOPPED
            )
        self.assertEqual(placement.vmware_host_state({}), UNKNOWN)
        self.assertEqual(placement.vmware_host_state(None), UNKNOWN)
        self.assertEqual(placement.vmware_vm_state("POWERED_ON", up), ACTIVE)
        self.assertEqual(placement.vmware_vm_state("POWERED_OFF", up), STOPPED)
        self.assertEqual(placement.vmware_vm_state("SUSPENDED", up), STANDBY)
        self.assertEqual(
            placement.vmware_vm_state("POWERED_ON", {**up, "connection_state": "DISCONNECTED"}),
            STOPPED,
        )
        self.assertEqual(placement.vmware_vm_state("POWERED_ON", None), UNKNOWN)
        self.assertEqual(placement.vmware_vm_state(None, up), UNKNOWN)
        self.assertEqual(
            placement.vmware_unit("Prod/A", "esx01.example.com", "vmware-host-host-9"),
            "Prod_A/esx01.example.com (vmware-host-host-9)",
        )
        self.assertEqual(placement.vmware_unit("", "esx01", "h"), "esx01 (h)")
        # A host added by its address is named by its ID: no address reaches a ledger.
        for address in ("10.20.30.40", "fe80::1", "[2001:db8::7]"):
            with self.subTest(address=address):
                self.assertEqual(
                    placement.vmware_unit("Prod", address, "host-9"), "Prod/host-9 (host-9)"
                )
                self.assertEqual(placement.vmware_unit(address, "esx01", "h"), "esx01 (h)")
        self.assertEqual(placement.vmware_unit("Prod", None, "host-9"), "Prod/host-9 (host-9)")
        # Long names are cut before they are joined: the host's ID always ends the unit.
        for cluster, host in (("c" * 200, "h" * 200), ("", "h" * 300), ("c" * 300, "esx01")):
            with self.subTest(cluster=len(cluster), host=len(host)):
                unit = placement.vmware_unit(cluster, host, "vmware-host-host-9")
                self.assertLessEqual(len(unit), placement.MAX_TEXT)
                self.assertTrue(unit.endswith("h (vmware-host-host-9)") or "esx01 (" in unit)
                self.assertEqual(placement.vmware(ACTIVE, "DC", unit)[HOSTING_UNIT], unit)

    def test_ace_ansible_and_servicenow(self) -> None:
        for run_state, expected in (
            ("running", ACTIVE),
            ("started", ACTIVE),
            ("stopped", STOPPED),
            ("standby", STANDBY),
            ("starting", UNKNOWN),
            (None, UNKNOWN),
        ):
            found = placement.ace(run_state, "ace.example.com", "IS01")
            self.assertEqual(found["active_state"], expected)
            self.assertEqual(
                (found["hosting_site"], found["hosting_unit"]), ("ace.example.com", "IS01")
            )
        self.assertEqual(
            placement.ansible({"enabled": False}, {}, None, None)["active_state"], STOPPED
        )
        self.assertEqual(
            placement.ansible({"enabled": True}, {}, None, None)["active_state"], ACTIVE
        )
        self.assertEqual(placement.ansible({}, {}, None, None), {"active_state": UNKNOWN})
        for role in ("standby", "Passive", "DR"):
            standby = placement.ansible({"enabled": True}, {"ha_role": role}, None, None)
            self.assertEqual(standby["active_state"], STANDBY)
        self.assertEqual(
            placement.ansible({"enabled": False}, {"role": "standby"}, None, None)["active_state"],
            STOPPED,
        )
        host = placement.ansible(
            {"enabled": True}, {"datacenter": "DC-East"}, "web01.example.com", "SN123"
        )
        self.assertEqual(host["hosting_site"], "DC-East")
        self.assertEqual(host["hosting_unit"], "web01.example.com (SN123)")
        addressed = placement.ansible(
            {"enabled": True}, {"site": "192.168.4.10"}, "10.0.0.5", "SN123"
        )
        self.assertEqual(addressed, {"active_state": ACTIVE})
        # A name that only looks like a number stays a name.
        named = placement.ansible({"enabled": True}, {"site": "DC-1.5"}, "web-10-0-0-5", None)
        self.assertEqual((named["hosting_site"], named["hosting_unit"]), ("DC-1.5", "web-10-0-0-5"))
        for endpoint in ("10.1.2.3", "::1", "[fd00::2]"):
            with self.subTest(endpoint=endpoint):
                found = placement.ace("running", endpoint, "IS01")
                self.assertEqual(found, {"active_state": ACTIVE, "hosting_unit": "IS01"})
        self.assertEqual(
            placement.ace("running", "ace.example.com", "172.16.0.9"),
            {"active_state": ACTIVE, "hosting_site": "ace.example.com"},
        )
        self.assertEqual(placement.site_and_unit("10.9.8.7", "R1"), {"hosting_unit": "R1"})
        cases: List[Any] = [
            (("1", "Operational", ()), ACTIVE),
            (("", "Operational", ()), ACTIVE),
            (("4", "", ()), STANDBY),
            (("", "DR Standby", ()), STANDBY),
            (("2", "Non-Operational", ()), STOPPED),
            (("6", "Retired", ()), STOPPED),
            (("1", "Operational", ("standby",)), STANDBY),
            (("2", "", ("passive",)), STOPPED),
            (("3", "Repair in Progress", ()), UNKNOWN),
            ((None, None, ()), UNKNOWN),
        ]
        for (status, label, roles), expected in cases:
            with self.subTest(status=status, label=label, roles=roles):
                found = placement.servicenow(status, label, roles, "DC-West", "R12")
                self.assertEqual(found["active_state"], expected)
                self.assertEqual((found["hosting_site"], found["hosting_unit"]), ("DC-West", "R12"))

    def test_every_text_is_bounded_and_one_line(self) -> None:
        found = placement.aws({"AvailabilityZone": "a\x00b\n" + "z" * 400}, "r" * 400)
        self.assertEqual(len(found["hosting_site"]), 256)
        self.assertEqual(len(found["hosting_unit"]), 256)
        self.assertNotIn("\n", found["hosting_unit"])
        self.assertNotIn("\x00", found["hosting_unit"])

    def test_an_unexpected_shape_is_unknown_and_raises_nothing(self) -> None:
        odd: List[Any] = [{"State": ["running"]}, {"State": {"Name": {"x": 1}}}, {"Status": 7}]
        for properties in odd:
            self.assertEqual(placement.aws(properties, "r")["active_state"], UNKNOWN)
        self.assertEqual(
            placement.azure({placement.LEAVES: "text", "zones": "1"})["active_state"], UNKNOWN
        )
        self.assertEqual(
            placement.gcp({placement.LEAVES: [], "location": 7})["active_state"], UNKNOWN
        )
        self.assertEqual(placement.oci({placement.LEAVES: None}, None), {"active_state": UNKNOWN})
        for name in ("azure", "gcp"):
            self.assertIn(getattr(placement, name)({})["active_state"], ACTIVE_STATES)


class _Request:
    def __init__(self, **kwargs: Any) -> None:
        self.__dict__.update(kwargs)


class CloudConnectorTest(ConfigSandbox):
    def azure_fetch(self, on: bool) -> Any:
        page = [
            {
                "id": "/s/vm1",
                "name": "vm1",
                "type": "microsoft.compute/virtualmachines",
                "location": "eastus2",
                "zones": ["1"],
                "properties": {
                    "extended": {"instanceView": {"powerState": {"code": "PowerState/running"}}},
                    "osProfile": {"secret": "x"},
                },
            },
            {"id": "/s/sql", "name": "db", "location": "westus2", "properties": {"x": 1}},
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

    def test_azure_adds_no_request_and_changes_no_node(self) -> None:
        off_client, off_data, off_nodes = self.azure_fetch(False)
        on_client, on_data, on_nodes = self.azure_fetch(True)
        self.assertEqual(off_client.resources.call_count, on_client.resources.call_count)
        self.assertEqual(on_client.resources.call_args.args[0].query, RESOURCE_GRAPH_QUERY)
        self.assertEqual(shape(off_nodes), shape(on_nodes))
        self.assertTrue(all(placement.LEAVES not in record for record in off_data))
        self.assertTrue(all(not placed(node) for node in off_nodes))
        self.assertNotIn("osProfile", on_data[0]["properties"])
        self.assertEqual(
            on_data[0][placement.LEAVES],
            {"extended.instanceView.powerState.code": "PowerState/running"},
        )
        by_name = {node.name: node for node in on_nodes}
        self.assertEqual(
            placed(by_name["vm1"]),
            {"active_state": ACTIVE, "hosting_site": "eastus2", "hosting_unit": "eastus2-1"},
        )
        self.assertEqual(
            placed(by_name["db"]), {"active_state": UNKNOWN, "hosting_site": "westus2"}
        )
        # Without the leaves, every other field of a node is what it was.
        for off, on in zip(off_nodes, on_nodes, strict=True):
            kept = {k: v for k, v in on.extra_fields.items() if k not in FIELDS}
            self.assertEqual(kept, off.extra_fields)

    def gcp_fetch(self, on: bool) -> Any:
        document = {
            "status": "TERMINATED",
            "labels": {"x": "y"},
            "zone": "projects/p/zones/us-east1-b",
        }
        result = SimpleNamespace(
            name="//compute/vm1",
            asset_type="compute.googleapis.com/Instance",
            display_name="vm1",
            location="us-east1-b",
            labels={},
            state="RUNNING",
            versioned_resources=[SimpleNamespace(resource=document)],
        )
        client = MagicMock()
        client.search_all_resources.return_value = [result]
        connector = GCPConnector(client, "proj", flags=flags(on))
        mask = MagicMock()
        with patch("ardoq_sync.connectors.gcp.field_mask_pb2", mask):
            data = connector.fetch_data()
        return client, mask, data, connector.resource_tree_from(data)

    def test_gcp_asks_for_state_in_the_search_it_already_makes(self) -> None:
        off_client, off_mask, off_data, off_nodes = self.gcp_fetch(False)
        on_client, on_mask, on_data, on_nodes = self.gcp_fetch(True)
        self.assertEqual(off_client.search_all_resources.call_count, 1)
        self.assertEqual(on_client.search_all_resources.call_count, 1)
        self.assertEqual(off_mask.FieldMask.call_args.kwargs["paths"], list(SEARCH_READ_MASK))
        self.assertEqual(on_mask.FieldMask.call_args.kwargs["paths"], [*SEARCH_READ_MASK, "state"])
        self.assertNotIn("state", off_data[0])
        self.assertNotIn(placement.LEAVES, off_data[0])
        self.assertEqual(shape(off_nodes), shape(on_nodes))
        self.assertFalse(placed(off_nodes[-1]))
        # The document says it is terminated, whatever the search result said.
        self.assertEqual(
            placed(on_nodes[-1]),
            {"active_state": STOPPED, "hosting_site": "us-east1", "hosting_unit": "us-east1-b"},
        )
        self.assertEqual(
            on_data[0][placement.LEAVES],
            {"status": "TERMINATED", "zone": "projects/p/zones/us-east1-b"},
        )

    def test_gcp_names_each_mask_field_as_the_protocol_buffer_does(self) -> None:
        # Cloud Asset refuses the mask over gRPC when a path is the camel-case
        # name its JSON API uses: every real read failed with "invalid argument".
        self.assertEqual(
            SEARCH_READ_MASK,
            ("name", "asset_type", "display_name", "location", "labels", "versioned_resources"),
        )
        for path in (*SEARCH_READ_MASK, "state"):
            self.assertRegex(path, r"^[a-z]+(_[a-z]+)*$")

    def oci_fetch(self, on: bool) -> Any:
        item = SimpleNamespace(
            identifier="ocid1.instance.oc1.phx.a1",
            resource_type="Instance",
            display_name="vm1",
            availability_domain="Uocm:PHX-AD-1",
            compartment_id="c1",
            freeform_tags={},
            defined_tags=None,
            lifecycle_state="RUNNING",
            additional_details={"faultDomain": "FAULT-DOMAIN-1", "secret": "dropped"},
        )
        client = MagicMock()
        client.search_resources.return_value = SimpleNamespace(
            data=SimpleNamespace(items=[item]), has_next_page=False, next_page=None
        )
        connector = OCIConnector(
            client, "ocid1.tenancy.oc1..t", flags=flags(on), region="us-phoenix-1"
        )
        details = MagicMock()
        with patch("ardoq_sync.connectors.oci.StructuredSearchDetails", details):
            data = connector.fetch_data()
        return client, details, data, connector.resource_tree_from(data)

    def test_oci_keeps_the_state_of_the_result_it_already_holds(self) -> None:
        off_client, off_details, off_data, off_nodes = self.oci_fetch(False)
        on_client, on_details, on_data, on_nodes = self.oci_fetch(True)
        self.assertEqual(off_client.search_resources.call_count, 1)
        self.assertEqual(on_client.search_resources.call_count, 1)
        self.assertEqual(off_details.call_args, on_details.call_args)
        self.assertEqual(on_details.call_args.kwargs["query"], RESOURCE_SEARCH_QUERY)
        self.assertNotIn(placement.LEAVES, off_data[0])
        self.assertEqual(
            on_data[0][placement.LEAVES],
            {"faultDomain": "FAULT-DOMAIN-1", "lifecycle_state": "RUNNING"},
        )
        self.assertEqual(shape(off_nodes), shape(on_nodes))
        self.assertFalse(placed(off_nodes[-1]))
        self.assertNotIn("location", off_nodes[-1].extra_fields)
        # The region reaches the field a location does, as an AWS one does.
        self.assertEqual(on_nodes[-1].extra_fields["location"], "us-phoenix-1")
        self.assertEqual(
            placed(on_nodes[-1]),
            {
                "active_state": ACTIVE,
                "hosting_site": "us-phoenix-1",
                "hosting_unit": "Uocm:PHX-AD-1",
            },
        )


def cloud_control(resources: Mapping[str, List[Dict[str, Any]]]) -> MagicMock:
    """A Cloud Control client that lists ``resources`` by type name."""
    client = MagicMock()

    def paginate(TypeName: str, PaginationConfig: Any) -> List[Dict[str, Any]]:
        return [{"TypeName": TypeName, "ResourceDescriptions": resources.get(TypeName, [])}]

    client.get_paginator.return_value.paginate.side_effect = paginate
    return client


INSTANCE = {
    "Identifier": "i-1",
    "Properties": '{"State": {"Name": "running"}, "Placement": {"AvailabilityZone": "us-east-1a"}}',
}
REPLICA = {
    "Identifier": "db-2",
    "Properties": '{"DBInstanceStatus": "available", "SourceDBInstanceIdentifier": "db-1",'
    ' "AvailabilityZone": "us-west-2b"}',
}


class AwsReplicasTest(ConfigSandbox):
    """Cloud Control lists a read replica without its source; the source lists it."""

    PRIMARY = {
        "Identifier": "db-1",
        "Properties": '{"DBInstanceStatus": "available",'
        ' "ReadReplicaDBInstanceIdentifiers": ["db-2", "arn:aws:rds:eu-west-1:1:db:db-3"]}',
    }
    LISTED_REPLICA = {"Identifier": "db-2", "Properties": '{"DBInstanceStatus": "available"}'}
    BY_ARN = {
        "Identifier": "db-3",
        "Properties": '{"DBInstanceStatus": "available",'
        ' "DBInstanceArn": "arn:aws:rds:eu-west-1:1:db:db-3"}',
    }
    STOPPED_REPLICA = {"Identifier": "db-2", "Properties": '{"DBInstanceStatus": "stopped"}'}

    def states(self, *databases: Dict[str, str]) -> Dict[str, str]:
        client = cloud_control({"AWS::RDS::DBInstance": list(databases)})
        tree = AWSConnector(client, "us-east-1", flags=flags(True)).fetch_resource_tree()
        return {
            str(node.extra_fields["identifier"]): node.extra_fields["active_state"]
            for node in tree
            if "identifier" in node.extra_fields
        }

    def test_an_instance_its_source_lists_is_a_standby(self) -> None:
        self.assertEqual(
            self.states(self.PRIMARY, self.LISTED_REPLICA, self.BY_ARN),
            {"db-1": ACTIVE, "db-2": STANDBY, "db-3": STANDBY},
        )

    def test_an_instance_no_source_lists_is_active(self) -> None:
        self.assertEqual(self.states(self.LISTED_REPLICA), {"db-2": ACTIVE})

    def test_a_stopped_replica_is_stopped(self) -> None:
        self.assertEqual(self.states(self.PRIMARY, self.STOPPED_REPLICA)["db-2"], STOPPED)

    def test_the_replica_list_is_read_only_when_it_is_a_list_of_names(self) -> None:
        found = placement.aws_replicas(
            [
                {"ReadReplicaDBInstanceIdentifiers": ["a", "", 7, " b "]},
                {"ReadReplicaDBInstanceIdentifiers": "c"},
                {"ReadReplicaDBInstanceIdentifiers": None},
                {},
            ]
        )
        self.assertEqual(found, frozenset({"a", "b"}))


class AwsRegionsTest(ConfigSandbox):
    def test_placement_is_read_before_nested_properties_are_dropped(self) -> None:
        calls: Dict[bool, int] = {}
        trees: Dict[bool, List[ResourceNode]] = {}
        for on in (False, True):
            client = cloud_control({"AWS::EC2::Instance": [INSTANCE]})
            connector = AWSConnector(client, "us-east-1", flags=flags(on))
            trees[on] = connector.fetch_resource_tree()
            calls[on] = client.get_paginator.call_count
        self.assertEqual(calls[False], calls[True])
        self.assertEqual(shape(trees[False]), shape(trees[True]))
        off, on_node = trees[False][-1], trees[True][-1]
        self.assertFalse(placed(off))
        self.assertNotIn("location", off.extra_fields)
        self.assertEqual(
            placed(on_node),
            {"active_state": ACTIVE, "hosting_site": "us-east-1", "hosting_unit": "us-east-1a"},
        )
        # The region reaches the field a location does.
        self.assertEqual(on_node.extra_fields["location"], "us-east-1")
        self.assertNotIn("State", on_node.extra_fields["properties"])

    def test_each_additional_region_has_a_root_of_its_own(self) -> None:
        primary = cloud_control({"AWS::EC2::Instance": [INSTANCE]})
        west = cloud_control({"AWS::RDS::DBInstance": [REPLICA]})
        alone = AWSConnector(cloud_control({"AWS::EC2::Instance": [INSTANCE]}), "us-east-1")
        both = AWSConnector(
            primary, "us-east-1", flags=flags(), additional_clients={"us-west-2": west}
        )
        nodes = both.fetch_resource_tree()
        roots = [node.id for node in nodes if node.depth == 0]
        self.assertEqual(roots, ["aws-us-east-1", "aws-us-west-2"])
        # The primary region's nodes are the ones a single-region run builds.
        east = [node for node in nodes if node.id.startswith("aws-us-east-1")]
        self.assertEqual(shape(east), shape(alone.fetch_resource_tree()))
        replica = next(node for node in nodes if node.id.endswith("#db-2"))
        self.assertEqual(replica.id, "aws-us-west-2#AWS-RDS-DBInstance#db-2")
        self.assertEqual(replica.extra_fields["region"], "us-west-2")
        self.assertEqual(
            placed(replica),
            {"active_state": STANDBY, "hosting_site": "us-west-2", "hosting_unit": "us-west-2b"},
        )
        self.assertEqual(primary.get_paginator.call_count, west.get_paginator.call_count)
        both.close()
        primary.close.assert_called_once()
        west.close.assert_called_once()

    def test_a_resource_two_regions_list_is_read_once(self) -> None:
        bucket = {"Identifier": "logs-bucket", "Properties": "{}"}
        listed = {"AWS::EC2::Instance": [INSTANCE], "AWS::S3::Bucket": [bucket]}
        west = cloud_control(
            {"AWS::EC2::Instance": [{**INSTANCE, "Identifier": "i-2"}], "AWS::S3::Bucket": [bucket]}
        )
        north = cloud_control({"AWS::S3::Bucket": [bucket, {**bucket, "Identifier": "eu-only"}]})
        connector = AWSConnector(
            cloud_control(listed),
            "us-east-1",
            flags=flags(),
            additional_clients={"us-west-2": west, "eu-north-1": north},
        )
        with self.assertLogs("ardoq_sync.connectors.aws", "INFO") as logs:
            nodes = connector.fetch_resource_tree()
        buckets = sorted(node.id for node in nodes if "#AWS-S3-Bucket#" in node.id)
        # Each under the first region that listed it, the primary before the others.
        self.assertEqual(
            buckets,
            ["aws-eu-north-1#AWS-S3-Bucket#eu-only", "aws-us-east-1#AWS-S3-Bucket#logs-bucket"],
        )
        self.assertTrue(any("Skipped 2 AWS buckets" in line for line in logs.output))
        instances = sorted(node.id for node in nodes if "#AWS-EC2-Instance#" in node.id)
        self.assertEqual(
            instances,
            ["aws-us-east-1#AWS-EC2-Instance#i-1", "aws-us-west-2#AWS-EC2-Instance#i-2"],
        )

    def test_a_name_two_regions_list_for_a_regional_type_is_two_resources(self) -> None:
        function = {"Identifier": "orders-api", "Properties": '{"State": "Active"}'}
        database = {**REPLICA, "Identifier": "orders-db"}
        listed = {"AWS::Lambda::Function": [function], "AWS::RDS::DBInstance": [database]}
        west = cloud_control(listed)
        connector = AWSConnector(
            cloud_control(listed),
            "us-east-1",
            flags=flags(),
            additional_clients={"us-west-2": west},
        )
        ids = sorted(node.id for node in connector.fetch_resource_tree() if node.depth == 2)
        self.assertEqual(
            ids,
            [
                "aws-us-east-1#AWS-Lambda-Function#orders-api",
                "aws-us-east-1#AWS-RDS-DBInstance#orders-db",
                "aws-us-west-2#AWS-Lambda-Function#orders-api",
                "aws-us-west-2#AWS-RDS-DBInstance#orders-db",
            ],
        )

    def test_additional_regions_are_read_whatever_the_flag(self) -> None:
        west = cloud_control({"AWS::EC2::Instance": [{**INSTANCE, "Identifier": "i-2"}]})
        connector = AWSConnector(
            cloud_control({"AWS::EC2::Instance": [INSTANCE]}),
            "us-east-1",
            flags=flags(False),
            additional_clients={"us-west-2": west, "us-east-1": MagicMock()},
        )
        nodes = connector.fetch_resource_tree()
        self.assertEqual(len([node for node in nodes if node.depth == 0]), 2)
        self.assertTrue(all(not placed(node) for node in nodes))

    def test_a_region_that_cannot_be_read_fails_the_source(self) -> None:
        west = MagicMock()
        west.get_paginator.side_effect = RuntimeError("AccessDenied")
        connector = AWSConnector(
            cloud_control({"AWS::EC2::Instance": [INSTANCE]}),
            "us-east-1",
            additional_clients={"us-west-2": west},
        )
        with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "ERROR"):
            with self.assertRaises(APIError):
                connector.fetch_data()

    def test_create_builds_a_client_for_each_listed_region(self) -> None:
        boto3 = MagicMock()
        session = boto3.Session.return_value
        values = {
            "AWS_ACCESS_KEY_ID": "id",
            "AWS_SECRET_ACCESS_KEY": "key",
            "AWS_REGION": "us-east-1",
        }

        def get(name: str, default: Optional[str] = None, *args: Any) -> Optional[str]:
            return values.get(name, default)

        def build(regions: Any) -> Any:
            settings = EngineSettings(aws_ardoq_workspace_id="ws", aws_additional_regions=regions)
            session.client.reset_mock()
            with (
                patch("ardoq_sync.connectors.aws.boto3", boto3),
                patch.object(EngineSettings, "get", side_effect=get),
            ):
                return AWSConnector.create(FakeFlags(**{FF_CONNECTOR_AWS: True}), settings=settings)

        self.assertIsNotNone(build(()))
        # Unset, one client is built, as before.
        session.client.assert_called_once_with("cloudcontrol")
        self.assertIsNotNone(build(("us-west-2", "us-east-1", "eu-west-1")))
        regions = [call.kwargs.get("region_name") for call in session.client.call_args_list]
        self.assertEqual(regions, [None, "us-west-2", "eu-west-1"])


def vmware_records() -> List[Dict[str, Any]]:
    place = {"datacenter": "datacenter-1", "datacenter_name": "DC-East"}
    cluster = {"cluster": "domain-c7", "cluster_name": "Prod"}
    up = {"connection_state": "CONNECTED", "power_state": "POWERED_ON"}
    return [
        {"kind": "datacenter", "id": "datacenter-1", "name": "DC-East"},
        {"kind": "cluster", "id": "domain-c7", "name": "Prod", **place},
        {"kind": "host", "id": "host-10", "name": "esx10.example.com", **place, **cluster, **up},
        {
            "kind": "host",
            "id": "host-11",
            "name": "esx11.example.com",
            **place,
            **cluster,
            "connection_state": "DISCONNECTED",
            "power_state": "POWERED_ON",
        },
        {"kind": "host", "id": "host-12", "name": "lone", **place, **up, "power_state": "STANDBY"},
        {
            "kind": "vm",
            "id": "vm-1",
            "name": "web",
            "host": "host-10",
            "power_state": "POWERED_ON",
            **place,
            **cluster,
        },
        {
            "kind": "vm",
            "id": "vm-2",
            "name": "off",
            "host": "host-10",
            "power_state": "POWERED_OFF",
            **place,
            **cluster,
        },
        {
            "kind": "vm",
            "id": "vm-3",
            "name": "cut",
            "host": "host-11",
            "power_state": "POWERED_ON",
            **place,
            **cluster,
        },
        {
            "kind": "vm",
            "id": "vm-4",
            "name": "held",
            "host": "host-12",
            "power_state": "POWERED_ON",
            **place,
        },
        {
            "kind": "vm",
            "id": "vm-5",
            "name": "paused",
            "host": "host-10",
            "power_state": "SUSPENDED",
            **place,
            **cluster,
        },
        {"kind": "datastore", "id": "datastore-1", "name": "ds", **place},
    ]


class VMwareTest(ConfigSandbox):
    def tree(self, on: bool) -> Dict[str, ResourceNode]:
        connector = VMwareConnector(
            MagicMock(), "https://vcenter.example.com", token="t", flags=flags(on)
        )
        return {node.name: node for node in connector.resource_tree_from(vmware_records())}

    def test_a_host_named_by_its_address_is_named_by_its_id(self) -> None:
        records = [
            {**record, "name": "10.20.30.40"} if record["id"] == "host-10" else record
            for record in vmware_records()
        ]
        connector = VMwareConnector(
            MagicMock(), "https://vcenter.example.com", token="t", flags=flags(True)
        )
        nodes = {node.id: node for node in connector.resource_tree_from(records)}
        web = next(node for node in nodes.values() if node.name == "web").extra_fields
        self.assertEqual(web["esxi_host_name"], "vmware-host-host-10")
        self.assertEqual(web[HOSTING_UNIT], "Prod/vmware-host-host-10 (vmware-host-host-10)")
        self.assertNotIn("10.20.30.40", json.dumps(web))

    def test_a_machine_names_its_host_and_its_tree_is_unchanged(self) -> None:
        off, on = self.tree(False), self.tree(True)
        self.assertEqual(shape(list(off.values())), shape(list(on.values())))
        for node in off.values():
            self.assertFalse(placed(node))
            self.assertNotIn("esxi_host_id", node.extra_fields)
        web = on["web"].extra_fields
        self.assertEqual(web["esxi_host_id"], "vmware-host-host-10")
        self.assertEqual(web["esxi_host_moref"], "host-10")
        self.assertEqual(web["esxi_host_name"], "esx10.example.com")
        self.assertEqual(web["datacenter_id"], "vmware-dc-datacenter-1")
        self.assertEqual(web["cluster_id"], "vmware-cluster-domain-c7")
        self.assertEqual(
            placed(on["web"]),
            {
                "active_state": ACTIVE,
                "hosting_site": "DC-East",
                "hosting_unit": "Prod/esx10.example.com (vmware-host-host-10)",
            },
        )
        self.assertIn("vmware-host-host-10", on["web"].connections)
        states = {name: node.extra_fields.get("active_state") for name, node in on.items()}
        self.assertEqual(states["off"], STOPPED)
        self.assertEqual(states["cut"], STOPPED)
        self.assertEqual(states["held"], STANDBY)
        self.assertEqual(states["paused"], STANDBY)
        self.assertEqual(states["esx10.example.com"], ACTIVE)
        self.assertEqual(states["esx11.example.com"], STOPPED)
        self.assertEqual(states["lone"], STANDBY)
        self.assertEqual(on["held"].extra_fields["hosting_unit"], "lone (vmware-host-host-12)")
        self.assertEqual(on["held"].extra_fields["cluster_id"], "")
        self.assertEqual(
            on["esx10.example.com"].extra_fields["hosting_unit"],
            "Prod/esx10.example.com (vmware-host-host-10)",
        )
        # A datacenter, a cluster and a datastore serve nothing themselves.
        for name in ("DC-East", "Prod", "ds"):
            self.assertIsNone(states[name])


class AceAndAnsibleTest(ConfigSandbox):
    def ace_tree(self, on: bool) -> Any:
        connector = ACEConnector(MagicMock(), "https://ace.example.com:7600/", flags=flags(on))
        calls: List[str] = []

        def children_for(url: str, root: bool = False) -> List[Dict[str, Any]]:
            calls.append(url)
            if url.endswith("/servers"):
                return [{"name": "IS01", "active": {"state": "started"}}]
            if url.endswith("/applications"):
                return [{"name": "App1", "active": {"state": "stopped"}}]
            if url.endswith("/messageflows"):
                return [{"name": "Flow1", "active": {"state": "running"}}, {"name": "Flow2"}]
            return []

        with patch.object(connector, "_fetch_children", children_for):
            return calls, {node.name: node for node in connector.fetch_resource_tree()}

    def test_ace_reads_the_state_its_listings_gave(self) -> None:
        off_calls, off = self.ace_tree(False)
        on_calls, on = self.ace_tree(True)
        self.assertEqual(sorted(off_calls), sorted(on_calls))
        self.assertEqual(shape(list(off.values())), shape(list(on.values())))
        self.assertTrue(all(not placed(node) for node in off.values()))
        self.assertEqual(
            placed(on["IS01"]),
            {"active_state": ACTIVE, "hosting_site": "ace.example.com", "hosting_unit": "IS01"},
        )
        self.assertEqual(on["App1"].extra_fields["active_state"], STOPPED)
        self.assertEqual(on["Flow1"].extra_fields["active_state"], ACTIVE)
        self.assertEqual(on["Flow1"].extra_fields["deployment_status"], "running")
        self.assertEqual(on["Flow2"].extra_fields["active_state"], UNKNOWN)

    def ansible_tree(self, on: bool) -> Dict[str, ResourceNode]:
        connector = AnsibleConnector(MagicMock(), "https://awx.example.com", flags=flags(on))
        hosts = [
            {
                "id": 1,
                "name": "web01.example.com",
                "enabled": True,
                "variables": '{"site": "DC-East", "ansible_product_serial": "SN1"}',
            },
            {"id": 2, "name": "dr01.example.com", "enabled": True, "variables": {"ha_role": "dr"}},
            {"id": 3, "name": "old", "enabled": False},
            {"id": 4, "name": "bare"},
        ]
        with patch.object(connector, "fetch_job_templates", return_value=[]):
            return {node.name: node for node in connector.resource_tree_from(hosts)}

    def test_ansible_reads_enabled_and_the_role_variable(self) -> None:
        off, on = self.ansible_tree(False), self.ansible_tree(True)
        self.assertEqual(shape(list(off.values())), shape(list(on.values())))
        self.assertTrue(all(not placed(node) for node in off.values()))
        self.assertEqual(
            placed(on["web01.example.com"]),
            {
                "active_state": ACTIVE,
                "hosting_site": "DC-East",
                "hosting_unit": "web01.example.com (SN1)",
            },
        )
        self.assertEqual(on["dr01.example.com"].extra_fields["active_state"], STANDBY)
        self.assertEqual(on["old"].extra_fields["active_state"], STOPPED)
        self.assertEqual(on["bare"].extra_fields["active_state"], UNKNOWN)


if __name__ == "__main__":
    unittest.main()
