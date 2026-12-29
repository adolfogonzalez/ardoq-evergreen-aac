"""The host names a cloud states of its own resources (ADR 0083): the list of
properties, what the three cloud sources keep of them and the call a data flow
view ties to the one record that states the very name called.
"""

import json
import unittest
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Sequence
from unittest.mock import MagicMock

import _cloud_flow_records as cloud
from test_canonical_data_flow_views import FlowScenario, Row, one

from ardoq_sync.canonical import data_flow_views as views
from ardoq_sync.canonical.layout import SOURCE_TABLE_TOKENS
from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.azure import (
    AzureConnector,
    _pruned,  # pyright: ignore[reportPrivateUsage]
)
from ardoq_sync.connectors.gcp import GCPConnector
from ardoq_sync.connectors.oci import OCIConnector
from ardoq_sync.data_flows import stated_hosts as hosts
from ardoq_sync.data_flows.observed import Destination, ObservedReading
from ardoq_sync.data_flows.rules import OBSERVED_CONNECTION
from ardoq_sync.data_flows.stated_hosts import (
    STATED_HOSTS_FIELD,
    StatedHostsError,
    parse_paths,
    stated_hosts,
)
from ardoq_sync.models import ResourceNode


def by_depth(nodes: Sequence[ResourceNode], depth: int) -> List[ResourceNode]:
    return [node for node in nodes if node.depth == depth]


SERVER_HOST = "psql-orders.postgres.database.azure.com"
POSTGRES = "Microsoft.DBforPostgreSQL/flexibleServers"


class TestTheList(unittest.TestCase):
    def test_every_source_is_one_the_model_reads(self) -> None:
        self.assertEqual(hosts.stating_sources(), ("AWS", "Azure", "GCP", "OCI"))
        self.assertLessEqual(set(hosts.stating_sources()), set(SOURCE_TABLE_TOKENS))

    def test_the_file_is_held_to_its_form(self) -> None:
        def text(sources: Any, **more: Any) -> str:
            return json.dumps({"$comment": "", "sources": sources, **more})

        found = parse_paths(text({"Azure": {"Microsoft.X/y": ["a.b", "c"]}}))
        self.assertEqual(found, {("Azure", "microsoft.x/y"): (("a", "b"), ("c",))})
        found = parse_paths(text({"GCP": {"t": ["a.'x.example/names'[]", "names[]"]}}))
        self.assertEqual(found, {("GCP", "t"): (("a", "x.example/names", "[]"), ("names", "[]"))})
        for bad in (
            "{",
            "[]",
            text([]),
            text({}, more=1),
            text({"Azure": {}}),
            text({"Azure'": {"t": ["a"]}}),
            text({"Azure": {"t'": ["a"]}}),
            text({"Azure": {"t": ["a"], "T": ["b"]}}),
            text({"Azure": {"t": []}}),
            text({"Azure": {"t": "a"}}),
            text({"Azure": {"t": ["a"] * 2}}),
            text({"Azure": {"t": [f"a{n}" for n in range(hosts.MAX_PATHS + 1)]}}),
            text({"Azure": {"t": [1]}}),
            text({"Azure": {"t": ["a[0]"]}}),
            text({"Azure": {"t": ["a[].b"]}}),
            text({"Azure": {"t": ["[]"]}}),
            text({"Azure": {"t": ["a.'b"]}}),
            text({"Azure": {"t": ["a.x/y"]}}),
            text({"Azure": {"t": ["a"]}}, **{"$comment": "x" * hosts.MAX_FILE_BYTES}),
        ):
            with self.subTest(text=bad[:80]), self.assertRaises(StatedHostsError):
                parse_paths(bad)


class TestWhatAProviderStates(unittest.TestCase):
    def test_each_listed_property_gives_its_host_alone(self) -> None:
        """The shapes are those the providers document for each property."""
        cases: Dict[tuple[str, str], tuple[Dict[str, Any], List[str]]] = {
            ("Azure", POSTGRES): ({"fullyQualifiedDomainName": SERVER_HOST}, [SERVER_HOST]),
            ("Azure", "microsoft.keyvault/vaults"): (
                {"vaultUri": "https://Orders-KV.vault.azure.net/"},
                ["orders-kv.vault.azure.net"],
            ),
            ("Azure", "Microsoft.ServiceBus/namespaces"): (
                {"serviceBusEndpoint": "https://orders.servicebus.windows.net:443/"},
                ["orders.servicebus.windows.net"],
            ),
            ("Azure", "Microsoft.Storage/storageAccounts"): (
                {
                    "primaryEndpoints": {
                        "blob": "https://orders.blob.core.windows.net/",
                        "table": "https://orders.table.core.windows.net/",
                    }
                },
                ["orders.blob.core.windows.net", "orders.table.core.windows.net"],
            ),
            ("Azure", "Microsoft.App/containerApps"): (
                {"configuration": {"ingress": {"fqdn": "orders.region.azurecontainerapps.io"}}},
                ["orders.region.azurecontainerapps.io"],
            ),
            ("AWS", "AWS::RDS::DBInstance"): (
                {"Endpoint": {"Address": "orders.abc.eu-west-1.rds.amazonaws.com", "Port": "5432"}},
                ["orders.abc.eu-west-1.rds.amazonaws.com"],
            ),
            ("GCP", "run.googleapis.com/Service"): (
                {"status": {"url": "https://orders-abc-ew.a.run.app"}},
                ["orders-abc-ew.a.run.app"],
            ),
            ("GCP", "sqladmin.googleapis.com/Instance"): (
                {"dnsName": "abc.def.europe-west1.sql.goog."},
                ["abc.def.europe-west1.sql.goog"],
            ),
        }
        for (source, kind), (document, expected) in cases.items():
            with self.subTest(kind=kind):
                self.assertEqual(stated_hosts(source, kind, document), expected)

    def test_what_is_no_whole_host_name_is_not_kept(self) -> None:
        for value in (
            None,
            "",
            7,
            ["a.example.com"],
            "orders",  # a short name says nothing of whose it is
            "10.0.0.4",
            "https://10.0.0.4/",
            "https://[bad",
            "a.example.com/path",
            "jo@a.example.com",
            "a b.example.com",
        ):
            with self.subTest(value=value):
                self.assertEqual(
                    stated_hosts("Azure", POSTGRES, {"fullyQualifiedDomainName": value}), []
                )

    def test_cloud_run_is_called_at_each_address_google_states(self) -> None:
        """As Cloud Asset Inventory answered a real service: the older address in
        its status, and the list as the JSON text of an annotation."""
        kind = "run.googleapis.com/Service"
        older, newer = "orders-4re7jp-uc.a.run.app", "orders-123456789.us-central1.run.app"

        def annotated(value: Any) -> Dict[str, Any]:
            return {
                "metadata": {"annotations": {"run.googleapis.com/urls": value}},
                "status": {"url": f"https://{older}"},
            }

        both = json.dumps([f"https://{newer}", f"https://{older}"])
        self.assertEqual(stated_hosts("GCP", kind, annotated(both)), [newer, older])
        document = {"uri": f"https://{older}", "urls": [f"https://{newer}", 7, "orders"]}
        self.assertEqual(stated_hosts("GCP", kind, document), [newer, older])
        too_many = [f"https://a{n}.run.app" for n in range(hosts.MAX_LISTED + 1)]
        for odd in (
            None,
            7,
            "",
            newer,
            "[",
            "[" * hosts.MAX_LIST_CHARACTERS,
            json.dumps({"url": newer}),
            json.dumps(too_many),
            too_many,
            json.dumps([newer + " " * hosts.MAX_LIST_CHARACTERS]),
        ):
            with self.subTest(value=str(odd)[:40]):
                self.assertEqual(stated_hosts("GCP", kind, annotated(odd)), [older])

    def test_a_type_or_a_property_that_is_not_listed_states_none(self) -> None:
        document = {"fullyQualifiedDomainName": SERVER_HOST}
        self.assertEqual(stated_hosts("Azure", "microsoft.compute/virtualmachines", document), [])
        self.assertEqual(stated_hosts("AWS", POSTGRES, document), [])
        self.assertEqual(stated_hosts("Azure", None, document), [])
        unread: Sequence[Any] = (None, [], "text", {"fullyQualifiedDomainName": {"a": 1}})
        for odd in unread:
            self.assertEqual(stated_hosts("Azure", POSTGRES, odd), [])
        # A name a person binds to a web application is not one Azure gives it.
        self.assertEqual(
            stated_hosts(
                "Azure",
                "microsoft.web/sites",
                {"hostNames": ["shop.example.com"], "enabledHostNames": ["shop.example.com"]},
            ),
            [],
        )


class TestWhatTheSourcesKeep(unittest.TestCase):
    def test_azure_keeps_the_name_and_drops_the_property(self) -> None:
        resource = {
            "id": "/subscriptions/s/resourceGroups/rg/providers/x/y/psql",
            "name": "psql",
            "type": POSTGRES.lower(),
            "location": "westeurope",
            "properties": {"fullyQualifiedDomainName": SERVER_HOST, "state": "Ready"},
        }
        pruned = _pruned(resource)
        self.assertNotIn("fullyQualifiedDomainName", pruned["properties"])
        extra = AzureConnector._extra_fields(pruned, pruned["id"])  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(extra[STATED_HOSTS_FIELD], [SERVER_HOST])
        silent = _pruned({**resource, "properties": {"state": "Ready"}})
        self.assertNotIn(STATED_HOSTS_FIELD, silent)
        self.assertNotIn(
            STATED_HOSTS_FIELD,
            AzureConnector._extra_fields(silent, silent["id"]),  # pyright: ignore[reportPrivateUsage]
        )

    def test_aws_keeps_the_name_of_a_nested_endpoint(self) -> None:
        address = "orders.abc.eu-west-1.rds.amazonaws.com"
        connector = AWSConnector(MagicMock(), "eu-west-1")
        nodes = connector.resource_tree_from(
            [
                {
                    "TypeName": "AWS::RDS::DBInstance",
                    "Identifier": "orders",
                    "Properties": {"DBInstanceIdentifier": "orders", "Endpoint": endpoint},
                }
                for endpoint in ({"Address": address, "Port": "5432"},)
            ]
            + [
                {
                    "TypeName": "AWS::RDS::DBInstance",
                    "Identifier": "being-made",
                    "Properties": {"DBInstanceIdentifier": "being-made"},
                }
            ]
        )
        held = {
            node.extra_fields["identifier"]: node.extra_fields.get(STATED_HOSTS_FIELD)
            for node in by_depth(nodes, 2)
        }
        self.assertEqual(held, {"orders": [address], "being-made": None})

    def test_gcp_keeps_the_name_its_document_states(self) -> None:
        def asset(name: str, document: Optional[Dict[str, Any]]) -> SimpleNamespace:
            versions = [SimpleNamespace(resource=document)] if document is not None else []
            return SimpleNamespace(
                name=f"//sqladmin.googleapis.com/projects/p/instances/{name}",
                asset_type="sqladmin.googleapis.com/Instance",
                display_name=name,
                location="europe-west1",
                labels={},
                versioned_resources=versions,
            )

        client = MagicMock()
        client.search_all_resources.return_value = iter(
            [asset("orders", {"dnsName": "o.x.sql.goog"}), asset("bare", {}), asset("none", None)]
        )
        connector = GCPConnector(client, "my-project")
        nodes = connector.resource_tree_from(connector.fetch_data())
        held = {n.name: n.extra_fields.get(STATED_HOSTS_FIELD) for n in by_depth(nodes, 2)}
        self.assertEqual(held, {"orders": ["o.x.sql.goog"], "bare": None, "none": None})

    def test_oci_keeps_the_name_the_database_service_states(self) -> None:
        nodes = OCIConnector(MagicMock(), "ocid1.tenancy.oc1..t").resource_tree_from(
            [
                {
                    "identifier": f"ocid1.autonomousdatabase.oc1.iad.{name}",
                    "resource_type": "AutonomousDatabase",
                    "display_name": name,
                    **stated,
                }
                for name, stated in (("orders", {STATED_HOSTS_FIELD: ["o.x.oc.com"]}), ("bare", {}))
            ]
        )
        held = {n.name: n.extra_fields.get(STATED_HOSTS_FIELD) for n in by_depth(nodes, 2)}
        self.assertEqual(held, {"orders": ["o.x.oc.com"], "bare": None})


def server(record: str, key: Optional[str], *names: str, source: str = "Azure") -> ResourceNode:
    fields: Dict[str, Any] = {STATED_HOSTS_FIELD: list(names)}
    if key:
        fields["dog_tag_apm"] = key
    return ResourceNode(
        id=record,
        name=record,
        depth=2,
        source=source,
        resource_type=POSTGRES.lower() if source == "Azure" else "AWS-RDS-DBInstance",
        extra_fields=fields,
    )


class TestTheTie(unittest.TestCase):
    """A monitored application of Checkout calls a host by its name."""

    def called(self, name: str, *held: ResourceNode) -> Row:
        return one(self.loaded(name, held).flows(), evidence_grade=OBSERVED_CONNECTION)

    def loaded(self, name: str, held: Sequence[ResourceNode]) -> FlowScenario:
        return FlowScenario().load(self.estate(Destination(name=name), held))

    def estate(self, called: Destination, held: Sequence[ResourceNode]) -> Dict[str, List[Any]]:
        reading = ObservedReading(24)
        reading.shown(cloud.CHECKOUT_WEB, 24)
        reading.called(cloud.CHECKOUT_WEB, called, None, "SQL", 80)
        caller = cloud.component(
            cloud.CHECKOUT_WEB,
            "checkout-web",
            cloud.CHECKOUT,
            reading.fields_of(cloud.CHECKOUT_WEB),
        )
        by_source: Dict[str, List[Any]] = {"ServiceNow": [*cloud.cmdb()], "Azure": [caller]}
        for node in held:
            by_source.setdefault(node.source, []).append(node)
        return by_source

    def test_the_one_record_that_states_the_name_is_the_end(self) -> None:
        for source in ("Azure", "AWS"):
            with self.subTest(source=source):
                row = self.called(
                    SERVER_HOST,
                    server("orders-db", cloud.STOCK, SERVER_HOST, source=source),
                    server("other-db", cloud.STOCK, "psql-other.postgres.database.azure.com"),
                )
                self.assertEqual(row["to_enterprise_entity_id"], "orders-db")
                self.assertEqual(row["to_identified_by"], views.BY_STATED_HOST)
                self.assertEqual(row["to_application_enterprise_entity_id"], "Stock")
                self.assertEqual(row["destination_name"], SERVER_HOST)

    def test_a_name_two_records_state_is_neither_of_them(self) -> None:
        for source in ("Azure", "AWS"):
            with self.subTest(source=source):
                row = self.called(
                    SERVER_HOST,
                    server("orders-db", cloud.STOCK, SERVER_HOST),
                    server("twin-db", cloud.STOCK, SERVER_HOST, source=source),
                )
                self.assertIsNone(row["to_enterprise_entity_id"])
                self.assertEqual(row["to_identified_by"], views.UNIDENTIFIED_TARGET)

    def test_a_short_name_or_a_name_built_alike_ties_nothing(self) -> None:
        for name in ("orders-db", "psql-orders", f"replica.{SERVER_HOST}", "psql-order.postgres"):
            with self.subTest(name=name):
                row = self.called(name, server("orders-db", cloud.CHECKOUT, SERVER_HOST))
                self.assertIsNone(row["to_enterprise_entity_id"])
                self.assertEqual(row["to_identified_by"], views.UNIDENTIFIED_TARGET)

    def test_a_name_that_moved_is_of_the_record_that_states_it_now(self) -> None:
        scenario = self.loaded(SERVER_HOST, [server("old-db", cloud.STOCK, SERVER_HOST)])
        now = [server("new-db", cloud.STOCK, SERVER_HOST)]
        scenario.load(self.estate(Destination(name=SERVER_HOST), now), run=1)
        row = one(scenario.flows(), evidence_grade=OBSERVED_CONNECTION)
        self.assertEqual(row["to_enterprise_entity_id"], "new-db")

    def test_an_address_that_was_not_settled_is_tied_by_no_name(self) -> None:
        called = Destination(address="203.0.113.9", name=SERVER_HOST, unsettled=True)
        held = [server("orders-db", cloud.STOCK, SERVER_HOST)]
        scenario = FlowScenario().load(self.estate(called, held))
        row = one(scenario.flows(), evidence_grade=OBSERVED_CONNECTION)
        self.assertIsNone(row["to_enterprise_entity_id"])
        self.assertEqual(row["to_identified_by"], views.UNIDENTIFIED)

    def test_a_target_that_is_tied_is_not_counted_as_unidentified(self) -> None:
        held = [server("orders-db", cloud.CHECKOUT, SERVER_HOST)]
        for name, count in ((SERVER_HOST, 0), ("payments-cache", 1)):
            with self.subTest(name=name):
                coverage = self.loaded(name, held).coverage()["Checkout"]
                self.assertEqual(coverage["unidentified_addresses"], count)
                self.assertEqual(coverage["observed_connections"], 1)


if __name__ == "__main__":
    unittest.main()
