import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import asdict
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Union

from _testsupport import ConfigSandbox

from ardoq_sync.architecture import drift
from ardoq_sync.architecture.drift import (
    MAX_LISTED_SHADOW,
    DriftError,
    detect_drift,
    load_inventory,
    load_servicenow_tree,
)
from ardoq_sync.config import Config
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.unread_kinds import FOUND_GONE_FIELD

EXAMPLE_REPOSITORY = Path(__file__).resolve().parents[1] / "examples" / "architecture-repository"
EXAMPLE_PATTERNS = Path(__file__).resolve().parents[1] / "examples" / "reference-architectures"
NOW = datetime(2026, 11, 1, tzinfo=timezone.utc)
ARM_DB = "/subscriptions/0/resourceGroups/rg/providers/Microsoft.Sql/servers/db"
ARM_UNMODELLED = "/subscriptions/0/resourceGroups/rg/providers/Microsoft.Web/sites/legacy"


def azure_node(arm_id: str, resource_type: str = "microsoft.sql/servers", **extra: Any):
    return asdict(
        ResourceNode(
            id=f"sub#{arm_id[-6:]}",
            name=arm_id.rsplit("/", 1)[-1],
            depth=2,
            source="Azure",
            resource_type=resource_type,
            extra_fields={"azure_id": arm_id, **extra},
        )
    )


def aws_node(identifier: str, properties: Dict[str, Any]):
    return asdict(
        ResourceNode(
            id=f"aws#{identifier}",
            name=identifier,
            depth=2,
            source="AWS",
            resource_type="AWS-RDS-DBInstance",
            extra_fields={"identifier": identifier, "properties": properties},
        )
    )


GROUPING_NODE = asdict(ResourceNode(id="sub", name="Subscription", depth=0, source="Azure"))


def manifest(*runtime_nodes: Any):
    return {
        "schemaVersion": 2,
        "components": [
            {"id": "prod", "name": "Prod", "type": "Env", "c4Level": "DeploymentNode"},
            *[
                {
                    "id": node_id,
                    "name": node_id,
                    "type": "Infra",
                    "parentId": "prod",
                    "c4Level": "InfrastructureNode",
                    "runtime": runtime,
                }
                for node_id, runtime in runtime_nodes
            ],
        ],
    }


class DriftTestCase(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.connector = ArchitectureAsCodeConnector("unused.json", "ws", today=date(2026, 11, 1))

    def drift(self, model: Dict[str, Any], inventory: Dict[str, Any]):
        return detect_drift(self.connector.parse_manifest(model), inventory, NOW)


class TestDriftDetection(DriftTestCase):
    def test_a_bound_resource_is_neither_phantom_nor_shadow(self):
        report = self.drift(
            manifest(("db", {"provider": "azure", "resourceId": ARM_DB.upper()})),
            {"azure": [GROUPING_NODE, azure_node(ARM_DB)]},
        )
        self.assertFalse(report.has_drift)
        self.assertEqual(report.providers_evaluated, ["azure"])

    def test_phantom_shadow_and_unevaluated_providers(self):
        report = self.drift(
            manifest(
                ("db", {"provider": "azure", "resourceId": ARM_DB}),
                ("bucket", {"provider": "aws", "resourceId": "logs-bucket"}),
            ),
            {"azure": [GROUPING_NODE, azure_node(ARM_UNMODELLED, "microsoft.web/sites")]},
        )
        self.assertEqual([p["elementId"] for p in report.phantom], ["db"])
        self.assertEqual([s["resourceId"] for s in report.shadow], [ARM_UNMODELLED])
        self.assertEqual(
            report.not_evaluated,
            [
                {
                    "elementId": "bucket",
                    "reason": "no aws inventory was supplied",
                }
            ],
        )

    def test_unclaimed_resources_can_be_left_unlisted(self):
        parsed = self.connector.parse_manifest(
            manifest(("db", {"provider": "azure", "resourceId": ARM_DB}))
        )
        inventory = {"azure": [GROUPING_NODE, azure_node(ARM_UNMODELLED, "microsoft.web/sites")]}
        listed = detect_drift(parsed, inventory, NOW)
        unlisted = detect_drift(parsed, inventory, NOW, list_unclaimed=False)
        self.assertEqual((listed.shadow_total, len(listed.shadow)), (1, 1))
        self.assertEqual((unlisted.shadow_total, unlisted.shadow), (0, []))
        self.assertEqual(unlisted.phantom, listed.phantom)
        self.assertEqual(unlisted.providers_evaluated, ["azure"])

    def test_an_inventory_may_be_read_once_as_it_is_given(self):
        parsed = self.connector.parse_manifest(
            manifest(("db", {"provider": "azure", "resourceId": ARM_DB.upper()}))
        )
        nodes = iter([GROUPING_NODE, azure_node(ARM_DB)])
        report = detect_drift(parsed, {"azure": nodes}, NOW, list_unclaimed=False)
        self.assertFalse(report.has_drift)
        self.assertEqual(list(nodes), [])

    def test_configuration_drift_on_type_and_reported_properties(self):
        report = self.drift(
            manifest(
                (
                    "db",
                    {
                        "provider": "aws",
                        "resourceId": "orders-db",
                        "resourceType": "AWS-RDS-DBInstance",
                        "properties": {
                            "StorageEncrypted": True,
                            "MultiAZ": True,
                            "Engine": "postgres",
                        },
                    },
                )
            ),
            {"aws": [aws_node("orders-db", {"StorageEncrypted": False, "MultiAZ": True})]},
        )
        findings = {f["attribute"]: f for f in report.configuration}
        self.assertEqual(findings["properties.StorageEncrypted"]["actual"], False)
        self.assertNotIn("properties.MultiAZ", findings)
        self.assertIn("not reported", findings["properties.Engine"]["note"])

    def test_resource_type_mismatch_is_configuration_drift(self):
        report = self.drift(
            manifest(
                (
                    "db",
                    {
                        "provider": "azure",
                        "resourceId": ARM_DB,
                        "resourceType": "microsoft.dbforpostgresql/flexibleservers",
                    },
                )
            ),
            {"azure": [azure_node(ARM_DB)]},
        )
        self.assertEqual(report.configuration[0]["actual"], "microsoft.sql/servers")

    def test_aws_type_separators_compare_equal(self):
        for declared in ("AWS::RDS::DBInstance", "aws-rds-dbinstance", "AWS-RDS-DBInstance"):
            with self.subTest(declared=declared):
                report = self.drift(
                    manifest(
                        (
                            "db",
                            {
                                "provider": "aws",
                                "resourceId": "orders-db",
                                "resourceType": declared,
                            },
                        )
                    ),
                    {"aws": [aws_node("orders-db", {})]},
                )
                self.assertEqual(report.configuration, [])
        report = self.drift(
            manifest(
                (
                    "db",
                    {
                        "provider": "aws",
                        "resourceId": "orders-db",
                        "resourceType": "AWS::EC2::Instance",
                    },
                )
            ),
            {"aws": [aws_node("orders-db", {})]},
        )
        self.assertEqual(report.configuration[0]["attribute"], "resourceType")

    def test_shadow_listing_is_bounded_but_counted(self):
        nodes = [azure_node(f"{ARM_UNMODELLED}-{i}") for i in range(MAX_LISTED_SHADOW + 5)]
        report = self.drift(manifest(), {"azure": nodes})
        self.assertEqual(report.shadow_total, MAX_LISTED_SHADOW + 5)
        self.assertEqual(len(report.shadow), MAX_LISTED_SHADOW)
        self.assertEqual(report.to_dict()["summary"]["shadow"], MAX_LISTED_SHADOW + 5)

    def test_metrics_are_audited_for_cribl(self):
        report = self.drift(manifest(), {"azure": [azure_node(ARM_UNMODELLED)]})
        with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            drift.publish_metrics(report, "repo")
        event = json.loads(audit.records[0].getMessage())
        self.assertEqual((event["event"], event["shadow"]), ("drift.report", "1"))


class TestGroupingContainers(DriftTestCase):
    """Datacenters, clusters and compartments carry an ID but are places, not resources."""

    def grouping_inventory(self) -> Dict[str, Any]:
        def vmware(node_id: str, vmware_id: str, resource_type: str):
            return asdict(
                ResourceNode(
                    id=node_id,
                    name=vmware_id,
                    depth=1,
                    source="VMware",
                    resource_type=resource_type,
                    extra_fields={"vmware_id": vmware_id},
                )
            )

        return {
            "vmware": [
                vmware("dc", "datacenter-1", "VMwareDatacenter"),
                vmware("c8", "domain-c8", "VMwareCluster"),
                vmware("vm", "vm-101", "VMwareVirtualMachine"),
            ],
            "oci": [
                asdict(
                    ResourceNode(
                        id="oc",
                        name="prod",
                        depth=2,
                        source="OCI",
                        resource_type="Compartment",
                        extra_fields={"oci_id": "ocid1.compartment.1"},
                    )
                )
            ],
        }

    def test_unbound_groupings_are_not_shadow_infrastructure(self):
        report = self.drift(manifest(), self.grouping_inventory())
        self.assertEqual([s["resourceId"] for s in report.shadow], ["vm-101"])
        self.assertEqual(report.shadow_total, 1)

    def test_a_node_may_still_bind_a_cluster(self):
        binding = {"provider": "vmware", "resourceId": "domain-c8"}
        report = self.drift(manifest(("cluster", binding)), self.grouping_inventory())
        self.assertEqual(report.phantom, [])
        self.assertEqual([s["resourceId"] for s in report.shadow], ["vm-101"])


class TestInventoryAndCli(DriftTestCase):
    def setUp(self):
        super().setUp()
        self.inventory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.inventory, ignore_errors=True)

    def write(self, name: str, payload: Union[List[Dict[str, Any]], str]):
        Path(self.inventory, name).write_text(
            payload if isinstance(payload, str) else json.dumps(payload), encoding="utf-8"
        )

    def test_reads_only_the_bronze_files_present(self):
        self.write("azure_tree_raw.json", [azure_node(ARM_DB)])
        self.assertEqual(list(load_inventory(self.inventory)), ["azure"])

    def test_a_record_kept_of_a_component_found_gone_is_no_inventory(self):
        gone = azure_node(ARM_DB, **{FOUND_GONE_FIELD: "2026-01-02"})
        live = azure_node(f"{ARM_DB}2")
        self.write("azure_tree_raw.json", [gone, live])
        self.write("servicenow_tree_raw.json", [{**gone, "name": "web01"}, live])
        self.assertEqual(load_inventory(self.inventory), {"azure": [live]})
        self.assertEqual(load_servicenow_tree(self.inventory), [live])

    def test_a_file_that_links_out_of_the_directory_is_refused(self):
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        (outside / "elsewhere.json").write_text(json.dumps([azure_node(ARM_DB)]), "utf-8")
        os.symlink(outside / "elsewhere.json", Path(self.inventory, "azure_tree_raw.json"))
        with self.assertRaisesRegex(DriftError, "outside the inventory directory"):
            load_inventory(self.inventory)

    def test_the_servicenow_tree_is_read_when_the_sync_wrote_one(self):
        self.assertIsNone(load_servicenow_tree(self.inventory))
        self.write("servicenow_tree_raw.json", [{"name": "web01", "extra_fields": {}}])
        self.assertEqual(
            load_servicenow_tree(self.inventory), [{"name": "web01", "extra_fields": {}}]
        )
        # It is no provider's inventory.
        self.assertEqual(load_inventory(self.inventory), {})
        with self.assertRaisesRegex(DriftError, "is not a directory"):
            load_servicenow_tree(f"{self.inventory}/missing")

    def test_a_servicenow_tree_that_links_out_of_the_directory_is_refused(self):
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        (outside / "elsewhere.json").write_text("[]", "utf-8")
        os.symlink(outside / "elsewhere.json", Path(self.inventory, "servicenow_tree_raw.json"))
        with self.assertRaisesRegex(DriftError, "outside the inventory directory"):
            load_servicenow_tree(self.inventory)

    def test_a_link_that_stays_inside_the_directory_is_read(self):
        self.write("copy.json", [azure_node(ARM_DB)])
        os.symlink(Path(self.inventory, "copy.json"), Path(self.inventory, "azure_tree_raw.json"))
        self.assertEqual(list(load_inventory(self.inventory)), ["azure"])

    def test_malformed_inventory_is_an_error(self):
        for content in ("{not json", json.dumps({"nodes": []})):
            with self.subTest(content=content):
                self.write("aws_tree_raw.json", content)
                with self.assertRaises(DriftError):
                    load_inventory(self.inventory)

    def test_cli_reports_phantoms_against_the_example(self):
        self.write("azure_tree_raw.json", [azure_node(ARM_UNMODELLED, "microsoft.web/sites")])
        out = io.StringIO()
        with redirect_stdout(out), self.assertLogs("ardoq_sync.audit", "INFO"):
            code = drift.main(
                [
                    str(EXAMPLE_REPOSITORY),
                    "--inventory",
                    self.inventory,
                    "--patterns",
                    str(EXAMPLE_PATTERNS),
                    "--fail-on-drift",
                ]
            )
        report = json.loads(out.getvalue())
        self.assertEqual(code, 1)
        self.assertEqual(
            sorted(p["elementId"] for p in report["phantom"]),
            ["azure-postgres-flexible", "prod-aks-cluster"],
        )
        self.assertEqual(report["summary"]["shadow"], 1)
        self.assertEqual(report["unsupportedChecks"], ["openPorts"])
        self.assertEqual(report["riskPolicyViolations"], [])

    def test_cli_records_rather_than_fails_on_an_uncontrolled_risk(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        repository = root / "repo"
        shutil.copytree(EXAMPLE_REPOSITORY, repository)
        risks = repository / "06-security" / "risks.json"
        document = json.loads(risks.read_text(encoding="utf-8"))
        document["risks"][0].pop("controlRefs")
        risks.write_text(json.dumps(document), encoding="utf-8")
        self.write("azure_tree_raw.json", [azure_node(ARM_DB)])
        out = io.StringIO()
        with redirect_stdout(out), self.assertLogs("ardoq_sync.audit", "INFO"):
            code = drift.main(
                [
                    str(repository),
                    "--inventory",
                    self.inventory,
                    "--patterns",
                    str(EXAMPLE_PATTERNS),
                ]
            )
        self.assertEqual(code, 0)
        violations = json.loads(out.getvalue())["riskPolicyViolations"]
        self.assertEqual([v["riskId"] for v in violations], ["RISK-0101"])


if __name__ == "__main__":
    unittest.main()
