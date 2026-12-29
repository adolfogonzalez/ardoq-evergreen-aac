"""Resiliency drift: declared and pattern resiliency against observed cloud inventory."""

import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import asdict
from datetime import date, datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Mapping, Optional, Tuple, cast
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, ConfigValues, parse_reference_pattern, setting

from ardoq_sync import cli_arguments
from ardoq_sync import main as cli
from ardoq_sync.architecture import drift
from ardoq_sync.architecture.drift import detect_drift, publish_metrics
from ardoq_sync.architecture.resiliency_evidence import (
    MAX_SELECTED_LIST,
    MAX_SELECTED_STRING,
    OCI_DEDICATED,
    OCI_NO_KEY,
    OCI_WITHIN_ONE_DOMAIN,
    RESILIENCY_SOURCE_FIELDS,
    Observation,
    observe,
    select_fields,
)
from ardoq_sync.config import Config
from ardoq_sync.connectors import gcp as gcp_module
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.connectors.azure import RESOURCE_GRAPH_QUERY, AzureConnector
from ardoq_sync.connectors.gcp import GCPConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.store.evidence import EvidenceError, verify_envelope

NOW = datetime(2026, 11, 7, tzinfo=timezone.utc)
ARM_DB = "/subscriptions/0/resourceGroups/rg/providers/Microsoft.DocumentDB/databaseAccounts/db"
RDS_ID = "orders-db"
SQL_NAME = "//sqladmin.googleapis.com/projects/p/instances/orders"


def azure_node(arm_id: str, resource_type: str, resiliency: Dict[str, Any]):
    return asdict(
        ResourceNode(
            id=f"sub#{arm_id[-6:]}",
            name=arm_id.rsplit("/", 1)[-1],
            depth=2,
            source="Azure",
            resource_type=resource_type,
            extra_fields={"azure_id": arm_id, "resiliency": resiliency},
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


def gcp_node(name: str, asset_type: str, resiliency: Dict[str, Any]):
    return asdict(
        ResourceNode(
            id=f"gcp#{name[-6:]}",
            name=name,
            depth=2,
            source="GCP",
            resource_type=asset_type,
            extra_fields={"full_name": name, "resiliency": resiliency},
        )
    )


def model(
    node_nfr: Dict[str, Any],
    runtime: Dict[str, str],
    element_nfr: Optional[Dict[str, int]] = None,
    implements: Optional[Dict[str, Any]] = None,
    risks: Optional[List[Dict[str, Any]]] = None,
):
    """A database container deployed on one bound infrastructure node."""
    database = {
        "id": "db",
        "name": "DB",
        "type": "Database",
        "parentId": "shop",
        "c4Level": "Container",
        "nfr": element_nfr or {"tier": 2},
    }
    shop: Dict[str, Any] = {"id": "shop", "name": "Shop", "type": "System", "c4Level": "Context"}
    if implements:
        shop["implementsPattern"] = implements
    manifest = {
        "schemaVersion": 2,
        "components": [
            shop,
            database,
            {
                "id": "prod",
                "name": "Prod",
                "type": "Env",
                "c4Level": "DeploymentNode",
                "nfr": {"encryptionAtRest": True},
            },
            {
                "id": "store",
                "name": "Store",
                "type": "Managed DB",
                "parentId": "prod",
                "c4Level": "InfrastructureNode",
                "nfr": node_nfr,
                "runtime": runtime,
            },
        ],
        "deployments": [{"elementId": "db", "nodeId": "store"}],
    }
    if risks:
        manifest["risks"] = risks
    return manifest


def library(**profile_overrides: Any):
    profile = {
        "tier": 1,
        "multiZone": True,
        "encryptionAtRest": True,
        "encryptionInTransit": True,
        "monitored": True,
        "minBackupRetentionDays": 30,
        "maxRtoMinutes": 60,
        "maxRpoMinutes": 15,
        **profile_overrides,
    }
    raw = {
        "id": "managed-db",
        "name": "Managed DB",
        "version": "1",
        "category": "Data",
        "buildingBlocks": [
            {"role": "database", "allowedC4Levels": ["Container"], "cardinality": "1"}
        ],
        "minimumResiliency": profile,
    }
    return {"managed-db": parse_reference_pattern(raw, "managed-db.json")}


# A configuration item of the CMDB that is the bound Azure resource, on hardware
# its vendor no longer supports.
SERVICENOW_ITEM: Dict[str, Any] = {
    "name": "db",
    "extra_fields": {
        "runtime_bindings": [f"azure|{ARM_DB.lower()}"],
        "hardware_end_of_support_date": "2020-01-31",
    },
}


class TestSelectFields(unittest.TestCase):
    def test_copies_only_listed_bounded_leaves(self):
        document = {
            "zones": ["1", "2"],
            "properties": {
                "encryption": {"services": {"blob": {"enabled": True, "keyType": "Account"}}},
                "backupPolicy": {"type": "Periodic", "secret": "x"},
                "unrelated": {"big": "y" * 10},
            },
        }
        self.assertEqual(
            select_fields(document, RESILIENCY_SOURCE_FIELDS["azure"]),
            {
                "zones": ["1", "2"],
                "properties": {
                    "encryption": {"services": {"blob": {"enabled": True}}},
                    "backupPolicy": {"type": "Periodic"},
                },
            },
        )

    def test_drops_objects_oversized_values_and_key_material(self):
        document = {
            "zones": [str(i) for i in range(MAX_SELECTED_LIST + 1)],
            "settings": {"availabilityType": "R" * (MAX_SELECTED_STRING + 1)},
            "diskEncryptionKey": {
                "rawKey": "secret",
                "rsaEncryptedKey": "secret",
                "kmsKeyName": {"nested": True},
                "sha256": "abc",
            },
        }
        self.assertEqual(select_fields(document, RESILIENCY_SOURCE_FIELDS["azure"]), {})
        self.assertEqual(
            select_fields(document, RESILIENCY_SOURCE_FIELDS["gcp"]),
            {"diskEncryptionKey": {"sha256": "abc"}},
        )


class TestObserve(unittest.TestCase):
    def values(
        self,
        provider: str,
        resource_type: str,
        properties: Mapping[str, Any],
        resiliency_fields: Mapping[str, Any],
    ) -> Dict[str, Any]:
        observed = observe(provider, resource_type, properties, resiliency_fields)
        return {k: v.value for k, v in observed.items()}

    def test_aws_rds_reads_multi_az_encryption_and_retention(self):
        props = {"MultiAZ": False, "StorageEncrypted": True, "BackupRetentionPeriod": 7}
        self.assertEqual(
            self.values("aws", "AWS-RDS-DBInstance", props, {}),
            {
                "multiZone": False,
                "encryptionAtRest": True,
                "backupRetentionDays": 7,
            },
        )
        self.assertEqual(self.values("aws", "AWS::RDS::DBInstance", props, {})["multiZone"], False)

    def test_aws_absent_or_mistyped_properties_are_not_observable(self):
        observed = observe(
            "aws", "AWS-RDS-DBInstance", {"MultiAZ": "false", "BackupRetentionPeriod": True}, {}
        )
        self.assertTrue(all(o.value is None for o in observed.values()))
        self.assertIn("list-resources", observed["multiZone"].reason or "")
        self.assertEqual(observe("aws", "AWS-Lambda-Function", {"MultiAZ": True}, {}), {})

    def test_azure_zones(self):
        for zones, expected in ((["1"], False), (["1", "2"], True), ([], None), (None, None)):
            with self.subTest(zones=zones):
                fields = {} if zones is None else {"zones": zones}
                self.assertEqual(
                    self.values("azure", "microsoft.sql/servers", {}, fields),
                    {"multiZone": expected},
                )

    def test_azure_storage_encryption_services(self):
        def services(**flags: bool):
            return {
                "properties": {
                    "encryption": {
                        "services": {name: {"enabled": value} for name, value in flags.items()}
                    }
                }
            }

        kind = "Microsoft.Storage/storageAccounts"
        self.assertTrue(
            self.values("azure", kind, {}, services(blob=True, file=True))["encryptionAtRest"]
        )
        self.assertFalse(
            self.values("azure", kind, {}, services(blob=True, file=False))["encryptionAtRest"]
        )
        self.assertIsNone(self.values("azure", kind, {}, {})["encryptionAtRest"])

    def test_azure_cosmos_periodic_retention_in_days(self):
        kind = "microsoft.documentdb/databaseaccounts"
        periodic = {
            "properties": {
                "backupPolicy": {
                    "type": "Periodic",
                    "periodicModeProperties": {"backupRetentionIntervalInHours": 200},
                }
            }
        }
        self.assertEqual(self.values("azure", kind, {}, periodic)["backupRetentionDays"], 8)
        continuous = {"properties": {"backupPolicy": {"type": "Continuous"}}}
        self.assertIsNone(self.values("azure", kind, {}, continuous)["backupRetentionDays"])

    def test_gcp_cloud_sql_and_disks(self):
        sql = "sqladmin.googleapis.com/Instance"
        for value, expected in (("REGIONAL", True), ("ZONAL", False), ("OTHER", None)):
            with self.subTest(value=value):
                fields = {"settings": {"availabilityType": value}}
                self.assertEqual(self.values("gcp", sql, {}, fields), {"multiZone": expected})
        disk = "compute.googleapis.com/Disk"
        cmek = {"diskEncryptionKey": {"kmsKeyName": "projects/p/keys/k"}}
        self.assertEqual(self.values("gcp", disk, {}, cmek), {"encryptionAtRest": True})
        self.assertEqual(self.values("gcp", disk, {}, {}), {"encryptionAtRest": None})

    def test_a_key_oci_names_shows_encryption_and_none_shows_nothing(self):
        key = "ocid1.key.oc1.iad.a"
        for kind in ("Bucket", "Volume", "BootVolume"):
            with self.subTest(kind=kind):
                self.assertEqual(
                    self.values("oci", kind, {}, {"kmsKeyId": key}), {"encryptionAtRest": True}
                )
                for unsaid in ({}, {"kmsKeyId": ""}, {"kmsKeyId": 1}):
                    (none,) = observe("oci", kind, {}, unsaid).values()
                    self.assertEqual((none.value, none.reason), (None, OCI_NO_KEY))

    def test_an_oci_mysql_system_with_one_instance_is_not_multi_zone(self):
        kind = "MysqlDbSystem"
        one = {
            "isHighlyAvailable": False,
            "backupPolicy": {"isEnabled": True, "retentionInDays": 7},
        }
        self.assertEqual(
            self.values("oci", kind, {}, one), {"multiZone": False, "backupRetentionDays": 7}
        )
        # Its three instances may stand in one availability domain.
        three = observe("oci", kind, {}, {"isHighlyAvailable": True})
        self.assertIsNone(three["multiZone"].value)
        self.assertEqual(three["multiZone"].reason, OCI_WITHIN_ONE_DOMAIN)
        self.assertIsNone(three["backupRetentionDays"].value)
        # A policy that is off keeps the days it would hold a backup for.
        off = {"backupPolicy": {"isEnabled": False, "retentionInDays": 7}}
        self.assertEqual(
            self.values("oci", kind, {}, off), {"multiZone": None, "backupRetentionDays": None}
        )

    def test_an_oci_autonomous_database_is_read_from_its_own_api(self):
        kind = "AutonomousDatabase"
        alone = {
            "kmsKeyId": "ORACLE_MANAGED_KEY",
            "backupRetentionPeriodInDays": 60,
            "isLocalDataGuardEnabled": False,
            "isRemoteDataGuardEnabled": False,
        }
        self.assertEqual(
            self.values("oci", kind, {}, alone),
            {"multiZone": False, "encryptionAtRest": True, "backupRetentionDays": 60},
        )
        for standby in ("isLocalDataGuardEnabled", "isRemoteDataGuardEnabled"):
            with self.subTest(standby=standby):
                found = observe("oci", kind, {}, {**alone, standby: True})["multiZone"]
                self.assertEqual((found.value, found.reason), (None, OCI_WITHIN_ONE_DOMAIN))
        # Both fields say nothing of a database on infrastructure of its own.
        for has_standby in (False, True):
            told = {**alone, "isDedicated": True, "isLocalDataGuardEnabled": has_standby}
            found = observe("oci", kind, {}, told)["multiZone"]
            self.assertEqual((found.value, found.reason), (None, OCI_DEDICATED))
        self.assertFalse(self.values("oci", kind, {}, {**alone, "isDedicated": False})["multiZone"])
        unsaid = {**alone, "backupRetentionPeriodInDays": True}
        del unsaid["isRemoteDataGuardEnabled"]
        self.assertEqual(
            self.values("oci", kind, {}, unsaid),
            {"multiZone": None, "encryptionAtRest": True, "backupRetentionDays": None},
        )

    def test_other_types_have_no_extractor(self):
        self.assertEqual(observe("oci", "Instance", {}, {}), {})
        self.assertEqual(observe("gcp", "storage.googleapis.com/Bucket", {}, {}), {})


class TestObserveVmware(unittest.TestCase):
    """A vSphere cluster's high availability (ADR 0032)."""

    def test_a_cluster_without_high_availability_is_not_multi_zone(self):
        observed = observe("vmware", "VMwareCluster", {}, {"ha_enabled": False})
        self.assertEqual(
            observed, {"multiZone": Observation("multiZone", False, "vmware:ha_enabled")}
        )

    def test_high_availability_within_one_cluster_shows_no_second_site(self):
        (observation,) = observe("vmware", "VMwareCluster", {}, {"ha_enabled": True}).values()
        self.assertIsNone(observation.value)
        self.assertEqual(
            observation.reason, "high availability within one cluster does not show a second site"
        )
        self.assertEqual(observation.evidence_field, "vmware:ha_enabled")

    def test_a_record_that_does_not_say_is_not_observed(self):
        for fields in ({}, {"ha_enabled": None}, {"ha_enabled": "true"}, {"ha_enabled": 1}):
            self.assertEqual(observe("vmware", "VMwareVirtualMachine", {}, fields), {})


class ResiliencyDriftCase(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.connector = ArchitectureAsCodeConnector("unused.json", "ws", today=date(2026, 11, 7))

    def drift(
        self,
        manifest: Dict[str, Any],
        inventory: Dict[str, Any],
        patterns: Optional[Dict[str, Any]] = None,
    ):
        return detect_drift(self.connector.parse_manifest(manifest), inventory, NOW, patterns)


class TestResiliencyDrift(ResiliencyDriftCase):
    AZURE = {"provider": "azure", "resourceId": ARM_DB}

    def azure(self, zones: List[str], **resiliency: Any):
        return {
            "azure": [
                azure_node(
                    ARM_DB, "microsoft.documentdb/databaseaccounts", {"zones": zones, **resiliency}
                )
            ]
        }

    def test_single_zone_resource_under_a_multi_zone_declaration(self):
        report = self.drift(model({"multiZone": True}, self.AZURE), self.azure(["1"]))
        finding = report.resiliency_drift[0]
        self.assertEqual(
            {
                k: finding[k]
                for k in ("kind", "elementId", "resourceId", "property", "expected", "actual")
            },
            {
                "kind": "resiliency_drift",
                "elementId": "store",
                "resourceId": ARM_DB,
                "property": "multiZone",
                "expected": True,
                "actual": False,
            },
        )
        self.assertEqual((finding["evidenceField"], finding["severity"]), ("azure:zones", "medium"))
        self.assertFalse(report.has_drift)
        self.assertEqual(report.to_dict()["summary"]["resiliency"], 1)

    def test_a_tier_1_element_makes_the_finding_high_and_counts_as_drift(self):
        report = self.drift(
            model({"multiZone": True}, self.AZURE, element_nfr={"tier": 1}), self.azure(["1"])
        )
        self.assertEqual(report.resiliency_drift[0]["severity"], "high")
        self.assertTrue(report.has_drift)
        self.assertEqual(report.to_dict()["summary"]["resiliencyHigh"], 1)

    def test_a_tier_1_system_component_or_node_makes_the_finding_high(self):
        # Only a directly mapped element counted, so a tier 1
        # system, a component of the mapped container, or the node's own tier did not.
        for where in ("shop", "component", "store"):
            manifest: Dict[str, Any] = model({"multiZone": True}, self.AZURE)
            components: List[Dict[str, Any]] = manifest["components"]
            if where == "component":
                components.append(
                    {
                        "id": "orders",
                        "name": "Orders",
                        "type": "Module",
                        "parentId": "db",
                        "c4Level": "Component",
                        "nfr": {"tier": 1},
                    }
                )
            else:
                element = next(c for c in components if c["id"] == where)
                element["nfr"] = {**element.get("nfr", {}), "tier": 1}
            with self.subTest(where=where):
                report = self.drift(manifest, self.azure(["1"]))
                self.assertEqual(report.resiliency_drift[0]["severity"], "high")
                self.assertTrue(report.has_drift)

    def test_a_node_hosting_an_ai_governed_element_cites_the_aigf_mitigation(self):
        # ADR 0030: encryption at rest of such a node is evidence for MI-14.
        def cited(manifest: Dict[str, Any]) -> Dict[str, List[str]]:
            report = self.drift(manifest, self.azure(["1"]))
            findings = [*report.resiliency_drift, *report.resiliency_not_observable]
            return {f["property"]: f["aigfControlIds"] for f in findings}

        plain = model({"multiZone": True}, self.AZURE)
        self.assertEqual(cited(plain), {"multiZone": [], "encryptionAtRest": []})
        governed: Dict[str, Any] = model({"multiZone": True}, self.AZURE)
        governed["components"][1]["aiGovernance"] = {"aiRiskTier": "Low"}
        self.assertEqual(cited(governed), {"multiZone": [], "encryptionAtRest": ["MI-14"]})
        # A dataset an AI-governed element is grounded on counts as the element does.
        grounded: Dict[str, Any] = model({"multiZone": True}, self.AZURE)
        grounded["components"].append(
            {
                "id": "agent",
                "name": "Agent",
                "type": "Service",
                "parentId": "shop",
                "c4Level": "Container",
                "aiGovernance": {"groundingDatasets": ["db"]},
            }
        )
        self.assertEqual(cited(grounded), {"multiZone": [], "encryptionAtRest": ["MI-14"]})
        evidence = self.drift(governed, self.azure(["1"])).to_dict()
        self.assertEqual(evidence["resiliencyNotObservable"][0]["aigfControlIds"], ["MI-14"])

    def test_a_critical_impact_risk_makes_the_finding_high(self):
        risk = {
            "id": "RISK-1",
            "category": "availability",
            "statement": "Zone loss.",
            "likelihood": "low",
            "impact": "critical",
            "riskOwner": "sre",
            "reviewCadence": "quarterly",
            "componentIds": ["db"],
            "controlRefs": ["C-1"],
        }
        report = self.drift(model({"multiZone": True}, self.AZURE, risks=[risk]), self.azure(["1"]))
        self.assertEqual(report.resiliency_drift[0]["severity"], "high")

    def test_matching_resources_and_undeclared_capabilities_report_nothing(self):
        self.assertEqual(
            self.drift(
                model({"multiZone": True}, self.AZURE), self.azure(["1", "2"])
            ).resiliency_drift,
            [],
        )
        report = self.drift(model({"multiZone": False}, self.AZURE), self.azure(["1"]))
        self.assertEqual(report.resiliency_drift, [])

    def test_inherited_declarations_are_checked_and_unobservable_ones_listed(self):
        # encryptionAtRest is inherited from "prod"; Cosmos encryption has no extractor.
        report = self.drift(model({}, self.AZURE), self.azure(["1"]))
        self.assertEqual(report.resiliency_drift, [])
        entry = report.resiliency_not_observable[0]
        self.assertEqual((entry["property"], entry["expected"]), ("encryptionAtRest", True))
        self.assertIn("no verified field", entry["reason"])

    def test_aws_backup_retention_shortfall(self):
        runtime = {"provider": "aws", "resourceId": RDS_ID}
        inventory = {
            "aws": [
                aws_node(
                    RDS_ID, {"MultiAZ": True, "StorageEncrypted": True, "BackupRetentionPeriod": 7}
                )
            ]
        }
        report = self.drift(model({"backupRetentionDays": 30}, runtime), inventory)
        finding = report.resiliency_drift[0]
        self.assertEqual(
            (finding["property"], finding["expected"], finding["actual"]),
            ("backupRetentionDays", 30, 7),
        )

    def test_gcp_zonal_sql_instance(self):
        runtime = {"provider": "gcp", "resourceId": SQL_NAME}
        inventory = {
            "gcp": [
                gcp_node(
                    SQL_NAME,
                    "sqladmin.googleapis.com/Instance",
                    {"settings": {"availabilityType": "ZONAL"}},
                )
            ]
        }
        report = self.drift(model({"multiZone": True}, runtime), inventory)
        self.assertEqual(
            report.resiliency_drift[0]["evidenceField"], "gcp:settings.availabilityType"
        )

    def test_an_oci_type_without_an_extractor_is_never_reported_compliant(self):
        runtime = {"provider": "oci", "resourceId": "ocid1.dbsystem.oc1..a"}
        inventory = {
            "oci": [
                asdict(
                    ResourceNode(
                        id="oci#a",
                        name="a",
                        depth=2,
                        source="OCI",
                        resource_type="DbSystem",
                        extra_fields={"oci_id": "ocid1.dbsystem.oc1..a"},
                    )
                )
            ]
        }
        report = self.drift(model({"multiZone": True}, runtime), inventory)
        self.assertEqual(report.resiliency_drift, [])
        self.assertEqual(
            {e["property"] for e in report.resiliency_not_observable},
            {"multiZone", "encryptionAtRest"},
        )

    def test_an_oci_database_without_a_standby_falls_short_of_multi_zone(self):
        ocid = "ocid1.autonomousdatabase.oc1.iad.a"
        node = ResourceNode(
            id="oci#a",
            name="a",
            depth=2,
            source="OCI",
            resource_type="AutonomousDatabase",
            extra_fields={
                "oci_id": ocid,
                "resiliency": {
                    "kmsKeyId": "ORACLE_MANAGED_KEY",
                    "isLocalDataGuardEnabled": False,
                    "isRemoteDataGuardEnabled": False,
                },
            },
        )
        runtime = {"provider": "oci", "resourceId": ocid}
        report = self.drift(model({"multiZone": True}, runtime), {"oci": [asdict(node)]})
        (finding,) = report.resiliency_drift
        self.assertEqual(
            (finding["property"], finding["evidenceField"]),
            ("multiZone", "oci:isLocalDataGuardEnabled, isRemoteDataGuardEnabled"),
        )
        self.assertEqual(report.resiliency_not_observable, [])

    def test_pattern_roles_raise_the_expectation_and_name_the_pattern(self):
        implements = {"id": "managed-db", "roleBindings": {"db": "database"}}
        report = self.drift(
            model({}, self.AZURE, implements=implements), self.azure(["1"]), patterns=library()
        )
        finding = next(f for f in report.resiliency_drift if f["property"] == "multiZone")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(
            finding["patterns"],
            [{"patternId": "managed-db", "role": "database", "solutionId": "shop"}],
        )
        self.assertTrue(report.has_drift)
        # Without the library only the node's own declarations apply.
        report = self.drift(model({}, self.AZURE, implements=implements), self.azure(["1"]))
        self.assertEqual(report.resiliency_drift, [])

    def test_pattern_retention_is_compared_in_days(self):
        implements = {"id": "managed-db", "roleBindings": {"db": "database"}}
        periodic = {
            "properties": {
                "backupPolicy": {
                    "type": "Periodic",
                    "periodicModeProperties": {"backupRetentionIntervalInHours": 168},
                }
            }
        }
        report = self.drift(
            model({}, self.AZURE, implements=implements),
            self.azure(["1", "2"], **periodic),
            patterns=library(tier=2),
        )
        finding = report.resiliency_drift[0]
        self.assertEqual(
            (finding["property"], finding["expected"], finding["actual"], finding["severity"]),
            ("backupRetentionDays", 30, 7, "medium"),
        )

    def test_metrics_carry_the_resiliency_counts(self):
        report = self.drift(
            model({"multiZone": True}, self.AZURE, element_nfr={"tier": 1}), self.azure(["1"])
        )
        with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            publish_metrics(report, "test")
        event = json.loads(audit.records[-1].getMessage())
        self.assertEqual((event["resiliency"], event["resiliency_high"]), ("1", "1"))


ARM_STORAGE = "/subscriptions/0/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/st"
DECLARED = {"multiZone": True, "encryptionAtRest": True, "backupRetentionDays": 7}


def cluster_node(ha_enabled: Any):
    return asdict(
        ResourceNode(
            id="vmware-domain-c7",
            name="Cluster A",
            depth=1,
            source="VMware",
            resource_type="VMwareCluster",
            extra_fields={"vmware_id": "domain-c7", "ha_enabled": ha_enabled},
        )
    )


class TestVmwareAndAssetDrift(ResiliencyDriftCase):
    """What a cluster's own record and the CMDB add to the drift check (ADR 0032)."""

    CLUSTER = {"provider": "vmware", "resourceId": "domain-c7"}

    def item(self, *bindings: str, **fields: Any) -> Dict[str, Any]:
        return {
            "name": "esx-cluster",
            "extra_fields": {"runtime_bindings": list(bindings), **fields},
        }

    def with_items(self, manifest: Dict[str, Any], *items: Dict[str, Any], ha: Any = None):
        return detect_drift(
            self.connector.parse_manifest(manifest),
            {"vmware": [cluster_node(ha)]},
            NOW,
            servicenow=list(items),
        )

    def test_a_cluster_with_high_availability_off_is_resiliency_drift(self):
        report = self.drift(
            model({"multiZone": True}, self.CLUSTER), {"vmware": [cluster_node(False)]}
        )
        (found,) = report.resiliency_drift
        self.assertEqual(
            (found["property"], found["expected"], found["actual"], found["evidenceField"]),
            ("multiZone", True, False, "vmware:ha_enabled"),
        )

    def test_a_cluster_with_high_availability_on_is_not_observable(self):
        report = self.drift(
            model({"multiZone": True}, self.CLUSTER), {"vmware": [cluster_node(True)]}
        )
        self.assertEqual(report.resiliency_drift, [])
        (listed,) = [f for f in report.resiliency_not_observable if f["property"] == "multiZone"]
        self.assertEqual(
            listed["reason"], "high availability within one cluster does not show a second site"
        )

    def test_a_record_that_does_not_say_is_what_it_was(self):
        report = self.drift(
            model({"multiZone": True}, self.CLUSTER), {"vmware": [cluster_node(None)]}
        )
        self.assertEqual(report.resiliency_drift, [])
        (listed,) = [f for f in report.resiliency_not_observable if f["property"] == "multiZone"]
        self.assertIn("no verified field shows multiZone", listed["reason"])

    def test_hardware_past_its_support_is_resiliency_drift(self):
        manifest = model({}, self.CLUSTER, element_nfr={"tier": 1})
        report = self.with_items(
            manifest,
            self.item(
                "vmware|DOMAIN-C7",
                hardware_end_of_support_date="2026-10-31",
                warranty_expiration_date="2020-01-01",
            ),
        )
        (found,) = report.resiliency_drift
        self.assertEqual(found["kind"], "resiliency_drift")
        self.assertEqual(found["elementId"], "store")
        self.assertEqual(found["property"], "hardwareSupport")
        self.assertEqual(found["expected"], "in support")
        self.assertEqual(found["actual"], "end of support 2026-10-31")
        self.assertEqual(found["evidenceField"], "servicenow:hardware_end_of_support_date")
        self.assertEqual(found["severity"], "high")
        self.assertTrue(report.has_drift)

    def test_an_expired_warranty_alone_is_the_finding(self):
        report = self.with_items(
            model({}, self.CLUSTER),
            self.item(
                "vmware|domain-c7",
                hardware_end_of_support_date="2030-01-01",
                warranty_expiration_date="2026-01-01 00:00:00",
            ),
        )
        (found,) = report.resiliency_drift
        self.assertEqual(found["actual"], "warranty ended 2026-01-01")
        self.assertEqual(found["severity"], "medium")

    def test_supported_hardware_and_software_support_dates_are_no_hardware_finding(self):
        report = self.with_items(
            model({}, self.CLUSTER),
            self.item(
                "vmware|domain-c7",
                hardware_end_of_support_date=NOW.date().isoformat(),
                warranty_expiration_date="not a date",
                # The earliest of the hardware's and the installed products'.
                end_of_support_date="2020-01-01",
            ),
            self.item("vmware|domain-c9", hardware_end_of_support_date="2020-01-01"),
            {"name": "no fields"},
        )
        self.assertEqual(report.resiliency_drift, [])
        self.assertEqual(report.configuration, [])

    def test_unsupported_software_no_hosted_element_declares_is_configuration_drift(self):
        manifest = model({}, self.CLUSTER)
        components = cast(List[Dict[str, Any]], manifest["components"])
        components[1]["technologies"] = [{"name": "PostgreSQL", "version": "11"}]
        report = self.with_items(
            manifest,
            self.item("vmware|domain-c7", eol_software="Windows Server 2012; postgresql; ; Zope"),
        )
        self.assertEqual(
            report.configuration,
            [
                {
                    "elementId": "store",
                    "attribute": "technologies",
                    "declared": None,
                    "actual": name,
                    "note": (
                        "installed product past its vendor support, declared by no hosted element"
                    ),
                }
                for name in ("Windows Server 2012", "Zope")
            ],
        )

    def test_without_the_servicenow_tree_the_report_is_what_it_was(self):
        manifest = model({"multiZone": True}, self.CLUSTER)
        parsed = self.connector.parse_manifest(manifest)
        inventory = {"vmware": [cluster_node(False)]}
        before = detect_drift(parsed, inventory, NOW).to_dict()
        self.assertEqual(detect_drift(parsed, inventory, NOW, servicenow=None).to_dict(), before)
        self.assertEqual(detect_drift(parsed, inventory, NOW, servicenow=[]).to_dict(), before)
        unnamed = [
            self.item("aws|i-0abc", eol_software="Zope", warranty_expiration_date="2020-01-01")
        ]
        self.assertEqual(detect_drift(parsed, inventory, NOW, servicenow=unnamed).to_dict(), before)


def two_database_model():
    """Two tier 1 databases on bound nodes: one on AWS RDS, one on Azure storage."""
    return {
        "schemaVersion": 2,
        "components": [
            {"id": "shop", "name": "Shop", "type": "System", "c4Level": "Context"},
            {
                "id": "orders-db",
                "name": "Orders DB",
                "type": "Database",
                "parentId": "shop",
                "c4Level": "Container",
                "nfr": {"tier": 1},
            },
            {
                "id": "files",
                "name": "Files",
                "type": "Store",
                "parentId": "shop",
                "c4Level": "Container",
                "nfr": {"tier": 1},
            },
            {"id": "prod", "name": "Prod", "type": "Env", "c4Level": "DeploymentNode"},
            {
                "id": "rds",
                "name": "RDS",
                "type": "Managed DB",
                "parentId": "prod",
                "c4Level": "InfrastructureNode",
                "nfr": DECLARED,
                "runtime": {"provider": "aws", "resourceId": RDS_ID},
            },
            {
                "id": "blob",
                "name": "Blob",
                "type": "Storage",
                "parentId": "prod",
                "c4Level": "InfrastructureNode",
                "nfr": DECLARED,
                "runtime": {"provider": "azure", "resourceId": ARM_STORAGE},
            },
        ],
        "deployments": [
            {"elementId": "orders-db", "nodeId": "rds"},
            {"elementId": "files", "nodeId": "blob"},
        ],
    }


def degraded_inventory():
    """A single-AZ, unencrypted RDS instance and a single-zone, unencrypted storage account."""
    return {
        "aws": [
            aws_node(
                RDS_ID, {"MultiAZ": False, "StorageEncrypted": False, "BackupRetentionPeriod": 7}
            )
        ],
        "azure": [
            azure_node(
                ARM_STORAGE,
                "microsoft.storage/storageaccounts",
                {
                    "zones": ["1"],
                    "properties": {
                        "encryption": {
                            "services": {"blob": {"enabled": False}, "file": {"enabled": True}}
                        }
                    },
                },
            )
        ],
    }


# Drift capability -> the FINOS CCC control its findings give evidence for (ADR 0029).
CCC_OF_CAPABILITY = {
    "multiZone": ["CCC.Core.CN08"],
    "encryptionAtRest": ["CCC.Core.CN02"],
    "backupRetentionDays": ["CCC.Core.CN14"],
}


def finding(
    element_id: str, resource_id: str, provider: str, prop: str, field: str
) -> Dict[str, Any]:
    return {
        "kind": "resiliency_drift",
        "elementId": element_id,
        "resourceId": resource_id,
        "provider": provider,
        "property": prop,
        "expected": True,
        "cccControlIds": CCC_OF_CAPABILITY[prop],
        "aigfControlIds": [],
        "actual": False,
        "evidenceField": field,
        "severity": "high",
        "patterns": [],
    }


class TestSingleZoneAndUnencryptedDatabases(ResiliencyDriftCase):
    def test_each_property_diff_is_reported_exactly(self):
        report = self.drift(two_database_model(), degraded_inventory())
        self.assertEqual(
            sorted(report.resiliency_drift, key=lambda f: (f["elementId"], f["property"])),
            [
                finding(
                    "blob",
                    ARM_STORAGE,
                    "azure",
                    "encryptionAtRest",
                    "azure:properties.encryption.services",
                ),
                finding("blob", ARM_STORAGE, "azure", "multiZone", "azure:zones"),
                finding("rds", RDS_ID, "aws", "encryptionAtRest", "aws:StorageEncrypted"),
                finding("rds", RDS_ID, "aws", "multiZone", "aws:MultiAZ"),
            ],
        )
        # Retention meets the declaration on RDS; storage has no retention field.
        self.assertEqual(
            [
                (e["elementId"], e["property"], e["cccControlIds"])
                for e in report.resiliency_not_observable
            ],
            [("blob", "backupRetentionDays", ["CCC.Core.CN14"])],
        )
        self.assertEqual(report.to_dict()["summary"]["resiliencyHigh"], 4)
        self.assertTrue(report.has_drift)

    def test_healthy_resources_report_no_resiliency_drift(self):
        inventory = {
            "aws": [
                aws_node(
                    RDS_ID, {"MultiAZ": True, "StorageEncrypted": True, "BackupRetentionPeriod": 14}
                )
            ],
            "azure": [
                azure_node(
                    ARM_STORAGE,
                    "microsoft.storage/storageaccounts",
                    {
                        "zones": ["1", "2", "3"],
                        "properties": {"encryption": {"services": {"blob": {"enabled": True}}}},
                    },
                )
            ],
        }
        report = self.drift(two_database_model(), inventory)
        self.assertEqual(report.resiliency_drift, [])
        self.assertFalse(report.has_drift)


class TestConnectorsKeepResiliencyFields(ConfigSandbox):
    def test_azure_queries_zones_and_keeps_only_the_selected_fields(self):
        self.assertIn("zones", RESOURCE_GRAPH_QUERY)
        connector = AzureConnector(MagicMock(), "sub-1234567890")
        connector.fetch_data = lambda: [
            {
                "id": ARM_DB,
                "name": "db",
                "type": "microsoft.documentdb/databaseaccounts",
                "location": "westeurope",
                "zones": ["1"],
                "properties": {"backupPolicy": {"type": "Continuous"}, "documentEndpoint": "x"},
            },
            {"id": "/r/2", "name": "vm", "location": "westeurope"},
        ]
        resources = [n for n in connector.fetch_resource_tree() if n.depth == 2]
        self.assertEqual(
            resources[0].extra_fields["resiliency"],
            {
                "zones": ["1"],
                "properties": {"backupPolicy": {"type": "Continuous"}},
            },
        )
        self.assertNotIn("resiliency", resources[1].extra_fields)

    def test_gcp_requests_versioned_resources_and_keeps_only_the_selected_fields(self):
        client = MagicMock()
        client.search_all_resources.return_value = [
            SimpleNamespace(
                name=SQL_NAME,
                asset_type="sqladmin.googleapis.com/Instance",
                display_name="orders",
                location="europe-west1",
                labels={},
                versioned_resources=[
                    SimpleNamespace(
                        version="v1",
                        resource={
                            "settings": {"availabilityType": "ZONAL", "tier": "db-custom"},
                            "serverCaCert": {"cert": "x"},
                        },
                    )
                ],
            )
        ]

        def mask(paths: List[str]) -> Tuple[str, Tuple[str, ...]]:
            return ("mask", tuple(paths))

        field_mask = MagicMock(side_effect=mask)
        with patch.object(gcp_module, "field_mask_pb2", SimpleNamespace(FieldMask=field_mask)):
            assets = GCPConnector(client, "p").fetch_data()
        request = client.search_all_resources.call_args.kwargs["request"]
        self.assertIn("versioned_resources", request["read_mask"][1])
        self.assertEqual(assets[0]["resiliency"], {"settings": {"availabilityType": "ZONAL"}})
        connector = GCPConnector(client, "p")
        connector.fetch_data = lambda: assets
        node = [n for n in connector.fetch_resource_tree() if n.depth == 2][0]
        self.assertEqual(
            node.extra_fields["resiliency"], {"settings": {"availabilityType": "ZONAL"}}
        )


class TestDriftCliAndEvidence(unittest.TestCase):
    """ardoq-sync --drift signs resiliency drift into evidence and exits 3 on high drift."""

    def setUp(self):
        for target in ("setup_root_logger", "_publish_read_model"):
            patcher = patch.object(cli, target)
            patcher.start()
            self.addCleanup(patcher.stop)
        loading = patch.object(cli, "_load_config", side_effect=Config.current)
        loading.start()
        self.addCleanup(loading.stop)
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        manifest_path = Path(self.base) / "architecture.json"
        manifest_path.write_text(
            json.dumps(
                model(
                    {"multiZone": True},
                    {"provider": "azure", "resourceId": ARM_DB},
                    element_nfr={"tier": 1},
                )
            ),
            encoding="utf-8",
        )
        (Path(self.base) / "azure_tree_raw.json").write_text(
            json.dumps(
                [
                    azure_node(ARM_DB, "microsoft.documentdb/databaseaccounts", {"zones": ["1"]}),
                ]
            ),
            encoding="utf-8",
        )
        self.config = ConfigValues(
            ARCHITECTURE_AS_CODE_MANIFEST_PATH=str(manifest_path),
            REFERENCE_PATTERNS_PATH=None,
            DBFS_BASE_PATH=self.base,
            STATE_FILE=f"{self.base}/sync_state.json",
            HMAC_SALT_KEY="salt",
            ARDOQ_REFERENCE_TYPE_CONNECTS="Connects",
        )
        self.config.start()
        self.addCleanup(self.config.stop)

    def run_cli(self, *args: Any):
        out = io.StringIO()
        with redirect_stdout(out), self.assertLogs("ardoq_sync.audit", "INFO"):
            code = cli.main(["--drift", *args])
        return code, json.loads(out.getvalue())

    def test_high_resiliency_drift_exits_3_and_is_signed_into_evidence(self):
        code, summary = self.run_cli("--fail-on-drift")
        self.assertEqual(code, cli_arguments.EXIT_DRIFT)
        self.assertEqual(code, 3)
        with open(summary["evidence"], encoding="utf-8") as handle:
            envelope = json.load(handle)
        content = verify_envelope(envelope, signing_key="salt")
        self.assertEqual(content["resiliencyDrift"][0]["kind"], "resiliency_drift")
        self.assertEqual(content["summary"]["resiliencyHigh"], 1)
        with self.assertRaisesRegex(EvidenceError, "signature does not verify"):
            verify_envelope(envelope, signing_key="other-key")

    def test_without_fail_on_drift_the_run_succeeds(self):
        code, summary = self.run_cli()
        self.assertEqual(code, cli.EXIT_OK)
        self.assertEqual(summary["summary"]["resiliency"], 1)

    def test_the_servicenow_tree_in_bronze_is_checked_with_the_inventory(self):
        # The job reads Bronze, not a sync's memory: without the CMDB's tree it
        # reported none of what the sync's own posture reports (ADR 0032).
        (Path(self.base) / "servicenow_tree_raw.json").write_text(
            json.dumps([SERVICENOW_ITEM]), encoding="utf-8"
        )
        code, summary = self.run_cli()
        self.assertEqual(code, cli.EXIT_OK)
        self.assertEqual(summary["summary"]["resiliency"], 2)
        with open(summary["evidence"], encoding="utf-8") as handle:
            content = verify_envelope(json.load(handle), signing_key="salt")
        self.assertIn(
            "servicenow:hardware_end_of_support_date",
            [found["evidenceField"] for found in content["resiliencyDrift"]],
        )

    def test_an_unreadable_pattern_library_fails_the_run(self):
        with (
            setting("REFERENCE_PATTERNS_PATH", f"{self.base}/missing"),
            self.assertLogs("ardoq_sync.main", "ERROR"),
        ):
            self.assertEqual(cli.main(["--drift"]), cli.EXIT_FAILURE)


class TestDriftCliWithAwsAndAzure(unittest.TestCase):
    """ardoq-sync --drift --fail-on-drift over AWS and Azure inventory."""

    def setUp(self):
        for target in ("setup_root_logger", "_publish_read_model"):
            patcher = patch.object(cli, target)
            patcher.start()
            self.addCleanup(patcher.stop)
        loading = patch.object(cli, "_load_config", side_effect=Config.current)
        loading.start()
        self.addCleanup(loading.stop)
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        manifest = Path(self.base) / "architecture.json"
        manifest.write_text(json.dumps(two_database_model()), encoding="utf-8")
        self.config = ConfigValues(
            ARCHITECTURE_AS_CODE_MANIFEST_PATH=str(manifest),
            REFERENCE_PATTERNS_PATH=None,
            DBFS_BASE_PATH=self.base,
            STATE_FILE=f"{self.base}/sync_state.json",
            HMAC_SALT_KEY="salt",
            ARDOQ_REFERENCE_TYPE_CONNECTS="Connects",
        )
        self.config.start()
        self.addCleanup(self.config.stop)

    def write_inventory(self, inventory: Dict[str, Any]):
        for provider, nodes in inventory.items():
            (Path(self.base) / f"{provider}_tree_raw.json").write_text(
                json.dumps(nodes), encoding="utf-8"
            )

    def run_drift(self):
        with redirect_stdout(io.StringIO()) as out, self.assertLogs("ardoq_sync.audit", "INFO"):
            code = cli.main(["--drift", "--fail-on-drift"])
        return code, json.loads(out.getvalue())

    def test_degraded_databases_exit_3(self):
        self.write_inventory(degraded_inventory())
        code, summary = self.run_drift()
        self.assertEqual(code, 3)
        self.assertEqual(summary["summary"]["resiliencyHigh"], 4)

    def test_healthy_databases_exit_0(self):
        self.write_inventory(
            {
                "aws": [
                    aws_node(
                        RDS_ID,
                        {"MultiAZ": True, "StorageEncrypted": True, "BackupRetentionPeriod": 7},
                    )
                ],
                "azure": [
                    azure_node(
                        ARM_STORAGE,
                        "microsoft.storage/storageaccounts",
                        {
                            "zones": ["1", "2"],
                            "properties": {"encryption": {"services": {"blob": {"enabled": True}}}},
                        },
                    )
                ],
            }
        )
        code, summary = self.run_drift()
        self.assertEqual(code, cli.EXIT_OK)
        self.assertEqual(summary["summary"]["resiliency"], 0)


class TestDriftModuleCli(ResiliencyDriftCase):
    def test_the_servicenow_tree_beside_the_inventory_is_checked(self):
        base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        manifest = base / "architecture.json"
        manifest.write_text(
            json.dumps(model({}, {"provider": "azure", "resourceId": ARM_DB})), "utf-8"
        )
        inventory = base / "bronze"
        inventory.mkdir()
        (inventory / "azure_tree_raw.json").write_text(
            json.dumps([azure_node(ARM_DB, "microsoft.documentdb/databaseaccounts", {})]), "utf-8"
        )

        def findings() -> List[str]:
            out = io.StringIO()
            with redirect_stdout(out), self.assertLogs("ardoq_sync.audit", "INFO"):
                self.assertEqual(drift.main([str(manifest), "--inventory", str(inventory)]), 0)
            return [found["property"] for found in json.loads(out.getvalue())["resiliencyDrift"]]

        self.assertEqual(findings(), [])
        (inventory / "servicenow_tree_raw.json").write_text(json.dumps([SERVICENOW_ITEM]), "utf-8")
        self.assertEqual(findings(), ["hardwareSupport"])

    def test_patterns_option_loads_the_library(self):
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        examples = Path(__file__).resolve().parents[1] / "examples"
        out = io.StringIO()
        with redirect_stdout(out), self.assertLogs("ardoq_sync.audit", "INFO"):
            code = drift.main(
                [
                    str(examples / "architecture-repository"),
                    "--inventory",
                    base,
                    "--patterns",
                    str(examples / "reference-architectures"),
                ]
            )
        self.assertEqual(code, 0)
        self.assertIn("resiliencyDrift", json.loads(out.getvalue()))
        with self.assertRaises(SystemExit):
            drift.main(
                [
                    str(examples / "architecture-repository"),
                    "--inventory",
                    base,
                    "--patterns",
                    f"{base}/missing",
                ]
            )


if __name__ == "__main__":
    unittest.main()
