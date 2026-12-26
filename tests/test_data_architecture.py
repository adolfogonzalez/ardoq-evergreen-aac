"""The data architecture stamps (ADR 0051): the rules file and what it refuses,
what each data store says of its classification, owner and residency, what holds
stores and what an application's stores say together, schema lineage from Unity
Catalog table lineage and how an unreadable lineage degrades, and that nothing
is stamped or requested with the flag off."""

import json
import logging
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from unittest.mock import MagicMock

from _testsupport import ConfigSandbox, FakeFlags, as_mock, every_gated_flag_on
from test_connector_databricks import (
    BASE,
    CATALOGS,
    ROOT,
    SCHEMAS,
    SUMMARIES,
    FakeDatabricks,
)
from test_manager import TreeStub, bare_manager

from ardoq_sync.architecture.ardoq_blueprint import (
    build_blueprint,
    field_sources,
    workspace_requirements,
)
from ardoq_sync.architecture.ardoq_use_cases import (
    BROADCASTS,
    DASHBOARDS,
    EXPECTED_REPORT_NAMES,
    REPORTS,
    SERVICENOW_PRODUCTS,
    USE_CASES,
    VIEWPOINTS,
    use_cases_for,
)
from ardoq_sync.architecture.network_exposure_catalogue import INTERNET_RESOURCE_TYPE
from ardoq_sync.architecture.scorecard import packaged_rule_book
from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.azure import AzureConnector
from ardoq_sync.connectors.azure import _pruned as pruned_azure
from ardoq_sync.connectors.databricks import DatabricksConnector
from ardoq_sync.connectors.gcp import GCPConnector
from ardoq_sync.connectors.gcp_tags import INHERITED_FIELD, ResourceTags
from ardoq_sync.connectors.oci import OCIConnector
from ardoq_sync.data_architecture import model
from ardoq_sync.data_architecture.lineage import (
    MAX_FAILURES,
    MAX_LINEAGE_TABLES,
    read_schema_lineage,
    stamp_lineage,
)
from ardoq_sync.data_architecture.rules import (
    RULES_FILE,
    DataRules,
    DataRulesError,
    default_rules,
    parse_rules,
    read_rules,
    region_of_host,
)
from ardoq_sync.data_architecture.stamps import DataStamp, stamp_data_architecture
from ardoq_sync.default_registries import (
    DEFAULT_ATTRIBUTE_REGISTRY,
    PRODUCT_ATTRIBUTES,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.field_model import WorkspaceFields
from ardoq_sync.models import ResourceNode
from ardoq_sync.registries import RegistryManager
from ardoq_sync.security_findings.catalog import FINDING_TYPE
from ardoq_sync.sync.ardoq_readiness import PRODUCT_FLAGS
from ardoq_sync.sync.gated_defaults import GATED_DEFAULTS, ardoq_settings
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_FEATURE_DATA_ARCHITECTURE

LINEAGE = "/api/2.0/lineage-tracking/table-lineage"
LOG = logging.getLogger("test.data_architecture")
ARCHITECTURE = "ArchitectureAsCode"
ON = {FF_FEATURE_DATA_ARCHITECTURE: True}
# What the mapper may read a registry source from: a field, or a tag's bare key.
flatten = ArdoqModelMapper._flatten_extra_fields


def node(
    node_id: str,
    resource_type: str = "",
    parent: Optional[str] = None,
    name: str = "",
    source_name: str = "AWS",
    **extra: Any,
) -> ResourceNode:
    return ResourceNode(
        id=node_id,
        name=name or node_id,
        depth=0 if parent is None else 2,
        source=source_name,
        parent_id=parent,
        resource_type=resource_type,
        extra_fields=dict(extra),
    )


def bucket(node_id: str, parent: Optional[str] = None, **extra: Any) -> ResourceNode:
    """An object store as the OCI source types it, in the region it states."""
    return node(node_id, "Bucket", parent, source_name="OCI", **extra)


def rules_payload() -> Dict[str, Any]:
    payload: Dict[str, Any] = json.loads(RULES_FILE.read_text(encoding="utf-8"))
    return payload


DATA_BROADCAST_NAMES = frozenset(
    {
        "Application data in several jurisdictions (AWS)",
        "Application data in several jurisdictions (Azure)",
        "Application data in several jurisdictions (Google Cloud)",
        "Application data in several jurisdictions (OCI)",
        "Sensitive data without an owner (AWS)",
        "Sensitive data without an owner (Azure)",
        "Sensitive data without an owner (Databricks)",
        "Sensitive data without an owner (Google Cloud)",
        "Sensitive data without an owner (OCI)",
    }
)


class TestRules(unittest.TestCase):
    def test_the_shipped_rules_name_stores_of_every_cloud_and_catalogue(self) -> None:
        rules = default_rules()
        self.assertIs(rules, default_rules())
        for resource_type, kind in (
            ("AWS::S3::Bucket", "Object storage"),
            ("aws::rds::dbinstance", "Relational database"),
            ("Microsoft.Storage/storageAccounts", "Object storage"),
            ("storage.googleapis.com/Bucket", "Object storage"),
            ("AutonomousDatabase", "Relational database"),
            ("cmdb_ci_db_mssql_instance", "Relational database"),
            ("cmdb_ci_information_object", "Information object"),
            ("DatabricksSchema", "Lakehouse schema"),
            ("CollibraDataset", "Catalogued data set"),
        ):
            with self.subTest(resource_type=resource_type):
                self.assertEqual(rules.store_kind(resource_type), kind)
        for resource_type in ("", "AWS::EC2::Instance", "Buckets", "cmdb_ci_server"):
            with self.subTest(resource_type=resource_type):
                self.assertIsNone(rules.store_kind(resource_type))

    def test_a_region_is_named_whole_and_a_prefix_is_no_place(self) -> None:
        rules = default_rules()
        for location, jurisdiction in (
            ("eu-west-1", "European Union"),
            ("eu-west-2", "United Kingdom"),
            ("eu-west-2a", "United Kingdom"),
            ("europe-west2-a", "United Kingdom"),
            ("europe-west6", "Switzerland"),
            ("europe-west1", "European Union"),
            ("europe-west10", "European Union"),
            ("eu-central-2", "Switzerland"),
            ("eu-zurich-1", "Switzerland"),
            ("eu-jovanovac-1", "Serbia"),
            ("uksouth", "United Kingdom"),
            ("uk-london-1", "United Kingdom"),
            ("East US 2", "United States"),
            ("us-central1", "United States"),
            ("ap-northeast-2", "South Korea"),
            ("ap-east-1", "Hong Kong"),
            ("southeastasia", "Singapore"),
            ("southeastasia3", "Malaysia"),
            ("me-central-1", "United Arab Emirates"),
            ("me-central1", "Qatar"),
        ):
            with self.subTest(location=location):
                self.assertEqual(rules.jurisdiction(location), jurisdiction)
        # A place only Google Cloud names is read on its resources alone.
        for location, jurisdiction in (
            ("US", "United States"),
            ("EU", "European Union"),
            ("NAM4", "United States"),
            ("EUR4", "European Union"),
            ("EUR5", "European Union and United Kingdom"),
            ("EUR7", "European Union and United Kingdom"),
            ("EUR8", "European Union and Switzerland"),
            ("ASIA1", "Japan"),
            ("ASIA", "Several countries in Asia"),
        ):
            with self.subTest(location=location):
                self.assertEqual(rules.jurisdiction(location, "GCP"), jurisdiction)
        # A name that only begins like a region, a region nobody listed, and a
        # region of a number that only begins like another.
        for location in (
            "",
            "  ",
            "mars-north-1",
            "users",
            "usage_metrics",
            "eudatalake",
            "ukraine_ops",
            "europe-sales",
            "eu-newplace-1",
            "eu-west-20",
            "eastusstage",
            "brazilus",
            "cn-north-1",
            "us-",
            "global",
        ):
            with self.subTest(location=location):
                self.assertIsNone(rules.jurisdiction(location))
                self.assertIsNone(rules.jurisdiction(location, "GCP"))

    def test_a_zone_is_one_letter_after_its_region_and_nothing_longer(self) -> None:
        rules = default_rules()
        for zone, jurisdiction in (
            ("us-east-1a", "United States"),
            ("EU-WEST-2A", "United Kingdom"),
            ("europe-west1-b", "European Union"),
            ("northamerica-northeast1-a", "Canada"),
        ):
            with self.subTest(zone=zone):
                self.assertEqual(rules.jurisdiction(zone), jurisdiction)
        # A local zone is named after its parent region and is somewhere else:
        # us-east-1-qro-1a is in Mexico.
        for longer in (
            "us-east-1-qro-1a",
            "us-east-1-bos-1a",
            "af-south-1-los-1a",
            "ap-southeast-2-akl-1a",
            "us-east-1-",
            "us-east-1-anything at all",
            "us-east-1ab",
            "us-east-1-1",
            "europe-west1-bb",
            "westus2-1",
        ):
            with self.subTest(longer=longer):
                self.assertIsNone(rules.jurisdiction(longer))

    def test_a_two_letter_place_is_read_only_on_the_source_that_names_it(self) -> None:
        rules = default_rules()
        for place, jurisdiction in (
            ("ca", "Canada"),
            ("de", "European Union"),
            ("it", "European Union"),
            ("in", "India"),
            ("au", "Australia"),
            ("us", "United States"),
            ("eu", "European Union"),
        ):
            with self.subTest(place=place):
                self.assertEqual(rules.jurisdiction(place, "GCP"), jurisdiction)
                for source in ("", "ServiceNow", "AWS", "Azure", "OCI", "Collibra"):
                    self.assertIsNone(rules.jurisdiction(place, source), source)
                    self.assertIsNone(rules.jurisdiction(place.upper(), source), source)
        # A ServiceNow record whose location reads CA is not in Canada.
        record = node("db", "cmdb_ci_database", source_name="ServiceNow", location="CA")
        stamp_data_architecture([record], rules)
        self.assertEqual(record.extra_fields["data_residency"], "Unknown")
        dataset = node("ds", "bigquery.googleapis.com/Dataset", source_name="GCP", location="CA")
        stamp_data_architecture([dataset], rules)
        self.assertEqual(dataset.extra_fields["data_residency"], "Canada")

    def test_a_type_is_matched_as_its_source_writes_it(self) -> None:
        rules = default_rules()
        for emitted, kind in (
            ("AWS-S3-Bucket", "Object storage"),
            ("AWS::S3::Bucket", "Object storage"),
            ("aws-s3-bucket", "Object storage"),
            ("AWS-RDS-DBInstance", "Relational database"),
            ("AWS-DynamoDB-Table", "NoSQL database"),
            ("microsoft.storage/storageaccounts", "Object storage"),
        ):
            with self.subTest(emitted=emitted):
                self.assertEqual(rules.store_kind(emitted), kind)
        self.assertIsNone(rules.store_kind("AWS-EC2-Instance"))
        self.assertEqual(rules.region_host_property("AWS-S3-Bucket"), "RegionalDomainName")
        self.assertIsNone(rules.region_host_property("AWS-DynamoDB-Table"))

    def test_a_buckets_region_is_read_from_the_end_of_its_host_name(self) -> None:
        for host, region in (
            ("b1.s3.eu-west-2.amazonaws.com", "eu-west-2"),
            ("My.Dotted.Bucket.s3.us-east-2.amazonaws.com", "us-east-2"),
            ("b1.s3.cn-north-1.amazonaws.com.cn", "cn-north-1"),
            ("b1.s3.amazonaws.com", ""),
            ("b1.s3.eu-west-2.example.com", ""),
            ("s3.eu-west-2.amazonaws.com.evil.example", ""),
            ("b1.ec2.eu-west-2.amazonaws.com", ""),
            ("eu-west-2", ""),
            ("", ""),
        ):
            with self.subTest(host=host):
                self.assertEqual(region_of_host(host), region)

    def test_an_owner_is_someone_and_a_region_is_a_type(self) -> None:
        rules = default_rules()
        for value in ("payments", "a@example.com", "Nobody Else", "x", "Team 7", "Nil Patel"):
            self.assertTrue(rules.names_an_owner(value), value)
        for value in ("", " ", "none", "N/A", "TBD", "-", "Unknown", " unassigned "):
            self.assertFalse(rules.names_an_owner(value), value)
        # However it is punctuated or capitalised, and never without a letter.
        for value in (
            "no owner",
            "No-Owner",
            "N.A.",
            "nil",
            "undefined",
            "?",
            "--",
            "not set",
            "NOT_SET",
            "no-one",
            "noone",
            "None.",
            "(none)",
            "0",
            "12345",
            "to be confirmed",
            "changeme",
        ):
            self.assertFalse(rules.names_an_owner(value), value)
        self.assertNotIn("managed_by", rules.owner_fields)
        self.assertTrue(rules.is_region("Region"))
        self.assertTrue(rules.is_region("gcplocation"))
        for resource_type in ("", "DatabricksCatalog", "Compartment", "AvailabilityDomain"):
            self.assertFalse(rules.is_region(resource_type), resource_type)

    def test_a_file_the_stamps_cannot_follow_is_refused(self) -> None:
        def broken(change: Callable[[Dict[str, Any]], object]) -> Dict[str, Any]:
            payload = rules_payload()
            change(payload)
            return payload

        cases: List[Tuple[str, Any]] = [
            ("not an object", []),
            ("another version", broken(lambda p: p.update(version=2))),
            ("no stores", broken(lambda p: p.update(stores={}))),
            ("stores not an object", broken(lambda p: p.update(stores=[]))),
            ("a kind with no type", broken(lambda p: p["stores"].update({"Cache": []}))),
            ("a kind that is no label", broken(lambda p: p["stores"].update({"?": ["X"]}))),
            ("a type that is no name", broken(lambda p: p["stores"].update({"Cache": ["a b"]}))),
            ("a type that is no text", broken(lambda p: p["stores"].update({"Cache": [1]}))),
            (
                "a type of two kinds",
                broken(lambda p: p["stores"].update({"Other": ["AWS::S3::Bucket"]})),
            ),
            (
                "a type named twice",
                broken(lambda p: p["stores"].update({"Other": ["Thing", "thing"]})),
            ),
            ("no classification", broken(lambda p: p.pop("classification"))),
            ("no owner tags", broken(lambda p: p["owner"].pop("tags"))),
            ("no tag fields", broken(lambda p: p.update(tagFields=[]))),
            ("no owner placeholders", broken(lambda p: p["owner"].pop("placeholders"))),
            ("no region types", broken(lambda p: p.pop("regionTypes"))),
            ("no residency", broken(lambda p: p.update(residency=[]))),
            (
                "a region that is a pattern",
                broken(lambda p: p.update(residency=[{"jurisdiction": "EU", "regions": ["eu-*"]}])),
            ),
            (
                "a region in two jurisdictions",
                broken(
                    lambda p: p["residency"].append({"jurisdiction": "Other", "regions": ["us"]})
                ),
            ),
            ("a residency row not an object", broken(lambda p: p.update(residency=["eu"]))),
            (
                "a jurisdiction that is no label",
                broken(lambda p: p.update(residency=[{"jurisdiction": 1, "regions": ["eu"]}])),
            ),
            (
                "a jurisdiction with no region",
                broken(lambda p: p.update(residency=[{"jurisdiction": "EU", "regions": []}])),
            ),
            (
                "a type of two kinds as its source writes it",
                broken(lambda p: p["stores"].update({"Other": ["AWS-S3-Bucket"]})),
            ),
            ("inherited tags not an object", broken(lambda p: p["owner"].update(inheritedTags=[]))),
            (
                "an inherited tag listing that is no name",
                broken(lambda p: p["owner"].update(inheritedTags={"tags": 7})),
            ),
            ("region hosts not an object", broken(lambda p: p.update(regionHosts=["x"]))),
            (
                "a region host type that is no name",
                broken(lambda p: p.update(regionHosts={"a b": "Host"})),
            ),
            ("source regions not an object", broken(lambda p: p.update(sourceRegions=[]))),
            (
                "a source that is no name",
                broken(lambda p: p.update(sourceRegions={"a b": ["us"]})),
            ),
            (
                "a source's region no row lists",
                broken(lambda p: p.update(sourceRegions={"GCP": ["mars"]})),
            ),
            (
                "a global location in a jurisdiction",
                broken(lambda p: p.update(globalLocations=["global", "us"])),
            ),
            ("global locations not a list", broken(lambda p: p.update(globalLocations="global"))),
            (
                "secondary location fields not a list",
                broken(lambda p: p.update(secondaryLocationFields="secondary_location")),
            ),
        ]
        for name, payload in cases:
            with self.subTest(name=name):
                with self.assertRaises(DataRulesError):
                    parse_rules(payload)

    def test_what_the_file_may_leave_out_is_then_not_applied(self) -> None:
        payload = rules_payload()
        for key in ("globalLocations", "regionHosts", "sourceRegions", "secondaryLocationFields"):
            payload.pop(key)
        payload["owner"].pop("inheritedTags")
        rules = parse_rules(payload)
        self.assertFalse(rules.is_global("global"))
        self.assertIsNone(rules.region_host_property("AWS-S3-Bucket"))
        self.assertEqual(rules.jurisdiction("ca", "ServiceNow"), "Canada")
        self.assertEqual(rules.inherited_tags, ())
        self.assertEqual(rules.secondary_location_fields, ())
        geo = node("s", "Microsoft.Storage/storageAccounts", location="uksouth")
        geo.extra_fields["secondary_location"] = "eastus"
        stamp_data_architecture([geo], rules)
        self.assertIsNone(geo.extra_fields["data_secondary_region"])

    def test_an_unreadable_file_is_refused(self) -> None:
        with TemporaryDirectory() as folder:
            missing = Path(folder) / "rules.json"
            with self.assertRaises(DataRulesError):
                read_rules(missing)
            missing.write_text("{", encoding="utf-8")
            with self.assertRaises(DataRulesError):
                read_rules(missing)
            missing.write_text(json.dumps(rules_payload()), encoding="utf-8")
            self.assertIsInstance(read_rules(missing), DataRules)

    def test_an_exact_type_is_tried_before_a_pattern(self) -> None:
        payload = rules_payload()
        payload["stores"] = {"Wide": ["cmdb_ci_db_*"], "Narrow": ["cmdb_ci_db_one"]}
        rules = parse_rules(payload)
        self.assertEqual(rules.store_kind("cmdb_ci_db_one"), "Narrow")
        self.assertEqual(rules.store_kind("cmdb_ci_db_two"), "Wide")


class TestStores(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = default_rules()

    def stamp(self, *nodes: ResourceNode) -> DataStamp:
        return stamp_data_architecture(list(nodes), self.rules)

    def data(self, held: ResourceNode) -> Dict[str, Any]:
        return {key: value for key, value in held.extra_fields.items() if key.startswith("data_")}

    def test_a_tagged_store_says_its_class_owner_and_residency(self) -> None:
        store = bucket(
            "b1",
            tags={"Data-Classification": "Confidential", "Owner": "payments"},
            location="eu-west-2",
        )
        found = self.stamp(store)
        self.assertEqual(found, DataStamp(stores=1, classified=1, owned=1, located=1))
        # Every field of a store is said, with a value or with none.
        self.assertEqual(
            self.data(store),
            {
                "data_store_kind": "Object storage",
                "data_classification_level": "Confidential",
                "data_classification_origin": "tag data-classification",
                "data_owner_status": "Owner named",
                "data_region": "eu-west-2",
                "data_secondary_region": None,
                "data_residency": "United Kingdom",
                "data_attention": "None",
                "data_governance_gaps": None,
                "data_application_spread": None,
                "data_cross_border_flows": None,
            },
        )
        self.assertEqual(set(self.data(store)), set(model.STORE_FIELDS))

    def test_a_bare_store_says_what_is_missing(self) -> None:
        store = bucket("b1")
        self.assertEqual(self.stamp(store), DataStamp(stores=1))
        self.assertEqual(store.extra_fields["data_classification_level"], "Not classified")
        self.assertEqual(store.extra_fields["data_owner_status"], "No owner")
        self.assertEqual(store.extra_fields["data_residency"], "Unknown")
        self.assertEqual(store.extra_fields["data_attention"], "Not classified")
        self.assertEqual(
            store.extra_fields["data_governance_gaps"],
            ["Not classified", "No owner", "Residency unknown"],
        )
        self.assertIsNone(store.extra_fields["data_region"])
        self.assertIsNone(store.extra_fields["data_classification_origin"])

    def test_sensitive_data_without_an_owner_comes_first(self) -> None:
        restricted = bucket("b1", labels={"sensitivity": "restricted"}, location="us-east-1")
        internal = bucket("b2", labels={"classification": "internal"}, location="us-east-1")
        owned = bucket(
            "b3", labels={"classification": "secret"}, owner_email="a@example.com", region="mars"
        )
        self.stamp(restricted, internal, owned)
        self.assertEqual(
            restricted.extra_fields["data_attention"], "Sensitive data without an owner"
        )
        self.assertEqual(restricted.extra_fields["data_classification_level"], "Restricted")
        self.assertEqual(internal.extra_fields["data_attention"], "No owner")
        self.assertEqual(owned.extra_fields["data_attention"], "Residency unknown")
        self.assertEqual(owned.extra_fields["data_region"], "mars")
        self.assertEqual(owned.extra_fields["data_residency"], "Unknown")

    def test_a_field_states_the_class_where_no_tag_does(self) -> None:
        store = node("d1", "CollibraDataset", Data_Sensitivity="Public")
        self.stamp(store)
        self.assertEqual(store.extra_fields["data_classification_level"], "Public")
        self.assertEqual(store.extra_fields["data_classification_origin"], "field Data_Sensitivity")

    def test_a_value_that_names_no_level_is_not_copied(self) -> None:
        store = bucket("b1", tags={"classification": "tier-7 <script>", "sensitivity": ""})
        self.stamp(store)
        self.assertEqual(store.extra_fields["data_classification_level"], "Not classified")
        self.assertEqual(
            store.extra_fields["data_classification_origin"],
            "tag classification (unrecognised value)",
        )
        self.assertNotIn("script", json.dumps(self.data(store)))

    def test_a_value_that_names_no_level_does_not_hide_one_that_does(self) -> None:
        store = bucket("b1", tags={"data-classification": "tbd", "sensitivity": "high"})
        self.stamp(store)
        self.assertEqual(store.extra_fields["data_classification_level"], "Restricted")
        self.assertEqual(store.extra_fields["data_classification_origin"], "tag sensitivity")
        self.assertNotIn("Classification disagrees", store.extra_fields["data_governance_gaps"])

    def test_of_levels_that_disagree_the_most_sensitive_is_believed_and_it_is_said(self) -> None:
        # The first tag the rules list says public; a later one says restricted.
        tagged = bucket(
            "b1",
            tags={"data-classification": "public", "sensitivity": "restricted", "owner": "x"},
            location="eu-west-1",
        )
        # A tag says internal; the source's own field says restricted.
        catalogued = node(
            "d1", "CollibraDataset", Data_Sensitivity="Restricted", tags={"classification": "low"}
        )
        # The same key in two tag sets.
        twice = bucket(
            "b2",
            tags={"classification": "internal"},
            labels={"classification": "confidential"},
            owner_email="a@example.com",
            location="eu-west-1",
        )
        agreed = bucket("b3", tags={"classification": "secret", "sensitivity": "high"})
        self.stamp(tagged, catalogued, twice, agreed)
        self.assertEqual(tagged.extra_fields["data_classification_level"], "Restricted")
        self.assertEqual(
            tagged.extra_fields["data_classification_origin"],
            "tag sensitivity (the highest of 2 levels stated)",
        )
        self.assertEqual(tagged.extra_fields["data_governance_gaps"], ["Classification disagrees"])
        self.assertEqual(tagged.extra_fields["data_attention"], "Classification disagrees")
        self.assertEqual(catalogued.extra_fields["data_classification_level"], "Restricted")
        self.assertEqual(
            catalogued.extra_fields["data_classification_origin"],
            "field Data_Sensitivity (the highest of 2 levels stated)",
        )
        self.assertEqual(
            catalogued.extra_fields["data_attention"], "Sensitive data without an owner"
        )
        self.assertEqual(twice.extra_fields["data_classification_level"], "Confidential")
        self.assertIn("Classification disagrees", twice.extra_fields["data_governance_gaps"])
        # Two words for one level agree.
        self.assertEqual(agreed.extra_fields["data_classification_origin"], "tag classification")
        self.assertNotIn("Classification disagrees", agreed.extra_fields["data_governance_gaps"])

    def test_governed_tags_are_read_where_each_cloud_keeps_them(self) -> None:
        google = node(
            "g",
            "storage.googleapis.com/Bucket",
            labels={},
            resource_manager_tags={"data-classification": "restricted", "owner": "dpo"},
            location="us-central1",
        )
        oracle = node(
            "o",
            "Bucket",
            tags={},
            defined_tags={"Governance": {"Data-Classification": "Confidential", "data-owner": "x"}},
            region="us-ashburn-1",
        )
        # Only one level below a namespace is read.
        deep = node("d", "Bucket", defined_tags={"A": {"B": {"classification": "restricted"}}})
        self.stamp(google, oracle, deep)
        self.assertEqual(google.extra_fields["data_classification_level"], "Restricted")
        self.assertEqual(google.extra_fields["data_attention"], "None")
        self.assertEqual(oracle.extra_fields["data_classification_level"], "Confidential")
        self.assertEqual(oracle.extra_fields["data_owner_status"], "Owner named")
        self.assertEqual(deep.extra_fields["data_classification_level"], "Not classified")

    def test_a_placeholder_names_no_owner(self) -> None:
        empty = bucket("b1", tags={"owner": "none", "classification": "restricted"})
        field = bucket("b2", owner_name="TBD", tags={"steward": "n/a"})
        real = bucket("b3", tags={"owner": "unknown", "data-steward": "records team"})
        self.stamp(empty, field, real)
        self.assertEqual(empty.extra_fields["data_owner_status"], "No owner")
        self.assertEqual(empty.extra_fields["data_attention"], "Sensitive data without an owner")
        self.assertEqual(field.extra_fields["data_owner_status"], "No owner")
        self.assertEqual(real.extra_fields["data_owner_status"], "Owner named")

    def test_what_a_store_says_of_its_own_owner_is_not_overridden_by_an_inherited_tag(
        self,
    ) -> None:
        def google(node_id: str, own: Dict[str, str], inherited: Dict[str, str]) -> ResourceNode:
            return node(
                node_id,
                "storage.googleapis.com/Bucket",
                source_name="GCP",
                labels={key: value for key, value in own.items() if key != "bound"},
                **ResourceTags(
                    {"owner": own["bound"]} if "bound" in own else {}, inherited
                ).fields(),
            )

        placeholder = google("b1", {"owner": "tbd"}, {"owner": "platform"})
        bound = google("b2", {"bound": "N/A"}, {"data-owner": "platform"})
        silent = google("b3", {}, {"owner": "platform"})
        nobody = google("b4", {}, {"owner": "none"})
        stated = google("b5", {"owner": "records"}, {"owner": "tbd"})
        managed = bucket("b6", managed_by="terraform")
        self.stamp(placeholder, bound, silent, nobody, stated, managed)
        self.assertEqual(placeholder.extra_fields["data_owner_status"], "No owner")
        self.assertEqual(bound.extra_fields["data_owner_status"], "No owner")
        self.assertEqual(silent.extra_fields["data_owner_status"], "Owner named")
        self.assertEqual(nobody.extra_fields["data_owner_status"], "No owner")
        self.assertEqual(stated.extra_fields["data_owner_status"], "Owner named")
        # What manages a resource does not answer for its data.
        self.assertEqual(managed.extra_fields["data_owner_status"], "No owner")
        # The listing of inherited keys is the source's, whatever its shape.
        odd = bucket("b7", resource_manager_tags={"owner": "x"}, resource_manager_tags_inherited=7)
        self.stamp(odd)
        self.assertEqual(odd.extra_fields["data_owner_status"], "Owner named")

    def test_a_level_that_is_negated_or_part_of_a_longer_word_states_none(self) -> None:
        for value in (
            "Not Public",
            "not public",
            "non public",
            "non-public",
            "not_public",
            "Not confidential",
            "no restricted data",
            "public-facing",
            "internal-tools",
            "semi-public",
            "unrestricted",
            "Not classified",
        ):
            store = bucket("b1", tags={"classification": value})
            self.stamp(store)
            with self.subTest(value=value):
                self.assertEqual(store.extra_fields["data_classification_level"], "Not classified")
                self.assertEqual(
                    store.extra_fields["data_classification_origin"],
                    "tag classification (unrecognised value)",
                )
                self.assertIn("Not classified", store.extra_fields["data_governance_gaps"])
        for value, level in (
            ("Public", "Public"),
            (" Restricted \n", "Restricted"),
            ("Highly Confidential", "Confidential"),
            ("Internal Use Only", "Internal"),
            ("Not public, confidential", "Confidential"),
        ):
            store = bucket("b1", tags={"classification": value})
            self.stamp(store)
            with self.subTest(value=value):
                self.assertEqual(store.extra_fields["data_classification_level"], level)

    def test_a_level_of_the_resources_of_its_own_type_is_no_store(self) -> None:
        account = node("acct", "AWSAccount")
        level = node("acct#AWS-DynamoDB-Table", "AWS-DynamoDB-Table", "acct")
        bare = [node(f"t{n}", "AWS-DynamoDB-Table", level.id) for n in range(3)]
        public = node("tp", "AWS-DynamoDB-Table", level.id, tags={"classification": "public"})
        found = self.stamp(account, level, *bare, public)
        self.assertEqual(found.stores, 4)
        self.assertNotIn("data_store_kind", level.extra_fields)
        for holder in (account, level):
            self.assertEqual(holder.extra_fields["data_store_count"], 4)
            self.assertEqual(holder.extra_fields["data_stores_not_classified"], 3)
        self.assertNotIn("data_store_count", public.extra_fields)

    def test_global_is_a_place_and_no_jurisdiction(self) -> None:
        subscription = node("sub", "Subscription", source_name="Azure")
        filed = node("sub#global", "Region", "sub", name="global", source_name="Azure")
        kind = "Microsoft.Storage/storageAccounts"
        one = node("s1", kind, "sub#global", name="one", source_name="Azure", dog_tag_apm="APM1")
        two = node("s2", kind, "sub#global", name="two", source_name="Azure", dog_tag_apm="APM1")
        one.connections = ["s2"]
        # A service that says itself that it is global.
        front = node("s3", "Microsoft.Search/searchServices", "sub#global", location="global")
        self.stamp(subscription, filed, one, two, front)
        for store in (one, two):
            # Filed under global for want of a location: nothing is known.
            self.assertEqual(store.extra_fields["data_residency"], "Unknown")
            self.assertIsNone(store.extra_fields["data_region"])
            self.assertIn("Residency unknown", store.extra_fields["data_governance_gaps"])
            self.assertEqual(store.extra_fields["data_application_spread"], "Not all known")
        self.assertEqual(one.extra_fields["data_cross_border_flows"], ["two (Unknown)"])
        self.assertEqual(two.extra_fields["data_cross_border_flows"], ["one (Unknown)"])
        self.assertEqual(front.extra_fields["data_residency"], "Global")
        self.assertEqual(front.extra_fields["data_region"], "global")
        self.assertIn("Residency unknown", front.extra_fields["data_governance_gaps"])
        for holder in (subscription, filed):
            self.assertEqual(holder.extra_fields["data_residency_spread"], "Not all known")
            self.assertIsNone(holder.extra_fields["data_jurisdictions"])
        # Two stores that are both global are not in one jurisdiction either.
        first = bucket("g1", name="first", location="Global", dog_tag_apm="APM2")
        second = bucket("g2", name="second", location="global", dog_tag_apm="APM2")
        first.connections = ["g2"]
        found = self.stamp(first, second)
        self.assertEqual(found.located, 0)
        self.assertEqual(first.extra_fields["data_application_spread"], "Not all known")
        self.assertEqual(first.extra_fields["data_cross_border_flows"], ["second (Global)"])

    def test_tags_that_are_no_text_are_passed_over(self) -> None:
        store = bucket("b1", tags={"owner": 7, 3: "x", "classification": "internal"}, labels="x")
        self.stamp(store)
        self.assertEqual(store.extra_fields["data_owner_status"], "No owner")
        self.assertEqual(store.extra_fields["data_classification_level"], "Internal")

    def test_a_store_without_a_location_takes_its_region_from_above(self) -> None:
        account = node("acct", "AWSAccount")
        region = node("acct-r", "Region", "acct", name="ap-northeast-1")
        named = bucket("b1", "acct-r")
        project = node("proj", "GCPProject")
        located = node("proj-l", "GCPLocation", "proj", name="somewhere", location="europe-west6")
        below = node("b2", "storage.googleapis.com/Bucket", "proj-l")
        # A resource group that states its location, though it is no region.
        group = node("rg", "ResourceGroup", name="users", location="westeurope")
        grouped = node("b4", "Microsoft.Storage/storageAccounts", "rg")
        orphan = bucket("b3", "gone")
        self.stamp(account, region, named, project, located, below, group, grouped, orphan)
        self.assertEqual(named.extra_fields["data_region"], "ap-northeast-1")
        self.assertEqual(named.extra_fields["data_residency"], "Japan")
        self.assertEqual(below.extra_fields["data_residency"], "Switzerland")
        self.assertEqual(grouped.extra_fields["data_residency"], "European Union")
        self.assertEqual(orphan.extra_fields["data_residency"], "Unknown")

    def test_the_name_of_what_is_no_region_is_never_read_as_one(self) -> None:
        for name in ("users", "eudatalake", "ukraine_ops", "global", "us", "europe-west2"):
            workspace = node("w", "DatabricksWorkspace", name="adb-1.azuredatabricks.net")
            catalog = node("c", "DatabricksCatalog", "w", name=name)
            schema = node("s", "DatabricksSchema", "c", name=f"{name}.raw")
            self.stamp(workspace, catalog, schema)
            with self.subTest(name=name):
                for store in (catalog, schema):
                    self.assertEqual(store.extra_fields["data_residency"], "Unknown")
                    self.assertIsNone(store.extra_fields["data_region"])
                    self.assertIn("Residency unknown", store.extra_fields["data_governance_gaps"])
        compartment = node("acct", "Compartment", name="US Sales Account")
        database = node("db", "AutonomousDatabase", "acct")
        domain = node("ad", "AvailabilityDomain", name="global")
        held = node("fs", "FileSystem", "ad")
        self.stamp(compartment, database, domain, held)
        self.assertEqual(database.extra_fields["data_residency"], "Unknown")
        self.assertEqual(held.extra_fields["data_residency"], "Unknown")

    def test_what_holds_stores_says_the_highest_class_and_the_jurisdictions(self) -> None:
        account = node("acct", "AWSAccount")
        dublin = node("r1", "Region", "acct", name="eu-west-1")
        london = node("r2", "Region", "acct", name="eu-west-2")
        empty = node("r3", "Region", "acct", name="us-east-1")
        one = bucket("b1", "r1", tags={"classification": "internal"})
        two = bucket("b2", "r1", tags={"classification": "restricted"})
        three = bucket("b3", "r2")
        self.stamp(account, dublin, london, empty, one, two, three)
        self.assertEqual(
            self.data(account),
            {
                "data_store_count": 3,
                "data_stores_not_classified": 1,
                "data_highest_classification": "Restricted",
                "data_jurisdictions": ["European Union", "United Kingdom"],
                "data_residency_spread": "Several jurisdictions",
            },
        )
        self.assertEqual(set(self.data(account)), set(model.HOLDER_FIELDS))
        self.assertEqual(dublin.extra_fields["data_residency_spread"], "One jurisdiction")
        self.assertEqual(dublin.extra_fields["data_stores_not_classified"], 0)
        self.assertEqual(london.extra_fields["data_highest_classification"], "Not classified")
        self.assertNotIn("data_store_count", empty.extra_fields)
        self.assertNotIn("data_store_count", one.extra_fields)

    def test_a_roll_up_says_how_many_stores_state_no_class(self) -> None:
        account = node("acct", "AWSAccount")
        public = bucket("p", "acct", tags={"classification": "public"}, location="us-east-1")
        bare = [bucket(f"u{n}", "acct", location="us-east-1") for n in range(9)]
        self.stamp(account, public, *bare)
        self.assertEqual(account.extra_fields["data_highest_classification"], "Public")
        self.assertEqual(account.extra_fields["data_store_count"], 10)
        self.assertEqual(account.extra_fields["data_stores_not_classified"], 9)

    def test_every_store_is_counted_once_at_each_level_above_it(self) -> None:
        workspace = node("w", "DatabricksWorkspace")
        catalog = node("c", "DatabricksCatalog", "w", tags={"classification": "confidential"})
        first = node("s1", "DatabricksSchema", "c", tags={"classification": "public"})
        second = node("s2", "DatabricksSchema", "c", location="eu-west-1")
        bare = node("c2", "DatabricksCatalog", "w", location="us-east-1")
        secret = node("s3", "DatabricksSchema", "c2", tags={"classification": "restricted"})
        self.stamp(workspace, catalog, first, second, bare, secret)
        # The catalog counts its schemas and its own class.
        self.assertEqual(catalog.extra_fields["data_store_count"], 2)
        self.assertEqual(catalog.extra_fields["data_stores_not_classified"], 1)
        self.assertEqual(catalog.extra_fields["data_highest_classification"], "Confidential")
        self.assertEqual(catalog.extra_fields["data_jurisdictions"], ["European Union"])
        self.assertEqual(catalog.extra_fields["data_residency_spread"], "Not all known")
        # The workspace counts every store, two catalogs and three schemas, and
        # of those the two that state no classification: the bare catalog and
        # the bare schema.
        self.assertEqual(workspace.extra_fields["data_store_count"], 5)
        self.assertEqual(workspace.extra_fields["data_stores_not_classified"], 2)
        self.assertEqual(workspace.extra_fields["data_highest_classification"], "Restricted")
        self.assertEqual(
            workspace.extra_fields["data_jurisdictions"], ["European Union", "United States"]
        )
        self.assertEqual(workspace.extra_fields["data_residency_spread"], "Several jurisdictions")

    def test_a_finding_and_the_internet_are_never_stores(self) -> None:
        # What the security findings and the network exposure add to a tree
        # (ADR 0048, ADR 0049) says something of a store; it holds no data.
        account = node("a", "Account", location="eu-west-1")
        held = bucket("b", "a", tags={"classification": "restricted", "owner": "Ada"})
        finding = node(
            "f",
            FINDING_TYPE,
            "b",
            tags={"classification": "public"},
            location="us-east-1",
        )
        loose = node("f2", FINDING_TYPE, "a", tags={"classification": "restricted"})
        internet = node("i", INTERNET_RESOURCE_TYPE, "a", tags={"owner": "Ada"})
        found = self.stamp(account, held, finding, loose, internet)
        self.assertEqual(found.stores, 1)
        for added in (finding, loose, internet):
            with self.subTest(node=added.id):
                self.assertIsNone(default_rules().store_kind(added.resource_type))
                self.assertEqual(
                    set(added.extra_fields) & set(model.DATA_ARCHITECTURE_REGISTRY), set()
                )
        # Neither is counted by what holds them, and a finding's own tags and
        # place change nothing the store or its account says.
        self.assertEqual(account.extra_fields["data_store_count"], 1)
        self.assertEqual(account.extra_fields["data_stores_not_classified"], 0)
        self.assertEqual(account.extra_fields["data_highest_classification"], "Restricted")
        self.assertEqual(account.extra_fields["data_jurisdictions"], ["European Union"])
        self.assertEqual(held.extra_fields["data_classification_level"], "Restricted")
        self.assertEqual(held.extra_fields["data_classification_origin"], "tag classification")
        self.assertNotIn("data_store_count", held.extra_fields)

    def test_the_scorecard_fails_a_store_that_states_no_classification(self) -> None:
        # The packaged scoring rule (ADR 0050) reads what the stamp wrote.
        rule = next(held for held in packaged_rule_book().rules if held.id == "SEC-11")
        self.assertEqual((rule.field, rule.pillar), (model.CLASSIFICATION_FIELD, "Security"))
        account = node("a", "Account")
        stated = bucket("b1", "a", tags={"classification": "internal"})
        bare = bucket("b2", "a")
        machine = node("vm", "Instance", "a")
        finding = node("f", FINDING_TYPE, "b2")
        # Before the stamp, as with the flag off, the rule says nothing of any.
        for unread in (account, stated, bare, machine, finding):
            self.assertIsNone(rule.judge(unread))
        self.stamp(account, stated, bare, machine, finding)
        self.assertIs(rule.judge(stated), True)
        self.assertIs(rule.judge(bare), False)
        # What is no store is not assessed: its holder, a machine, a finding.
        for unread in (account, machine, finding):
            with self.subTest(node=unread.id):
                self.assertIsNone(rule.judge(unread))

    def test_a_classified_store_never_hides_the_unclassified_ones_around_it(self) -> None:
        workspace = node("w", "DatabricksWorkspace")
        catalog = node("c", "DatabricksCatalog", "w")
        bare = [node(f"s{n}", "DatabricksSchema", "c") for n in range(49)]
        public = node("sx", "DatabricksSchema", "c", tags={"classification": "public"})
        self.stamp(workspace, catalog, *bare, public)
        # Never one store of which fifty are not classified: both counts are
        # over the same stores.
        self.assertEqual(workspace.extra_fields["data_store_count"], 51)
        self.assertEqual(workspace.extra_fields["data_stores_not_classified"], 50)
        self.assertEqual(workspace.extra_fields["data_highest_classification"], "Public")
        self.assertEqual(catalog.extra_fields["data_store_count"], 50)
        self.assertEqual(catalog.extra_fields["data_stores_not_classified"], 49)
        # Three deep: each level's unclassified stores reach the top once.
        root = node("r", "DatabricksWorkspace")
        outer = node("o", "DatabricksCatalog", "r", tags={"classification": "internal"})
        middle = node("m", "DatabricksSchema", "o")
        inner = node("i", "CollibraDataset", "m")
        self.stamp(root, outer, middle, inner)
        for holder, count, bare_count in ((root, 3, 2), (outer, 2, 2), (middle, 1, 1)):
            self.assertEqual(holder.extra_fields["data_store_count"], count)
            self.assertEqual(holder.extra_fields["data_stores_not_classified"], bare_count)
            self.assertLessEqual(
                holder.extra_fields["data_stores_not_classified"],
                holder.extra_fields["data_store_count"],
            )

    def test_a_store_of_unknown_residency_is_never_counted_as_the_same_place(self) -> None:
        account = node("acct", "AWSAccount")
        known = bucket("b1", "acct", name="a", dog_tag_apm="APM1", location="eu-west-1")
        unknown = bucket("b2", "acct", name="b", dog_tag_apm="APM1", location="cn-north-1")
        known.connections = ["b2"]
        self.stamp(account, known, unknown)
        self.assertEqual(account.extra_fields["data_jurisdictions"], ["European Union"])
        self.assertEqual(account.extra_fields["data_residency_spread"], "Not all known")
        for store in (known, unknown):
            self.assertEqual(store.extra_fields["data_application_spread"], "Not all known")
        self.assertEqual(known.extra_fields["data_cross_border_flows"], ["b (Unknown)"])
        self.assertEqual(unknown.extra_fields["data_cross_border_flows"], ["a (European Union)"])
        # Nothing known at all is not one jurisdiction either.
        lost = node("lost", "AWSAccount")
        first = bucket("b3", "lost", name="c")
        second = bucket("b4", "lost", name="d")
        first.connections = ["b4"]
        self.stamp(lost, first, second)
        self.assertIsNone(lost.extra_fields["data_jurisdictions"])
        self.assertEqual(lost.extra_fields["data_residency_spread"], "Not all known")
        self.assertEqual(first.extra_fields["data_cross_border_flows"], ["d (Unknown)"])
        self.assertEqual(second.extra_fields["data_cross_border_flows"], ["c (Unknown)"])

    def test_an_applications_stores_say_whether_they_are_in_one_jurisdiction(self) -> None:
        here = bucket("b1", dog_tag_apm="APM1", location="us-east-1")
        there = bucket("b2", dog_tag_apm="APM1", location="eu-central-1")
        far = bucket("b6", dog_tag_apm="APM1")
        alone = bucket("b3", dog_tag_apm="APM2", location="us-west-2")
        nowhere = bucket("b4", dog_tag_apm="APM3")
        untagged = bucket("b5", location="us-west-2")
        self.stamp(here, there, far, alone, nowhere, untagged)
        # Two known jurisdictions are several, whatever the third is.
        for store in (here, there, far):
            self.assertEqual(store.extra_fields["data_application_spread"], "Several jurisdictions")
        self.assertEqual(alone.extra_fields["data_application_spread"], "One jurisdiction")
        self.assertEqual(nowhere.extra_fields["data_application_spread"], "Not all known")
        self.assertIsNone(untagged.extra_fields["data_application_spread"])

    def test_a_connection_that_crosses_is_named_on_both_ends(self) -> None:
        source = bucket("b1", name="orders", location="us-east-1")
        abroad = bucket("b2", name="reports", location="eu-west-2")
        home = bucket("b3", name="archive", location="us-west-2")
        machine = node("vm", "AWS::EC2::Instance", location="eu-west-2")
        source.connections = ["b2", "b3", "vm", "missing", "b1"]
        self.stamp(source, abroad, home, machine)
        self.assertEqual(
            source.extra_fields["data_cross_border_flows"], ["reports (United Kingdom)"]
        )
        self.assertEqual(abroad.extra_fields["data_cross_border_flows"], ["orders (United States)"])
        self.assertIsNone(home.extra_fields["data_cross_border_flows"])
        self.assertNotIn("data_cross_border_flows", machine.extra_fields)

    def test_a_tag_named_like_a_field_never_supplies_it(self) -> None:
        store = bucket(
            "b1",
            tags={"data_residency": "free text", "data_region": "mars", "data_store_count": "9"},
            labels={"data_lineage_status": "Read"},
        )
        machine = node(
            "vm",
            "AWS::EC2::Instance",
            tags={"data_residency": "free text", "team": "x"},
            defined_tags={"ns": {"data_attention": "ignore me"}},
        )
        plain = node("vm2", "AWS::EC2::Instance", tags={"team": "x"})
        self.stamp(store, machine, plain)
        self.assertEqual(store.extra_fields["data_residency"], "Unknown")
        self.assertIsNone(store.extra_fields["data_region"])
        self.assertIsNone(store.extra_fields["data_store_count"])
        self.assertIsNone(store.extra_fields["data_lineage_status"])
        # What the mapper reads for each name is the stamp's, never the tag's.
        for held in (store, machine):
            flat = flatten(held.extra_fields)
            for name in model.DATA_ARCHITECTURE_REGISTRY:
                with self.subTest(node=held.id, name=name):
                    self.assertNotIn(flat.get(name), ("free text", "mars", "9", "Read"))
        self.assertIsNone(machine.extra_fields["data_residency"])
        self.assertNotIn("data_attention", flatten(machine.extra_fields))
        # A node with no such tag is left exactly as it was.
        self.assertEqual(plain.extra_fields, {"tags": {"team": "x"}})

    def test_what_is_no_store_is_left_alone_and_stamping_twice_is_the_same(self) -> None:
        machine = node("vm", "AWS::EC2::Instance", tags={"classification": "restricted"})
        self.assertEqual(self.stamp(machine), DataStamp())
        self.assertEqual(machine.extra_fields, {"tags": {"classification": "restricted"}})
        account = node("acct", "AWSAccount")
        store = bucket("b1", "acct", tags={"classification": "restricted"}, location="us-east-1")
        self.stamp(account, store)
        first = (dict(account.extra_fields), dict(store.extra_fields))
        self.stamp(account, store)
        self.assertEqual((account.extra_fields, store.extra_fields), first)
        store.resource_type = "AWS::EC2::Instance"
        self.stamp(account, store)
        self.assertNotIn("data_store_kind", store.extra_fields)
        self.assertNotIn("data_store_count", account.extra_fields)

    def test_a_parent_chain_that_loops_ends(self) -> None:
        one = bucket("a", "b")
        two = node("b", "DatabricksSchema", "a")
        self.assertEqual(self.stamp(one, two).stores, 2)
        self.assertEqual(one.extra_fields["data_store_count"], 1)


class FakeLineage:
    """Answers table names by catalog and lineage by table; an exception stored
    for either is raised."""

    def __init__(self, tables: Dict[str, Any], lineage: Dict[str, Any]) -> None:
        self.tables = tables
        self.lineage = lineage
        self.asked: List[str] = []

    def read_table_names(self, catalog: str) -> List[str]:
        answer = self.tables[catalog]
        if isinstance(answer, Exception):
            raise answer
        names: List[str] = answer
        return names

    def read_table_lineage(self, table: str) -> Dict[str, Any]:
        self.asked.append(table)
        answer = self.lineage.get(table, {})
        if isinstance(answer, Exception):
            raise answer
        payload: Dict[str, Any] = answer
        return payload


def table(catalog: str, schema: str, name: str = "t") -> Dict[str, Any]:
    return {"tableInfo": {"name": name, "catalog_name": catalog, "schema_name": schema}}


def schema_nodes(*names: str) -> Dict[str, ResourceNode]:
    return {name: node(f"schema-{name}", "DatabricksSchema", name=name) for name in names}


class TestLineage(unittest.TestCase):
    def test_schemas_are_connected_as_their_tables_are(self) -> None:
        # What the live workspace returned: tables, and a volume path among the
        # upstreams, which is no table.
        source = FakeLineage(
            {"main": ["main.silver.clean", "main.gold.fact", "main.bronze.raw", "odd"]},
            {
                "main.silver.clean": {
                    "upstreams": [
                        table("main", "bronze", "raw"),
                        table("main", "silver", "clean"),
                        {"fileInfo": {"path": "/Volumes/main/landing/x/", "securable_name": "v"}},
                    ],
                    "downstreams": [table("main", "gold", "fact"), table("other", "mart")],
                },
                "main.gold.fact": {"upstreams": [table("main", "silver", "clean")]},
            },
        )
        schemas = schema_nodes("main.bronze", "main.silver", "main.gold")
        made = stamp_lineage(schemas, ["main"], source, LOG)
        self.assertEqual(made, 2)
        self.assertEqual(source.asked, ["main.bronze.raw", "main.gold.fact", "main.silver.clean"])
        bronze, silver, gold = (schemas[f"main.{name}"] for name in ("bronze", "silver", "gold"))
        self.assertEqual(bronze.connections, ["schema-main.silver"])
        self.assertEqual(silver.connections, ["schema-main.gold"])
        self.assertEqual(gold.connections, [])
        self.assertEqual(silver.extra_fields["data_lineage_upstream"], ["main.bronze"])
        self.assertEqual(
            silver.extra_fields["data_lineage_downstream"], ["main.gold", "other.mart"]
        )
        self.assertNotIn("data_lineage_upstream", bronze.extra_fields)
        for held in schemas.values():
            self.assertEqual(held.extra_fields["data_lineage_status"], "Read")
        # Each connection is stated as lineage for the canonical model too, and
        # a schema that feeds nothing states none (ADR 0074).
        self.assertEqual(
            bronze.extra_fields["flow_relationships"], [["schema-main.silver", "FEEDS"]]
        )
        self.assertEqual(silver.extra_fields["flow_relationships"], [["schema-main.gold", "FEEDS"]])
        self.assertNotIn("flow_relationships", gold.extra_fields)
        # A second reading adds no connection twice.
        self.assertEqual(stamp_lineage(schemas, ["main"], source, LOG), 0)
        self.assertEqual(silver.connections, ["schema-main.gold"])
        self.assertEqual(silver.extra_fields["flow_relationships"], [["schema-main.gold", "FEEDS"]])

    def test_lineage_that_ended_states_no_flow_and_a_drawn_connection_states_one(self) -> None:
        feeding = FakeLineage(
            {"main": ["main.silver.clean"]},
            {"main.silver.clean": {"downstreams": [table("main", "gold", "fact")]}},
        )
        schemas = schema_nodes("main.silver", "main.gold")
        silver = schemas["main.silver"]
        # The connection was there before the lineage was read: it is lineage still.
        silver.connections.append("schema-main.gold")
        self.assertEqual(stamp_lineage(schemas, ["main"], feeding, LOG), 0)
        self.assertEqual(silver.extra_fields["flow_relationships"], [["schema-main.gold", "FEEDS"]])
        ended = FakeLineage({"main": ["main.silver.clean"]}, {})
        stamp_lineage(schemas, ["main"], ended, LOG)
        self.assertNotIn("flow_relationships", silver.extra_fields)

    def test_an_unreadable_listing_is_not_reported(self) -> None:
        source = FakeLineage({"main": APIError("status 403")}, {})
        schemas = schema_nodes("main.silver")
        with self.assertLogs(LOG, "WARNING") as logs:
            self.assertEqual(stamp_lineage(schemas, ["main"], source, LOG), 0)
        self.assertIn("not reported", "\n".join(logs.output))
        self.assertEqual(
            schemas["main.silver"].extra_fields, {"data_lineage_status": "Not reported"}
        )

    def test_a_first_table_that_cannot_be_read_ends_the_reading(self) -> None:
        source = FakeLineage(
            {"main": ["main.a.t", "main.b.t"]}, {"main.a.t": APIError("status 403")}
        )
        with self.assertLogs(LOG, "WARNING"):
            flows, status = read_schema_lineage(["main"], source, LOG)
        self.assertEqual((flows, status), (set(), "Not reported"))
        self.assertEqual(source.asked, ["main.a.t"])

    def test_a_later_table_that_cannot_be_read_is_passed_over(self) -> None:
        source = FakeLineage(
            {"main": ["main.a.t", "main.b.t", "main.c.t"]},
            {
                "main.a.t": {"downstreams": [table("main", "b")]},
                "main.b.t": APIError("status 404"),
                "main.c.t": {"upstreams": "nonsense"},
            },
        )
        with self.assertLogs(LOG, "WARNING"):
            flows, status = read_schema_lineage(["main"], source, LOG)
        self.assertEqual((flows, status), ({("main.a", "main.b")}, "Partly read"))
        self.assertEqual(len(source.asked), 3)

    def test_repeated_failures_end_the_reading(self) -> None:
        names = [f"main.s.t{index:02d}" for index in range(MAX_FAILURES + 5)]
        failing: Dict[str, Any] = {name: APIError("status 500") for name in names[1:]}
        source = FakeLineage({"main": names}, failing)
        with self.assertLogs(LOG, "WARNING"):
            _, status = read_schema_lineage(["main"], source, LOG)
        self.assertEqual(status, "Partly read")
        self.assertEqual(len(source.asked), 1 + MAX_FAILURES)

    def test_past_the_bound_the_lineage_is_partly_read(self) -> None:
        names = [f"main.s.t{index:04d}" for index in range(MAX_LINEAGE_TABLES + 1)]
        source = FakeLineage({"main": names}, {})
        _, status = read_schema_lineage(["main"], source, LOG)
        self.assertEqual(status, "Partly read")
        self.assertEqual(len(source.asked), MAX_LINEAGE_TABLES)

    def test_a_workspace_with_no_table_is_read(self) -> None:
        source = FakeLineage({"main": []}, {})
        self.assertEqual(read_schema_lineage(["main"], source, LOG), (set(), "Read"))

    def test_rows_that_are_no_table_are_passed_over(self) -> None:
        source = FakeLineage(
            {"main": ["main.a.t"]},
            {
                "main.a.t": {
                    "upstreams": [
                        "text",
                        {"tableInfo": "text"},
                        {"tableInfo": {"catalog_name": "main"}},
                        {"tableInfo": {"catalog_name": "", "schema_name": "b"}},
                        table("main", "z"),
                    ]
                }
            },
        )
        flows, status = read_schema_lineage(["main"], source, LOG)
        self.assertEqual((flows, status), ({("main.z", "main.a")}, "Read"))


class TestDatabricksLineage(unittest.TestCase):
    def tree(self, flags: Any) -> Tuple[FakeDatabricks, Dict[str, ResourceNode]]:
        fake = FakeDatabricks()
        fake.serve(CATALOGS, {"catalogs": [{"name": "main"}]})
        fake.serve(SCHEMAS, {"schemas": [{"name": "silver"}, {"name": "gold"}]})
        fake.serve(
            SUMMARIES,
            {
                "tables": [
                    {"full_name": "main.gold.fact", "table_type": "MANAGED"},
                    {"full_name": "main.silver.clean", "table_type": "MANAGED"},
                ]
            },
        )
        fake.serve(
            LINEAGE,
            {"upstreams": [table("main", "silver", "clean")]},
            {"downstreams": [table("main", "gold", "fact")]},
        )
        connector = DatabricksConnector(fake.session, BASE, fake.credential, flags)
        self.addCleanup(connector.close)
        return fake, {held.id: held for held in connector.fetch_resource_tree()}

    def test_with_the_flag_on_each_table_is_asked_about_once(self) -> None:
        fake, nodes = self.tree(FakeFlags(**ON))
        self.assertEqual(
            fake.params(LINEAGE),
            [
                {"table_name": "main.gold.fact", "include_entity_lineage": "false"},
                {"table_name": "main.silver.clean", "include_entity_lineage": "false"},
            ],
        )
        silver = nodes[f"{ROOT}-schema-main.silver"]
        self.assertEqual(silver.connections, [f"{ROOT}-schema-main.gold"])
        self.assertEqual(silver.extra_fields["data_lineage_status"], "Read")
        self.assertEqual(silver.extra_fields["data_lineage_downstream"], ["main.gold"])

    def test_with_the_flag_off_nothing_is_asked_or_said(self) -> None:
        for flags in (None, FakeFlags()):
            with self.subTest(flags=flags):
                fake, nodes = self.tree(flags)
                self.assertEqual(fake.params(LINEAGE), [])
                silver = nodes[f"{ROOT}-schema-main.silver"]
                self.assertEqual(silver.connections, [])
                self.assertNotIn("data_lineage_status", silver.extra_fields)


class TestRun(ConfigSandbox):
    def run_tree(self, flags: Dict[str, bool]) -> Tuple[Any, ResourceNode]:
        store = bucket("b1", tags={"classification": "restricted"}, location="eu-west-2")
        manager = bare_manager(
            [TreeStub([store], "AWS", workspace="ws-aws")],
            FakeFlags(**{"feature.model_aligner.enabled": False, **flags}),
        )
        manager.trees.push_model_trees()
        return manager, store

    def test_with_the_flag_on_the_pushed_tree_carries_the_stamps(self) -> None:
        with self.assertLogs("test.SyncManager", level="INFO") as logs:
            manager, store = self.run_tree(ON)
        self.assertIn("[AWS] 1 data stores: 1 classified, 0 with an owner", "\n".join(logs.output))
        pushed = as_mock(manager.state.ardoq.push_model_tree).call_args_list
        self.assertEqual(len(pushed), 1)
        self.assertEqual(store.extra_fields["data_attention"], "Sensitive data without an owner")
        self.assertEqual(store.extra_fields["data_residency"], "United Kingdom")

    def test_only_a_source_that_reads_data_stores_is_stamped(self) -> None:
        self.assertNotIn(ARCHITECTURE, model.DATA_STORE_SOURCES)
        declared = node(
            "c1",
            "Database",
            source_name=ARCHITECTURE,
            tags={"classification": "restricted", "data_residency": "free text"},
        )
        manager = bare_manager(
            [TreeStub([declared], ARCHITECTURE, workspace="ws-aac")],
            FakeFlags(**{"feature.model_aligner.enabled": False, **ON}),
        )
        manager.trees.push_model_trees()
        self.assertEqual(as_mock(manager.state.ardoq.push_model_tree).call_count, 1)
        self.assertNotIn("data_store_kind", declared.extra_fields)
        self.assertNotIn("data_classification_level", declared.extra_fields)
        # A tag named like a field is still never published as it.
        self.assertIsNone(declared.extra_fields["data_residency"])
        self.assertEqual(default_rules().store_kind("Database"), "Relational database")

    def test_with_the_flag_off_nothing_is_said(self) -> None:
        manager, store = self.run_tree({})
        self.assertEqual(as_mock(manager.state.ardoq.push_model_tree).call_count, 1)
        self.assertEqual(
            store.extra_fields, {"tags": {"classification": "restricted"}, "location": "eu-west-2"}
        )


class TestConnectorTrees(ConfigSandbox):
    """The stamps on the trees the cloud sources really build."""

    def stamped(self, nodes: List[ResourceNode]) -> Dict[str, ResourceNode]:
        stamp_data_architecture(nodes, default_rules())
        return {held.name: held for held in nodes}

    def named(self, prefix: str) -> List[str]:
        return [
            name
            for types in rules_payload()["stores"].values()
            for name in types
            if name.startswith(prefix)
        ]

    def aws(self, data: List[Dict[str, Any]], region: str = "us-east-1") -> List[ResourceNode]:
        return AWSConnector(MagicMock(), region).resource_tree_from(data)

    def test_every_aws_store_type_is_a_store_as_the_source_emits_it(self) -> None:
        names = self.named("AWS::")
        self.assertGreaterEqual(len(names), 9)
        data: List[Dict[str, Any]] = [
            {"Identifier": f"r{n}", "TypeName": name, "Properties": {}}
            for n, name in enumerate(names)
        ]
        nodes = self.aws(data)
        found = stamp_data_architecture(nodes, default_rules())
        self.assertEqual(found.stores, len(names))
        for held in nodes:
            if held.depth == 2:
                self.assertNotIn("::", held.resource_type)
                self.assertIn("data_store_kind", held.extra_fields, held.resource_type)
            else:
                # The account and each type level hold stores and are none.
                self.assertNotIn("data_store_kind", held.extra_fields, held.resource_type)
                self.assertGreaterEqual(held.extra_fields["data_store_count"], 1)

    def test_an_aws_bucket_is_where_its_own_host_name_says(self) -> None:
        def a_bucket(name: str, **properties: Any) -> Dict[str, Any]:
            return {
                "Identifier": name,
                "TypeName": "AWS::S3::Bucket",
                "Properties": {"BucketName": name, **properties},
            }

        tagged = [{"Key": "classification", "Value": "public"}, {"Key": "owner", "Value": "x"}]
        data: List[Dict[str, Any]] = [
            a_bucket("london", RegionalDomainName="london.s3.eu-west-2.amazonaws.com", Tags=tagged),
            a_bucket("ohio", RegionalDomainName="ohio.s3.us-east-2.amazonaws.com"),
            a_bucket("silent"),
            a_bucket("odd", RegionalDomainName="odd.example.com"),
            {
                "Identifier": "orders",
                "TypeName": "AWS::DynamoDB::Table",
                "Properties": {"TableName": "orders"},
            },
            {"Identifier": "i-1", "TypeName": "AWS::EC2::Instance", "Properties": {}},
        ]
        # Listed by a client of us-east-1, which every node says is its region.
        held = self.stamped(self.aws(data))
        self.assertEqual(held["london"].extra_fields["region"], "us-east-1")
        self.assertEqual(held["london"].extra_fields["data_store_kind"], "Object storage")
        self.assertEqual(held["london"].extra_fields["data_region"], "eu-west-2")
        self.assertEqual(held["london"].extra_fields["data_residency"], "United Kingdom")
        self.assertEqual(held["london"].extra_fields["data_classification_level"], "Public")
        self.assertEqual(held["london"].extra_fields["data_owner_status"], "Owner named")
        self.assertEqual(held["ohio"].extra_fields["data_residency"], "United States")
        for name in ("silent", "odd"):
            # Never the listing client's region.
            self.assertEqual(held[name].extra_fields["data_residency"], "Unknown")
            self.assertIsNone(held[name].extra_fields["data_region"])
            self.assertIn("Residency unknown", held[name].extra_fields["data_governance_gaps"])
        # A table is in the region that listed it.
        self.assertEqual(held["orders"].extra_fields["data_store_kind"], "NoSQL database")
        self.assertEqual(held["orders"].extra_fields["data_residency"], "United States")
        self.assertNotIn("data_store_kind", held["i-1"].extra_fields)
        # The level of buckets is no bucket: it counts them, the bare ones too.
        level = held["AWS-S3-Bucket"]
        self.assertNotIn("data_store_kind", level.extra_fields)
        self.assertEqual(level.extra_fields["data_store_count"], 4)
        self.assertEqual(level.extra_fields["data_stores_not_classified"], 3)
        self.assertEqual(level.extra_fields["data_residency_spread"], "Several jurisdictions")
        account = held["AWS (us-east-1)"]
        self.assertEqual(account.extra_fields["data_store_count"], 5)
        self.assertEqual(account.extra_fields["data_stores_not_classified"], 4)

    def test_every_azure_store_type_is_a_store_as_the_source_emits_it(self) -> None:
        names = self.named("Microsoft.")
        self.assertGreaterEqual(len(names), 10)
        # Resource Graph answers a type in lower case.
        records: List[Dict[str, Any]] = [
            {"id": f"/r/{n}", "name": f"r{n}", "type": name.lower(), "location": "uksouth"}
            for n, name in enumerate(names)
        ]
        records.append({"id": "/r/vm", "name": "vm", "type": "microsoft.compute/virtualmachines"})
        records.append({"id": "/r/nowhere", "name": "nowhere", "type": names[0].lower()})
        records.append(
            {"id": "/r/world", "name": "world", "type": names[0].lower(), "location": "global"}
        )
        held = self.stamped(
            AzureConnector(MagicMock(), "sub-1234567890").resource_tree_from(records)
        )
        for n in range(len(names)):
            self.assertEqual(held[f"r{n}"].extra_fields["data_residency"], "United Kingdom")
        self.assertNotIn("data_store_kind", held["vm"].extra_fields)
        # Without a location the source files it under a level named global.
        self.assertEqual(held["nowhere"].parent_id, held["global"].id)
        self.assertEqual(held["nowhere"].extra_fields["data_residency"], "Unknown")
        self.assertIn("Residency unknown", held["nowhere"].extra_fields["data_governance_gaps"])
        self.assertEqual(held["world"].extra_fields["data_residency"], "Global")
        self.assertEqual(held["global"].extra_fields["data_residency_spread"], "Not all known")
        self.assertEqual(held["uksouth"].extra_fields["data_residency_spread"], "One jurisdiction")

    def test_every_google_store_type_is_a_store_as_the_source_emits_it(self) -> None:
        names = [name for name in self.named("") if ".googleapis.com/" in name]
        self.assertGreaterEqual(len(names), 9)
        assets: List[Dict[str, Any]] = [
            {"name": f"//x/{n}", "displayName": f"r{n}", "assetType": name, "location": "EU"}
            for n, name in enumerate(names)
        ]
        assets.append({"name": "//x/nowhere", "displayName": "nowhere", "assetType": names[0]})
        assets.append(
            {
                "name": "//x/tagged",
                "displayName": "tagged",
                "assetType": names[0],
                "location": "europe-west2-a",
                "labels": {"owner": "tbd"},
                "resourceManagerTags": {
                    "own": {"classification": "confidential"},
                    "inherited": {"owner": "platform", "sensitivity": "public"},
                },
            }
        )
        held = self.stamped(GCPConnector(MagicMock(), "my-project").resource_tree_from(assets))
        for n in range(len(names)):
            self.assertEqual(held[f"r{n}"].extra_fields["data_residency"], "European Union")
        self.assertEqual(held["nowhere"].parent_id, held["global"].id)
        self.assertEqual(held["nowhere"].extra_fields["data_residency"], "Unknown")
        tagged = held["tagged"].extra_fields
        self.assertEqual(tagged[INHERITED_FIELD], ["owner", "sensitivity"])
        self.assertEqual(tagged["data_residency"], "United Kingdom")
        # The label is the bucket's own word; the project's tag does not override it.
        self.assertEqual(tagged["data_owner_status"], "No owner")
        self.assertEqual(tagged["data_classification_level"], "Confidential")
        self.assertIn("Classification disagrees", tagged["data_governance_gaps"])

    def test_every_oci_store_type_is_a_store_as_the_source_emits_it(self) -> None:
        names = [
            "Bucket",
            "AutonomousDatabase",
            "DbSystem",
            "Database",
            "MysqlDbSystem",
            "NoSqlTable",
            "FileSystem",
        ]
        self.assertLessEqual(set(names), set(self.named("")))
        resources: List[Dict[str, Any]] = [
            {"identifier": f"ocid1.x.oc1..{n}", "display_name": f"r{n}", "resource_type": name}
            for n, name in enumerate(names)
        ]
        resources.append(
            {
                "identifier": "ocid1.instance.oc1..vm",
                "display_name": "vm",
                "resource_type": "Instance",
            }
        )
        connector = OCIConnector(MagicMock(), "ocid1.tenancy.oc1..t", region="uk-london-1")
        held = self.stamped(connector.resource_tree_from(resources))
        for n in range(len(names)):
            self.assertEqual(held[f"r{n}"].extra_fields["data_residency"], "United Kingdom")
        self.assertNotIn("data_store_kind", held["vm"].extra_fields)

    def azure_stores(self, *accounts: Dict[str, Any]) -> Dict[str, ResourceNode]:
        """Storage accounts as Resource Graph answers them, through the pruning
        the source does with the stamps on and its own tree builder."""
        records = [
            pruned_azure(
                {
                    "id": f"/r/{account['name']}",
                    "type": "microsoft.storage/storageaccounts",
                    **account,
                },
                secondary=True,
            )
            for account in accounts
        ]
        return self.stamped(
            AzureConnector(MagicMock(), "sub-1234567890").resource_tree_from(records)
        )

    def test_a_geo_redundant_account_with_its_copy_abroad_is_in_both_places(self) -> None:
        held = self.azure_stores(
            {
                "name": "geo",
                "location": "brazilsouth",
                "tags": {"classification": "internal", "owner": "x"},
                "properties": {"secondaryLocation": "southcentralus", "primaryLocation": "x"},
            },
            {"name": "local", "location": "brazilsouth", "properties": {}},
        )
        geo = held["geo"].extra_fields
        self.assertEqual(geo["secondary_location"], "southcentralus")
        self.assertEqual(geo["data_region"], "brazilsouth")
        self.assertEqual(geo["data_secondary_region"], "southcentralus")
        # The store's own residency is where it is; the copy is the gap.
        self.assertEqual(geo["data_residency"], "Brazil")
        self.assertEqual(geo["data_governance_gaps"], ["Replicated to another jurisdiction"])
        self.assertEqual(geo["data_attention"], "Replicated to another jurisdiction")
        # It names no application, and still says it is not in one jurisdiction.
        self.assertNotIn("dog_tag_apm", geo)
        self.assertEqual(geo["data_application_spread"], "Several jurisdictions")
        region = held["brazilsouth"].extra_fields
        self.assertEqual(region["data_residency_spread"], "Several jurisdictions")
        self.assertEqual(region["data_jurisdictions"], ["Brazil", "United States"])
        local = held["local"].extra_fields
        self.assertIsNone(local["data_secondary_region"])
        self.assertNotIn("secondary_location", local)
        self.assertNotIn("Replicated to another jurisdiction", local["data_governance_gaps"])
        self.assertIsNone(local["data_application_spread"])

    def test_a_geo_redundant_account_with_its_copy_at_home_is_in_one_jurisdiction(self) -> None:
        held = self.azure_stores(
            {
                "name": "geo",
                "location": "eastus",
                "tags": {"dog-tag": "APM10001"},
                "properties": {"secondaryLocation": "westus"},
            },
            {"name": "other", "location": "eastus", "properties": {"secondaryLocation": " "}},
        )
        geo = held["geo"].extra_fields
        self.assertEqual(geo["data_secondary_region"], "westus")
        self.assertEqual(geo["data_residency"], "United States")
        self.assertNotIn("Replicated to another jurisdiction", geo["data_governance_gaps"])
        self.assertNotIn("Residency unknown", geo["data_governance_gaps"])
        self.assertEqual(geo["data_application_spread"], "One jurisdiction")
        self.assertEqual(held["eastus"].extra_fields["data_residency_spread"], "One jurisdiction")
        self.assertIsNone(held["other"].extra_fields["data_secondary_region"])

    def test_a_copy_in_a_region_the_rules_do_not_name_is_not_in_one_jurisdiction(self) -> None:
        held = self.azure_stores(
            {
                "name": "geo",
                "location": "uksouth",
                "tags": {"dog-tag": "APM10001"},
                "properties": {"secondaryLocation": "marsnorth"},
            },
            {"name": "peer", "location": "uksouth", "tags": {"dog-tag": "APM10002"}},
        )
        held["peer"].connections = [held["geo"].id]
        self.stamped(list(held.values()))
        geo = held["geo"].extra_fields
        self.assertEqual(geo["data_secondary_region"], "marsnorth")
        self.assertEqual(geo["data_residency"], "United Kingdom")
        self.assertIn("Residency unknown", geo["data_governance_gaps"])
        self.assertNotIn("Replicated to another jurisdiction", geo["data_governance_gaps"])
        self.assertEqual(geo["data_application_spread"], "Not all known")
        self.assertEqual(held["uksouth"].extra_fields["data_residency_spread"], "Not all known")
        # A store connected to it is not known to be in one jurisdiction with it.
        self.assertEqual(
            held["peer"].extra_fields["data_cross_border_flows"], ["geo (United Kingdom)"]
        )
        self.assertEqual(geo["data_cross_border_flows"], ["peer (United Kingdom)"])

    def test_the_other_clouds_do_not_say_where_a_store_is_replicated(self) -> None:
        # A database with a replica in another region, as each provider describes
        # one. No source but Azure keeps where a copy is, so the stamps say the
        # store's own region and nothing of the copy (ADR 0051). When one of them
        # starts to keep it, this fails and the stamps must read it.
        database = {
            "Identifier": "db1",
            "TypeName": "AWS::RDS::DBInstance",
            "Properties": {
                "DBInstanceIdentifier": "db1",
                "ReadReplicaDBInstanceIdentifiers": ["arn:aws:rds:eu-west-1:1:db:copy"],
            },
        }
        instance = {
            "name": "//sqladmin.googleapis.com/projects/p/instances/db2",
            "displayName": "db2",
            "assetType": "sqladmin.googleapis.com/Instance",
            "location": "us-central1",
            "replicaNames": ["db2-copy"],
            "replicaConfiguration": {"failoverTarget": True, "region": "europe-west1"},
        }
        autonomous = {
            "identifier": "ocid1.autonomousdatabase.oc1..a",
            "display_name": "db3",
            "resource_type": "AutonomousDatabase",
            "peer_db_ids": ["ocid1.autonomousdatabase.oc1.eu-frankfurt-1.b"],
        }
        oracle = OCIConnector(MagicMock(), "ocid1.tenancy.oc1..t", region="us-ashburn-1")
        held = {
            **self.stamped(self.aws([database])),
            **self.stamped(GCPConnector(MagicMock(), "my-project").resource_tree_from([instance])),
            **self.stamped(oracle.resource_tree_from([autonomous])),
        }
        for name in ("db1", "db2", "db3"):
            fields = held[name].extra_fields
            kept = json.dumps(fields).lower()
            for word in ("replica", "eu-west-1", "europe-west1", "frankfurt", "peer", "secondary_"):
                self.assertNotIn(word, kept.replace("data_secondary_region", ""), name)
            self.assertEqual(fields["data_residency"], "United States")
            self.assertIsNone(fields["data_secondary_region"])
            self.assertNotIn("Replicated to another jurisdiction", fields["data_governance_gaps"])


class TestPublished(unittest.TestCase):
    """What the mapper sends to Ardoq of a stamped node."""

    NAMES = frozenset(model.DATA_ARCHITECTURE_REGISTRY.values())

    def published(self, held: ResourceNode) -> Dict[str, Any]:
        registry, defaults = RegistryManager.merged_attributes({})
        settings = EngineSettings(attribute_registry=registry, attribute_registry_defaults=defaults)
        mapper = ArdoqModelMapper(settings)
        mapper._fields = WorkspaceFields({"T1": self.NAMES})
        fields = mapper._custom_fields(mapper._build_mapped_fields(held), "T1", "AWS")
        return {name: value for name, value in fields.items() if name in self.NAMES}

    def test_a_tag_named_like_a_field_is_never_published_as_it(self) -> None:
        tags = {"data_residency": "free text from a tag", "data_region": "mars"}
        machine = node("vm", "AWS::EC2::Instance", tags=dict(tags), region="eu-west-1")
        store = bucket("b1", tags=dict(tags), region="eu-west-1")
        stamp_data_architecture([machine, store], default_rules())
        sent = self.published(machine)
        self.assertEqual(set(sent.values()), {None})
        self.assertEqual(self.published(store)["Data_Residency"], "European Union")
        self.assertEqual(self.published(store)["Data_Region"], "eu-west-1")
        for held in (machine, store):
            self.assertNotIn("free text from a tag", self.published(held).values())
            self.assertNotIn("mars", self.published(held).values())

    def test_a_store_publishes_every_field_it_judged_and_empties_the_rest(self) -> None:
        account = node("acct", "AWSAccount")
        store = bucket("b1", "acct", tags={"classification": "internal", "owner": "x"})
        stamp_data_architecture([account, store], default_rules())
        sent = self.published(store)
        self.assertLessEqual(
            {model.DATA_ARCHITECTURE_REGISTRY[name] for name in model.STORE_FIELDS}, set(sent)
        )
        self.assertEqual(sent["Data_Classification_Level"], "Internal")
        self.assertEqual(sent["Data_Governance_Gaps"], ["Residency unknown"])
        # Said with no value, so a value Ardoq held is emptied and none is read
        # from anywhere else.
        for name in ("Data_Region", "Data_Cross_Border_Flows", "Data_Application_Spread"):
            self.assertIsNone(sent[name])
        holder = self.published(account)
        self.assertEqual(holder["Data_Store_Count"], 1)
        self.assertEqual(holder["Data_Stores_Not_Classified"], 0)
        self.assertIsNone(holder["Data_Jurisdictions"])


class TestFlagOff(unittest.TestCase):
    """With the flag off the sync owns none of the feature's fields."""

    NAMES = frozenset(model.DATA_ARCHITECTURE_REGISTRY.values())
    SOURCES = ("AWS", "Azure", "GCP", "OCI", "Databricks", "ServiceNow", "Collibra")

    def full(self) -> EngineSettings:
        registry, defaults = RegistryManager.merged_attributes({})
        return EngineSettings(attribute_registry=registry, attribute_registry_defaults=defaults)

    def owned(self, settings: EngineSettings) -> Set[str]:
        return ArdoqModelMapper.owned_fields(settings).union(
            *(ArdoqModelMapper.default_owned_fields(source, settings) for source in self.SOURCES)
        )

    def sent(self, settings: EngineSettings, held: ResourceNode) -> Dict[str, Any]:
        mapper = ArdoqModelMapper(settings)
        mapper._fields = WorkspaceFields({"T1": self.NAMES})
        return mapper._custom_fields(mapper._build_mapped_fields(held), "T1", "AWS")

    def test_the_gate_names_the_flag_and_every_attribute_once(self) -> None:
        rows = [row for flag, row in GATED_DEFAULTS if flag == FF_FEATURE_DATA_ARCHITECTURE]
        self.assertEqual(len(rows), 1)
        self.assertEqual(set(rows[0]), set(model.DATA_ARCHITECTURE_REGISTRY))
        self.assertEqual(len(rows[0]), 19)
        others = {
            a for flag, row in GATED_DEFAULTS if flag != FF_FEATURE_DATA_ARCHITECTURE for a in row
        }
        self.assertEqual(others & set(rows[0]), set())

    def test_with_the_flag_off_the_sync_neither_writes_nor_empties_the_fields(self) -> None:
        full = self.full()
        self.assertLessEqual(self.NAMES, self.owned(full))
        every = every_gated_flag_on()
        off = ardoq_settings(FakeFlags(**{**every, FF_FEATURE_DATA_ARCHITECTURE: False}), full)
        self.assertEqual(self.owned(off) & self.NAMES, set())
        self.assertEqual(set(off.attribute_registry.values()) & self.NAMES, set())
        # Every other default is left as it was.
        self.assertEqual(self.owned(full) - self.owned(off), set(self.NAMES))
        self.assertEqual(
            set(full.attribute_registry) - set(off.attribute_registry),
            set(model.DATA_ARCHITECTURE_REGISTRY),
        )

    def test_with_the_flag_on_the_settings_are_unchanged(self) -> None:
        full = self.full()
        every = FakeFlags(**every_gated_flag_on())
        self.assertIs(ardoq_settings(every, full), full)
        self.assertLessEqual(self.NAMES, self.owned(ardoq_settings(every, full)))

    def test_with_the_flag_off_a_field_kept_by_hand_is_not_emptied(self) -> None:
        off = ardoq_settings(FakeFlags(), self.full())
        machine = node("vm", "AWS::EC2::Instance", tags={"team": "x"}, region="eu-west-1")
        store = bucket("b1", tags={"classification": "internal"}, region="eu-west-1")
        for held in (machine, store):
            with self.subTest(held=held.name):
                self.assertEqual(set(self.sent(off, held)) & self.NAMES, set())
        # The same node with the defaults in place is emptied: the gate is what
        # leaves the field alone.
        emptied = self.sent(self.full(), machine)
        self.assertIn("Data_Residency", emptied)
        self.assertEqual({emptied[name] for name in self.NAMES & set(emptied)}, {None})

    def test_with_the_flag_off_a_tag_named_like_a_field_is_not_published(self) -> None:
        off = ardoq_settings(FakeFlags(), self.full())
        tags = {"data_residency": "free text from a tag", "data_region": "mars"}
        for held in (
            node("vm", "AWS::EC2::Instance", tags=dict(tags), region="eu-west-1"),
            bucket("b1", tags=dict(tags), region="eu-west-1"),
        ):
            with self.subTest(held=held.name):
                sent = self.sent(off, held)
                self.assertEqual(set(sent) & self.NAMES, set())
                self.assertNotIn("free text from a tag", sent.values())
                self.assertNotIn("mars", sent.values())


class TestArdoq(unittest.TestCase):
    FEATURE_NAMES = (
        *model.DATA_ARCHITECTURE_REGISTRY.values(),
        *(row[0] for row in model.DATA_REPORT_ROWS),
        *(row[0] for row in model.DATA_BROADCAST_ROWS),
        *(row[0] for row in model.DATA_VIEWPOINT_ROWS),
    )

    def test_every_stamp_has_a_field_and_a_source(self) -> None:
        stamped = (*model.STORE_FIELDS, *model.HOLDER_FIELDS, *model.LINEAGE_FIELDS)
        self.assertEqual(set(stamped), set(model.DATA_ARCHITECTURE_REGISTRY))
        self.assertEqual(len(stamped), len(set(stamped)))
        self.assertEqual(len(stamped), 19)
        sources = field_sources()
        for attribute in stamped:
            with self.subTest(attribute=attribute):
                field = DEFAULT_ATTRIBUTE_REGISTRY[attribute]
                self.assertEqual(field, model.DATA_ARCHITECTURE_REGISTRY[attribute])
                self.assertIn("Databricks", sources[field])
                self.assertEqual(PRODUCT_ATTRIBUTES[attribute], (model.DATA_PRODUCT,))
        self.assertEqual(sources["Data_Lineage_Status"], ("Databricks",))
        self.assertEqual(sources["Data_Residency"], model.DATA_STORE_SOURCES)
        self.assertLessEqual(
            set(model.DATA_FIELD_TYPES), set(model.DATA_ARCHITECTURE_REGISTRY.values())
        )

    def test_the_flag_switches_the_product_on(self) -> None:
        self.assertIn((model.DATA_PRODUCT, FF_FEATURE_DATA_ARCHITECTURE), PRODUCT_FLAGS)
        self.assertIn(model.DATA_PRODUCT, SERVICENOW_PRODUCTS)

    def test_the_reports_viewpoints_broadcasts_and_widgets_need_the_product(self) -> None:
        gated = (model.DATA_PRODUCT,)
        reports = {report.name: report for report in REPORTS}
        for name, role, columns, products in model.DATA_REPORT_ROWS:
            with self.subTest(report=name):
                held = reports[name]
                self.assertEqual(
                    (held.workspace, held.columns, held.products), (role, columns, gated)
                )
                self.assertEqual(products, gated)
        self.assertEqual(
            [row[0] for row in model.DATA_REPORT_ROWS],
            [
                "Data Store Governance (AWS)",
                "Data Store Governance (Azure)",
                "Data Store Governance (Google Cloud)",
                "Data Store Governance (OCI)",
                "Data Store Governance (Databricks)",
                "Lakehouse Data Lineage",
            ],
        )
        viewpoints = {viewpoint.name: viewpoint for viewpoint in VIEWPOINTS}
        for viewpoint_row in model.DATA_VIEWPOINT_ROWS:
            self.assertEqual(viewpoints[viewpoint_row[0]].products, gated)
        broadcasts = {broadcast.name: broadcast for broadcast in BROADCASTS}
        self.assertEqual(
            sorted(r[0] for r in model.DATA_BROADCAST_ROWS), sorted(DATA_BROADCAST_NAMES)
        )
        for row in model.DATA_BROADCAST_ROWS:
            with self.subTest(broadcast=row[0]):
                self.assertEqual(broadcasts[row[0]].value, row[5])
                self.assertEqual(broadcasts[row[0]].products, gated)
        values = {row[5] for row in model.DATA_BROADCAST_ROWS}
        self.assertEqual(values, {model.SENSITIVE_UNOWNED, model.SEVERAL_JURISDICTIONS})
        officer = next(board for board in DASHBOARDS if board.name == "CDO Data and AI")
        held_widgets = {(w.workspace, w.field, w.chart) for w in officer.widgets}
        self.assertLessEqual(set(model.DATA_WIDGET_ROWS), held_widgets)

    def test_with_the_flag_off_the_blueprint_and_the_catalogue_name_nothing_of_it(self) -> None:
        bare = build_blueprint()
        text = json.dumps(bare)
        for name in self.FEATURE_NAMES:
            with self.subTest(name=name):
                self.assertNotIn(json.dumps(name), text)
        self.assertFalse(set(EXPECTED_REPORT_NAMES) & {row[0] for row in model.DATA_REPORT_ROWS})
        for requirement in workspace_requirements():
            names = {field.name for field in requirement.fields}
            self.assertFalse(names & set(self.FEATURE_NAMES), requirement.role)
        # The data use case is as it was before the stamps existed.
        (plain,) = [use_case for use_case in use_cases_for(()) if use_case.id == model.UC_DATA]
        self.assertEqual(plain.workspaces, ("collibra", "servicenow"))
        self.assertEqual(plain.reports, ("Data Sensitivity and Lineage",))
        self.assertFalse(set(plain.fields) & set(self.FEATURE_NAMES))
        self.assertEqual(plain, next(u for u in USE_CASES if u.id == model.UC_DATA))

    def test_with_the_flag_on_the_blueprint_gains_only_what_the_stamps_add(self) -> None:
        bare = build_blueprint()
        full = build_blueprint(products=(model.DATA_PRODUCT,))
        added = set(self.FEATURE_NAMES)
        new_reports = [row[0] for row in model.DATA_REPORT_ROWS]
        self.assertEqual(
            [report["name"] for report in full["reports"]],
            [*(report["name"] for report in bare["reports"]), *new_reports],
        )
        for key in ("broadcasts", "viewpoints"):
            with self.subTest(key=key):
                kept = [entry for entry in full[key] if entry["name"] not in added]
                self.assertEqual(kept, bare[key])
        self.assertEqual(len(full["broadcasts"]) - len(bare["broadcasts"]), 9)
        self.assertEqual(len(full["viewpoints"]) - len(bare["viewpoints"]), 2)
        self.assertEqual(full["surveys"], bare["surveys"])
        for role, workspace in full["workspaces"].items():
            with self.subTest(role=role):
                kept_fields = [f for f in workspace["fields"] if f["name"] not in added]
                self.assertEqual({**workspace, "fields": kept_fields}, bare["workspaces"][role])
        carried = {
            role
            for role, workspace in full["workspaces"].items()
            if any(field["name"] == "Data_Residency" for field in workspace["fields"])
        }
        self.assertEqual(
            carried, {"aws", "azure", "gcp", "oci", "databricks", "collibra", "servicenow"}
        )
        for before, after in zip(bare["dashboards"], full["dashboards"], strict=True):
            kept_widgets = [w for w in after["widgets"] if w["field"] not in added]
            self.assertEqual({**after, "widgets": kept_widgets}, before)
        officer = next(d for d in full["dashboards"] if d["name"] == "CDO Data and AI")
        plain_officer = next(d for d in bare["dashboards"] if d["name"] == "CDO Data and AI")
        self.assertEqual(len(officer["widgets"]) - len(plain_officer["widgets"]), 15)
        for before, after in zip(bare["useCases"], full["useCases"], strict=True):
            if after["id"] != model.UC_DATA:
                self.assertEqual(after, before)
                continue
            self.assertEqual(
                after["workspaces"], ["collibra", "servicenow", *model.DATA_USE_CASE_ROLES]
            )
            self.assertEqual(after["reports"], [*before["reports"], *new_reports])
            self.assertEqual(
                after["fields"], [*before["fields"], *model.DATA_ARCHITECTURE_REGISTRY.values()]
            )
            self.assertNotIn("products", after)


if __name__ == "__main__":
    unittest.main()
