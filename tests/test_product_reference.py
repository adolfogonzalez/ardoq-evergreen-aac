"""The product reference (ADR 0037): the capability library and what it refuses,
the capabilities a resource document shows, the model folded from each pushed
tree, the tree it gives, the connector, the capabilities the AWS and Azure
sources stamp, and the run that builds the reference last or not at all."""

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import patch

from _catalog_doubles import scripted
from _testsupport import ConfigSandbox, FakeFlags, as_mock, make_node
from test_manager import TreeStub, bare_manager

from ardoq_sync.architecture import product_capabilities, product_reference
from ardoq_sync.architecture.product_capabilities import (
    CAPABILITIES_FIELD,
    EMPTY_LIBRARY,
    LOOKED_FOR_FIELD,
    CapabilityLibrary,
    ProductReferenceError,
    library_of,
    load_library,
    parse_product,
    stated_capabilities,
)
from ardoq_sync.architecture.product_reference import ProductReferenceModel
from ardoq_sync.architecture.technology_products import enrich_resource_nodes
from ardoq_sync.config import Config
from ardoq_sync.connectors import azure
from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.azure import AzureConnector
from ardoq_sync.connectors.product_reference import ProductReferenceConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.dog_tag import DogTag
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_PRODUCT_REFERENCE

EXAMPLES = str(Path(__file__).resolve().parents[1] / "examples" / "product-reference-architectures")
BUCKET = "product-aws-s3-bucket"
DATABASES = ["product-aws-rds-db-instance", "product-azure-sql-database"]
ACCOUNT = "product-azure-storage-account"
GOOGLE = ["product-gcp-cloud-sql-instance", "product-gcp-cloud-storage-bucket"]
ORACLE = ["product-oci-autonomous-database", "product-oci-object-storage-bucket"]
VMWARE = ["product-vmware-cluster", "product-vmware-datastore", "product-vmware-virtual-machine"]


def capability(**changes: Any) -> Dict[str, Any]:
    held: Dict[str, Any] = {
        "id": "versioning",
        "name": "Versioning",
        "description": "Keeps every version.",
        "property": "VersioningConfiguration.Status",
        "when": {"equals": "Enabled"},
    }
    held.update(changes)
    return {key: value for key, value in held.items() if value is not ...}


def product(**changes: Any) -> Dict[str, Any]:
    held: Dict[str, Any] = {
        "id": BUCKET,
        "documents": ["https://docs.example.com/bucket"],
        "capabilities": [capability()],
    }
    held.update(changes)
    return {"schemaVersion": 1, "product": held}


def library(*documents: Dict[str, Any]) -> CapabilityLibrary:
    parsed = [parse_product(document, "test.json") for document in documents or (product(),)]
    return CapabilityLibrary({p.product_id: p for p in parsed})


def bucket(name: str, **extra: Any) -> ResourceNode:
    return make_node(
        f"aws#{name}",
        name,
        depth=2,
        source="AWS",
        resource_type="AWS-S3-Bucket",
        extra_fields=extra,
    )


def stamped(*nodes: ResourceNode) -> List[ResourceNode]:
    enrich_resource_nodes(nodes)
    return list(nodes)


class TestLibrary(unittest.TestCase):
    def test_the_example_library_describes_a_product_of_each_cloud_that_reads_capabilities(self):
        held = load_library(EXAMPLES)
        described = [BUCKET, ACCOUNT, *DATABASES, *GOOGLE, *ORACLE, *VMWARE]
        self.assertEqual(sorted(held.products), sorted(described))
        for reference in held.products.values():
            with self.subTest(product=reference.product_id):
                self.assertTrue(reference.documents)
                # vCenter's REST API shows fewer switches than a cloud's document.
                least = 2 if reference.product_id in VMWARE else 5
                self.assertGreaterEqual(len(reference.capabilities), least)

    def test_a_malformed_product_is_refused(self) -> None:
        cases: Dict[str, object] = {
            "not an object": [],
            "another schema": {**product(), "schemaVersion": 2},
            "an unknown key": {**product(), "extra": 1},
            "no product": {"schemaVersion": 1, "product": []},
            "an unknown product key": product(owner="x"),
            "an id that is no slug": product(id="Product S3"),
            "an id that is not text": product(id=7),
            "no capabilities": product(capabilities=[]),
            "capabilities that are no list": product(capabilities={}),
            "a capability that is no object": product(capabilities=["versioning"]),
            "a capability twice": product(capabilities=[capability(), capability()]),
            "an unknown capability key": product(capabilities=[capability(level=3)]),
            "a name too long": product(capabilities=[capability(name="n" * 81)]),
            "a property with a space": product(capabilities=[capability(property="a b")]),
            "a property too deep": product(
                capabilities=[capability(property=".".join("abcdefghi"))]
            ),
            "a second property that is no path": product(
                capabilities=[capability(orProperty="a b")]
            ),
            "a second property that is no text": product(
                capabilities=[capability(orProperty=None)]
            ),
            "a condition that is no word": product(capabilities=[capability(when="absent")]),
            "a condition with another key": product(capabilities=[capability(when={"over": 1})]),
            "a lowest number that is none": product(
                capabilities=[capability(when={"atLeast": True})]
            ),
            "a condition of two words": product(
                capabilities=[capability(when={"atLeast": 1, "equals": 1})]
            ),
            "a condition on a list": product(capabilities=[capability(when={"equals": []})]),
            "no documents": product(documents=[]),
            "documents that are no list": product(documents="https://docs.example.com"),
            "a document that is not https": product(documents=["http://docs.example.com"]),
            "a document with a space": product(documents=["https://docs.example.com/a b"]),
        }
        for label, document in cases.items():
            with self.subTest(label), self.assertRaises(ProductReferenceError):
                parse_product(document, "test.json")

    def test_a_capability_is_in_use_when_its_property_says_so(self) -> None:
        equals = library().products[BUCKET].capabilities[0]
        self.assertEqual(equals.source_property, "VersioningConfiguration.Status")
        self.assertTrue(equals.in_use({"VersioningConfiguration": {"Status": "Enabled"}}))
        for document in (
            {},
            {"VersioningConfiguration": "Enabled"},
            {"VersioningConfiguration": {"Status": "Suspended"}},
        ):
            with self.subTest(document=document):
                self.assertFalse(equals.in_use(document))
        present = parse_product(
            product(capabilities=[capability(when=..., property="Rules")]), "t"
        ).capabilities[0]
        self.assertTrue(present.in_use({"Rules": [{"Id": "expire"}]}))
        self.assertTrue(present.in_use({"Rules": 0}))
        nothing: List[object] = [None, False, "", [], {}]
        for empty in nothing:
            with self.subTest(empty=empty):
                self.assertFalse(present.in_use({"Rules": empty}))

    def test_true_is_not_one(self) -> None:
        flag = parse_product(
            product(capabilities=[capability(when={"equals": True}, property="Locked")]), "t"
        ).capabilities[0]
        self.assertTrue(flag.in_use({"Locked": True}))
        self.assertFalse(flag.in_use({"Locked": 1}))

    def test_a_number_that_is_reached_is_in_use(self) -> None:
        days = parse_product(
            product(capabilities=[capability(when={"atLeast": 1}, property="Days")]), "t"
        ).capabilities[0]
        for held, wanted in ((1, True), (7.5, True), (0, False), (True, False), ("7", False)):
            with self.subTest(held=held):
                self.assertIs(days.in_use({"Days": held}), wanted)
        self.assertFalse(days.in_use({}))

    def test_a_property_the_reader_cannot_be_given_is_not_looked_for(self) -> None:
        held = parse_product(
            product(
                capabilities=[
                    capability(id="known", property="Known"),
                    capability(id="either", property="Known", orProperty="Other.Name"),
                ]
            ),
            "t",
        )
        document = {"Known": "Enabled"}
        only = CapabilityLibrary({BUCKET: held})
        stated = only.stated("AWS", "AWS-S3-Bucket", document, told=lambda path: path[0] == "Known")
        self.assertEqual(stated, {CAPABILITIES_FIELD: ["known"], LOOKED_FOR_FIELD: ["known"]})
        self.assertEqual(only.stated("AWS", "AWS-S3-Bucket", document, told=lambda path: False), {})

    def test_a_resource_of_a_described_product_says_which_capabilities_it_uses(self) -> None:
        held = library()
        document = {"VersioningConfiguration": {"Status": "Enabled"}}
        stated = held.stated("AWS", "AWS-S3-Bucket", document)
        self.assertEqual(stated[CAPABILITIES_FIELD], ["versioning"])
        reference = held.get(BUCKET)
        assert reference is not None
        self.assertEqual(
            stated[LOOKED_FOR_FIELD], [c.capability_id for c in reference.capabilities]
        )
        # A document that says nothing of a capability was read all the same.
        other = held.stated("AWS", "AWS-S3-Bucket", {"BucketName": "b"})
        self.assertEqual(other, {**stated, CAPABILITIES_FIELD: []})
        # One that was not read shows none in use and none missing.
        unreadable: tuple[object, ...] = (None, {}, "text")
        for unread in unreadable:
            self.assertEqual(held.stated("AWS", "AWS-S3-Bucket", unread), {})
        self.assertEqual(held.stated("AWS", "AWS-SQS-Queue", document), {})
        self.assertEqual(held.stated("Jira", "JiraEpic", document), {})
        self.assertEqual(EMPTY_LIBRARY.stated("AWS", "AWS-S3-Bucket", document), {})
        self.assertFalse(EMPTY_LIBRARY)
        self.assertTrue(held)

    def test_a_function_app_is_not_the_web_app_its_type_names(self) -> None:
        held = library(product(id="product-azure-functions"))
        document = {"state": "Running"}
        function_app = held.stated("Azure", "microsoft.web/sites", document, "functionapp,linux")
        self.assertEqual(function_app[CAPABILITIES_FIELD], [])
        self.assertEqual(held.stated("Azure", "microsoft.web/sites", document, "app"), {})

    def test_a_second_property_shows_the_same_capability(self) -> None:
        either = parse_product(
            product(
                capabilities=[
                    capability(property="A.Restore", orProperty="A.Log", when={"equals": True})
                ]
            ),
            "t",
        ).capabilities[0]
        self.assertEqual(either.source_property, "A.Restore or A.Log")
        self.assertTrue(either.in_use({"A": {"Restore": True}}))
        self.assertTrue(either.in_use({"A": {"Restore": False, "Log": True}}))
        self.assertFalse(either.in_use({"A": {"Restore": False}}))
        self.assertFalse(either.in_use({}))

    def test_a_node_takes_both_lists_or_none(self) -> None:
        both = {CAPABILITIES_FIELD: [], LOOKED_FOR_FIELD: ["versioning"]}
        self.assertEqual(stated_capabilities({**both, "name": "b"}), both)
        self.assertEqual(stated_capabilities({CAPABILITIES_FIELD: ["versioning"]}), {})
        self.assertEqual(stated_capabilities({**both, LOOKED_FOR_FIELD: "versioning"}), {})

    def test_a_library_is_whole_or_it_is_refused(self) -> None:
        self.assertIs(library_of(None), EMPTY_LIBRARY)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with self.assertRaises(ProductReferenceError):
                load_library(str(root / "missing"))
            (root / "notes.txt").write_text("not a product")
            (root / "a.json").write_text(json.dumps(product()))
            self.assertEqual(sorted(library_of(folder).products), [BUCKET])
            (root / "b.json").write_text(json.dumps(product()))
            with self.assertRaisesRegex(ProductReferenceError, "another file"):
                load_library(folder)
            (root / "b.json").write_text("{not json")
            with self.assertRaisesRegex(ProductReferenceError, "b.json"):
                load_library(folder)
            (root / "b.json").write_bytes(b" " * (product_capabilities.MAX_FILE_BYTES + 1))
            with self.assertRaisesRegex(ProductReferenceError, "larger"):
                load_library(folder)
            (root / "b.json").unlink()
            with (
                patch.object(product_capabilities, "MAX_PRODUCTS", 0),
                self.assertRaisesRegex(ProductReferenceError, "more than 0"),
            ):
                load_library(folder)


class TestModel(unittest.TestCase):
    def tree(self, model: ProductReferenceModel) -> Dict[str, ResourceNode]:
        return {node.id: node for node in model.tree()}

    def test_instances_are_folded_into_their_product(self) -> None:
        model = ProductReferenceModel(library())
        queue = make_node("aws#q", "orders", depth=2, source="AWS", resource_type="AWS-SQS-Queue")
        first = bucket(
            "b-1",
            region="eu-west-1",
            dog_tag_apm="APM10001",
            dog_tag_trmp="TRMP20001",
            **{CAPABILITIES_FIELD: ["versioning"]},
        )
        first.connections = ["aws#q", "aws#gone"]
        second = bucket(
            "b-2",
            region="us-east-1",
            dog_tag_apm_all=["APM10002", "APM10001"],
            **{CAPABILITIES_FIELD: []},
        )
        second.relationships = [("aws#q", "Notifies")]
        account = make_node("aws-eu-west-1", "eu-west-1", depth=0, source="AWS")
        model.add_tree("AWS", stamped(account, first, second, bucket("b-3"), queue))
        nodes = self.tree(model)
        self.assertEqual(len(model), 2)
        vendor = nodes["product-vendor-amazon-web-services"]
        self.assertEqual((vendor.depth, vendor.resource_type), (0, "ProductVendor"))
        reference = nodes[BUCKET]
        self.assertEqual(
            (reference.name, reference.depth, reference.parent_id, reference.c4_level),
            ("Amazon S3 Bucket", 1, vendor.id, "Context"),
        )
        self.assertEqual(reference.connections, ["product-aws-sqs-queue"])
        extra = reference.extra_fields
        self.assertEqual(
            {
                name: extra[name]
                for name in (
                    "instance_count",
                    "sample_instances",
                    "instance_regions",
                    "application_count",
                    "reference_level",
                    "capabilities_observed_instances",
                    "technology_category",
                )
            },
            {
                "instance_count": 3,
                "sample_instances": ["b-1", "b-2", "b-3"],
                "instance_regions": ["eu-west-1", "us-east-1"],
                "application_count": 2,
                "reference_level": 2,
                "capabilities_observed_instances": 2,
                "technology_category": "Storage",
            },
        )
        self.assertEqual(extra["reference_documents"], ["https://docs.example.com/bucket"])
        versioning = nodes[f"{BUCKET}-capability-versioning"]
        self.assertEqual(
            (versioning.depth, versioning.parent_id, versioning.c4_level, versioning.resource_type),
            (2, BUCKET, "Container", "ProductCapability"),
        )
        self.assertEqual(
            versioning.extra_fields,
            {
                "technology_product_id": BUCKET,
                "capability_in_use": True,
                "instances_in_use": 1,
                "instances_observed": 2,
                "source_property": "VersioningConfiguration.Status",
            },
        )
        queue_reference = nodes["product-aws-sqs-queue"]
        self.assertEqual(queue_reference.extra_fields["reference_level"], 1)
        self.assertNotIn("reference_documents", queue_reference.extra_fields)
        self.assertEqual(
            model.dog_tags(),
            {BUCKET: DogTag(apm=("APM10001", "APM10002"), trmp=("TRMP20001",), raw=("instances",))},
        )
        self.assertEqual(queue_reference.connections, [])

    def test_two_reads_of_one_estate_give_one_tree(self) -> None:
        def built(order: List[str]) -> List[Dict[str, Any]]:
            model = ProductReferenceModel(library())
            model.add_tree("AWS", stamped(*(bucket(name, region="eu-west-1") for name in order)))
            return [vars(node) for node in model.tree()]

        self.assertEqual(
            built(["a", "b", "c", "d", "e", "f"]), built(["f", "e", "d", "c", "b", "a"])
        )

    def test_a_hardware_model_is_a_product_at_level_one(self) -> None:
        model = ProductReferenceModel(library())
        hardware = make_node(
            "sn-model",
            "PowerEdge R770",
            depth=1,
            source="ServiceNow",
            resource_type="HardwareProductModel",
            extra_fields={"vendor": "Dell", "model_number": "R770", "dog_tag_trmp": "TRMP20002"},
        )
        server = make_node("sn-server", "db-host-01", depth=1, source="ServiceNow")
        server.relationships = [("sn-model", "Instance Of")]
        unnamed = make_node(
            "sn-other",
            "Unbranded",
            depth=1,
            source="ServiceNow",
            resource_type="HardwareProductModel",
        )
        application = make_node(
            "sn-app",
            "Payments",
            depth=1,
            source="ServiceNow",
            resource_type="BusinessApplication",
            extra_fields={"technology_product_id": "ignored"},
        )
        model.add_tree("ServiceNow", [hardware, server, unnamed, application])
        nodes = self.tree(model)
        reference = nodes["product-hardware-dell-r770"]
        self.assertEqual(reference.parent_id, "product-vendor-dell")
        self.assertEqual(
            [
                reference.extra_fields[name]
                for name in (
                    "instance_count",
                    "sample_instances",
                    "model_number",
                    "technology_category",
                    "reference_level",
                )
            ],
            [1, ["db-host-01"], "R770", "Hardware", 1],
        )
        self.assertEqual(
            model.dog_tags(),
            {"product-hardware-dell-r770": DogTag(trmp=("TRMP20002",), raw=("instances",))},
        )
        other = nodes["product-hardware-unknown-vendor-unbranded"]
        self.assertEqual(other.extra_fields["instance_count"], 0)
        self.assertIn("no instance", other.description)
        self.assertNotIn("ignored", nodes)

    def test_a_hardware_model_takes_no_capabilities(self) -> None:
        model = ProductReferenceModel(library(product(id="product-hardware-dell-r770")))
        model.add_tree(
            "ServiceNow",
            [
                make_node(
                    "m",
                    "R770",
                    depth=1,
                    source="ServiceNow",
                    resource_type="HardwareProductModel",
                    extra_fields={"vendor": "Dell"},
                )
            ],
        )
        self.assertEqual([node.depth for node in model.tree()], [0, 1])

    def test_the_reference_is_not_read_as_inventory(self) -> None:
        model = ProductReferenceModel(EMPTY_LIBRARY)
        model.add_tree("ProductReference", stamped(bucket("b-1")))
        self.assertEqual(model.tree(), [])

    def test_more_products_than_the_model_holds_are_refused(self) -> None:
        model = ProductReferenceModel(EMPTY_LIBRARY)
        with (
            patch.object(product_reference, "MAX_PRODUCTS", 1),
            self.assertRaises(product_reference.ProductReferenceLimitError),
        ):
            model.add_tree(
                "AWS",
                stamped(
                    bucket("b-1"),
                    make_node("q", "q", depth=2, source="AWS", resource_type="AWS-SQS-Queue"),
                ),
            )


class TestConnector(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.PRODUCT_REFERENCE_ARDOQ_WORKSPACE_ID = "ws-reference"
        Config.PRODUCT_REFERENCE_PATH = EXAMPLES
        self.flags = FakeFlags(**{FF_CONNECTOR_PRODUCT_REFERENCE: True})

    def connector(self) -> ProductReferenceConnector:
        made = ProductReferenceConnector.create(self.flags)
        assert isinstance(made, ProductReferenceConnector)
        return made

    def test_it_is_created_only_with_its_flag_and_its_workspace(self) -> None:
        made = self.connector()
        self.assertEqual(
            (made.source_name, made.get_ardoq_workspace_id(), made.fetch_data()),
            ("ProductReference", "ws-reference", []),
        )
        self.assertIsNone(ProductReferenceConnector.create(FakeFlags()))
        Config.PRODUCT_REFERENCE_ARDOQ_WORKSPACE_ID = None
        self.assertIsNone(ProductReferenceConnector.create(self.flags))

    def test_without_a_library_every_product_is_at_level_one(self) -> None:
        Config.PRODUCT_REFERENCE_PATH = None
        made = self.connector()
        made.observe("AWS", stamped(bucket("b-1", **{CAPABILITIES_FIELD: ["versioning"]})))
        self.assertEqual([node.depth for node in made.fetch_resource_tree()], [0, 1])

    def test_a_library_that_cannot_be_read_stops_the_run(self) -> None:
        Config.PRODUCT_REFERENCE_PATH = "/no/such/folder"
        with self.assertRaises(ProductReferenceError):
            ProductReferenceConnector.create(self.flags)

    def test_it_knows_which_trees_it_was_not_given(self) -> None:
        made = self.connector()
        made.observe("AWS", stamped(bucket("b-1", dog_tag_apm="APM10001")))
        made.observe("ProductReference", [])
        self.assertEqual(made.unobserved(["AWS", "Azure", "ProductReference"]), ["Azure"])
        with self.assertLogs("ardoq_sync.connectors.product_reference", "INFO"):
            tree = made.fetch_resource_tree()
        self.assertEqual(len(tree), 11)
        # The product carries the keys of its instances; its vendor and capabilities none.
        self.assertEqual(
            [node.id for node in tree if node.extra_fields.get("dog_tag_apm")], [BUCKET]
        )
        made.release_run_data()
        self.assertEqual(made.unobserved(["AWS"]), ["AWS"])
        self.assertEqual(made.fetch_resource_tree(), [])

    def test_too_many_products_fail_this_source_and_not_the_tree_it_was_given(self) -> None:
        made = self.connector()
        with (
            patch.object(product_reference, "MAX_PRODUCTS", 0),
            self.assertLogs("ardoq_sync.connectors.product_reference", "ERROR"),
        ):
            made.observe("AWS", stamped(bucket("b-1")))
        with self.assertRaises(APIError):
            made.fetch_resource_tree()
        made.start_run()
        self.assertEqual(made.fetch_resource_tree(), [])


class TestCapabilitiesAreStamped(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.PRODUCT_REFERENCE_PATH = EXAMPLES

    def aws_tree(self) -> Dict[str, ResourceNode]:
        connector = AWSConnector(client=None, region="eu-west-1")
        records: List[Dict[str, Any]] = [
            {
                "TypeName": "AWS::S3::Bucket",
                "Identifier": "logs",
                "Properties": {
                    "BucketName": "logs",
                    "VersioningConfiguration": {"Status": "Enabled"},
                    "LifecycleConfiguration": {"Rules": [{"Id": "expire"}]},
                    "ObjectLockEnabled": False,
                },
            },
            {"TypeName": "AWS::SQS::Queue", "Identifier": "orders", "Properties": {}},
        ]
        return {node.name: node for node in connector.resource_tree_from(records)}

    def test_an_aws_bucket_says_which_capabilities_it_uses(self) -> None:
        nodes = self.aws_tree()
        self.assertEqual(
            nodes["logs"].extra_fields[CAPABILITIES_FIELD], ["versioning", "lifecycle"]
        )
        self.assertNotIn(CAPABILITIES_FIELD, nodes["orders"].extra_fields)

    def test_without_a_library_no_resource_says_anything(self) -> None:
        Config.PRODUCT_REFERENCE_PATH = None
        self.assertNotIn(CAPABILITIES_FIELD, self.aws_tree()["logs"].extra_fields)

    def test_an_azure_storage_account_says_which_capabilities_it_uses(self) -> None:
        resource: Dict[str, Any] = {
            "id": "/subscriptions/s/resourceGroups/rg/providers/microsoft.storage/accounts/a",
            "name": "a",
            "type": "microsoft.storage/storageaccounts",
            "kind": "StorageV2",
            "location": "eastus",
            "resourceGroup": "rg",
            "properties": {
                "supportsHttpsTrafficOnly": True,
                "networkAcls": {"defaultAction": "Deny"},
                "encryption": {"keySource": "Microsoft.Storage"},
                "privateEndpointConnections": [],
            },
        }
        held = load_library(EXAMPLES)
        pruned = azure._pruned(resource, library=held)
        self.assertEqual(pruned[CAPABILITIES_FIELD], ["https-only", "network-rules"])
        self.assertNotIn("networkAcls", pruned["properties"])
        extra = AzureConnector._extra_fields(pruned, resource["id"])
        self.assertEqual(extra[CAPABILITIES_FIELD], ["https-only", "network-rules"])
        self.assertNotIn(CAPABILITIES_FIELD, azure._pruned(resource))
        vault = {**resource, "type": "microsoft.keyvault/vaults", "kind": None}
        self.assertNotIn(CAPABILITIES_FIELD, azure._pruned(vault, library=held))
        self.assertNotIn(CAPABILITIES_FIELD, AzureConnector._extra_fields(vault, "id"))


class TestTheRun(ConfigSandbox):
    """The reference is built after every other tree, from all of them or not at all."""

    def setUp(self) -> None:
        super().setUp()
        Config.PRODUCT_REFERENCE_ARDOQ_WORKSPACE_ID = "ws-reference"
        Config.PRODUCT_REFERENCE_PATH = EXAMPLES
        self.flags = FakeFlags(
            **{FF_CONNECTOR_PRODUCT_REFERENCE: True, "feature.model_aligner.enabled": False}
        )
        made = ProductReferenceConnector.create(self.flags)
        assert isinstance(made, ProductReferenceConnector)
        self.reference = made

    def pushed(self, mgr: Any) -> Dict[str, List[ResourceNode]]:
        return {
            call.args[1]: call.args[0]
            for call in as_mock(mgr.state.ardoq.push_model_tree).call_args_list
        }

    def cloud(self, tree: Optional[Any] = None) -> TreeStub:
        nodes = [bucket("b-1", **{CAPABILITIES_FIELD: ["versioning"]})] if tree is None else tree
        return TreeStub(nodes, name="AWS", workspace="ws-aws")

    def test_the_reference_is_pushed_last_from_the_trees_before_it(self) -> None:
        mgr = bare_manager([self.reference, self.cloud()], self.flags)
        mgr.trees.push_model_trees()
        pushed = self.pushed(mgr)
        self.assertEqual(list(pushed), ["ws-aws", "ws-reference"])
        ids = [node.id for node in pushed["ws-reference"]]
        self.assertEqual(ids[:2], ["product-vendor-amazon-web-services", BUCKET])
        by_id = {node.id: node for node in pushed["ws-reference"]}
        self.assertEqual(
            by_id[f"{BUCKET}-capability-versioning"].extra_fields["instances_in_use"], 1
        )
        # Not classified as a product of its own, and not copied for the canonical model.
        self.assertNotIn(
            "technology_product", by_id[f"{BUCKET}-capability-versioning"].extra_fields
        )
        written = [
            call.args[0] for call in as_mock(mgr.state.store.write_source_raw).call_args_list
        ]
        self.assertEqual(written, ["AWS_tree", "ProductReference_tree"])

    def test_a_second_run_starts_from_nothing(self) -> None:
        mgr = bare_manager([self.reference, self.cloud()], self.flags)
        mgr.trees.push_model_trees()
        mgr.trees.push_model_trees()
        reference = {node.id: node for node in self.pushed(mgr)["ws-reference"]}
        self.assertEqual(reference[BUCKET].extra_fields["instance_count"], 1)

    def test_a_source_that_failed_leaves_the_reference_as_it_was(self) -> None:
        failed = self.cloud(APIError("AWS Fetch Failed: denied"))
        mgr = bare_manager([self.reference, failed], self.flags)
        with self.assertLogs("test.SyncManager", "WARNING") as logs:
            mgr.trees.push_model_trees()
        self.assertEqual(self.pushed(mgr), {})
        self.assertIn("ProductReference", mgr.state.withheld_this_run)
        self.assertTrue(any("Not built this run" in line and "AWS" in line for line in logs.output))

    def test_a_source_left_out_of_the_run_leaves_the_reference_as_it_was(self) -> None:
        mgr = bare_manager([self.reference], self.flags)
        mgr.state.excluded = [self.cloud()]
        with self.assertLogs("test.SyncManager", "WARNING"):
            mgr.trees.push_model_trees()
        self.assertEqual(self.pushed(mgr), {})

    def test_a_source_that_holds_nothing_is_still_a_whole_read(self) -> None:
        mgr = bare_manager([self.reference, self.cloud([])], self.flags)
        with patch("ardoq_sync.sync.manager_trees.ModelAligner") as aligner_cls:
            aligner_cls.return_value.last_source_absent = True
            aligner_cls.return_value.last_withheld = []
            aligner_cls.return_value.last_spared = []
            mgr.trees.push_model_trees()
        self.assertNotIn("ProductReference", mgr.state.withheld_this_run)

    def test_a_read_a_breaker_held_back_is_not_the_estate(self) -> None:
        mgr = bare_manager([self.reference, self.cloud()], self.flags)
        scripted(mgr.state.lifecycle).tripped_sources = frozenset({"AWS"})
        with self.assertLogs("test.SyncManager", "WARNING"):
            mgr.trees.push_model_trees()
        self.assertEqual(list(self.pushed(mgr)), ["ws-aws"])


if __name__ == "__main__":
    unittest.main()
