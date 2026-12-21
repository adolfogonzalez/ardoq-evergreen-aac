import io
import json
import os
import re
import shlex
import shutil
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import patch

from _lucid_schema import schema_errors
from _testsupport import EXAMPLES, ConfigSandbox

from ardoq_sync.architecture import diagrams, product_diagrams, technology_products
from ardoq_sync.architecture import lucid_import as lucid
from ardoq_sync.architecture.product_diagrams import (
    LABEL_BUILT_FROM,
    LABEL_CONNECTS,
    LABEL_CONTAINS,
    LABEL_THREAT_MODELLED,
    ProductCatalog,
    ProductDiagramError,
    load_all_connector_sources,
    render_product_diagrams,
    synthesize_product_catalog,
)
from ardoq_sync.architecture.technology_products import (
    TECHNOLOGY_FIELDS,
    classify_technology_product,
    declared_region,
    enrich_resource_nodes,
    slug,
)
from ardoq_sync.config import Config
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.run_records import canonical_records
from ardoq_sync.sync.unread_kinds import FOUND_GONE_FIELD


def node(
    node_id: str,
    source: str,
    depth: int,
    resource_type: str,
    parent: Optional[str] = None,
    name: Optional[str] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    return asdict(
        ResourceNode(
            id=node_id,
            name=name or node_id,
            depth=depth,
            source=source,
            parent_id=parent,
            resource_type=resource_type,
            **kwargs,
        )
    )


def vmware_tree() -> List[Dict[str, Any]]:
    return [
        node("vmware-dc-1", "VMware", 0, "VMwareDatacenter", name="DC1"),
        node("vmware-cluster-c8", "VMware", 1, "VMwareCluster", "vmware-dc-1", name="Prod"),
        node(
            "vmware-host-10",
            "VMware",
            2,
            "VMwareESXiHost",
            "vmware-cluster-c8",
            extra_fields={"vmware_id": "host-10", "datacenter": "DC1"},
        ),
        node(
            "vmware-datastore-20",
            "VMware",
            2,
            "VMwareDatastore",
            "vmware-cluster-c8",
            extra_fields={"vmware_id": "datastore-20", "datacenter": "DC1"},
        ),
        *(
            node(
                f"vmware-vm-{n}",
                "VMware",
                2,
                "VMwareVirtualMachine",
                "vmware-cluster-c8",
                name=f"vm-{n:02d}",
                extra_fields={"vmware_id": f"vm-{n}", "datacenter": "DC1"},
                connections=["vmware-host-10", "vmware-datastore-20"],
                known_vulnerabilities=["CVE-2024-0001", "CVE-2024-0002"] if n < 3 else [],
            )
            for n in range(7)
        ),
    ]


def aws_tree() -> List[Dict[str, Any]]:
    return [
        node("aws-us-east-1", "AWS", 0, "AWSAccount", name="AWS (us-east-1)"),
        node("aws-us-east-1#AWS-RDS-DBInstance", "AWS", 1, "AWS-RDS-DBInstance", "aws-us-east-1"),
        node(
            "aws-us-east-1#AWS-RDS-DBInstance#orders-db",
            "AWS",
            2,
            "AWS-RDS-DBInstance",
            "aws-us-east-1#AWS-RDS-DBInstance",
            name="orders-db",
            extra_fields={
                "identifier": "orders-db",
                "region": "us-east-1",
                "properties": {
                    "MultiAZ": True,
                    "StorageEncrypted": False,
                    "BackupRetentionPeriod": 7,
                },
            },
        ),
    ]


def azure_tree() -> List[Dict[str, Any]]:
    return [
        node("sub", "Azure", 0, "Subscription"),
        node("sub#westeurope", "Azure", 1, "Region", "sub", name="westeurope"),
        node(
            "sub#westeurope#a1",
            "Azure",
            2,
            "microsoft.web/sites",
            "sub#westeurope",
            name="orders-fn",
            extra_fields={"azure_id": "/a1", "kind": "functionapp,linux"},
        ),
        node(
            "sub#westeurope#a2",
            "Azure",
            2,
            "microsoft.web/sites",
            "sub#westeurope",
            name="shop-web",
            extra_fields={"azure_id": "/a2", "kind": "app"},
        ),
        node(
            "sub#westeurope#a3",
            "Azure",
            2,
            "microsoft.storage/storageaccounts",
            "sub#westeurope",
            name="logs",
            extra_fields={
                "azure_id": "/a3",
                "resiliency": {"zones": ["1", "2", "3"]},
            },
        ),
    ]


def ace_tree() -> List[Dict[str, Any]]:
    return [
        node("ace-server-1", "IBM_ACE", 0, "IntegrationServer", name="is-01"),
        node("ace-app-1", "IBM_ACE", 1, "ACEApplication", "ace-server-1", name="orders"),
        node("ace-flow-1", "IBM_ACE", 2, "ACEMessageFlow", "ace-app-1", name="route"),
    ]


def inventory() -> Dict[str, List[Dict[str, Any]]]:
    return {
        "VMware": vmware_tree(),
        "AWS": aws_tree(),
        "Azure": azure_tree(),
        "IBM_ACE": ace_tree(),
    }


class TestClassification(unittest.TestCase):
    def product_id(self, record: Any, source: Optional[str] = None) -> Optional[str]:
        product = classify_technology_product(record, source)
        return product.product_id if product else None

    def test_named_products_keep_their_ids_names_and_shapes(self) -> None:
        bucket = classify_technology_product(node("b", "AWS", 2, "AWS-S3-Bucket"))
        assert bucket is not None
        self.assertEqual(bucket.product_id, "product-aws-s3-bucket")
        self.assertEqual(bucket.display_name, "Amazon S3 Bucket")
        self.assertEqual(bucket.vendor, "Amazon Web Services")
        self.assertEqual(bucket.source_system, "AWS")
        self.assertEqual(
            (bucket.category, bucket.c4_shape, bucket.c4_level),
            ("Storage", "ContainerDb", "Container"),
        )
        vm = classify_technology_product(node("v", "VMware", 2, "VMwareVirtualMachine"))
        assert vm is not None
        self.assertEqual(
            (vm.product_id, vm.c4_shape), ("product-vmware-virtual-machine", "Container")
        )

    def test_a_function_app_is_told_from_a_web_app_by_its_kind(self) -> None:
        sites = azure_tree()[2:4]
        self.assertEqual(
            [self.product_id(r) for r in sites],
            ["product-azure-functions", "product-azure-app-service"],
        )

    def test_shallow_tiers_are_context_unless_the_tier_is_the_product(self) -> None:
        cases = {
            "aws type group": (node("g", "AWS", 1, "AWS-S3-Bucket"), None),
            "azure region": (node("r", "Azure", 1, "Region"), None),
            "vmware datacenter": (node("d", "VMware", 0, "VMwareDatacenter"), None),
            "vmware cluster": (node("c", "VMware", 1, "VMwareCluster"), "product-vmware-cluster"),
            "unnamed depth 1": (node("x", "GCP", 1, "compute.googleapis.com/Instance"), None),
            "ace server": (
                node("s", "IBM_ACE", 0, "IntegrationServer"),
                "product-ibm-ace-integration-server",
            ),
            "github repository": (
                node("r", "GitHub", 1, "GitHubRepository"),
                "product-github-repository",
            ),
            "iriusrisk component": (
                node("c", "IriusRisk", 1, "IriusRiskComponent"),
                "product-iriusrisk-component",
            ),
            "kubernetes cluster": (node("k", "Kubernetes", 0, "KubernetesCluster"), None),
            "kubernetes namespace": (node("n", "Kubernetes", 1, "KubernetesNamespace"), None),
            "kubernetes deployment": (
                node("d", "Kubernetes", 2, "KubernetesDeployment"),
                "product-kubernetes-deployment",
            ),
            "kubernetes ingress": (
                node("i", "Kubernetes", 2, "KubernetesIngress"),
                "product-kubernetes-ingress",
            ),
        }
        for label, (record, expected) in cases.items():
            with self.subTest(label):
                self.assertEqual(self.product_id(record), expected)

    def test_people_findings_and_declared_elements_are_not_products(self) -> None:
        for record in (
            node("u", "GitHub", 2, "GitHubUser"),
            node("t", "IriusRisk", 2, "Threat"),
            node("p", "B2Bi", 2, "B2BiTradingPartner"),
            node("e", "ArchitectureAsCode", 2, "Service"),
            node("k", "IriusRiskLibrary", 2, "Threat"),
            node("n", "AWS", 2, ""),
            # A drawn database is a picture of one, not an instance of the product.
            node("d", "Lucidchart", 2, "LucidchartShape", name="PostgreSQL"),
            node("v", "Lucidchart", 3, "AWS-RDS-DBInstance"),
        ):
            with self.subTest(record["id"]):
                self.assertIsNone(self.product_id(record))

    def test_an_unnamed_type_of_an_open_source_falls_back_to_its_type(self) -> None:
        product = classify_technology_product(node("q", "GCP", 2, "sqladmin.googleapis.com/Backup"))
        assert product is not None
        self.assertEqual(product.product_id, "product-gcp-sqladmin-googleapis-com-backup")
        self.assertEqual(product.display_name, "GCP sqladmin.googleapis.com/Backup")
        self.assertEqual((product.category, product.c4_shape), ("Database", "ContainerDb"))
        queue = classify_technology_product(node("q", "OCI", 2, "StreamPool"))
        assert queue is not None
        self.assertEqual(queue.c4_shape, "ContainerQueue")

    def test_a_resource_node_and_a_raw_record_classify_alike(self) -> None:
        as_node = ResourceNode(
            id="v", name="v", depth=2, source="VMware", resource_type="VMwareDatastore"
        )
        self.assertEqual(self.product_id(as_node), "product-vmware-datastore")
        # A raw record names its source through the caller and has no depth.
        self.assertEqual(
            self.product_id({"id": "i", "type": "Bucket"}, "OCI"),
            "product-oci-object-storage-bucket",
        )
        self.assertIsNone(self.product_id("not a record"))

    def test_long_types_get_distinct_bounded_slugs(self) -> None:
        first, second = (
            slug("product-gcp-" + "a" * 90 + "-one"),
            slug("product-gcp-" + "a" * 90 + "-two"),
        )
        self.assertNotEqual(first, second)
        self.assertLessEqual(len(first), technology_products.MAX_SLUG_LENGTH)
        self.assertEqual(slug("Product AWS::S3 Bucket"), "product-aws-s3-bucket")


class TestCatalog(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = synthesize_product_catalog(inventory())
        self.products = self.catalog.products

    def test_instances_are_counted_with_regions_samples_and_cves(self) -> None:
        vm = self.products["product-vmware-virtual-machine"]
        self.assertEqual(vm.instance_count, 7)
        self.assertEqual(vm.regions, {"DC1"})
        self.assertEqual(vm.sample_instances, ["vm-00", "vm-01", "vm-02", "vm-03", "vm-04"])
        self.assertEqual(vm.cves_count, 2)
        self.assertEqual(self.products["product-azure-functions"].regions, {"westeurope"})
        self.assertEqual(self.products["product-aws-rds-db-instance"].regions, {"us-east-1"})
        # A cluster is a product its owner configures, and the context of its hosts.
        self.assertEqual(self.products["product-vmware-cluster"].instance_count, 1)

    def test_observed_resiliency_capabilities_are_kept(self) -> None:
        self.assertEqual(
            self.products["product-aws-rds-db-instance"].resiliency_capabilities,
            {"multiZone", "backupRetentionDays"},
        )
        self.assertEqual(
            self.products["product-azure-storage-account"].resiliency_capabilities, {"multiZone"}
        )
        self.assertEqual(
            self.products["product-vmware-virtual-machine"].resiliency_capabilities, set()
        )

    def test_instance_relationships_roll_up_to_products(self) -> None:
        relationships = self.catalog.relationships
        self.assertEqual(
            relationships[("product-vmware-virtual-machine", "product-vmware-esxi-host")],
            {LABEL_CONNECTS},
        )
        self.assertEqual(
            relationships[("product-ibm-ace-integration-server", "product-ibm-ace-application")],
            {LABEL_CONTAINS},
        )
        self.assertEqual(
            relationships[("product-ibm-ace-application", "product-ibm-ace-message-flow")],
            {LABEL_CONTAINS},
        )
        # Context parents (regions, clusters) and same-product pairs draw nothing.
        self.assertTrue(all(source != target for source, target in relationships))
        self.assertNotIn(
            "product-ibm-ace-integration-server",
            self.products["product-ibm-ace-application"].regions,
        )

    def test_the_catalog_is_independent_of_record_order(self) -> None:
        shuffled = {source: list(reversed(records)) for source, records in inventory().items()}
        self.assertEqual(synthesize_product_catalog(shuffled).to_dict(), self.catalog.to_dict())

    def test_more_products_than_the_limit_fail(self) -> None:
        with patch.object(product_diagrams, "MAX_PRODUCTS", 2):
            with self.assertRaisesRegex(ProductDiagramError, "the limit is 2"):
                synthesize_product_catalog(inventory())


class TestRawExtractions(unittest.TestCase):
    """<source>_raw.json, read when a source staged no tree, is classified by its
    generic identity, name, type and place; links and resiliency come from trees."""

    def test_each_provider_s_raw_records_are_instances(self) -> None:
        catalog = synthesize_product_catalog(
            {
                "AWS": [
                    {"TypeName": "AWS::S3::Bucket", "Identifier": "logs", "Properties": "{}"},
                    {
                        "TypeName": "AWS::RDS::DBInstance",
                        "Identifier": "orders-db",
                        "Properties": json.dumps({"MultiAZ": True, "BackupRetentionPeriod": 7}),
                    },
                ],
                "Azure": [
                    {
                        "id": "/subscriptions/1/sites/fn",
                        "name": "fn",
                        "type": "microsoft.web/sites",
                        "kind": "functionapp,linux",
                        "location": "westeurope",
                        "zones": ["1", "2"],
                    }
                ],
                "GCP": [
                    {
                        "name": "//storage.googleapis.com/b1",
                        "assetType": "storage.googleapis.com/Bucket",
                        "displayName": "b1",
                        "location": "eu",
                    }
                ],
                "OCI": [
                    {
                        "identifier": "ocid1.bucket.1",
                        "resource_type": "Bucket",
                        "display_name": "archive",
                        "availability_domain": "AD-1",
                    },
                    {"identifier": "ocid1.compartment.1", "resource_type": "Compartment"},
                ],
                "IriusRisk": [{"name": "Badger App", "ref": "badger"}],
                "Entrio": [{"entrioID": "e-1", "name": "Acme CRM"}],
            }
        )
        products = catalog.products
        self.assertEqual(products["product-aws-s3-bucket"].instance_names, {"logs"})
        self.assertEqual(products["product-aws-rds-db-instance"].instance_names, {"orders-db"})
        self.assertEqual(products["product-azure-functions"].regions, {"westeurope"})
        self.assertEqual(products["product-gcp-cloud-storage-bucket"].regions, {"eu"})
        self.assertEqual(products["product-oci-object-storage-bucket"].regions, {"AD-1"})
        self.assertEqual(products["product-oci-object-storage-bucket"].instance_names, {"archive"})
        self.assertEqual(len(products), 5)

    def test_raw_records_are_not_parsed_as_their_provider_s_sdk(self) -> None:
        # About 70 lines rebuilt hierarchy, links and resiliency
        # from raw SDK records that the connectors' trees already carry.
        raw: List[Dict[str, Any]] = [
            {"id": "host-10", "kind": "host", "type": "VMwareESXiHost", "name": "esx1"},
            {
                "id": "vm-101",
                "kind": "vm",
                "type": "VMwareVirtualMachine",
                "name": "web",
                "host": "host-10",
            },
        ]
        rds = {
            "TypeName": "AWS::RDS::DBInstance",
            "Identifier": "orders-db",
            "Properties": json.dumps({"MultiAZ": True}),
        }
        catalog = synthesize_product_catalog({"VMware": raw, "AWS": [rds]})
        vm, host = "product-vmware-virtual-machine", "product-vmware-esxi-host"
        self.assertEqual(catalog.products[vm].instance_names, {"web"})
        self.assertNotIn((vm, host), catalog.relationships)
        self.assertEqual(
            catalog.products["product-aws-rds-db-instance"].resiliency_capabilities, set()
        )

    def test_sources_that_share_a_record_id_do_not_overwrite_each_other(self) -> None:
        catalog = synthesize_product_catalog(
            {
                "AWS": [
                    node("n1", "AWS", 0, "AWSAccount", name="AWS (eu)"),
                    node("n2", "AWS", 2, "AWS-S3-Bucket", "n1", name="logs"),
                ],
                "VMware": [
                    node("n1", "VMware", 0, "VMwareDatacenter", name="DC1"),
                    node("n2", "VMware", 2, "VMwareVirtualMachine", "n1", name="web"),
                ],
            }
        )
        self.assertEqual(catalog.products["product-aws-s3-bucket"].instance_count, 1)
        self.assertEqual(catalog.products["product-vmware-virtual-machine"].instance_count, 1)
        # Each parent resolves within its own source.
        self.assertEqual(catalog.products["product-aws-s3-bucket"].regions, {"AWS (eu)"})
        self.assertEqual(catalog.products["product-vmware-virtual-machine"].regions, {"DC1"})

    def test_deduplication_is_scoped_to_a_source_and_its_id(self) -> None:
        def records(source: str, root_type: str, root_name: str, leaf_type: str):
            return [
                node("root", source, 0, root_type, name=root_name),
                node("shared-id-1", source, 2, leaf_type, "root", name=f"{source} leaf"),
            ]

        aws = records("AWS", "AWSAccount", "AWS (eu)", "AWS-S3-Bucket")
        vmware = records("VMware", "VMwareDatacenter", "DC1", "VMwareVirtualMachine")
        # The same record twice in one source is one instance.
        catalog = synthesize_product_catalog({"AWS": aws + aws[1:], "VMware": vmware})
        bucket = catalog.products["product-aws-s3-bucket"]
        machine = catalog.products["product-vmware-virtual-machine"]
        self.assertEqual((bucket.instance_count, machine.instance_count), (1, 1))
        self.assertEqual(
            (bucket.instance_names, machine.instance_names), ({"AWS leaf"}, {"VMware leaf"})
        )
        self.assertEqual((bucket.regions, machine.regions), ({"AWS (eu)"}, {"DC1"}))

    def test_cloudformation_types_match_with_either_separator(self) -> None:
        for resource_type in ("AWS::Lambda::Function", "AWS-Lambda-Function"):
            with self.subTest(resource_type=resource_type):
                product = classify_technology_product(
                    {"TypeName": resource_type, "Identifier": "fn"}, "AWS"
                )
                assert product is not None
                self.assertEqual(product.product_id, "product-aws-lambda-function")


class TestDeclaredRelationships(ConfigSandbox):
    def manifest(self) -> Dict[str, Any]:
        return {
            "schemaVersion": 2,
            "components": [
                {"id": "shop", "name": "Shop", "type": "System", "c4Level": "Context"},
                {
                    "id": "api",
                    "name": "API",
                    "type": "Service",
                    "parentId": "shop",
                    "c4Level": "Container",
                    "repositories": ["acme/shop-api"],
                    "threatModelComponents": [{"project": "shop", "component": "api"}],
                    "relationships": [{"target": "orders-db", "typeId": "Reads from"}],
                },
                {"id": "dc", "name": "DC1", "type": "Env", "c4Level": "DeploymentNode"},
                {
                    "id": "web-vm",
                    "name": "Web VM",
                    "type": "VM",
                    "parentId": "dc",
                    "c4Level": "InfrastructureNode",
                    "runtime": {"provider": "vmware", "resourceId": "VM-1"},
                },
                {
                    "id": "orders-db",
                    "name": "Orders DB",
                    "type": "DB",
                    "parentId": "dc",
                    "c4Level": "InfrastructureNode",
                    "runtime": {"provider": "aws", "resourceId": "orders-db"},
                },
            ],
            "deployments": [{"elementId": "api", "nodeId": "web-vm"}],
        }

    def discovered(self) -> Dict[str, List[Dict[str, Any]]]:
        return {
            **inventory(),
            "GitHub": [
                node("github-org-acme", "GitHub", 0, "GitHubOrganization"),
                node(
                    "github-repo-acme/shop-api", "GitHub", 1, "GitHubRepository", "github-org-acme"
                ),
            ],
            "IriusRisk": [
                node("iriusrisk-project-shop", "IriusRisk", 0, "IriusRiskProject"),
                node(
                    "iriusrisk-component-api",
                    "IriusRisk",
                    1,
                    "IriusRiskComponent",
                    "iriusrisk-project-shop",
                ),
            ],
        }

    def test_a_manifest_relates_the_products_its_elements_run_on(self) -> None:
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        parsed = ArchitectureAsCodeConnector(
            "unused.json", "ws", today=date(2026, 11, 20)
        ).parse_manifest(self.manifest())
        relationships = synthesize_product_catalog(self.discovered(), parsed).relationships
        vm, rds = "product-vmware-virtual-machine", "product-aws-rds-db-instance"
        # The API runs on the bound VM, so its relationship starts at the VM's product.
        self.assertEqual(relationships[(vm, rds)], {"Reads from"})
        self.assertEqual(relationships[(vm, "product-github-repository")], {LABEL_BUILT_FROM})
        self.assertEqual(
            relationships[(vm, "product-iriusrisk-component")], {LABEL_THREAT_MODELLED}
        )

    def test_without_a_manifest_canonical_architecture_records_are_read(self) -> None:
        discovered = self.discovered()
        discovered["ArchitectureAsCode"] = [
            {
                **node("architecture-as-code-host", "ArchitectureAsCode", 1, "VM"),
                "runtime": {"provider": "VMware", "resourceId": "vm-2"},
            },
            {
                **node(
                    "architecture-as-code-app",
                    "ArchitectureAsCode",
                    2,
                    "Service",
                    relationships=[("architecture-as-code-host", "Connects")],
                ),
                "runtime": {"provider": "azure", "resourceId": "/A1"},
                "repositories": ["acme/shop-api"],
            },
        ]
        relationships = synthesize_product_catalog(discovered).relationships
        functions = "product-azure-functions"
        self.assertEqual(relationships[(functions, "product-vmware-virtual-machine")], {"Connects"})
        self.assertEqual(
            relationships[(functions, "product-github-repository")], {LABEL_BUILT_FROM}
        )

    def test_the_synced_tree_relates_its_products_as_the_manifest_does(self) -> None:
        # The tree did not say which node an element runs on, so
        # without the manifest every link a container declared was lost.
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        connector = ArchitectureAsCodeConnector("unused.json", "ws", today=date(2026, 11, 20))
        with patch.object(
            connector, "load_manifest", return_value=connector.parse_manifest(self.manifest())
        ):
            nodes = connector.fetch_resource_tree()
        discovered = self.discovered()
        discovered["ArchitectureAsCode"] = canonical_records(connector, nodes)
        relationships = synthesize_product_catalog(discovered).relationships
        vm, rds = "product-vmware-virtual-machine", "product-aws-rds-db-instance"
        self.assertEqual(relationships[(vm, rds)], {"Reads from"})
        self.assertEqual(relationships[(vm, "product-github-repository")], {LABEL_BUILT_FROM})
        self.assertEqual(
            relationships[(vm, "product-iriusrisk-component")], {LABEL_THREAT_MODELLED}
        )

    def test_only_relationships_between_two_known_products_are_kept(self) -> None:
        catalog = ProductCatalog()
        catalog.relate("a", "a", LABEL_CONNECTS)
        catalog.relate(None, "a", LABEL_CONNECTS)
        self.assertEqual(catalog.relationships, {})
        catalog.relate("a", "b", LABEL_CONNECTS)
        catalog.relate("a", "b", LABEL_CONTAINS)
        self.assertEqual(catalog.relationships, {("a", "b"): {LABEL_CONNECTS, LABEL_CONTAINS}})


class TestRendering(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = synthesize_product_catalog(inventory())
        self.views = render_product_diagrams(self.catalog)

    def test_the_landscape_vendor_focal_and_workspace_files(self) -> None:
        names = set(self.views)
        self.assertIn("c4-products-landscape.mmd", names)
        self.assertIn("products-workspace.dsl", names)
        self.assertIn("products-workspace.lucid", names)
        for vendor in ("amazon-web-services", "microsoft-azure", "vmware", "ibm"):
            self.assertIn(f"c4-products-container-{vendor}.mmd", names)
        for product_id in self.catalog.products:
            self.assertIn(f"c4-product-{product_id.removeprefix('product-')}.mmd", names)

    def test_vendors_whose_names_slug_alike_keep_their_own_views_and_aliases(self) -> None:
        # "Acme Corp" and "Acme Corp." shared one file, and one
        # alias, so a view was overwritten and the workspace declared a name twice.
        catalog = synthesize_product_catalog(inventory())
        first, second = sorted(catalog.products)[:2]
        catalog.products[first].product = replace(
            catalog.products[first].product, vendor="Acme Corp"
        )
        catalog.products[second].product = replace(
            catalog.products[second].product, vendor="Acme Corp."
        )
        views = render_product_diagrams(catalog)
        acme = [name for name in views if name.startswith("c4-products-container-acme-corp")]
        self.assertEqual(len(acme), 2)
        workspace = text_view(views, "products-workspace.dsl")
        aliases = re.findall(r"^\s*(v_\S+) = softwareSystem", workspace, flags=re.MULTILINE)
        self.assertEqual(len(aliases), len(set(aliases)))
        self.assertEqual(catalog.vendor_slugs()["VMware"], "vmware")

    def test_the_landscape_has_a_boundary_per_vendor_and_instance_counts(self) -> None:
        landscape = text_view(self.views, "c4-products-landscape.mmd")
        self.assertTrue(landscape.startswith("C4Context\n%% Generated by"))
        self.assertIn('System_Boundary(v_vmware, "VMware") {', landscape)
        self.assertIn(
            "System(p_product_vmware_virtual_machine, "
            '"VMware Virtual Machine (7 instances)", '
            '"Compute; regions: DC1; 2 CVEs")',
            landscape,
        )
        self.assertIn(
            'SystemDb(p_product_aws_rds_db_instance, "Amazon RDS DB Instance (1 instance)"',
            landscape,
        )
        self.assertIn(
            'Rel(p_product_vmware_virtual_machine, p_product_vmware_esxi_host, "connects to")',
            landscape,
        )

    def test_a_vendor_view_draws_outside_neighbours_as_external(self) -> None:
        catalog = synthesize_product_catalog(
            {
                **inventory(),
                "Ansible": [
                    node("awx-inv", "Ansible", 0, "AWXInventory"),
                    node(
                        "awx-host-1",
                        "Ansible",
                        2,
                        "AWXHost",
                        "awx-inv",
                        connections=["vmware-vm-1"],
                    ),
                ],
            }
        )
        view = text_view(render_product_diagrams(catalog), "c4-products-container-vmware.mmd")
        self.assertIn("Container_Ext(p_product_ansible_managed_host", view)
        self.assertIn("    Container(p_product_vmware_virtual_machine", view)
        self.assertIn("    ContainerDb(p_product_vmware_datastore", view)
        self.assertNotIn("p_product_aws", view)

    def test_a_focal_view_shows_only_its_upstream_and_downstream(self) -> None:
        view = text_view(self.views, "c4-product-ibm-ace-application.mmd")
        self.assertIn("Component_Ext(p_product_ibm_ace_message_flow", view)
        self.assertIn("Container_Ext(p_product_ibm_ace_integration_server", view)
        self.assertIn("%% Sample instances: orders", view)
        rels = [line for line in view.splitlines() if line.startswith("Rel(")]
        self.assertEqual(len(rels), 2)
        self.assertNotIn("vmware", view)

    def test_the_workspace_holds_a_system_per_vendor_and_shape_styles(self) -> None:
        dsl = text_view(self.views, "products-workspace.dsl")
        self.assertTrue(dsl.startswith('workspace "Enterprise Technology Products"'))
        self.assertIn('v_vmware = softwareSystem "VMware"', dsl)
        self.assertIn('"Product,ContainerDb"', dsl)
        self.assertIn('container v_vmware "products-vmware" {', dsl)
        self.assertIn("shape Cylinder", dsl)
        self.assertEqual(dsl.count("{"), dsl.count("}"))

    def test_labels_cannot_break_out_of_their_quotes(self) -> None:
        hostile = node(
            "vmware-vm-x", "VMware", 2, "VMwareVirtualMachine", name='evil") {\nRel(a, b, "x'
        )
        views = render_product_diagrams(
            synthesize_product_catalog({"VMware": [hostile]}), name='Name "quoted"'
        )
        for text in views.values():
            if isinstance(text, bytes):
                continue
            for line in text.splitlines():
                if line.lstrip().startswith(("System", "Container", "Component")):
                    self.assertEqual(line.count('"') % 2, 0, line)
            self.assertNotIn('evil"', text)

    def test_rendering_is_reproducible_and_empty_inventory_renders_nothing(self) -> None:
        self.assertEqual(
            render_product_diagrams(synthesize_product_catalog(inventory())), self.views
        )
        self.assertEqual(render_product_diagrams(ProductCatalog()), {})

    def lucid_document(self) -> Dict[str, Any]:
        package = self.views["products-workspace.lucid"]
        assert isinstance(package, bytes)
        with zipfile.ZipFile(io.BytesIO(package)) as archive:
            self.assertEqual(archive.namelist(), ["document.json"])
            loaded: Dict[str, Any] = json.loads(archive.read("document.json"))
        return loaded

    def test_the_lucid_package_meets_the_pinned_schema(self) -> None:
        document = self.lucid_document()
        self.assertEqual(schema_errors(document), [])
        document["pages"][0]["shapes"][0]["style"]["fontColor"] = "#ffffff"
        self.assertTrue(schema_errors(document))

    def test_the_lucid_package_holds_the_landscape_and_a_page_per_vendor(self) -> None:
        document = self.lucid_document()
        self.assertEqual(sorted(document), ["documentSettings", "pages", "version"])
        titles = [page["title"] for page in document["pages"]]
        vendors = list(self.catalog.by_vendor())
        self.assertEqual(
            titles,
            ["Technology product landscape: Enterprise Technology Products"]
            + [f"Technology products: {vendor}" for vendor in vendors],
        )
        landscape = document["pages"][0]
        boundaries = [s for s in landscape["shapes"] if s["type"] == "rectangleContainer"]
        self.assertEqual(len(boundaries), len(vendors))
        products = [s for s in landscape["shapes"] if s["type"] == "rectangle"]
        self.assertEqual(len(products), len(self.catalog.products))
        self.assertEqual(len(landscape["lines"]), len(self.catalog.relationships))

    def test_lucid_products_carry_their_id_vendor_category_and_count(self) -> None:
        landscape = self.lucid_document()["pages"][0]
        data = {
            pairs["productId"]: pairs
            for shape in landscape["shapes"]
            if shape["type"] == "rectangle"
            for pairs in [{p["key"]: p["value"] for p in shape["customData"]}]
        }
        vm = data["product-vmware-virtual-machine"]
        self.assertEqual(vm["vendor"], "VMware")
        self.assertEqual(vm["instanceCount"], "7")
        self.assertEqual(vm["category"], "Compute")

    def test_a_lucid_vendor_page_draws_outside_neighbours_as_external(self) -> None:
        document = self.lucid_document()
        vmware = next(p for p in document["pages"] if p["title"] == "Technology products: VMware")
        inside = {
            shape["id"]
            for shape in vmware["shapes"]
            if shape["type"] == "rectangle" and shape["style"] != lucid.STYLES[lucid.STYLE_EXTERNAL]
        }
        self.assertTrue(inside)
        for line in vmware["lines"]:
            ends = {line["endpoint1"]["shapeId"], line["endpoint2"]["shapeId"]}
            self.assertTrue(ends & inside)


def text_view(views: Dict[str, diagrams.ViewContent], name: str) -> str:
    content = views[name]
    assert isinstance(content, str), name
    return content


def documented_diagram_commands(markdown: str) -> List[List[str]]:
    """The arguments of each ``python -m ardoq_sync.architecture.diagrams`` command
    in the markdown's bash blocks, continuation lines joined."""
    prefix = ["python", "-m", "ardoq_sync.architecture.diagrams"]
    commands: List[List[str]] = []
    for block in re.findall(r"```bash\n(.*?)```", markdown, re.DOTALL):
        for command in block.replace("\\\n", " ").splitlines():
            words = shlex.split(command)
            if words[: len(prefix)] == prefix:
                commands.append(words[len(prefix) :])
    return commands


class TestNodeEnrichment(unittest.TestCase):
    """Discovered nodes are stamped with their technology product for Ardoq."""

    def test_instances_are_stamped_and_context_is_not(self) -> None:
        nodes = [
            ResourceNode(**node("aws-b1", "AWS", 2, "AWS::S3::Bucket")),
            ResourceNode(**node("aws-root", "AWS", 0, "AWSAccount")),
            ResourceNode(**node("arch-1", "ArchitectureAsCode", 0, "Software System")),
        ]
        self.assertEqual(enrich_resource_nodes(nodes), 1)
        self.assertEqual(
            {k: v for k, v in nodes[0].extra_fields.items() if k in TECHNOLOGY_FIELDS},
            {
                "technology_product": "Amazon S3 Bucket",
                "technology_product_id": "product-aws-s3-bucket",
                "technology_category": "Storage",
                "technology_vendor": "Amazon Web Services",
            },
        )
        for unclassified in nodes[1:]:
            with self.subTest(node=unclassified.id):
                self.assertFalse(set(TECHNOLOGY_FIELDS) & set(unclassified.extra_fields))

    def test_a_value_the_node_already_has_is_kept(self) -> None:
        bucket = ResourceNode(**node("aws-b1", "AWS", 2, "AWS::S3::Bucket"))
        bucket.extra_fields["technology_vendor"] = "Declared vendor"
        enrich_resource_nodes([bucket])
        self.assertEqual(bucket.extra_fields["technology_vendor"], "Declared vendor")
        self.assertEqual(bucket.extra_fields["technology_product"], "Amazon S3 Bucket")

    def test_enrichment_matches_classification(self) -> None:
        for raw in inventory()["VMware"]:
            resource = ResourceNode(**raw)
            enrich_resource_nodes([resource])
            product = classify_technology_product(raw)
            with self.subTest(node=resource.id):
                self.assertEqual(
                    resource.extra_fields.get("technology_product_id"),
                    product.product_id if product else None,
                )

    def test_declared_region_reads_the_first_place_field(self) -> None:
        self.assertEqual(
            declared_region({"extra_fields": {"location": "westeurope"}}), "westeurope"
        )
        self.assertEqual(declared_region({"region": "eu-west-1"}), "eu-west-1")
        self.assertEqual(
            declared_region({"extra_fields": {"region": " ", "datacenter_name": "DC1"}}), "DC1"
        )
        self.assertIsNone(declared_region({"extra_fields": {}}))


class InventoryDirectory(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.base = self.root / "bronze"
        self.base.mkdir()

    def write(self, name: str, payload: Any) -> Path:
        path = self.base / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path


class TestLoading(InventoryDirectory):
    def test_trees_are_preferred_to_raw_extractions(self) -> None:
        self.write("vmware_tree_raw.json", vmware_tree())
        self.write("vmware_raw.json", [{"id": "ignored"}])
        self.write("ibm_ace_raw.json", [{"id": "raw"}])
        loaded = load_all_connector_sources(str(self.base))
        self.assertEqual(sorted(loaded), ["IBM_ACE", "VMware"])
        self.assertEqual(len(loaded["VMware"]), len(vmware_tree()))
        self.assertEqual(loaded["IBM_ACE"], [{"id": "raw"}])

    def test_a_record_kept_of_a_component_found_gone_is_left_out(self) -> None:
        tree = vmware_tree()
        gone = {**tree[-1], "extra_fields": {FOUND_GONE_FIELD: "2026-01-02"}}
        self.write("vmware_tree_raw.json", [*tree, gone])
        self.assertEqual(load_all_connector_sources(str(self.base))["VMware"], tree)

    def test_unreadable_files_fail(self) -> None:
        cases = {
            "not a list": lambda: self.write("aws_tree_raw.json", {"nodes": []}),
            "bad json": lambda: (self.base / "aws_tree_raw.json").write_text("[{", "utf-8"),
        }
        for label, prepare in cases.items():
            with self.subTest(label):
                prepare()
                with self.assertRaises(ProductDiagramError):
                    load_all_connector_sources(str(self.base))

    def test_an_oversized_file_fails(self) -> None:
        self.write("aws_tree_raw.json", aws_tree())
        with patch.object(product_diagrams, "MAX_INVENTORY_FILE_BYTES", 10):
            with self.assertRaisesRegex(ProductDiagramError, "exceeds the 10-byte limit"):
                load_all_connector_sources(str(self.base))

    def test_a_link_out_of_the_directory_is_refused(self) -> None:
        outside = self.root / "elsewhere.json"
        outside.write_text("[]", encoding="utf-8")
        os.symlink(outside, self.base / "aws_tree_raw.json")
        with self.assertRaisesRegex(ProductDiagramError, "outside the inventory directory"):
            load_all_connector_sources(str(self.base))

    def test_a_missing_directory_fails(self) -> None:
        with self.assertRaisesRegex(ProductDiagramError, "is not a directory"):
            load_all_connector_sources(str(self.root / "missing"))


class TestCommandLine(InventoryDirectory):
    def run_cli(self, *argv: str) -> int:
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            try:
                return diagrams.main(list(argv))
            except SystemExit as exit_:
                return int(exit_.code or 0)

    def test_option_combinations_are_checked(self) -> None:
        out = str(self.root / "out")
        self.assertEqual(self.run_cli("--products", "--out", out), 2)
        self.assertEqual(self.run_cli("--inventory", str(self.base), "--out", out), 2)
        self.assertEqual(self.run_cli("--out", out), 2)

    def test_products_are_written_then_checked(self) -> None:
        self.write("vmware_tree_raw.json", vmware_tree())
        out = self.root / "out"
        args = ("--products", "--inventory", str(self.base), "--out", str(out))
        self.assertEqual(self.run_cli(*args), 0)
        self.assertTrue((out / "c4-products-landscape.mmd").is_file())
        self.assertEqual(self.run_cli(*args, "--check"), 0)
        (out / "products-workspace.dsl").write_text("edited", encoding="utf-8")
        self.assertEqual(self.run_cli(*args, "--check"), 1)

    def test_a_view_the_inventory_no_longer_yields_fails_the_check(self) -> None:
        # The check read only the views it generated, so the view
        # of a retired product stayed checked in and passed.
        self.write("vmware_tree_raw.json", vmware_tree())
        out = self.root / "out"
        args = ("--products", "--inventory", str(self.base), "--out", str(out))
        self.assertEqual(self.run_cli(*args), 0)
        (out / "c4-product-retired.mmd").write_text("old", encoding="utf-8")
        # A model view in the same directory is the other generator's, not left over.
        (out / "c4-context.mmd").write_text("model", encoding="utf-8")
        self.assertEqual(self.run_cli(*args, "--check"), 1)
        (out / "c4-product-retired.mmd").unlink()
        self.assertEqual(self.run_cli(*args, "--check"), 0)

    def test_products_combine_with_a_manifest(self) -> None:
        self.write("vmware_tree_raw.json", vmware_tree())
        out = self.root / "out"
        code = self.run_cli(
            str(EXAMPLES / "architecture-repository"),
            "--products",
            "--inventory",
            str(self.base),
            "--out",
            str(out),
            "--name",
            "Customer Platform",
        )
        self.assertEqual(code, 0)
        self.assertIn(
            'workspace "Customer Platform"',
            (out / "products-workspace.dsl").read_text(encoding="utf-8"),
        )
        self.assertFalse((out / "workspace.dsl").exists())

    def test_an_inventory_without_products_or_unreadable_fails(self) -> None:
        out = str(self.root / "out")
        args = ("--products", "--inventory", str(self.base), "--out", out)
        self.assertEqual(self.run_cli(*args), 2)
        self.write("aws_tree_raw.json", {"not": "a list"})
        self.assertEqual(self.run_cli(*args), 2)

    def test_the_example_repository_readme_commands_run(self) -> None:
        # The documented commands, with the output and the staged inventory in a
        # temporary directory so the checked-in diagrams are left alone.
        readme = (EXAMPLES / "architecture-repository" / "README.md").read_text("utf-8")
        commands = documented_diagram_commands(readme)
        self.assertEqual([("--products" in argv) for argv in commands], [False, True])
        self.write("vmware_tree_raw.json", vmware_tree())
        for number, argv in enumerate(commands):
            out = self.root / f"out-{number}"
            resolved = [
                str(EXAMPLES.parent / word) if word.startswith("examples/") else word
                for word in argv
            ]
            resolved[resolved.index("--out") + 1] = str(out)
            resolved = [str(self.base) if w == "<staged-files>" else w for w in resolved]
            with self.subTest(command=" ".join(argv)):
                self.assertEqual(self.run_cli(*resolved), 0)
                self.assertTrue(any(out.glob("*.mmd")))
                self.assertTrue(any(out.glob("*.dsl")))
                self.assertTrue(any(out.glob("*.lucid")))
