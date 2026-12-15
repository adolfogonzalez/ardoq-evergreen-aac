"""YAML architecture sources: modular repositories and single-file manifests read and
validated exactly as their JSON twins, and drawn into identical diagrams."""

import json
import os
import shutil
import unittest
from pathlib import Path
from typing import Any, Dict

import yaml
from test_architecture_repository import (
    EXAMPLE_REPOSITORY,
    RepositoryTestCase,
    element,
)
from test_product_diagrams import vmware_tree

from ardoq_sync.architecture.diagrams import ViewContent, render_all
from ardoq_sync.architecture.lucid_import import same_package
from ardoq_sync.architecture.product_diagrams import (
    render_product_diagrams,
    synthesize_product_catalog,
)
from ardoq_sync.connectors.architecture_as_code import (
    ArchitectureAsCodeConnector,
    component_node_id,
)

EXAMPLE_MANIFEST = EXAMPLE_REPOSITORY.parent / "architecture-as-code" / "manifest-v2.json"
# The folders whose JSON declaration files the example repository holds.
DECLARATION_FOLDERS = (
    "01-context",
    "02-containers",
    "03-components",
    "04-deployment",
    "05-infrastructure",
    "06-security",
    "07-interfaces",
    "10-standards",
    "policies",
)


def as_yaml(document: Dict[str, Any], keep_version: bool = False) -> str:
    body = {k: v for k, v in document.items() if keep_version or k != "schemaVersion"}
    # The stubs leave ``width`` partly unknown, which makes the whole overload so.
    return yaml.safe_dump(  # pyright: ignore[reportUnknownMemberType]
        body, sort_keys=False, default_flow_style=False, allow_unicode=False
    )


def convert_to_yaml(root: str, suffix: str = ".yaml") -> int:
    """Rewrites each JSON declaration file under ``root`` as YAML without
    schemaVersion; returns how many it converted."""
    converted = 0
    for folder in DECLARATION_FOLDERS:
        for path in sorted(Path(root, folder).rglob("*.json")):
            document = json.loads(path.read_text(encoding="utf-8"))
            path.with_suffix(suffix).write_text(as_yaml(document), encoding="utf-8")
            path.unlink()
            converted += 1
    return converted


class ExampleCopies(RepositoryTestCase):
    """The example repository twice: as checked in, and with YAML declarations."""

    def setUp(self) -> None:
        super().setUp()
        self.json_root = os.path.join(self.root, "json")
        self.yaml_root = os.path.join(self.root, "yaml")
        shutil.copytree(EXAMPLE_REPOSITORY, self.json_root)
        shutil.copytree(EXAMPLE_REPOSITORY, self.yaml_root)
        self.converted = convert_to_yaml(self.yaml_root)


class TestExampleRepositoryInYaml(ExampleCopies):
    def test_every_declaration_file_was_converted(self) -> None:
        self.assertEqual(self.converted, 8)
        left = [p for p in Path(self.yaml_root).rglob("*.json") if ".schema" not in p.parts]
        self.assertEqual(left, [])

    def test_the_yaml_repository_parses_to_the_same_model(self) -> None:
        from_json = self.connector(self.json_root).load_manifest()
        from_yaml = self.connector(self.yaml_root).load_manifest()
        self.assertEqual(from_yaml.records, from_json.records)
        self.assertEqual(from_yaml.runtime, from_json.runtime)
        self.assertEqual(from_yaml.deployments, from_json.deployments)
        self.assertEqual(from_yaml.interfaces, from_json.interfaces)
        self.assertEqual(from_yaml.risks, from_json.risks)
        assert from_yaml.repository is not None and from_json.repository is not None
        self.assertEqual(
            from_yaml.repository.technology_catalog, from_json.repository.technology_catalog
        )
        self.assertEqual(
            [p.policy_id for p in from_yaml.repository.policies],
            [p.policy_id for p in from_json.repository.policies],
        )

    def test_element_files_name_the_yaml_files(self) -> None:
        repository = self.connector(self.yaml_root).load_manifest().repository
        assert repository is not None
        self.assertEqual(
            repository.element_files["customer-platform"], "01-context/customer-platform.yaml"
        )

    def test_both_trees_are_identical(self) -> None:
        def tree(root: str) -> Any:
            return [vars(node) for node in self.connector(root).fetch_resource_tree()]

        self.assertEqual(tree(self.yaml_root), tree(self.json_root))

    def test_c4_views_are_identical(self) -> None:
        def views(root: str) -> Dict[str, ViewContent]:
            return render_all(self.connector(root).load_manifest(), "Customer Platform")

        yaml_views = views(self.yaml_root)
        self.assertTrue(yaml_views)
        self.assertEqual(yaml_views, views(self.json_root))

    def test_checked_in_diagrams_match_the_yaml_model(self) -> None:
        views = render_all(self.connector(self.yaml_root).load_manifest(), "Customer Platform")
        for name, content in views.items():
            with self.subTest(view=name):
                checked_in = EXAMPLE_REPOSITORY / "11-diagrams" / name
                if isinstance(content, bytes):
                    # Compared as --check compares it: the same document.json.
                    self.assertTrue(same_package(checked_in.read_bytes(), content))
                else:
                    self.assertEqual(content, checked_in.read_text(encoding="utf-8"))

    def test_product_views_are_identical(self) -> None:
        inventory = {"VMware": vmware_tree()}

        def views(root: str) -> Dict[str, ViewContent]:
            parsed = self.connector(root).load_manifest()
            return render_product_diagrams(synthesize_product_catalog(inventory, parsed))

        yaml_views = views(self.yaml_root)
        self.assertTrue(yaml_views)
        self.assertEqual(yaml_views, views(self.json_root))

    def test_yml_is_read_like_yaml(self) -> None:
        shutil.rmtree(self.yaml_root)
        shutil.copytree(EXAMPLE_REPOSITORY, self.yaml_root)
        convert_to_yaml(self.yaml_root, ".yml")
        self.assertEqual(
            self.connector(self.yaml_root).load_manifest().records,
            self.connector(self.json_root).load_manifest().records,
        )


class TestYamlDeclarationFiles(RepositoryTestCase):
    def write_yaml_system(self) -> None:
        self.write(
            "01-context/system.yaml",
            "elements:\n  - id: shop\n    name: Shop\n    type: Software System\n",
        )
        self.write(
            "02-containers/shop.yml",
            "elements:\n  - id: shop-api\n    name: Shop API\n    type: API\n    parentId: shop\n",
        )

    def test_schema_version_may_be_left_out_and_then_is_2(self) -> None:
        self.write_yaml_system()
        self.assertEqual([r["id"] for r in self.load().records], ["shop", "shop-api"])

    def test_an_explicit_schema_version_must_be_the_integer_2(self) -> None:
        for version in ("1", "3", "'2'", "true", "2.0"):
            with self.subTest(version=version):
                self.write(
                    "01-context/system.yaml",
                    f"schemaVersion: {version}\nelements:\n"
                    "  - {id: shop, name: Shop, type: Software System}\n",
                )
                with self.assert_rejected("must be an object with schemaVersion: 2"):
                    self.load()
        self.write(
            "01-context/system.yaml",
            "schemaVersion: 2\nelements:\n  - {id: shop, name: Shop, type: Software System}\n",
        )
        self.assertEqual(len(self.load().records), 1)

    def test_json_still_needs_its_schema_version(self) -> None:
        self.write("01-context/system.json", {"elements": [element("shop", "Software System")]})
        with self.assert_rejected("must be an object with schemaVersion: 2"):
            self.load()

    def test_an_unknown_document_key_is_refused(self) -> None:
        self.write("01-context/system.yaml", "elements: []\nnotes: draft\n")
        with self.assert_rejected(r"system.yaml has unsupported keys: \['notes'\]"):
            self.load()

    def test_an_unknown_element_key_names_the_file_index_and_allowed_keys(self) -> None:
        self.write(
            "01-context/system.yaml",
            "elements:\n  - {id: shop, name: Shop, type: Software System}\n"
            "  - {id: crm, name: CRM, type: Software System, parentID: shop}\n",
        )
        with self.assert_rejected(
            r"01-context/system.yaml elements\[1\] has unsupported keys: \['parentID'\]; "
            r"expected \[.*'parentId'.*\]"
        ):
            self.load()

    def test_an_unknown_relationship_key_is_refused(self) -> None:
        self.write(
            "01-context/system.yaml",
            "elements:\n  - id: shop\n    name: Shop\n    type: Software System\n"
            "    relationships: [{target: shop, typeId: 2, label: uses}]\n",
        )
        with self.assert_rejected(r"elements\[0\].relationships\[0\] has unsupported keys"):
            self.load()

    def test_yaml_1_1_traps_do_not_coerce(self) -> None:
        self.write_yaml_system()
        self.write(
            "05-infrastructure/db.yaml",
            "elements:\n  - id: db\n    name: DB\n    type: Database\n    nfr: {multiZone: yes}\n",
        )
        with self.assert_rejected("nfr.multiZone must be true or false"):
            self.load()

    def test_an_unquoted_date_stays_a_date_string(self) -> None:
        self.write_yaml_system()
        self.write(
            "06-security/waivers.yaml",
            "policyExceptions:\n  - rule: naming-standards\n    reason: Legacy names\n"
            "    expires: 2099-12-31\n    approvedBy: Architecture board\n",
        )
        (waiver,) = self.load().policy_exceptions
        self.assertEqual(waiver.expires.isoformat(), "2099-12-31")

    def test_an_element_cannot_be_declared_in_yaml_and_json(self) -> None:
        self.write_yaml_system()
        self.declare("01-context/crm.json", elements=[element("shop", "Software System")])
        with self.assert_rejected("Duplicate element id 'shop'"):
            self.load()

    def test_one_file_in_two_formats_is_refused(self) -> None:
        self.write_yaml_system()
        self.declare("02-containers/shop.json", elements=[element("cart", "API", parentId="shop")])
        with self.assert_rejected(r"shop\.(yml|json) and .*shop\.(yml|json) declare the same file"):
            self.load()

    def test_anchors_aliases_and_tags_are_refused_with_the_file_name(self) -> None:
        cases = {
            "YAML anchors are not allowed": "elements:\n  - &shop {id: shop, name: S, type: T}\n",
            "YAML tags are not allowed": "elements: !!seq []\n",
            "Duplicate key 'id'": "elements:\n  - {id: shop, id: crm, name: S, type: T}\n",
        }
        for message, text in cases.items():
            with self.subTest(message=message):
                self.write("01-context/system.yaml", text)
                with self.assert_rejected(
                    f"01-context/system.yaml is not valid architecture YAML: {message}"
                ):
                    self.load()

    def test_interfaces_standards_and_policies_read_yaml(self) -> None:
        self.write_yaml_system()
        self.write(
            "07-interfaces/shop.interfaces.yaml",
            "interfaces:\n  - {id: shop-rest, elementId: shop-api, kind: api, "
            "exposure: internal, protocol: HTTPS}\n",
        )
        self.write("07-interfaces/shop.openapi.yaml", "openapi: 3.0.3\n")
        self.write(
            "10-standards/catalog.yml",
            "technologies:\n  - {name: PostgreSQL, status: approved}\n",
        )
        self.write(
            "policies/naming.yaml",
            "policies:\n  - id: names\n    description: Names are kebab-case.\n"
            "    kind: naming-standards\n    severity: error\n",
        )
        parsed = self.load()
        self.assertEqual(parsed.interfaces["shop-api"][0]["id"], "shop-rest")
        repository = parsed.repository
        assert repository is not None
        self.assertEqual([e.name for e in repository.technology_catalog], ["PostgreSQL"])
        self.assertEqual([p.policy_id for p in repository.policies], ["names"])


class TestYamlManifestFile(RepositoryTestCase):
    def test_a_yaml_manifest_parses_like_its_json_twin(self) -> None:
        document = json.loads(EXAMPLE_MANIFEST.read_text(encoding="utf-8"))
        path = self.write("manifest.yaml", as_yaml(document, keep_version=True))
        from_yaml = ArchitectureAsCodeConnector(path, "ws", today=self.today()).load_manifest()
        from_json = ArchitectureAsCodeConnector(
            str(EXAMPLE_MANIFEST), "ws", today=self.today()
        ).load_manifest()
        self.assertEqual(from_yaml.records, from_json.records)
        self.assertEqual(from_yaml.risks, from_json.risks)

    def test_a_manifest_file_needs_its_schema_version(self) -> None:
        path = self.write(
            "manifest.yml", "components:\n  - {id: shop, name: Shop, type: Application}\n"
        )
        with self.assert_rejected("schemaVersion: 1 or schemaVersion: 2"):
            ArchitectureAsCodeConnector(path, "ws").load_manifest()

    def test_yaml_errors_are_manifest_errors(self) -> None:
        path = self.write("manifest.yaml", "schemaVersion: 2\ncomponents: &c []\n")
        with self.assert_rejected("Manifest is not valid architecture YAML: YAML anchors"):
            ArchitectureAsCodeConnector(path, "ws").load_manifest()

    @staticmethod
    def today() -> Any:
        from test_architecture_repository import TODAY

        return TODAY


class TestRuntimeLinksOfTheTree(ExampleCopies):
    def test_runtime_bound_nodes_are_listed_in_element_order(self) -> None:
        connector = self.connector(self.yaml_root)
        connector.fetch_resource_tree()
        self.assertEqual(
            [(node.id, binding.provider) for node, binding in connector.last_runtime_links],
            [
                (component_node_id("azure-postgres-flexible"), "azure"),
                (component_node_id("prod-aks-cluster"), "azure"),
            ],
        )


if __name__ == "__main__":
    unittest.main()
