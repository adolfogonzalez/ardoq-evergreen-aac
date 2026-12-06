import json
import os
import tempfile
import unittest
from typing import Any, Dict
from unittest.mock import MagicMock

from _testsupport import ConfigSandbox

from ardoq_sync.config import Config
from ardoq_sync.connectors.architecture_as_code import (
    MAX_MANIFEST_BYTES,
    ArchitectureAsCodeConnector,
    ArchitectureManifestError,
    component_node_id,
)
from ardoq_sync.models import MAX_HIERARCHY_DEPTH
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.utils.feature_flags import FF_CONNECTOR_ARCHITECTURE_AS_CODE


class ArchitectureAsCodeTestCase(ConfigSandbox):
    def setUp(self):
        super().setUp()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.manifest_path = os.path.join(self.temp_dir.name, "architecture.json")
        Config.TYPE_REGISTRY = {}
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-fallback"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"

    def write_manifest(self, manifest: Dict[str, Any]):
        with open(self.manifest_path, "w", encoding="utf-8") as manifest_file:
            json.dump(manifest, manifest_file)

    def write_manifest_text(self, content: str):
        with open(self.manifest_path, "w", encoding="utf-8") as manifest_file:
            manifest_file.write(content)

    def connector(self):
        return ArchitectureAsCodeConnector(self.manifest_path, "ws-architecture")


class TestArchitectureManifestParsing(ArchitectureAsCodeTestCase):
    def test_builds_hierarchy_and_preserves_typed_relationships(self):
        self.write_manifest(
            {
                "schemaVersion": 1,
                "components": [
                    {"id": "orders", "name": "Orders", "type": "Application"},
                    {
                        "id": "orders-db",
                        "name": "Orders DB",
                        "type": "Database",
                        "parentId": "orders",
                        "fields": {"RTO": "4h"},
                        "relationships": [{"target": "orders", "typeId": "ref-consumes"}],
                    },
                ],
            }
        )

        nodes = self.connector().fetch_resource_tree()
        operations = ArdoqModelMapper().build_ops(nodes, "ws-architecture")

        self.assertEqual([node.depth for node in nodes], [0, 1])
        self.assertEqual(nodes[1].parent_id, "architecture-as-code-orders")
        self.assertEqual(nodes[1].extra_fields, {"RTO": "4h"})
        typed_reference = next(
            op
            for op in operations
            if op["type"] == "reference" and op["data"]["type"] == "ref-consumes"
        )
        self.assertEqual(typed_reference["data"]["source"], "architecture-as-code-orders-db")

    def test_rejects_duplicate_component_ids(self):
        self.write_manifest(
            {
                "schemaVersion": 1,
                "components": [
                    {"id": "same", "name": "One", "type": "Application"},
                    {"id": "same", "name": "Two", "type": "Application"},
                ],
            }
        )
        with self.assertRaisesRegex(ArchitectureManifestError, "Duplicate component id"):
            self.connector().fetch_resource_tree()

    def test_rejects_missing_relationship_targets(self):
        self.write_manifest(
            {
                "schemaVersion": 1,
                "components": [
                    {
                        "id": "app",
                        "name": "App",
                        "type": "Application",
                        "relationships": [{"target": "missing", "typeId": 12}],
                    }
                ],
            }
        )
        with self.assertRaisesRegex(ArchitectureManifestError, "unknown relationship target"):
            self.connector().fetch_resource_tree()

    def test_rejects_parent_cycles(self):
        self.write_manifest(
            {
                "schemaVersion": 1,
                "components": [
                    {"id": "one", "name": "One", "type": "Application", "parentId": "two"},
                    {"id": "two", "name": "Two", "type": "Application", "parentId": "one"},
                ],
            }
        )
        with self.assertRaisesRegex(ArchitectureManifestError, "contains a cycle"):
            self.connector().fetch_resource_tree()

    def test_rejects_non_versioned_manifest(self):
        self.write_manifest({"components": []})
        with self.assertRaisesRegex(ArchitectureManifestError, "schemaVersion: 1"):
            self.connector().fetch_resource_tree()

    def test_rejects_boolean_schema_version(self):
        self.write_manifest({"schemaVersion": True, "components": []})
        with self.assertRaisesRegex(ArchitectureManifestError, "schemaVersion: 1"):
            self.connector().fetch_resource_tree()

    def test_rejects_duplicate_json_keys(self):
        self.write_manifest_text('{"schemaVersion": 1, "components": [], "components": []}')
        with self.assertRaisesRegex(ArchitectureManifestError, "Duplicate JSON object key"):
            self.connector().fetch_resource_tree()

    def test_rejects_manifest_over_the_byte_limit(self):
        with open(self.manifest_path, "wb") as manifest_file:
            manifest_file.write(b" " * (MAX_MANIFEST_BYTES + 1))
        with self.assertRaisesRegex(ArchitectureManifestError, "size limit"):
            self.connector().fetch_resource_tree()

    def test_rejects_hierarchy_over_the_depth_limit_without_recursion(self):
        components = [
            {
                "id": f"component-{depth}",
                "name": f"Component {depth}",
                "type": "Application",
                **({"parentId": f"component-{depth - 1}"} if depth else {}),
            }
            for depth in range(MAX_HIERARCHY_DEPTH + 2)
        ]
        self.write_manifest({"schemaVersion": 1, "components": components})
        with self.assertRaisesRegex(ArchitectureManifestError, "hierarchy exceeds"):
            self.connector().fetch_resource_tree()


class TestIdsAndPaths(ArchitectureAsCodeTestCase):
    def test_an_id_that_only_starts_like_a_reserved_one_is_accepted(self):
        ids = ["risk-engine", "pattern-matcher", "technology-radar", "risk-registry"]
        self.write_manifest(
            {
                "schemaVersion": 1,
                "components": [
                    {"id": each, "name": each.title(), "type": "Application"} for each in ids
                ],
            }
        )
        nodes = self.connector().fetch_resource_tree()
        self.assertEqual(
            sorted(node.id for node in nodes),
            sorted(f"architecture-as-code-{each}" for each in ids),
        )

    def test_the_id_of_the_risk_registers_node_is_refused(self):
        self.write_manifest(
            {
                "schemaVersion": 1,
                "components": [{"id": "risk-register", "name": "Mine", "type": "Application"}],
            }
        )
        with self.assertRaisesRegex(ArchitectureManifestError, "risk register's node"):
            self.connector().fetch_resource_tree()

    def test_a_manifest_under_a_linked_folder_is_read(self):
        # What lies above the path the caller gave is the caller's environment: a
        # checkout or a temporary directory under a linked folder is not refused.
        real = os.path.join(self.temp_dir.name, "real")
        os.mkdir(real)
        linked = os.path.join(self.temp_dir.name, "linked")
        os.symlink(real, linked)
        self.manifest_path = os.path.join(linked, "architecture.json")
        self.write_manifest(
            {
                "schemaVersion": 1,
                "components": [{"id": "orders", "name": "Orders", "type": "Application"}],
            }
        )
        self.assertEqual(len(self.connector().fetch_resource_tree()), 1)

    def test_a_linked_manifest_or_a_relative_path_through_a_link_is_refused(self):
        real = os.path.join(self.temp_dir.name, "real")
        os.mkdir(real)
        target = os.path.join(real, "architecture.json")
        self.manifest_path = target
        self.write_manifest({"schemaVersion": 1, "components": []})
        link = os.path.join(self.temp_dir.name, "link.json")
        os.symlink(target, link)
        self.manifest_path = link
        with self.assertRaisesRegex(ArchitectureManifestError, "symlink"):
            self.connector().fetch_resource_tree()

        os.symlink(real, os.path.join(self.temp_dir.name, "linked"))
        previous = os.getcwd()
        os.chdir(self.temp_dir.name)
        self.addCleanup(os.chdir, previous)
        self.manifest_path = os.path.join("linked", "architecture.json")
        with self.assertRaisesRegex(ArchitectureManifestError, "symlink"):
            self.connector().fetch_resource_tree()


class TestClosedManifestSchema(ArchitectureAsCodeTestCase):
    """Unknown keys fail closed in JSON as in YAML: a misspelt key is never ignored."""

    def assert_rejected(self, manifest: Dict[str, Any], message: str) -> None:
        self.write_manifest(manifest)
        with self.assertRaisesRegex(ArchitectureManifestError, message):
            self.connector().load_manifest()

    def test_an_unknown_component_key_names_the_index_and_the_allowed_keys(self):
        for version in (1, 2):
            with self.subTest(schema_version=version):
                self.assert_rejected(
                    {
                        "schemaVersion": version,
                        "components": [
                            {"id": "a", "name": "A", "type": "Application"},
                            {"id": "b", "name": "B", "type": "Application", "parentID": "a"},
                        ],
                    },
                    r"components\[1\] has unsupported keys: \['parentID'\]; "
                    r"expected \[.*'parentId'",
                )

    def test_a_version_2_key_in_version_1_keeps_its_own_message(self):
        self.assert_rejected(
            {
                "schemaVersion": 1,
                "components": [{"id": "a", "name": "A", "type": "Application", "nfr": {}}],
            },
            "which require schemaVersion: 2",
        )

    def test_an_unknown_relationship_key_is_refused(self):
        self.assert_rejected(
            {
                "schemaVersion": 2,
                "components": [
                    {
                        "id": "a",
                        "name": "A",
                        "type": "Application",
                        "relationships": [{"target": "a", "typeId": 2, "label": "self"}],
                    }
                ],
            },
            r"relationship on 'a' has unsupported keys: \['label'\]",
        )

    def test_an_unknown_top_level_key_is_refused(self):
        self.assert_rejected(
            {"schemaVersion": 2, "components": [], "owner": "team-a"},
            r"Manifest has unsupported keys: \['owner'\]",
        )


class TestCanonicalBindings(ArchitectureAsCodeTestCase):
    """Runtime bindings and declared links, by node ID, for the canonical model."""

    def test_bindings_and_links_are_published_by_node_id(self) -> None:
        self.write_manifest(
            {
                "schemaVersion": 2,
                "components": [
                    {
                        "id": "payments",
                        "name": "Payments",
                        "type": "Service",
                        "c4Level": "Container",
                        "repositories": ["acme/payments"],
                        "threatModelComponents": [{"project": "pay-tm", "component": "pay-api"}],
                    },
                    {"id": "prod", "name": "Prod", "type": "Env", "c4Level": "DeploymentNode"},
                    {
                        "id": "db",
                        "name": "Ledger DB",
                        "type": "Infra",
                        "parentId": "prod",
                        "c4Level": "InfrastructureNode",
                        "runtime": {"provider": "azure", "resourceId": "/subscriptions/1/db"},
                    },
                ],
            }
        )
        connector = self.connector()
        nodes = {node.id: node for node in connector.fetch_resource_tree()}
        bindings = connector.last_canonical_bindings
        self.assertEqual(set(bindings), {component_node_id("payments"), component_node_id("db")})
        self.assertTrue(set(bindings) <= set(nodes))
        self.assertEqual(
            bindings[component_node_id("db")],
            {
                "runtime": {"provider": "azure", "resourceId": "/subscriptions/1/db"},
            },
        )
        self.assertEqual(
            bindings[component_node_id("payments")],
            {
                "repositories": ["acme/payments"],
                "threatModelComponents": [{"project": "pay-tm", "component": "pay-api"}],
            },
        )


class TestArchitectureAsCodeFactory(ArchitectureAsCodeTestCase):
    def setUp(self):
        super().setUp()
        Config.ARCHITECTURE_AS_CODE_MANIFEST_PATH = self.manifest_path
        Config.ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID = "ws-aac"

    def flags(self, enabled: bool = True):
        flags = MagicMock()
        flags.is_enabled.return_value = enabled
        return flags

    def test_disabled_feature_flag_returns_none(self):
        self.assertIsNone(ArchitectureAsCodeConnector.create(self.flags(False)))

    def test_enabled_connector_uses_configured_workspace(self):
        flags = self.flags()
        connector = ArchitectureAsCodeConnector.create(flags)
        assert connector is not None
        self.assertEqual(connector.get_ardoq_workspace_id(), "ws-aac")
        self.assertEqual(flags.is_enabled.call_args.args[0], FF_CONNECTOR_ARCHITECTURE_AS_CODE)


if __name__ == "__main__":
    unittest.main()


class TestLoadErrorsAreSanitised(ConfigSandbox):
    def test_a_read_error_carries_no_control_characters(self) -> None:
        directory = tempfile.mkdtemp()
        self.addCleanup(os.rmdir, directory)
        missing = os.path.join(directory, "missing\x1b[31mforged\n.json")
        with self.assertRaises(ArchitectureManifestError) as raised:
            ArchitectureAsCodeConnector(missing, "ws").load_manifest()
        message = str(raised.exception)
        self.assertIn("Could not read architecture manifest", message)
        self.assertNotIn("\x1b", message)
        self.assertNotIn("\n", message)

    def test_an_invalid_manifest_s_decode_error_is_sanitised(self) -> None:
        handle, path = tempfile.mkstemp(suffix=".json")
        os.close(handle)
        self.addCleanup(os.unlink, path)
        with open(path, "w", encoding="utf-8") as manifest:
            manifest.write('{"schemaVersion": 1,\n\x07 oops')
        with self.assertRaises(ArchitectureManifestError) as raised:
            ArchitectureAsCodeConnector(path, "ws").load_manifest()
        self.assertNotIn("\n", str(raised.exception))
