import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
from unittest.mock import patch

from _testsupport import ConfigSandbox

from ardoq_sync.architecture.c4 import ArchitectureRepository, C4Error
from ardoq_sync.architecture.repository import (
    MAX_FILE_BYTES,
    parse_markdown_table,
    split_frontmatter,
)
from ardoq_sync.config import Config
from ardoq_sync.connectors import architecture_as_code
from ardoq_sync.connectors.architecture_as_code import (
    RISK_REGISTER_NODE_ID,
    ArchitectureAsCodeConnector,
    ArchitectureManifestError,
    component_node_id,
)

EXAMPLE_REPOSITORY = Path(__file__).resolve().parents[1] / "examples" / "architecture-repository"
TODAY = date(2026, 11, 1)


def element(element_id: str, element_type: str = "Application", **extra: Any):
    return {"id": element_id, "name": element_id.title(), "type": element_type, **extra}


class RepositoryTestCase(ConfigSandbox):
    def setUp(self):
        super().setUp()
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.root = temp_dir.name
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"

    def write(self, relative_path: str, content: Union[Dict[str, Any], str]):
        path = os.path.join(self.root, relative_path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content if isinstance(content, str) else json.dumps(content))
        return path

    def declare(self, relative_path: str, **lists: List[Any]):
        return self.write(relative_path, {"schemaVersion": 2, **lists})

    def write_system(self):
        """A context, a container and a component: the smallest valid C4 chain."""
        self.declare("01-context/system.json", elements=[element("shop", "Software System")])
        self.declare(
            "02-containers/shop.json",
            elements=[element("shop-api", "API", parentId="shop")],
        )
        self.declare(
            "03-components/api.json",
            elements=[element("order-controller", "Controller", parentId="shop-api")],
        )

    def connector(self, path: Optional[str] = None):
        return ArchitectureAsCodeConnector(path or self.root, "ws", today=TODAY)

    def load(self):
        return self.connector().load_manifest()

    def repository(self) -> ArchitectureRepository:
        repository = self.load().repository
        assert repository is not None
        return repository

    def nodes(self):
        return {node.id: node for node in self.connector().fetch_resource_tree()}

    def assert_rejected(self, pattern: str):
        return self.assertRaisesRegex(ArchitectureManifestError, pattern)


class TestExampleRepository(RepositoryTestCase):
    def setUp(self):
        super().setUp()
        self.root = os.path.join(self.root, "repository")
        shutil.copytree(EXAMPLE_REPOSITORY, self.root)

    def test_elements_carry_c4_levels_and_depths(self):
        nodes = self.nodes()
        cases = {
            "customer-platform": ("Context", 0),
            "customer-api": ("Container", 1),
            "order-controller": ("Component", 2),
            "prod-aks-cluster": ("DeploymentNode", 1),
            "azure-postgres-flexible": ("InfrastructureNode", 1),
        }
        for element_id, (level, depth) in cases.items():
            node = nodes[component_node_id(element_id)]
            with self.subTest(element_id=element_id):
                self.assertEqual((node.c4_level, node.depth), (level, depth))

    def test_deployments_become_references_to_runtime_nodes(self):
        database = self.nodes()[component_node_id("customer-database")]
        self.assertIn(
            (component_node_id("azure-postgres-flexible"), "Connects"), database.relationships
        )

    def test_nfrs_and_interfaces_attach_to_their_elements(self):
        nodes = self.nodes()
        self.assertEqual(nodes[component_node_id("customer-api")].nfr_requirements["tier"], 1)
        interfaces = nodes[component_node_id("customer-api")].security_interfaces
        self.assertEqual([i["id"] for i in interfaces], ["customer-rest-api"])
        self.assertEqual(interfaces[0]["exposure"], "public")

    def test_risks_from_the_security_section_form_the_risk_register(self):
        nodes = self.nodes()
        self.assertIn(RISK_REGISTER_NODE_ID, nodes)
        risk = nodes["architecture-as-code-risk-RISK-0101"]
        self.assertEqual(risk.relationships, [(component_node_id("payment-adapter"), "Connects")])

    def test_documents_catalogue_and_policies_are_loaded(self):
        repository = self.repository()
        self.assertEqual(repository.requirements[0].doc_id, "REQ-0001")
        self.assertEqual(
            repository.requirements[0].element_ids, ("customer-portal", "order-controller")
        )
        self.assertEqual(repository.decisions[0].doc_id, "0001")
        self.assertEqual(repository.decisions[0].status, "accepted")
        statuses = {e.name: e.status for e in repository.technology_catalog}
        self.assertEqual(statuses["Apache Struts"], "prohibited")
        self.assertEqual(repository.policies[0].policy_id, "critical-systems-resilient")
        self.assertEqual(repository.policies[0].rule["kind"], "nfr-resiliency")

    def test_element_files_are_recorded_for_diagnostics(self):
        files = self.repository().element_files
        self.assertEqual(files["customer-api"], "02-containers/customer-platform.json")

    def test_loading_is_deterministic(self):
        first = [(n.id, n.relationships) for n in self.connector().fetch_resource_tree()]
        second = [(n.id, n.relationships) for n in self.connector().fetch_resource_tree()]
        self.assertEqual(first, second)

    def test_cli_validates_a_repository(self):
        output = io.StringIO()
        with patch.object(sys, "argv", ["prog", self.root]), contextlib.redirect_stdout(output):
            self.assertEqual(architecture_as_code.main(), 0)
        self.assertIn("Architecture repository is valid", output.getvalue())
        self.assertIn("13 elements", output.getvalue())

    def test_cli_reads_the_repository_once(self):
        # The CLI parsed and validated every file twice.
        connector_class = architecture_as_code.ArchitectureAsCodeConnector
        load = connector_class.load_manifest
        with (
            patch.object(sys, "argv", ["prog", self.root]),
            contextlib.redirect_stdout(io.StringIO()),
            patch.object(connector_class, "load_manifest", autospec=True, side_effect=load) as read,
        ):
            self.assertEqual(architecture_as_code.main(), 0)
        self.assertEqual(read.call_count, 1)


class TestRepositoryLayout(RepositoryTestCase):
    def test_plural_deployment_folder_is_accepted(self):
        self.declare("04-deployments/env.json", elements=[element("prod", "Environment")])
        self.assertEqual(self.load().c4_levels["prod"], "DeploymentNode")

    def test_singular_and_plural_deployment_folders_together_are_ambiguous(self):
        self.declare("04-deployment/a.json", elements=[element("a")])
        self.declare("04-deployments/b.json", elements=[element("b")])
        with self.assert_rejected("not both"):
            self.load()

    def test_directory_without_element_sections_is_rejected(self):
        self.write("docs/notes.md", "# Notes")
        with self.assert_rejected("none of the C4 element sections"):
            self.load()

    def test_prose_readmes_and_dotfiles_are_skipped(self):
        self.write_system()
        self.write("02-containers/README.md", "# Containers")
        self.write("02-containers/notes.md", "Prose")
        self.write("02-containers/.DS_Store", "binary")
        self.assertEqual(len(self.load().records), 3)

    def test_unexpected_file_type_in_an_element_section_is_rejected(self):
        self.write_system()
        self.write("02-containers/shop.txt", "elements: []")
        with self.assert_rejected("accepts only .json, .yaml, .yml and .md"):
            self.load()

    def test_elements_in_subdirectories_are_read(self):
        self.write_system()
        self.declare(
            "03-components/payments/adapters.json",
            elements=[element("card-adapter", "Adapter", parentId="shop-api")],
        )
        self.assertIn("card-adapter", self.load().c4_levels)

    @unittest.skipIf(not hasattr(os, "symlink"), "symlinks unavailable")
    def test_symlinks_are_refused(self):
        self.write_system()
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        target = os.path.join(outside.name, "secret.json")
        Path(target).write_text("{}", encoding="utf-8")
        os.symlink(target, os.path.join(self.root, "02-containers", "linked.json"))
        with self.assert_rejected("symlink"):
            self.load()

    def test_oversized_file_is_rejected(self):
        self.write_system()
        self.write("02-containers/big.json", " " * (MAX_FILE_BYTES + 1))
        with self.assert_rejected("size limit"):
            self.load()

    def test_nesting_depth_is_bounded(self):
        self.write_system()
        self.declare("02-containers/" + "/".join(["d"] * 12) + "/deep.json", elements=[])
        with self.assert_rejected("nested deeper"):
            self.load()


class TestRepositoryDeclarations(RepositoryTestCase):
    def test_file_without_schema_version_is_rejected(self):
        self.write("01-context/system.json", {"elements": [element("shop")]})
        with self.assert_rejected("01-context/system.json must be an object with schemaVersion: 2"):
            self.load()

    def test_unknown_top_level_key_is_rejected(self):
        self.declare("01-context/system.json", elements=[], components=[])
        with self.assert_rejected("unsupported keys"):
            self.load()

    def test_deployments_are_only_accepted_in_the_deployment_section(self):
        self.declare("01-context/system.json", elements=[], deployments=[])
        with self.assert_rejected("unsupported keys"):
            self.load()

    def test_duplicate_json_key_names_the_file(self):
        self.write(
            "01-context/system.json",
            '{"schemaVersion": 2, "elements": [], "elements": []}',
        )
        with self.assert_rejected("01-context/system.json: Duplicate JSON object key"):
            self.load()

    def test_duplicate_element_across_files_names_both(self):
        self.declare("01-context/a.json", elements=[element("shop")])
        self.declare("01-context/b.json", elements=[element("shop")])
        with self.assert_rejected(r"Duplicate element id 'shop'.*01-context/a\.json"):
            self.load()

    def test_invalid_element_id_names_the_file(self):
        self.declare("01-context/a.json", elements=[element("../etc")])
        with self.assert_rejected(r"01-context/a\.json elements\[0\]\.id"):
            self.load()

    def test_c4_level_must_match_its_section(self):
        self.declare("02-containers/a.json", elements=[element("api", c4Level="Component")])
        with self.assert_rejected("c4Level must be one of \\['Container'\\]"):
            self.load()

    def test_code_level_is_allowed_under_a_component(self):
        self.write_system()
        self.declare(
            "03-components/code.json",
            elements=[element("order-repo", "Class", parentId="order-controller", c4Level="Code")],
        )
        self.assertEqual(self.load().c4_levels["order-repo"], "Code")


class TestC4Hierarchy(RepositoryTestCase):
    def test_component_without_container_parent_is_rejected(self):
        self.declare("03-components/a.json", elements=[element("orphan", "Controller")])
        with self.assert_rejected("Component 'orphan' cannot have no parent"):
            self.connector().fetch_resource_tree()

    def test_component_directly_under_context_is_rejected(self):
        self.declare("01-context/a.json", elements=[element("shop")])
        self.declare("03-components/b.json", elements=[element("ctl", parentId="shop")])
        with self.assert_rejected("Component 'ctl' cannot have Context; expected Container"):
            self.load()

    def test_container_under_container_is_rejected(self):
        self.declare(
            "02-containers/a.json",
            elements=[element("outer"), element("inner", parentId="outer")],
        )
        with self.assert_rejected("Container 'inner' cannot have Container"):
            self.load()

    def test_infrastructure_may_nest_under_a_deployment_node(self):
        self.declare("04-deployment/env.json", elements=[element("prod")])
        self.declare("05-infrastructure/db.json", elements=[element("rds", parentId="prod")])
        self.assertEqual(self.load().c4_levels["rds"], "InfrastructureNode")

    def test_cycles_are_still_detected(self):
        self.declare(
            "01-context/a.json",
            elements=[element("a", parentId="b"), element("b", parentId="a")],
        )
        with self.assert_rejected("contains a cycle"):
            self.connector().fetch_resource_tree()


class TestDeploymentMappings(RepositoryTestCase):
    def setUp(self):
        super().setUp()
        self.write_system()

    def deploy(self, *mappings: Dict[str, str], nodes: Any = None):
        self.declare(
            "04-deployment/prod.json",
            elements=nodes if nodes is not None else [element("cluster", "Cluster")],
            deployments=list(mappings),
        )

    def test_mapping_uses_an_explicit_reference_type(self):
        self.deploy({"elementId": "shop-api", "nodeId": "cluster", "typeId": "Deployed On"})
        api = self.nodes()[component_node_id("shop-api")]
        self.assertIn((component_node_id("cluster"), "Deployed On"), api.relationships)

    def test_element_must_be_a_container_or_component(self):
        self.deploy({"elementId": "shop", "nodeId": "cluster"})
        with self.assert_rejected("must be a Container or Component"):
            self.load()

    def test_node_must_be_a_runtime_element(self):
        self.deploy({"elementId": "shop-api", "nodeId": "order-controller"})
        with self.assert_rejected("must be a DeploymentNode or InfrastructureNode"):
            self.load()

    def test_unknown_element_is_rejected(self):
        self.deploy({"elementId": "missing", "nodeId": "cluster"})
        with self.assert_rejected("elementId must name a declared element"):
            self.load()

    def test_duplicate_mapping_is_rejected(self):
        mapping = {"elementId": "shop-api", "nodeId": "cluster"}
        self.deploy(mapping, dict(mapping))
        with self.assert_rejected("duplicates the mapping"):
            self.load()

    def test_unknown_mapping_key_is_rejected(self):
        self.deploy({"elementId": "shop-api", "nodeId": "cluster", "region": "eu"})
        with self.assert_rejected("unsupported keys"):
            self.load()


class TestNfrAndInterfaces(RepositoryTestCase):
    def setUp(self):
        super().setUp()
        self.write_system()

    def with_nfr(self, nfr: Dict[str, Any]):
        self.declare(
            "02-containers/shop.json",
            elements=[element("shop-api", "API", parentId="shop", nfr=nfr)],
        )

    def test_valid_nfr_is_kept(self):
        self.with_nfr({"tier": 1, "rtoMinutes": 30, "multiZone": True})
        self.assertEqual(self.load().nfr["shop-api"]["rtoMinutes"], 30)

    def test_invalid_nfr_is_rejected(self):
        cases: List[Tuple[Dict[str, Any], str]] = [
            ({"tier": 4}, "tier must be an integer from 1 to 3"),
            ({"rtoMinutes": -1}, "rtoMinutes"),
            ({"multiZone": 1}, "multiZone must be true or false"),
            ({"tier": True}, "tier must be an integer"),
            ({"sla": "99.9"}, "unsupported keys"),
        ]
        for nfr, message in cases:
            with self.subTest(nfr=nfr):
                self.with_nfr(nfr)
                with self.assert_rejected(message):
                    self.load()

    def interface(self, **overrides: Any):
        declaration = {
            "id": "shop-rest",
            "elementId": "shop-api",
            "kind": "api",
            "exposure": "public",
            "protocol": "HTTPS",
            **overrides,
        }
        self.declare("07-interfaces/shop.interfaces.json", interfaces=[declaration])

    def test_spec_path_must_exist_inside_the_repository(self):
        self.write("07-interfaces/shop.yaml", "openapi: 3.1.0")
        self.interface(specPath="07-interfaces/shop.yaml")
        declared = self.load().interfaces["shop-api"][0]
        self.assertEqual(declared["specPath"], "07-interfaces/shop.yaml")

        self.interface(specPath="07-interfaces/missing.yaml")
        with self.assert_rejected("is not a file inside the architecture source"):
            self.load()

    def test_spec_path_traversal_is_rejected(self):
        for spec_path in ("../outside.yaml", "/etc/passwd", "a/./b.yaml", "a\\b.yaml"):
            with self.subTest(spec_path=spec_path):
                self.interface(specPath=spec_path)
                with self.assert_rejected("relative path"):
                    self.load()

    @unittest.skipIf(not hasattr(os, "symlink"), "symlinks unavailable")
    def test_spec_path_cannot_escape_through_a_symlinked_directory(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        Path(outside.name, "spec.yaml").write_text("x", encoding="utf-8")
        os.symlink(outside.name, os.path.join(self.root, "linked"))
        self.interface(specPath="linked/spec.yaml")
        with self.assert_rejected("is not a file inside the architecture source"):
            self.load()

    def test_invalid_interface_values_are_rejected(self):
        cases = [
            ({"kind": "rpc"}, "kind must be one of"),
            ({"exposure": "world"}, "exposure must be one of"),
            ({"tlp": "WHITE"}, "tlp must be one of"),
            ({"authentication": "<script>"}, "authentication must be a short label"),
            ({"elementId": "missing"}, "elementId must name a declared element"),
            ({"owner": "x"}, "unsupported keys"),
        ]
        for overrides, message in cases:
            with self.subTest(overrides=overrides):
                self.interface(**overrides)
                with self.assert_rejected(message):
                    self.load()

    def test_other_files_in_the_interfaces_section_are_attachments(self):
        self.write("07-interfaces/events.asyncapi.json", '{"asyncapi": "3.0.0"}')
        self.interface()
        self.assertEqual(len(self.load().interfaces["shop-api"]), 1)


class TestDocuments(RepositoryTestCase):
    def setUp(self):
        super().setUp()
        self.write_system()

    def test_decision_files_must_follow_madr_naming(self):
        self.write("09-decisions/use-postgres.md", "# Use PostgreSQL")
        with self.assert_rejected("NNNN-title.md"):
            self.load()

    def test_decision_needs_a_title(self):
        self.write("09-decisions/0001-x.md", "---\nstatus: accepted\n---\nNo heading.")
        with self.assert_rejected("needs a '# Title' heading"):
            self.load()

    def test_duplicate_decision_numbers_are_rejected(self):
        self.write("09-decisions/0001-a.md", "# A")
        self.write("09-decisions/0001-b.md", "# B")
        with self.assert_rejected("Duplicate decision number 0001"):
            self.load()

    def test_documents_must_reference_declared_elements(self):
        self.write("08-requirements/r.md", "---\nid: REQ-1\nelements: [shop, ghost]\n---\n# R")
        with self.assert_rejected(r"unknown elements \['ghost'\]"):
            self.load()

    def test_requirement_without_front_matter_uses_its_heading(self):
        self.write("08-requirements/orders/req.md", "# Requirements: Orders")
        requirement = self.repository().requirements[0]
        self.assertIsNone(requirement.doc_id)
        self.assertEqual(requirement.title, "Requirements: Orders")
        self.assertEqual(requirement.path, "08-requirements/orders/req.md")

    def test_duplicate_requirement_ids_are_rejected(self):
        self.write("08-requirements/a.md", "---\nid: REQ-1\n---\n# A")
        self.write("08-requirements/b.md", "---\nid: REQ-1\n---\n# B")
        with self.assert_rejected("Duplicate requirement id 'REQ-1'"):
            self.load()


class TestCatalogueAndPolicies(RepositoryTestCase):
    def setUp(self):
        super().setUp()
        self.write_system()

    def test_json_catalogue_is_strict_about_keys(self):
        self.declare(
            "10-standards/catalog.json",
            technologies=[{"name": "Redis", "status": "approved", "team": "x"}],
        )
        with self.assert_rejected("unsupported keys"):
            self.load()

    def test_a_catalogue_entry_names_its_owner(self):
        self.declare(
            "10-standards/catalog.json",
            technologies=[{"name": "Redis", "status": "approved", "owner": "data@acme.example"}],
        )
        self.assertEqual(self.repository().technology_catalog[0].owner, "data@acme.example")

    def test_an_owner_that_is_not_a_name_or_address_is_refused(self):
        self.declare(
            "10-standards/catalog.json",
            technologies=[{"name": "Redis", "status": "approved", "owner": "<script>"}],
        )
        with self.assert_rejected("owner must be"):
            self.load()

    def test_markdown_catalogue_ignores_extra_columns_and_normalises_status(self):
        self.write(
            "10-standards/catalog.md",
            "| Name | Status | Owner |\n|---|---|---|\n| Redis | Deprecated | data |\n",
        )
        entry = self.repository().technology_catalog[0]
        self.assertEqual((entry.name, entry.status), ("Redis", "deprecated"))
        self.assertEqual(entry.owner, "data")

    def test_invalid_catalogue_status_is_rejected(self):
        self.write("10-standards/catalog.md", "| name | status |\n|---|---|\n| Redis | maybe |\n")
        with self.assert_rejected("status must be one of"):
            self.load()

    def test_technology_catalogued_twice_is_rejected(self):
        self.write("10-standards/a.md", "| name | status |\n|---|---|\n| Redis | approved |\n")
        self.declare("10-standards/b.json", technologies=[{"name": "redis", "status": "approved"}])
        with self.assert_rejected("is catalogued in"):
            self.load()

    def test_duplicate_policy_ids_are_rejected(self):
        policy = {"id": "p1", "description": "Rule"}
        self.declare("policies/a.json", policies=[policy])
        self.declare("policies/b.json", policies=[policy])
        with self.assert_rejected("Duplicate policy id 'p1'"):
            self.load()

    def test_non_json_policy_files_are_kept_but_not_read(self):
        self.write("policies/resiliency.rego", "package architecture")
        self.assertEqual(self.repository().policies, [])


class TestSingleManifestC4Extensions(RepositoryTestCase):
    def manifest(self, **content: Any):
        return self.write("architecture.json", content)

    def test_v1_manifest_cannot_use_c4_extensions(self) -> None:
        cases: Tuple[Tuple[Dict[str, Any], Dict[str, Any]], ...] = (
            ({"c4Level": "Context"}, {}),
            ({"nfr": {"tier": 1}}, {}),
            ({}, {"deployments": []}),
            ({}, {"interfaces": []}),
        )
        for component_extra, manifest_extra in cases:
            with self.subTest(component=component_extra, manifest=manifest_extra):
                path = self.manifest(
                    schemaVersion=1,
                    components=[element("shop", **component_extra)],
                    **manifest_extra,
                )
                with self.assert_rejected("require schemaVersion: 2"):
                    self.connector(path).load_manifest()

    def test_c4_child_of_an_unlevelled_parent_is_rejected(self):
        path = self.manifest(
            schemaVersion=2,
            components=[element("legacy"), element("api", parentId="legacy", c4Level="Container")],
        )
        with self.assert_rejected("declares no c4Level"):
            self.connector(path).load_manifest()

    def test_spec_paths_resolve_against_the_manifest_directory(self):
        self.write("specs/api.yaml", "openapi: 3.1.0")
        path = self.manifest(
            schemaVersion=2,
            components=[element("api", c4Level="Container")],
            interfaces=[
                {
                    "id": "api-rest",
                    "elementId": "api",
                    "kind": "api",
                    "exposure": "internal",
                    "protocol": "HTTPS",
                    "specPath": "specs/api.yaml",
                }
            ],
        )
        parsed = self.connector(path).load_manifest()
        self.assertIsNone(parsed.repository)
        self.assertEqual(parsed.interfaces["api"][0]["specPath"], "specs/api.yaml")


class TestImplementsPattern(RepositoryTestCase):
    BINDING = {
        "id": "three-tier-web",
        "roleBindings": {"shop-api": "application", "shop-gateway": "api_gateway"},
    }

    def manifest(self, schema_version: int = 2, **solution_extra: Any):
        return self.write(
            "architecture.json",
            {
                "schemaVersion": schema_version,
                "components": [
                    element("shop", "Software System", **solution_extra),
                    element("shop-api", "API", parentId="shop"),
                    element("shop-gateway", "Gateway", parentId="shop"),
                ],
            },
        )

    def test_single_manifest_binds_elements_to_roles(self):
        parsed = self.connector(self.manifest(implementsPattern=self.BINDING)).load_manifest()
        binding = parsed.pattern_bindings["shop"]
        self.assertEqual(binding.pattern_id, "three-tier-web")
        self.assertEqual(
            binding.role_bindings,
            (
                ("shop-api", "application"),
                ("shop-gateway", "api_gateway"),
            ),
        )
        self.assertEqual(
            binding.roles(),
            {
                "application": ("shop-api",),
                "api_gateway": ("shop-gateway",),
            },
        )

    def test_repository_context_element_binds_elements_to_roles(self):
        self.declare(
            "01-context/system.json",
            elements=[
                element(
                    "shop",
                    "Software System",
                    implementsPattern={
                        "id": "three-tier-web",
                        "roleBindings": {"shop-api": "application"},
                    },
                ),
            ],
        )
        self.declare(
            "02-containers/shop.json", elements=[element("shop-api", "API", parentId="shop")]
        )
        self.assertEqual(
            self.load().pattern_bindings["shop"].roles(), {"application": ("shop-api",)}
        )

    def test_only_a_context_or_container_element_may_implement_a_pattern(self):
        self.declare("01-context/system.json", elements=[element("shop", "Software System")])
        self.declare(
            "02-containers/shop.json",
            elements=[
                element(
                    "shop-api",
                    "API",
                    parentId="shop",
                    implementsPattern={"id": "web-api", "roleBindings": {"orders": "app_service"}},
                )
            ],
        )
        self.declare(
            "03-components/api.json",
            elements=[
                element(
                    "orders",
                    "Controller",
                    parentId="shop-api",
                    implementsPattern={"id": "web-api", "roleBindings": {"orders": "app_service"}},
                )
            ],
        )
        with self.assert_rejected("only allowed on a Context or Container element"):
            self.load()
        self.declare(
            "03-components/api.json",
            elements=[element("orders", "Controller", parentId="shop-api")],
        )
        self.assertEqual(self.load().pattern_bindings["shop-api"].pattern_id, "web-api")

    def test_version_1_rejects_implements_pattern(self):
        with self.assert_rejected("require schemaVersion: 2"):
            self.connector(
                self.manifest(schema_version=1, implementsPattern=self.BINDING)
            ).load_manifest()

    def test_rejects_malformed_bindings(self):
        cases = {
            "not an object": ("three-tier-web", "must be an object"),
            "unknown key": (dict(self.BINDING, version=2), "unsupported keys"),
            "bad pattern id": (dict(self.BINDING, id="../web"), "valid pattern identifier"),
            "missing pattern id": (
                {"roleBindings": {"shop-api": "app"}},
                "valid pattern identifier",
            ),
            "empty bindings": (dict(self.BINDING, roleBindings={}), "roleBindings"),
            "list bindings": (dict(self.BINDING, roleBindings=["shop-api"]), "roleBindings"),
            "unknown element": (
                dict(self.BINDING, roleBindings={"shop-db": "database"}),
                "unknown element",
            ),
            "camel role": (
                dict(self.BINDING, roleBindings={"shop-api": "apiGateway"}),
                "snake_case",
            ),
            "list role": (
                dict(self.BINDING, roleBindings={"shop-api": ["application"]}),
                "snake_case",
            ),
        }
        for name, (binding, message) in cases.items():
            with self.subTest(name), self.assert_rejected(message):
                self.connector(self.manifest(implementsPattern=binding)).load_manifest()


class TestFrontmatter(unittest.TestCase):
    def test_flat_values_lists_and_quotes(self):
        data, body = split_frontmatter(
            "---\nid: REQ-1\ntitle: \"A: B\"\nelements: [a, 'b']\n# comment\n---\n# Body", "f"
        )
        self.assertEqual(data, {"id": "REQ-1", "title": "A: B", "elements": ["a", "b"]})
        self.assertEqual(body, "# Body")

    def test_text_without_front_matter_is_all_body(self):
        self.assertEqual(split_frontmatter("# Title", "f"), ({}, "# Title"))

    def test_unsupported_yaml_is_rejected(self):
        cases = [
            ("---\nkey:\n  nested: 1\n---\n", "flat 'key: value'"),
            ("---\nitems:\n- a\n---\n", "flat 'key: value'"),
            ("---\ntext: |\n---\n", "nested or multi-line"),
            ("---\nmap: {a: 1}\n---\n", "nested or multi-line"),
            ("---\nid: 1\nid: 2\n---\n", "duplicate front matter key"),
            ("---\nid: 1\n", "no closing '---'"),
            ("---\nnot a pair\n---\n", "expected 'key: value'"),
        ]
        for text, message in cases:
            with self.subTest(text=text), self.assertRaisesRegex(C4Error, message):
                split_frontmatter(text, "f")


class TestMarkdownTable(unittest.TestCase):
    def test_parses_first_table_with_escaped_pipes(self):
        text = "Intro\n\n| Name | Notes |\n|:--|--:|\n| A | x \\| y |\n\n| Other |\n|---|\n| z |\n"
        self.assertEqual(parse_markdown_table(text, "t"), [{"name": "A", "notes": "x | y"}])

    def test_malformed_tables_are_rejected(self):
        cases = [
            ("| a | b |\n| c | d |\n", "separator row"),
            ("| a | b |\n", "no separator row"),
            ("| a | b |\n|---|---|\n| 1 |\n", "row has 1 cells"),
            ("| a | a |\n|---|---|\n", "unique and non-empty"),
        ]
        for text, message in cases:
            with self.subTest(text=text), self.assertRaisesRegex(C4Error, message):
                parse_markdown_table(text, "t")

    def test_text_without_a_table_has_no_rows(self):
        self.assertEqual(parse_markdown_table("Just prose.", "t"), [])


if __name__ == "__main__":
    unittest.main()
