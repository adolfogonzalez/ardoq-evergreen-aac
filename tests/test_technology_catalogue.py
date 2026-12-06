"""The architecture repository's 10-standards/ catalogue in Ardoq: a Technology
Catalogue root with one Technology Standard per entry, each element's references to
the standards its technologies are and its catalogue status, and each element's
policy findings."""

import shutil
import unittest
from pathlib import Path
from typing import Any, Dict

from test_architecture_repository import EXAMPLE_REPOSITORY, RepositoryTestCase, element
from test_canonical_servicenow import ServiceNowScenario, snow

from ardoq_sync.connectors.architecture_as_code import component_node_id
from ardoq_sync.models import (
    TECHNOLOGY_CATALOGUE_TYPE,
    TECHNOLOGY_STANDARD_TYPE,
    ResourceNode,
    technology_node_id,
)

CPE_POSTGRES = "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*"


class CatalogueTestCase(RepositoryTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_system()

    def catalogue(self, *rows: Dict[str, Any]) -> None:
        self.declare("10-standards/catalog.json", technologies=list(rows))

    def use(self, element_id: str, *technologies: Dict[str, str]) -> None:
        """Rewrites the component file so ``element_id`` declares ``technologies``."""
        self.declare(
            "03-components/api.json",
            elements=[
                element(
                    "order-controller",
                    "Controller",
                    parentId="shop-api",
                    **(
                        {"technologies": list(technologies)}
                        if element_id == "order-controller"
                        else {}
                    ),
                )
            ],
        )


class TestCatalogueNodes(CatalogueTestCase):
    def test_each_entry_is_a_technology_standard_under_one_catalogue(self) -> None:
        self.catalogue(
            {"name": "Redis", "status": "approved", "owner": "data-team"},
            {"name": "Struts", "status": "prohibited", "replacement": "Spring Boot"},
        )
        nodes = self.nodes()
        root = nodes[technology_node_id()]
        self.assertEqual(
            (root.name, root.depth, root.resource_type),
            ("Technology Catalogue", 0, TECHNOLOGY_CATALOGUE_TYPE),
        )
        redis = nodes[technology_node_id("Redis")]
        self.assertEqual((redis.parent_id, redis.depth), (root.id, 1))
        self.assertEqual(redis.resource_type, TECHNOLOGY_STANDARD_TYPE)
        self.assertEqual(
            redis.extra_fields,
            {
                "technology_status": "approved",
                "technology_cpe": "",
                "technology_replacement": "",
                "technology_owner": "data-team",
            },
        )
        struts = nodes[technology_node_id("struts")]
        self.assertEqual(struts.extra_fields["technology_replacement"], "Spring Boot")
        self.assertIn("Use Spring Boot instead.", struts.description)

    def test_without_a_catalogue_nothing_is_published(self) -> None:
        self.assertNotIn(technology_node_id(), self.nodes())

    def test_ids_do_not_depend_on_case_or_order(self) -> None:
        self.assertEqual(technology_node_id("Redis"), technology_node_id("REDIS"))
        self.assertNotEqual(technology_node_id("Redis"), technology_node_id())
        self.assertLessEqual(len(technology_node_id("x" * 100)), 128)


class TestCatalogueProductKeys(CatalogueTestCase):
    """A standard may carry its ServiceNow Technology Product key (ADR 0024)."""

    def test_a_standard_carries_its_trmp_as_its_dog_tag(self) -> None:
        self.catalogue({"name": "PostgreSQL", "status": "approved", "trmp": "trmp00108"})
        fields = self.nodes()[technology_node_id("PostgreSQL")].extra_fields
        self.assertEqual(fields["dog_tag_trmp"], "TRMP00108")
        self.assertEqual(fields["dog_tag_trmp_all"], ["TRMP00108"])
        self.assertNotIn("dog_tag_apm", fields)

    def test_a_markdown_table_takes_a_trmp_column(self) -> None:
        self.write(
            "10-standards/catalog.md",
            "| Name | Status | TRMP |\n|---|---|---|\n"
            "| PostgreSQL | approved | TRMP00108 |\n| Redis | approved | |\n",
        )
        nodes = self.nodes()
        self.assertEqual(
            nodes[technology_node_id("PostgreSQL")].extra_fields["dog_tag_trmp"], "TRMP00108"
        )
        self.assertNotIn("dog_tag_trmp", nodes[technology_node_id("Redis")].extra_fields)

    def test_a_key_that_is_no_technology_product_is_refused(self) -> None:
        for value in ("APM00108", "TRMP12", "postgres"):
            with self.subTest(value=value):
                self.catalogue({"name": "PostgreSQL", "status": "approved", "trmp": value})
                with self.assert_rejected("trmp must be a Technology Product key"):
                    self.nodes()

    def test_two_standards_may_not_share_a_key(self) -> None:
        self.catalogue(
            {"name": "PostgreSQL", "status": "approved", "trmp": "TRMP00108"},
            {"name": "Postgres", "status": "approved", "trmp": "trmp00108"},
        )
        with self.assert_rejected("TRMP00108 is given to 'PostgreSQL' and 'Postgres'"):
            self.nodes()

    def test_the_canonical_model_joins_the_standard_to_its_product(self) -> None:
        self.catalogue({"name": "PostgreSQL", "status": "approved", "trmp": "TRMP00108"})
        standard = self.nodes()[technology_node_id("PostgreSQL")]
        scenario = ServiceNowScenario()
        scenario.sync(
            0,
            {
                "ServiceNow": [snow("pg", "TechnologyProduct", dog_tag_trmp="TRMP00108")],
                "ArchitectureAsCode": [standard],
            },
        )
        self.assertEqual(
            scenario.entity("ServiceNow", "servicenow-pg"),
            scenario.entity("ArchitectureAsCode", standard.id),
        )


class TestElementCatalogueStatus(CatalogueTestCase):
    def test_an_element_references_its_standards_and_carries_the_worst_status(self) -> None:
        self.catalogue(
            {"name": "Redis", "status": "approved"},
            {"name": "Struts", "status": "deprecated"},
        )
        self.use("order-controller", {"name": "Redis"}, {"name": "Struts"})
        node = self.nodes()[component_node_id("order-controller")]
        self.assertEqual(node.technology_catalog_status, "deprecated")
        targets = {target for target, _ in node.relationships}
        self.assertTrue({technology_node_id("Redis"), technology_node_id("Struts")} <= targets)
        self.assertIn((technology_node_id("Redis"), "Connects"), node.relationships)

    def test_an_uncatalogued_technology_is_worse_than_approved_and_links_nothing(self) -> None:
        self.catalogue({"name": "Redis", "status": "approved"})
        self.use("order-controller", {"name": "Redis"}, {"name": "Cobol"})
        node = self.nodes()[component_node_id("order-controller")]
        self.assertEqual(node.technology_catalog_status, "uncatalogued")
        standards = [
            t for t, _ in node.relationships if t.startswith("architecture-as-code-technology-")
        ]
        self.assertEqual(standards, [technology_node_id("Redis")])

    def test_prohibited_outranks_every_other_status(self) -> None:
        self.catalogue(
            {"name": "Redis", "status": "deprecated"},
            {"name": "Struts", "status": "prohibited"},
        )
        self.use("order-controller", {"name": "Struts"}, {"name": "Redis"}, {"name": "Cobol"})
        node = self.nodes()[component_node_id("order-controller")]
        self.assertEqual(node.technology_catalog_status, "prohibited")

    def test_a_technology_matches_by_cpe_before_name(self) -> None:
        self.catalogue({"name": "PostgreSQL", "status": "approved", "cpe": CPE_POSTGRES})
        self.use("order-controller", {"name": "Postgres 16", "cpe": CPE_POSTGRES})
        node = self.nodes()[component_node_id("order-controller")]
        self.assertEqual(node.technology_catalog_status, "approved")
        self.assertIn(technology_node_id("PostgreSQL"), {t for t, _ in node.relationships})

    def test_an_element_without_technologies_has_no_status(self) -> None:
        self.catalogue({"name": "Redis", "status": "approved"})
        self.assertIsNone(self.nodes()[component_node_id("shop")].technology_catalog_status)


class TestElementPolicyFindings(RepositoryTestCase):
    def setUp(self) -> None:
        super().setUp()
        shutil.copytree(EXAMPLE_REPOSITORY, self.root, dirs_exist_ok=True)

    def test_each_element_carries_its_unwaived_findings(self) -> None:
        nodes = self.nodes()
        elements = [n for n in nodes.values() if n.c4_level]
        self.assertTrue(elements)
        others = [n for n in nodes.values() if not n.c4_level]
        self.assertTrue(all(n.policy_violations is None for n in others))
        for node in elements:
            with self.subTest(element=node.id):
                self.assertIsNotNone(node.policy_violations)

    def test_a_finding_names_its_severity_and_rule(self) -> None:
        self.declare(
            "01-context/extra.json",
            elements=[element("Bad_Name", "Software System")],
        )
        node = self.nodes()[component_node_id("Bad_Name")]
        self.assertTrue(node.policy_violations)
        self.assertTrue(
            any(f.startswith("warning naming-standards: ") for f in node.policy_violations or [])
        )

    def test_unevaluated_policies_leave_the_findings_unset(self) -> None:
        connector = self.connector()
        connector._evaluate_policies = lambda parsed, patterns=None: None  # type: ignore[method-assign]
        nodes = {n.id: n for n in connector.fetch_resource_tree()}
        self.assertTrue(all(n.policy_violations is None for n in nodes.values()))


class TestNodeValidation(unittest.TestCase):
    def test_an_unknown_catalogue_status_is_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "technology_catalog_status"):
            ResourceNode(id="n", name="n", depth=0, source="s", technology_catalog_status="ok")

    def test_an_empty_finding_is_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "policy_violations"):
            ResourceNode(id="n", name="n", depth=0, source="s", policy_violations=[""])


class TestExampleCatalogue(RepositoryTestCase):
    def test_the_example_catalogue_is_published_with_its_owners(self) -> None:
        shutil.copytree(EXAMPLE_REPOSITORY, self.root, dirs_exist_ok=True)
        nodes = self.nodes()
        standards = [n for n in nodes.values() if n.resource_type == TECHNOLOGY_STANDARD_TYPE]
        catalogue = (Path(self.root) / "10-standards" / "technology-catalog.md").read_text()
        self.assertEqual(len(standards), catalogue.count("\n|") - 2)
        struts = nodes[technology_node_id("Apache Struts")]
        self.assertEqual(struts.extra_fields["technology_owner"], "architecture-board")


if __name__ == "__main__":
    unittest.main()
