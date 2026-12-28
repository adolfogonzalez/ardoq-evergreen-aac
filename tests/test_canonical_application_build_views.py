"""The Gold views of how an application is built, run on the five tasks (ADR 0075).

The records are nodes as the sources stage them (``_build_records``), loaded by
the real tasks into DuckDB and read back through the views' own SQL: the
components, the technologies by where each was found, the installed software,
the interfaces, the repositories and the coverage.
"""

import dataclasses
import json
import unittest
from pathlib import Path
from typing import Any, ClassVar, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from unittest.mock import MagicMock, patch

import _build_records as records
from test_canonical_resolution_scenarios import ALL_RULES_ON, SCHEMAS, run_id
from test_canonical_vmware_guest_views import GuestScenario

from ardoq_sync.application_build import rules as build_rules
from ardoq_sync.application_build.rules import (
    BASIS_DECLARED,
    BASIS_DISCOVERED,
    CLOUD_SERVICE,
    CONTAINER_IMAGE,
    DECLARED,
    INSTALLED_SOFTWARE,
    KIND_DATABASE_ENGINE,
    KIND_LANGUAGE,
    KIND_LIBRARY,
    KIND_PLATFORM,
    KIND_RUNTIME,
    KIND_TECHNOLOGY,
    NOT_REPORTED,
    REPOSITORY,
    SERVICE_VERSION_FIELD,
    WHERE_FOUND,
)
from ardoq_sync.canonical import application_build_sql as sql
from ardoq_sync.canonical import application_build_views as views
from ardoq_sync.canonical.application_build_sql import (
    AGREES,
    AREA_COMPONENTS,
    AREA_INTERFACES,
    AREA_LIBRARIES,
    DECLARED_ONLY,
    DIFFERS,
    DISCOVERED_ONLY,
    FOUND,
    LINKED,
    NONE_FOUND,
    NOT_COMPARED,
    NOT_DECLARED,
    NOT_FOUND,
    NOT_READ,
    SIDE_NOT_READ,
    UNCATALOGUED,
)
from ardoq_sync.canonical.data_flow_views import AMBIGUOUS, ATTRIBUTED, NOT_ATTRIBUTED
from ardoq_sync.canonical.genie_ontology import PERSONA_ARB, genie_space
from ardoq_sync.canonical.gold_reconciliation import VIEW_ENTITY_CURRENT
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.connectors.azure import AzureConnector, _pruned
from ardoq_sync.masking.classification import load_classification
from ardoq_sync.masking.pseudonyms import (
    KIND_ID,
    KIND_NAME,
    KIND_PLAIN,
    KIND_TEXT,
    KIND_UNCLASSIFIED,
)
from ardoq_sync.mcp.tools import INTEL_ATTRIBUTES
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.run_records import canonical_records
from ardoq_sync.utils.exceptions import ValidationError
from ardoq_sync.utils.security import REDACTED, redact_sensitive_fields

Row = Dict[str, Any]
SOURCE_ROOT = Path(__file__).parent.parent / "src" / "ardoq_sync"


class BuildScenario(GuestScenario):
    """The five tasks, with the build views among the Gold task's derived views."""

    def load(self, batches: Mapping[str, Sequence[object]], run: int = 0) -> "BuildScenario":
        self.sync(run, {source: list(nodes) for source, nodes in batches.items()})
        return self

    def view(self, name: str) -> List[Row]:
        return self.warehouse.view_rows(quoted("arch", SCHEMAS.gold, name))

    def named(self, name: str) -> List[Row]:
        """A view's rows with every entity ID read as the name of its entity."""
        known = {
            str(row["enterprise_entity_id"]): str(row["canonical_name"])
            for row in self.view(VIEW_ENTITY_CURRENT)
            if row["canonical_name"] is not None
        }
        return [
            {
                column: known.get(str(value), value) if column.endswith("_entity_id") else value
                for column, value in row.items()
            }
            for row in self.view(name)
        ]

    def technologies(self) -> List[Row]:
        return self.named(views.VIEW_APPLICATION_TECHNOLOGIES_CURRENT)

    def installed(self) -> List[Row]:
        return self.named(views.VIEW_APPLICATION_INSTALLED_SOFTWARE_CURRENT)

    def coverage(self) -> Dict[Tuple[str, str, str], Row]:
        return {
            (
                str(row["application_enterprise_entity_id"]),
                str(row["build_area"]),
                str(row["source_system"]),
            ): row
            for row in self.named(views.VIEW_APPLICATION_BUILD_COVERAGE_CURRENT)
        }


def one(rows: Sequence[Row], **wanted: Any) -> Row:
    """The one row that holds every wanted value."""
    found = [row for row in rows if all(row[key] == value for key, value in wanted.items())]
    assert len(found) == 1, (wanted, found)
    return found[0]


def some(rows: Sequence[Row], **wanted: Any) -> List[Row]:
    return [row for row in rows if all(row[key] == value for key, value in wanted.items())]


def element(row: Row) -> Any:
    return row["element_enterprise_entity_id"]


class TestTheEstate(unittest.TestCase):
    """One estate with a technology in every place, read through each view."""

    scenario: ClassVar[BuildScenario]
    found: ClassVar[List[Row]]
    installed: ClassVar[List[Row]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = BuildScenario().load(records.estate())
        cls.found = cls.scenario.technologies()
        cls.installed = cls.scenario.installed()

    def test_each_row_has_the_columns_of_its_view_in_order(self) -> None:
        for name in views.APPLICATION_BUILD_VIEWS:
            rows = self.scenario.view(name)
            self.assertTrue(rows, name)
            self.assertEqual(tuple(rows[0]), views.VIEW_COLUMNS[name], name)

    # --- the components ---------------------------------------------------

    def test_the_systems_containers_and_components_are_rows_under_their_application(
        self,
    ) -> None:
        rows = self.scenario.named(views.VIEW_APPLICATION_COMPONENTS_CURRENT)
        held = {
            element(row): (
                row["application_enterprise_entity_id"],
                row["application_key"],
                row["parent_enterprise_entity_id"],
                row["c4_level"],
                row["containment_depth"],
            )
            for row in rows
        }
        self.assertEqual(
            held,
            {
                "Shop": ("Shop", records.SHOP, None, "Context", 0),
                "Shop Web": ("Shop", records.SHOP, "Shop", "Container", 1),
                "Checkout": ("Shop", records.SHOP, "Shop Web", "Component", 2),
                "Shop Database": ("Shop", records.SHOP, "Shop", "Container", 1),
                "Shop Platform": ("Shop", records.SHOP, "Shop", "Container", 1),
                "Billing": ("Billing", records.BILLING, None, "Context", 0),
                "Ledger Store": ("Billing", records.BILLING, "Billing", "Container", 1),
            },
        )
        # A deployment node, a catalogue entry, a machine and a repository are none.
        self.assertEqual(len(rows), len(held))

    def test_a_component_says_its_pattern_its_catalogue_status_and_where_it_is_from(
        self,
    ) -> None:
        rows = self.scenario.named(views.VIEW_APPLICATION_COMPONENTS_CURRENT)
        web = one(rows, element_enterprise_entity_id="Shop Web")
        self.assertEqual(
            (web["pattern_id"], web["pattern_role"], web["pattern_conformance"]),
            ("resilient-web-api", "app_service", "Compliant"),
        )
        self.assertEqual(web["technology_catalog_status"], "deprecated")
        self.assertEqual(web["entity_type"], "service")
        self.assertEqual(web["basis"], BASIS_DECLARED)
        self.assertEqual(web["application_attribution"], ATTRIBUTED)
        self.assertEqual(web["contributing_sources"], ["ArchitectureAsCode"])
        self.assertEqual(web["last_seen_batch_id"], run_id(0))
        module = one(rows, element_enterprise_entity_id="Checkout")
        self.assertIsNone(module["pattern_id"])
        self.assertEqual(module["pattern_conformance"], NOT_REPORTED)
        self.assertEqual(module["technology_catalog_status"], NOT_REPORTED)
        # The application is one entity of the architecture file and the CMDB.
        shop = one(rows, element_enterprise_entity_id="Shop")
        self.assertEqual(shop["contributing_sources"], ["ArchitectureAsCode", "ServiceNow"])

    # --- where a technology is found --------------------------------------

    def test_a_technology_is_found_in_each_of_the_five_places(self) -> None:
        places = {row["where_found"] for row in [*self.found, *self.installed]}
        self.assertEqual(places, set(WHERE_FOUND))
        for row in [*self.found, *self.installed]:
            with self.subTest(technology=row["technology"], where=row["where_found"]):
                declared = row["where_found"] == DECLARED
                self.assertEqual(row["basis"], BASIS_DECLARED if declared else BASIS_DISCOVERED)
                self.assertIn(row["technology_kind"], build_rules.TECHNOLOGY_KINDS)
                self.assertEqual(row["batch_id"], run_id(0))
                self.assertTrue(row["source_system"])
                self.assertIn(row["version_comparison"], sql.COMPARISONS)

    def test_the_source_of_each_place_is_the_one_that_was_read(self) -> None:
        sources = {
            (row["where_found"], row["source_system"]) for row in [*self.found, *self.installed]
        }
        self.assertEqual(
            sources,
            {
                (DECLARED, "ArchitectureAsCode"),
                (REPOSITORY, "GitHub"),
                (CONTAINER_IMAGE, "Kubernetes"),
                (INSTALLED_SOFTWARE, "VMware"),
                (INSTALLED_SOFTWARE, "ServiceNow"),
                (CLOUD_SERVICE, "Azure"),
                (CLOUD_SERVICE, "AWS"),
                (CLOUD_SERVICE, "Kubernetes"),
            },
        )

    def test_a_declared_technology_is_on_its_element_with_its_version(self) -> None:
        declared = {
            (element(row), row["technology"]): row["technology_version"]
            for row in some(self.found, where_found=DECLARED)
        }
        self.assertEqual(
            declared,
            {
                ("Shop Web", "nginx"): "1.26",
                ("Shop Web", "Node"): "20.11",
                ("Shop Database", "Postgres"): "16.4",
                ("Shop Platform", "Kubernetes"): "1.33",
                ("Shop Platform", "Redis"): "7.4",
                ("Ledger Store", "PostgreSQL"): "16",
                ("Ledger Store", "Kafka"): NOT_REPORTED,
            },
        )
        row = one(self.found, technology="Postgres")
        self.assertEqual(row["technology_kind"], KIND_TECHNOLOGY)
        self.assertEqual(
            (row["application_enterprise_entity_id"], row["application_key"]),
            ("Shop", records.SHOP),
        )

    def test_a_repository_gives_its_language_and_libraries_and_no_version(self) -> None:
        rows = some(self.found, where_found=REPOSITORY)
        self.assertEqual(
            sorted((element(row), row["technology"], row["technology_kind"]) for row in rows),
            [
                ("shop-tools", "TypeScript", KIND_LANGUAGE),
                ("shop-web", "TypeScript", KIND_LANGUAGE),
                ("shop-web", "express", KIND_LIBRARY),
            ],
        )
        for row in rows:
            self.assertEqual(row["technology_version"], NOT_REPORTED)
            self.assertEqual(row["application_enterprise_entity_id"], "Shop")

    def test_a_cloud_service_reports_what_it_runs_by_the_rule_of_its_type(self) -> None:
        rows = {
            element(row): (
                row["source_system"],
                row["technology"],
                row["technology_kind"],
                row["technology_version"],
            )
            for row in some(self.found, where_found=CLOUD_SERVICE)
        }
        self.assertEqual(
            rows,
            {
                "psql-shop-prod": ("Azure", "PostgreSQL", KIND_DATABASE_ENGINE, "15"),
                # The type is compared without regard to case; no version was kept.
                "aks-shop-prod": ("Azure", "Kubernetes", KIND_PLATFORM, NOT_REPORTED),
                "ledger-db": ("AWS", "postgres", KIND_DATABASE_ENGINE, "16.4"),
                "ledger-export": ("AWS", "python3.13", KIND_RUNTIME, NOT_REPORTED),
                "spare": ("AWS", "Kubernetes", KIND_PLATFORM, "1.32"),
                "shop-cluster": ("Kubernetes", "Kubernetes", KIND_PLATFORM, "v1.33.2"),
            },
        )
        # A virtual network keeps a field of the same name and is no service that runs one.
        self.assertFalse(some(self.found, element_enterprise_entity_id="vnet-shop"))

    def test_a_resource_of_no_application_is_a_row_and_is_not_attributed(self) -> None:
        row = one(self.found, element_enterprise_entity_id="spare")
        self.assertIsNone(row["application_enterprise_entity_id"])
        self.assertIsNone(row["application_key"])
        self.assertEqual(row["application_attribution"], NOT_ATTRIBUTED)
        # Compared on its own entity: nothing declares it.
        self.assertEqual(row["version_comparison"], DISCOVERED_ONLY)

    # --- an image and its tag ---------------------------------------------

    def test_an_image_is_named_by_the_last_part_of_its_path(self) -> None:
        images = {
            row["image"]: (row["technology"], row["image_tag"], row["image_digest"])
            for row in some(self.found, where_found=CONTAINER_IMAGE)
        }
        self.assertEqual(
            images,
            {
                # The colon of the registry's port is no tag.
                records.WEB_IMAGE: ("shop-web", "3.1.0", None),
                records.PINNED_IMAGE: ("sidecar", None, "sha256:0123abcd"),
                records.PINNED_TAGGED_IMAGE: ("redis", "7.2.5", "sha256:4567ef01"),
                records.BARE_IMAGE: ("nginx", None, None),
            },
        )

    def test_a_tag_is_shown_as_a_tag_and_is_never_a_version(self) -> None:
        for row in some(self.found, where_found=CONTAINER_IMAGE):
            with self.subTest(image=row["image"]):
                self.assertEqual(row["technology_version"], NOT_REPORTED)
                self.assertEqual(row["technology_kind"], CONTAINER_IMAGE)
                self.assertNotEqual(row["version_comparison"], DIFFERS)
                self.assertNotEqual(row["version_comparison"], AGREES)
                self.assertIsNone(row["differs_from"])
        # Redis 7.4 is declared and the image is tagged 7.2.5: a tag may be
        # anything, so the two are not compared and neither is said to differ.
        image = one(self.found, technology="redis")
        declared = one(self.found, technology="Redis")
        self.assertEqual(image["version_comparison"], NOT_COMPARED)
        self.assertEqual(declared["version_comparison"], NOT_COMPARED)
        self.assertIsNone(declared["differs_from"])

    # --- declared and discovered, side by side ----------------------------

    def test_a_version_that_differs_is_reported_on_both_rows_and_neither_is_changed(
        self,
    ) -> None:
        declared = one(self.found, technology="Postgres")
        discovered = one(self.found, element_enterprise_entity_id="psql-shop-prod")
        self.assertEqual(declared["version_comparison"], DIFFERS)
        self.assertEqual(discovered["version_comparison"], DIFFERS)
        self.assertEqual(declared["differs_from"], "15 (cloud service, Azure)")
        self.assertEqual(discovered["differs_from"], "16.4 (declared, ArchitectureAsCode)")
        # Each keeps what its own source says.
        self.assertEqual(declared["technology_version"], "16.4")
        self.assertEqual(discovered["technology_version"], "15")
        self.assertEqual(
            (declared["basis"], discovered["basis"]), (BASIS_DECLARED, BASIS_DISCOVERED)
        )

    def test_one_version_cut_at_a_dot_agrees_with_the_longer_one(self) -> None:
        # Billing declares PostgreSQL 16 and AWS reports postgres 16.4: one
        # technology under two names, and 16 is 16.4 cut at a dot.
        declared = one(
            self.found, element_enterprise_entity_id="Ledger Store", technology="PostgreSQL"
        )
        discovered = one(self.found, element_enterprise_entity_id="ledger-db")
        for row in (declared, discovered):
            self.assertEqual(row["version_comparison"], AGREES)
            self.assertIsNone(row["differs_from"])
            self.assertEqual(row["application_enterprise_entity_id"], "Billing")

    def test_a_version_written_with_a_v_is_compared_without_it(self) -> None:
        declared = one(self.found, technology="Kubernetes", where_found=DECLARED)
        cluster = one(self.found, element_enterprise_entity_id="shop-cluster")
        self.assertEqual(
            (declared["technology_version"], cluster["technology_version"]), ("1.33", "v1.33.2")
        )
        self.assertEqual(declared["version_comparison"], AGREES)
        self.assertEqual(cluster["version_comparison"], AGREES)
        # A cluster that reports no version is beside them and says nothing.
        silent = one(self.found, element_enterprise_entity_id="aks-shop-prod")
        self.assertEqual(silent["version_comparison"], NOT_COMPARED)

    def test_the_applications_are_compared_apart(self) -> None:
        # Shop's database server differs from what Shop declares; Billing's
        # agrees with what Billing declares. Neither is compared with the other's.
        self.assertEqual(
            sorted(
                (row["application_enterprise_entity_id"], row["version_comparison"])
                for row in self.found
                if str(row["technology"]).lower() in ("postgres", "postgresql")
            ),
            [("Billing", AGREES), ("Billing", AGREES), ("Shop", DIFFERS), ("Shop", DIFFERS)],
        )

    def test_a_technology_only_one_side_names_says_which(self) -> None:
        self.assertEqual(one(self.found, technology="Kafka")["version_comparison"], DECLARED_ONLY)
        self.assertEqual(
            one(self.found, technology="express")["version_comparison"], DISCOVERED_ONLY
        )
        self.assertEqual(
            one(self.found, technology="python3.13")["version_comparison"], DISCOVERED_ONLY
        )

    def test_a_declared_version_beside_a_discovery_without_one_is_not_compared(self) -> None:
        # nginx 1.26 is declared and an image named nginx runs, untagged.
        declared = one(self.found, technology="nginx", where_found=DECLARED)
        self.assertEqual(declared["version_comparison"], NOT_COMPARED)
        self.assertIsNone(declared["differs_from"])

    # --- the catalogue ----------------------------------------------------

    def test_a_technology_carries_the_status_its_catalogue_entry_gives_it(self) -> None:
        nginx = one(self.found, technology="nginx", where_found=DECLARED)
        self.assertEqual(
            (nginx["catalogue_status"], nginx["catalogue_replacement"]), ("deprecated", "Envoy")
        )
        # The entry is found under the name the rules compare a technology by.
        for row in self.found:
            if str(row["technology"]).lower() in ("postgres", "postgresql"):
                self.assertEqual(row["catalogue_status"], "approved")
                self.assertIsNone(row["catalogue_replacement"])
        self.assertEqual(one(self.found, technology="Kafka")["catalogue_status"], UNCATALOGUED)

    # --- the installed software -------------------------------------------

    def test_installed_software_is_in_its_own_view_and_in_no_other(self) -> None:
        self.assertEqual({row["where_found"] for row in self.installed}, {INSTALLED_SOFTWARE})
        self.assertNotIn(INSTALLED_SOFTWARE, {row["where_found"] for row in self.found})
        self.assertNotIn(INSTALLED_SOFTWARE, {row["technology_kind"] for row in self.found})
        machines = {"shop-vm-01", "shop-app-01", "shared-host-01"}
        self.assertEqual({element(row) for row in self.installed}, machines)
        self.assertFalse(machines & {element(row) for row in self.found})
        self.assertEqual(
            views.APPLICATION_BUILD_DETAIL_VIEWS,
            (views.VIEW_APPLICATION_INSTALLED_SOFTWARE_CURRENT,),
        )

    def test_what_is_installed_does_not_change_a_row_every_reader_is_given(self) -> None:
        # Node 20.11 is declared and 20.11.1 is installed: the view of the
        # installed software says they agree, and the shared view, which holds
        # nothing installed, says that nothing discovered names Node.
        self.assertEqual(one(self.found, technology="Node")["version_comparison"], DECLARED_ONLY)
        installed = one(self.installed, technology="Node")
        self.assertEqual(installed["version_comparison"], AGREES)
        self.assertEqual(installed["technology_version"], "20.11.1")
        for row in self.found:
            self.assertNotIn("1.24.0", str(row["differs_from"]))

    def test_installed_software_is_compared_with_what_is_declared(self) -> None:
        row = one(self.installed, technology="nginx")
        self.assertEqual(row["source_system"], "ServiceNow")
        self.assertEqual(row["version_comparison"], DIFFERS)
        self.assertEqual(row["differs_from"], "1.26 (declared, ArchitectureAsCode)")
        self.assertEqual(
            (row["catalogue_status"], row["catalogue_replacement"]), ("deprecated", "Envoy")
        )

    def test_what_a_machine_reports_is_shown_as_it_is_and_no_version_is_cut_from_it(
        self,
    ) -> None:
        rows = some(self.installed, source_system="VMware")
        self.assertEqual(
            sorted(row["technology"] for row in rows), ["Contoso Agent 2.1", "nginx 1.24.0 (F5)"]
        )
        for row in rows:
            self.assertEqual(row["technology_version"], NOT_REPORTED)
            self.assertEqual(row["version_comparison"], DISCOVERED_ONLY)
            self.assertEqual(element(row), "shop-vm-01")

    def test_a_product_of_the_cmdb_is_installed_on_nothing(self) -> None:
        self.assertFalse(some(self.installed, technology_version="9.9"))
        self.assertFalse(some(self.found, technology_version="9.9"))

    def test_a_machine_of_two_applications_is_a_row_for_each_and_is_ambiguous(self) -> None:
        rows = some(self.installed, technology="OpenSSL")
        self.assertEqual(
            sorted(row["application_enterprise_entity_id"] for row in rows), ["Billing", "Shop"]
        )
        for row in rows:
            self.assertEqual(row["application_attribution"], AMBIGUOUS)
            self.assertEqual(element(row), "shared-host-01")

    # --- the interfaces ---------------------------------------------------

    def test_an_interface_gives_its_protocol_and_how_a_caller_authenticates(self) -> None:
        rows = self.scenario.named(views.VIEW_APPLICATION_INTERFACES_CURRENT)
        self.assertEqual(len(rows), 2)
        web = one(rows, interface_id="web-https")
        self.assertEqual(
            {
                name: web[name]
                for name in views.INTERFACES_COLUMNS
                if name not in ("batch_id", "application_attribution")
            },
            {
                "application_enterprise_entity_id": "Shop",
                "application_key": records.SHOP,
                "element_enterprise_entity_id": "Shop Web",
                "interface_id": "web-https",
                "interface_kind": "api",
                "interface_protocol": "HTTPS",
                "interface_authentication": "OAuth2",
                "interface_specification": "specs/shop.openapi.yaml",
                "basis": BASIS_DECLARED,
                "source_system": "ArchitectureAsCode",
            },
        )
        self.assertEqual(web["batch_id"], run_id(0))
        self.assertEqual(web["application_attribution"], ATTRIBUTED)

    def test_what_an_interface_does_not_declare_is_not_reported_and_is_not_none(self) -> None:
        rows = self.scenario.named(views.VIEW_APPLICATION_INTERFACES_CURRENT)
        store = one(rows, interface_id="db-tcp")
        self.assertEqual(store["interface_kind"], "protocol")
        self.assertEqual(store["interface_protocol"], NOT_REPORTED)
        self.assertEqual(store["interface_authentication"], NOT_REPORTED)
        self.assertIsNone(store["interface_specification"])

    def test_the_exposure_and_the_marking_of_an_interface_are_not_shown(self) -> None:
        # Whether the internet reaches an interface is told by the exposure
        # views, to their readers; the sharing mark is no part of the build.
        for row in self.scenario.view(views.VIEW_APPLICATION_INTERFACES_CURRENT):
            self.assertNotIn("internet", row.values())
            self.assertNotIn("AMBER", row.values())
        for column in views.INTERFACES_COLUMNS:
            self.assertNotIn("exposure", column)
            self.assertNotIn("tlp", column)

    # --- the repositories -------------------------------------------------

    def test_an_element_is_linked_to_the_repository_it_declares(self) -> None:
        rows = self.scenario.named(views.VIEW_APPLICATION_REPOSITORIES_CURRENT)
        self.assertEqual(len(rows), 3)
        # Declared as Example-Org/Shop-Web: a code host does not tell case apart.
        linked = one(rows, link_status=LINKED)
        self.assertEqual(
            {name: linked[name] for name in views.REPOSITORIES_COLUMNS if "batch_id" not in name},
            {
                "application_enterprise_entity_id": "Shop",
                "application_key": records.SHOP,
                "application_attribution": ATTRIBUTED,
                "element_enterprise_entity_id": "Shop Web",
                "repository": "example-org/shop-web",
                "repository_enterprise_entity_id": "shop-web",
                "repository_url": records.REPOSITORY_URL,
                "link_status": LINKED,
                "basis": BASIS_DECLARED,
                "source_system": "ArchitectureAsCode",
                # The record says nothing of its dependencies.
                "dependency_status": NOT_READ,
                "dependency_status_reason": None,
                "dependencies_reported": None,
                "dependencies_listed": None,
            },
        )
        # The reading of the code host the link was looked for in is on the row.
        self.assertEqual((linked["batch_id"], linked["code_host_batch_id"]), (run_id(0),) * 2)

    def test_a_declared_repository_the_code_host_does_not_hold_is_not_found(self) -> None:
        rows = self.scenario.named(views.VIEW_APPLICATION_REPOSITORIES_CURRENT)
        missing = one(rows, link_status=NOT_FOUND)
        self.assertEqual(missing["repository"], "example-org/shop-legacy")
        self.assertEqual(element(missing), "Shop Web")
        self.assertIsNone(missing["repository_enterprise_entity_id"])
        self.assertIsNone(missing["repository_url"])

    def test_a_repository_of_the_application_no_element_declares_says_so(self) -> None:
        rows = self.scenario.named(views.VIEW_APPLICATION_REPOSITORIES_CURRENT)
        loose = one(rows, link_status=NOT_DECLARED)
        self.assertEqual(loose["repository"], "example-org/shop-tools")
        self.assertIsNone(element(loose))
        self.assertEqual(loose["repository_enterprise_entity_id"], "shop-tools")
        self.assertEqual(loose["application_enterprise_entity_id"], "Shop")
        self.assertEqual((loose["basis"], loose["source_system"]), (BASIS_DISCOVERED, "GitHub"))

    # --- the coverage -----------------------------------------------------

    def test_each_application_has_a_row_for_each_area_and_source(self) -> None:
        coverage = self.scenario.coverage()
        pairs = [
            (area, source)
            for area, sources in sql.area_sources(build_rules.load_rules()).items()
            for source in sources
            # Nobody asked for the reports of the repositories.
            if area != AREA_LIBRARIES
        ]
        self.assertEqual(
            pairs,
            [
                (AREA_COMPONENTS, "ArchitectureAsCode"),
                (DECLARED, "ArchitectureAsCode"),
                (REPOSITORY, "GitHub"),
                (CONTAINER_IMAGE, "Kubernetes"),
                (INSTALLED_SOFTWARE, "VMware"),
                (INSTALLED_SOFTWARE, "ServiceNow"),
                (CLOUD_SERVICE, "Azure"),
                (CLOUD_SERVICE, "AWS"),
                (CLOUD_SERVICE, "Kubernetes"),
                (AREA_INTERFACES, "ArchitectureAsCode"),
            ],
        )
        self.assertEqual(
            sorted(coverage),
            sorted(
                (name, area, source)
                for name in ("Shop", "Billing", "Idle")
                for area, source in pairs
            ),
        )

    def test_what_was_found_is_counted_by_area_and_source(self) -> None:
        coverage = self.scenario.coverage()
        counted = {
            (area, source): (row["build_status"], row["facts_found"], row["things_read"])
            for (name, area, source), row in coverage.items()
            if name == "Shop"
        }
        self.assertEqual(
            counted,
            {
                # Three containers and a component, below the application.
                (AREA_COMPONENTS, "ArchitectureAsCode"): (FOUND, 4, 6),
                (DECLARED, "ArchitectureAsCode"): (FOUND, 5, 6),
                (REPOSITORY, "GitHub"): (FOUND, 3, 2),
                (CONTAINER_IMAGE, "Kubernetes"): (FOUND, 4, 3),
                (INSTALLED_SOFTWARE, "VMware"): (FOUND, 2, 1),
                # Two on its own server and one on the server it shares.
                (INSTALLED_SOFTWARE, "ServiceNow"): (FOUND, 3, 2),
                (CLOUD_SERVICE, "Azure"): (FOUND, 2, 3),
                (CLOUD_SERVICE, "AWS"): (NONE_FOUND, 0, 0),
                (CLOUD_SERVICE, "Kubernetes"): (FOUND, 1, 3),
                (AREA_INTERFACES, "ArchitectureAsCode"): (FOUND, 2, 6),
            },
        )
        for row in coverage.values():
            self.assertEqual(row["last_read_batch_id"], run_id(0))

    def test_nothing_found_is_told_from_nothing_reported(self) -> None:
        coverage = self.scenario.coverage()
        # The architecture files hold Billing and say nothing of an interface.
        silent = coverage[("Billing", AREA_INTERFACES, "ArchitectureAsCode")]
        self.assertEqual(
            (silent["build_status"], silent["facts_found"], silent["things_read"]),
            (NOT_REPORTED, 0, 2),
        )
        # The cluster holds a workload of Shop that reports no image, and
        # GitHub holds nothing of Billing at all.
        absent = coverage[("Billing", REPOSITORY, "GitHub")]
        self.assertEqual(
            (absent["build_status"], absent["facts_found"], absent["things_read"]),
            (NONE_FOUND, 0, 0),
        )

    def test_an_application_only_the_cmdb_holds_has_nothing_found_anywhere(self) -> None:
        coverage = self.scenario.coverage()
        idle = {key: row for key, row in coverage.items() if key[0] == "Idle"}
        self.assertEqual(len(idle), 10)
        for key, row in idle.items():
            with self.subTest(area=key[1], source=key[2]):
                # Its own record in the CMDB is no machine that could report software.
                self.assertEqual(
                    (row["build_status"], row["facts_found"], row["things_read"]),
                    (NONE_FOUND, 0, 0),
                )
                self.assertEqual(row["application_key"], records.IDLE)


class TestWhatWasNotRead(unittest.TestCase):
    def test_a_source_that_was_never_read_is_not_read_and_is_not_none_found(self) -> None:
        estate = records.estate()
        for source in ("GitHub", "AWS", "VMware"):
            del estate[source]
        scenario = BuildScenario().load(estate)
        coverage = scenario.coverage()
        for area, source in (
            (REPOSITORY, "GitHub"),
            (CLOUD_SERVICE, "AWS"),
            (INSTALLED_SOFTWARE, "VMware"),
        ):
            for name in ("Shop", "Billing", "Idle"):
                with self.subTest(application=name, source=source):
                    row = coverage[(name, area, source)]
                    self.assertEqual(row["build_status"], NOT_READ)
                    self.assertIsNone(row["last_read_batch_id"])
                    self.assertEqual(row["facts_found"], 0)
        # The other source of the same area was read and answers for itself.
        self.assertEqual(
            coverage[("Shop", INSTALLED_SOFTWARE, "ServiceNow")]["build_status"], FOUND
        )
        self.assertEqual(coverage[("Shop", CLOUD_SERVICE, "Azure")]["build_status"], FOUND)
        # A declared repository cannot be looked for on a code host that was not read.
        rows = scenario.named(views.VIEW_APPLICATION_REPOSITORIES_CURRENT)
        self.assertEqual(
            sorted((row["repository"], row["link_status"]) for row in rows),
            [("Example-Org/Shop-Web", NOT_READ), ("example-org/shop-legacy", NOT_READ)],
        )

    def test_a_source_switched_off_is_not_read_and_an_empty_reading_is_none_found(self) -> None:
        scenario = BuildScenario().load(records.estate())
        later = records.estate()
        # GitHub is switched off; the cluster is read and holds nothing.
        del later["GitHub"]
        later["Kubernetes"] = []
        scenario.load(later, run=1)
        coverage = scenario.coverage()
        off = coverage[("Shop", REPOSITORY, "GitHub")]
        self.assertEqual(off["build_status"], NOT_READ)
        # What the last reading found is counted and dated, and is no answer about today.
        self.assertEqual((off["facts_found"], off["last_read_batch_id"]), (3, run_id(0)))
        self.assertEqual(coverage[("Idle", REPOSITORY, "GitHub")]["build_status"], NOT_READ)
        empty = coverage[("Shop", CONTAINER_IMAGE, "Kubernetes")]
        self.assertEqual(
            (empty["build_status"], empty["facts_found"], empty["last_read_batch_id"]),
            (NONE_FOUND, 0, run_id(1)),
        )
        self.assertEqual(
            coverage[("Shop", DECLARED, "ArchitectureAsCode")]["last_read_batch_id"], run_id(1)
        )
        # The rows of the older reading name the batch they are from.
        stale = some(scenario.technologies(), where_found=REPOSITORY)
        self.assertEqual({row["batch_id"] for row in stale}, {run_id(0)})
        self.assertFalse(some(scenario.technologies(), where_found=CONTAINER_IMAGE))

    def test_a_link_is_not_stated_from_an_older_reading_of_the_code_host(self) -> None:
        scenario = BuildScenario().load(records.estate())
        later = records.estate()
        del later["GitHub"]
        scenario.load(later, run=1)
        rows = scenario.named(views.VIEW_APPLICATION_REPOSITORIES_CURRENT)
        self.assertEqual({row["link_status"] for row in rows}, {NOT_READ})
        # What the older reading held is beside it, with the batch it is from.
        held = one(rows, repository="example-org/shop-web")
        self.assertEqual(
            (held["repository_enterprise_entity_id"], held["batch_id"], held["code_host_batch_id"]),
            ("shop-web", run_id(1), run_id(0)),
        )
        missing = one(rows, repository="example-org/shop-legacy")
        self.assertEqual(
            (missing["batch_id"], missing["code_host_batch_id"]), (run_id(1), run_id(0))
        )
        undeclared = one(rows, repository="example-org/shop-tools")
        self.assertEqual(
            (undeclared["basis"], undeclared["batch_id"]), (BASIS_DISCOVERED, run_id(0))
        )

    def test_a_link_is_not_stated_from_an_older_reading_of_the_files(self) -> None:
        scenario = BuildScenario().load(records.estate())
        later = records.estate()
        del later["ArchitectureAsCode"]
        scenario.load(later, run=1)
        rows = scenario.named(views.VIEW_APPLICATION_REPOSITORIES_CURRENT)
        self.assertEqual(len(rows), 3)
        for row in rows:
            self.assertEqual((row["link_status"], row["code_host_batch_id"]), (NOT_READ, run_id(1)))

    def test_a_code_host_never_read_gives_no_batch(self) -> None:
        estate = records.estate()
        del estate["GitHub"]
        rows = BuildScenario().load(estate).view(views.VIEW_APPLICATION_REPOSITORIES_CURRENT)
        self.assertEqual({row["code_host_batch_id"] for row in rows}, {None})

    def test_a_version_is_not_compared_with_one_of_an_older_run(self) -> None:
        scenario = BuildScenario().load(records.estate())
        before = one(scenario.technologies(), technology="Postgres")
        self.assertEqual(before["version_comparison"], DIFFERS)
        later = records.estate()
        del later["Azure"]
        scenario.load(later, run=1)
        rows = scenario.technologies()
        # Azure was not read: what it reported is of the older run, and the
        # declared version is neither said to differ from it nor to stand alone.
        declared = one(rows, technology="Postgres")
        reported = one(rows, element_enterprise_entity_id="psql-shop-prod")
        for row, batch in ((declared, run_id(1)), (reported, run_id(0))):
            self.assertEqual(
                (row["version_comparison"], row["differs_from"], row["batch_id"]),
                (SIDE_NOT_READ, None, batch),
            )
        # The versions stay as their sources gave them.
        self.assertEqual(
            (declared["technology_version"], reported["technology_version"]), ("16.4", "15")
        )
        # What the sources that were read name is compared as before.
        self.assertEqual(
            one(rows, technology="Kubernetes", where_found=DECLARED)["version_comparison"], AGREES
        )
        self.assertEqual(one(rows, technology="Node")["version_comparison"], DECLARED_ONLY)

    def test_a_version_of_an_older_run_does_not_stand_for_one_of_the_newest(self) -> None:
        scenario = BuildScenario().load(records.estate())
        later = records.estate()
        del later["Azure"]
        # Read in the newest run, naming the technology and no version.
        later["AWS"] = [
            *later["AWS"],
            records.resource(
                "AWS",
                "aws-shop-store",
                "shop-store",
                "aws-rds-dbinstance",
                records.SHOP,
                properties={"Engine": "postgres"},
            ),
        ]
        scenario.load(later, run=1)
        rows = scenario.technologies()
        declared = one(rows, technology="Postgres")
        # The 15 an older run reported is not what the newest was compared with.
        self.assertEqual(
            (declared["version_comparison"], declared["differs_from"]), (NOT_COMPARED, None)
        )
        self.assertEqual(
            one(rows, element_enterprise_entity_id="psql-shop-prod")["version_comparison"],
            SIDE_NOT_READ,
        )

    def _after_azure_reported(self, earlier: str, now: str) -> Row:
        """The declared Postgres 16.4 after a run in which Azure reported
        ``earlier`` and a run in which Azure was not read and AWS reports ``now``."""
        return one(self._rows_after_azure_reported(earlier, now), technology="Postgres")

    def _rows_after_azure_reported(self, earlier: str, now: str) -> List[Row]:
        first = records.estate()
        first["Azure"] = [
            records.resource(
                "Azure",
                "az-psql",
                "psql-shop-prod",
                "microsoft.dbforpostgresql/flexibleservers",
                records.SHOP,
                **{records.SERVICE_VERSION_FIELD: earlier},
            )
        ]
        scenario = BuildScenario().load(first)
        later = records.estate()
        del later["Azure"]
        later["AWS"] = [
            *later["AWS"],
            records.resource(
                "AWS",
                "aws-shop-store",
                "shop-store",
                "aws-rds-dbinstance",
                records.SHOP,
                properties={"Engine": "postgres", "EngineVersion": now},
            ),
        ]
        scenario.load(later, run=1)
        return scenario.technologies()

    def test_a_row_of_an_older_run_names_nothing_it_differs_from(self) -> None:
        rows = self._rows_after_azure_reported("15", "15")
        older = one(rows, element_enterprise_entity_id="psql-shop-prod")
        self.assertEqual(
            (older["version_comparison"], older["differs_from"]), (SIDE_NOT_READ, None)
        )
        # What the newest run reports differs, and says from what.
        self.assertEqual(
            one(rows, technology="Postgres")["differs_from"], "15 (cloud service, AWS)"
        )
        self.assertEqual(
            one(rows, element_enterprise_entity_id="shop-store")["differs_from"],
            "16.4 (declared, ArchitectureAsCode)",
        )

    def test_a_catalogue_status_of_an_older_reading_is_not_shown_as_todays(self) -> None:
        estate: Dict[str, List[object]] = {
            "ServiceNow": [records.application("shop", records.SHOP, "Shop")],
            "ArchitectureAsCode": [
                records.element(
                    "arch-shop",
                    "Shop",
                    "Software System",
                    "Context",
                    catalogue="deprecated",
                    dog_tag_apm=records.SHOP,
                )
            ],
        }
        scenario = BuildScenario().load(estate)
        view = views.VIEW_APPLICATION_COMPONENTS_CURRENT
        self.assertEqual(one(scenario.named(view))["technology_catalog_status"], "deprecated")
        # The CMDB still holds the application; the files were not read.
        scenario.load({"ServiceNow": estate["ServiceNow"]}, run=1)
        row = one(scenario.named(view))
        self.assertEqual(
            (row["technology_catalog_status"], row["last_seen_batch_id"]),
            (NOT_READ, run_id(1)),
        )

    def test_an_older_version_does_not_unsettle_what_the_newest_run_agrees_on(self) -> None:
        declared = self._after_azure_reported("15", "16.4")
        self.assertEqual((declared["version_comparison"], declared["differs_from"]), (AGREES, None))

    def test_an_older_agreement_does_not_settle_what_the_newest_run_leaves_open(self) -> None:
        declared = self._after_azure_reported("16.4", "16.4-beta")
        self.assertEqual(declared["version_comparison"], NOT_COMPARED)

    def test_declared_only_is_not_said_where_no_discovering_source_was_read(self) -> None:
        estate = records.estate()
        only = {name: estate[name] for name in ("ArchitectureAsCode", "ServiceNow")}
        rows = BuildScenario().load(only).technologies()
        self.assertTrue(rows)
        self.assertEqual({row["version_comparison"] for row in rows}, {SIDE_NOT_READ})
        # With one discovering source read, what it does not name is declared only.
        rows = BuildScenario().load({**only, "GitHub": estate["GitHub"]}).technologies()
        self.assertEqual(
            {row["version_comparison"] for row in some(rows, where_found=DECLARED)},
            {DECLARED_ONLY},
        )

    def test_discovered_only_is_not_said_where_the_files_were_not_read(self) -> None:
        scenario = BuildScenario().load(records.estate())
        later = records.estate()
        del later["ArchitectureAsCode"]
        scenario.load(later, run=1)
        rows = scenario.technologies()
        self.assertEqual({row["version_comparison"] for row in rows}, {SIDE_NOT_READ})
        self.assertEqual({row["batch_id"] for row in some(rows, where_found=DECLARED)}, {run_id(0)})
        # The catalogue of the older run is not the catalogue of today.
        self.assertEqual({row["catalogue_status"] for row in rows}, {NOT_READ})
        self.assertEqual({row["catalogue_replacement"] for row in rows}, {None})
        installed = scenario.installed()
        self.assertTrue(installed)
        self.assertEqual({row["version_comparison"] for row in installed}, {SIDE_NOT_READ})

    def test_without_a_catalogue_the_status_is_not_reported_and_not_uncatalogued(self) -> None:
        estate = records.estate()
        estate["ArchitectureAsCode"] = records.architecture(catalogue=False)
        rows = BuildScenario().load(estate).technologies()
        self.assertTrue(rows)
        self.assertEqual({row["catalogue_status"] for row in rows}, {NOT_REPORTED})

    def test_an_estate_with_no_application_gives_rows_of_none_and_no_coverage(self) -> None:
        scenario = BuildScenario().load({"AWS": records.clouds()["AWS"]})
        rows = scenario.technologies()
        self.assertEqual(len(rows), 3)
        for row in rows:
            self.assertIsNone(row["application_enterprise_entity_id"])
            self.assertEqual(row["application_attribution"], NOT_ATTRIBUTED)
        self.assertEqual(scenario.view(views.VIEW_APPLICATION_BUILD_COVERAGE_CURRENT), [])
        self.assertEqual(scenario.view(views.VIEW_APPLICATION_COMPONENTS_CURRENT), [])
        self.assertEqual(scenario.view(views.VIEW_APPLICATION_INTERFACES_CURRENT), [])
        self.assertEqual(scenario.view(views.VIEW_APPLICATION_REPOSITORIES_CURRENT), [])


VERSION_CASES = records.VERSION_CASES


class TestVersionsSideBySide(unittest.TestCase):
    """Each way a declared version and a discovered one stand to each other."""

    rows: ClassVar[List[Row]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = BuildScenario().load(records.lab()).technologies()

    def test_the_declared_row_says_how_it_stands_to_what_was_discovered(self) -> None:
        for name, version, _, expected, _ in VERSION_CASES:
            with self.subTest(case=name):
                row = one(self.rows, technology=name.title(), where_found=DECLARED)
                self.assertEqual(row["version_comparison"], expected)
                self.assertEqual(
                    row["technology_version"],
                    NOT_REPORTED if version is None else version.strip(" "),
                )
                self.assertEqual(row["differs_from"] is not None, expected == DIFFERS)

    def test_each_discovered_row_says_how_it_stands_to_what_is_declared(self) -> None:
        for name, declared, versions, _, expected in VERSION_CASES:
            for number, (version, comparison) in enumerate(zip(versions, expected, strict=True)):
                with self.subTest(case=name, version=version):
                    row = one(self.rows, element_enterprise_entity_id=f"{name}-{number}")
                    self.assertEqual(row["where_found"], CLOUD_SERVICE)
                    self.assertEqual(row["version_comparison"], comparison)
                    self.assertEqual(
                        row["differs_from"],
                        f"{str(declared).strip(' ')} (declared, ArchitectureAsCode)"
                        if comparison == DIFFERS
                        else None,
                    )

    def test_a_row_names_every_version_it_differs_from_and_no_other(self) -> None:
        mixed = one(self.rows, technology="Mixed", where_found=DECLARED)
        self.assertEqual(mixed["differs_from"], "3.0 (cloud service, AWS)")
        both = one(self.rows, technology="Both", where_found=DECLARED)
        self.assertEqual(both["differs_from"], "4 (cloud service, AWS); 5 (cloud service, AWS)")

    def test_the_boards_example_tells_every_version_that_was_or_could_not_be_compared(
        self,
    ) -> None:
        (sql,) = (
            example["sql"][0]
            for example in genie_space(PERSONA_ARB, "arch", SCHEMAS, "inventory")["instructions"][
                "example_question_sqls"
            ]
            if example["question"][0].startswith("Where does a declared version differ")
        )
        unread = BuildScenario().load(
            {"ArchitectureAsCode": records.estate()["ArchitectureAsCode"]}
        )
        example = quoted("arch", SCHEMAS.gold, "an_example")
        seen: Set[Any] = set()
        for scenario in (BuildScenario().load(records.lab()), unread):
            held = [
                row["version_comparison"]
                for row in scenario.technologies()
                if row["version_comparison"] not in {DECLARED_ONLY, DISCOVERED_ONLY}
            ]
            scenario.warehouse.views[example] = sql
            told = [row["version_comparison"] for row in scenario.warehouse.view_rows(example)]
            self.assertEqual(sorted(told), sorted(held))
            seen.update(told)
        self.assertEqual(seen, {AGREES, DIFFERS, NOT_COMPARED, SIDE_NOT_READ})

    def test_no_version_is_changed_by_the_comparison(self) -> None:
        shown = sorted(
            str(row["technology_version"])
            for row in self.rows
            if row["where_found"] == CLOUD_SERVICE and row["technology_version"] != NOT_REPORTED
        )
        self.assertEqual(
            shown,
            sorted(v for _, _, versions, _, _ in VERSION_CASES for v in versions if v is not None),
        )


class TestAnApplicationInsideAnother(unittest.TestCase):
    def test_what_is_below_another_application_is_that_application_alone(self) -> None:
        suite, member = "APM00891", "APM00892"
        scenario = BuildScenario().load(
            {
                "ServiceNow": [
                    records.application("suite", suite, "Suite"),
                    records.application("member", member, "Member"),
                ],
                "ArchitectureAsCode": [
                    records.element(
                        "arch-suite", "Suite", "Software System", "Context", dog_tag_apm=suite
                    ),
                    records.element(
                        "arch-member",
                        "Member",
                        "Software System",
                        "Context",
                        parent="arch-suite",
                        dog_tag_apm=member,
                    ),
                    records.element(
                        "arch-part",
                        "Part",
                        parent="arch-member",
                        technologies=[records.technology("Go", "1.23")],
                    ),
                ],
            }
        )
        rows = scenario.named(views.VIEW_APPLICATION_COMPONENTS_CURRENT)
        part = one(rows, element_enterprise_entity_id="Part")
        self.assertEqual(part["application_enterprise_entity_id"], "Member")
        self.assertEqual(part["application_attribution"], ATTRIBUTED)
        self.assertEqual(part["containment_depth"], 1)
        # Each application is its own, and is no part of the one around it.
        for name in ("Suite", "Member"):
            self.assertEqual(
                one(rows, element_enterprise_entity_id=name)["application_enterprise_entity_id"],
                name,
            )
        self.assertEqual(one(scenario.technologies())["application_enterprise_entity_id"], "Member")


class TestTheRepositoryLinkUnderIdentityResolution(unittest.TestCase):
    def test_where_the_element_and_its_repository_are_one_entity_the_link_names_it(
        self,
    ) -> None:
        scenario = BuildScenario(ALL_RULES_ON).load(
            {
                "ArchitectureAsCode": [
                    records.element("arch-shop", "Shop", "Software System", "Context"),
                    records.element(
                        "arch-web",
                        "Shop Web",
                        parent="arch-shop",
                        repositories=["example-org/shop-web"],
                    ),
                ],
                "ServiceNow": [records.application("shop", records.SHOP, "Shop")],
                "GitHub": [
                    records.repository("example-org/shop-web", None, "github-tech-typescript"),
                    records.resource(
                        "GitHub", "github-tech-typescript", "TypeScript", "ProgrammingLanguage"
                    ),
                ],
            }
        )
        rows = scenario.view(views.VIEW_APPLICATION_REPOSITORIES_CURRENT)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["link_status"], LINKED)
        self.assertEqual(
            rows[0]["repository_enterprise_entity_id"], rows[0]["element_enterprise_entity_id"]
        )
        # What the repository is written in is then found on the element itself.
        language = one(scenario.view(views.VIEW_APPLICATION_TECHNOLOGIES_CURRENT))
        self.assertEqual(
            language["element_enterprise_entity_id"], rows[0]["element_enterprise_entity_id"]
        )
        self.assertEqual(
            (language["technology"], language["where_found"]), ("TypeScript", REPOSITORY)
        )


class TestWhatIsNoRow(unittest.TestCase):
    """What a source holds that is no statement of a technology, and what an
    application is not lifted to."""

    def test_only_a_repository_gives_a_language_or_a_library(self) -> None:
        team = records.resource(
            "GitHub", "github-team-shop", "shop-team", "GitHubTeam", records.SHOP
        )
        team.connections = ["github-tech-typescript"]
        rows = (
            BuildScenario()
            .load(
                {
                    "ServiceNow": [records.application("shop", records.SHOP, "Shop")],
                    "GitHub": [
                        records.repository(
                            "example-org/shop-web", records.SHOP, "github-tech-typescript"
                        ),
                        team,
                        records.resource(
                            "GitHub", "github-tech-typescript", "TypeScript", "ProgrammingLanguage"
                        ),
                    ],
                }
            )
            .technologies()
        )
        self.assertEqual([element(row) for row in rows], ["shop-web"])

    def test_a_resource_type_is_matched_without_regard_to_case(self) -> None:
        rows = (
            BuildScenario()
            .load(
                {
                    "ServiceNow": [records.application("shop", records.SHOP, "Shop")],
                    "Azure": [
                        records.resource(
                            "Azure",
                            "az-psql",
                            "psql-shop-prod",
                            "Microsoft.DBforPostgreSQL/flexibleServers",
                            records.SHOP,
                            **{SERVICE_VERSION_FIELD: "15"},
                        )
                    ],
                }
            )
            .technologies()
        )
        row = one(rows)
        self.assertEqual(
            (row["technology"], row["technology_version"], row["where_found"]),
            ("PostgreSQL", "15", CLOUD_SERVICE),
        )

    def test_a_service_that_does_not_say_what_it_runs_is_no_row(self) -> None:
        rows = (
            BuildScenario()
            .load(
                {
                    "ServiceNow": [records.application("shop", records.SHOP, "Shop")],
                    "AWS": [
                        records.resource(
                            "AWS",
                            "aws-rds-unnamed",
                            "shop-db",
                            "aws-rds-dbinstance",
                            records.SHOP,
                            properties={"EngineVersion": "16.3"},
                        ),
                        records.resource(
                            "AWS",
                            "aws-lambda-unnamed",
                            "shop-fn",
                            "aws-lambda-function",
                            records.SHOP,
                            properties={},
                        ),
                    ],
                }
            )
            .technologies()
        )
        self.assertEqual(rows, [])

    def test_an_application_another_runs_on_stays_its_own(self) -> None:
        rows = (
            BuildScenario()
            .load(
                {
                    "ServiceNow": [
                        records.application(
                            "shop",
                            records.SHOP,
                            "Shop",
                            cmdb_relationships=[["servicenow-bill", "RUNS_ON"]],
                        ),
                        records.application(
                            "bill",
                            records.BILLING,
                            "Billing",
                            technologies=[{"name": "nginx", "version": "1.24.0"}],
                        ),
                    ]
                }
            )
            .installed()
        )
        row = one(rows)
        self.assertEqual(
            (row["application_enterprise_entity_id"], row["application_attribution"]),
            ("Billing", ATTRIBUTED),
        )

    def test_an_entity_of_no_application_is_compared_with_itself(self) -> None:
        scenario = BuildScenario(ALL_RULES_ON).load(
            {
                "ArchitectureAsCode": [
                    records.element(
                        "arch-web",
                        "Shop Web",
                        technologies=[records.technology("TypeScript", "5.4")],
                        repositories=["example-org/shop-web"],
                    ),
                ],
                "GitHub": [
                    records.repository("example-org/shop-web", None, "github-tech-typescript"),
                    records.resource(
                        "GitHub", "github-tech-typescript", "TypeScript", "ProgrammingLanguage"
                    ),
                ],
            }
        )
        rows = scenario.view(views.VIEW_APPLICATION_TECHNOLOGIES_CURRENT)
        self.assertEqual(len({element(row) for row in rows}), 1)
        self.assertEqual({row["application_attribution"] for row in rows}, {NOT_ATTRIBUTED})
        # The repository names the language and no version: there is something
        # to compare with, and nothing to compare.
        self.assertEqual(
            {row["where_found"]: row["version_comparison"] for row in rows},
            {DECLARED: NOT_COMPARED, REPOSITORY: NOT_COMPARED},
        )

    def test_a_declared_repository_is_one_row_for_each_application_of_its_element(self) -> None:
        # The element is below Shop and carries the key of Billing; with the
        # match rules on, it and its repository are one entity of both.
        scenario = BuildScenario(ALL_RULES_ON).load(
            {
                "ArchitectureAsCode": [
                    records.element(
                        "arch-shop", "Shop", "Software System", "Context", dog_tag_apm=records.SHOP
                    ),
                    records.element(
                        "arch-web",
                        "Shop Web",
                        parent="arch-shop",
                        repositories=["example-org/shop-web"],
                        dog_tag_apm=records.BILLING,
                    ),
                ],
                "ServiceNow": [
                    records.application("shop", records.SHOP, "Shop"),
                    records.application("bill", records.BILLING, "Billing"),
                ],
                "GitHub": [records.repository("example-org/shop-web", None)],
            }
        )
        rows = scenario.named(views.VIEW_APPLICATION_REPOSITORIES_CURRENT)
        self.assertEqual(
            sorted(
                (row["application_enterprise_entity_id"], row["application_attribution"])
                for row in rows
            ),
            [("Billing", AMBIGUOUS), ("Shop", AMBIGUOUS)],
        )
        self.assertEqual({row["link_status"] for row in rows}, {LINKED})
        self.assertEqual(
            {row["repository_enterprise_entity_id"] for row in rows},
            {row["element_enterprise_entity_id"] for row in rows},
        )


class TestMoreThanOneWayDown(unittest.TestCase):
    """An entity an application reaches by two ways is one row of it."""

    def test_an_element_reached_at_two_depths_is_at_the_nearer_one(self) -> None:
        # With the match rules on, each element and its repository are one
        # entity; the code host holds one repository below the other, so Shop
        # Web is below Shop, as declared, and below Shop Tools.
        inner = records.repository("example-org/shop-web", None)
        inner.parent_id = "github-repo-example-org/shop-tools"
        scenario = BuildScenario(ALL_RULES_ON).load(
            {
                "ArchitectureAsCode": [
                    records.element(
                        "arch-shop", "Shop", "Software System", "Context", dog_tag_apm=records.SHOP
                    ),
                    records.element(
                        "arch-tools",
                        "Shop Tools",
                        parent="arch-shop",
                        repositories=["example-org/shop-tools"],
                    ),
                    records.element(
                        "arch-web",
                        "Shop Web",
                        parent="arch-shop",
                        repositories=["example-org/shop-web"],
                    ),
                ],
                "ServiceNow": [records.application("shop", records.SHOP, "Shop")],
                "GitHub": [records.repository("example-org/shop-tools", None), inner],
            }
        )
        rows = scenario.named(views.VIEW_APPLICATION_COMPONENTS_CURRENT)
        self.assertEqual(len(rows), 3)
        web = one(rows, element_enterprise_entity_id="Shop Web")
        self.assertEqual(
            (
                web["containment_depth"],
                web["parent_enterprise_entity_id"],
                web["application_attribution"],
                web["basis"],
            ),
            (1, "Shop", ATTRIBUTED, BASIS_DECLARED),
        )

    def test_the_parent_is_the_nearest_within_the_application_of_the_row(self) -> None:
        # Part is below Zeta in Shop, at depth 2. The code host holds its
        # repository below that of Alpha, and Alpha's below that of Ledger:
        # Alpha is in Shop at depth 2 and in Billing at depth 2, so Part is in
        # Billing at depth 3 and Alpha, a step above it there, is no parent
        # of it in Shop.
        part = records.repository("example-org/part", None)
        part.parent_id = "github-repo-example-org/alpha"
        alpha = records.repository("example-org/alpha", None)
        alpha.parent_id = "github-repo-example-org/ledger"

        def below(record: str, name: str, parent: str, *repositories: str) -> records.Record:
            return records.element(record, name, parent=parent, repositories=list(repositories))

        scenario = BuildScenario(ALL_RULES_ON).load(
            {
                "ArchitectureAsCode": [
                    records.element(
                        "arch-shop", "Shop", "Software System", "Context", dog_tag_apm=records.SHOP
                    ),
                    records.element(
                        "arch-billing",
                        "Billing",
                        "Software System",
                        "Context",
                        dog_tag_apm=records.BILLING,
                    ),
                    below("arch-zeta", "Zeta", "arch-shop"),
                    below("arch-middle", "Middle", "arch-shop"),
                    below("arch-alpha", "Alpha", "arch-middle", "example-org/alpha"),
                    below("arch-part", "Part", "arch-zeta", "example-org/part"),
                    below("arch-ledger", "Ledger", "arch-billing", "example-org/ledger"),
                ],
                "ServiceNow": [
                    records.application("shop", records.SHOP, "Shop"),
                    records.application("billing", records.BILLING, "Billing"),
                ],
                "GitHub": [records.repository("example-org/ledger", None), alpha, part],
            }
        )
        rows = some(
            scenario.named(views.VIEW_APPLICATION_COMPONENTS_CURRENT),
            element_enterprise_entity_id="Part",
        )
        self.assertEqual(
            {
                row["application_key"]: (
                    row["containment_depth"],
                    row["parent_enterprise_entity_id"],
                    row["application_attribution"],
                )
                for row in rows
            },
            {
                records.SHOP: (2, "Zeta", AMBIGUOUS),
                records.BILLING: (3, "Alpha", AMBIGUOUS),
            },
        )
        self.assertEqual(len(rows), 2)

    def test_a_record_two_parts_contain_is_one_row_and_is_not_ambiguous(self) -> None:
        below = [["servicenow-leaf", "CONTAINS"]]
        rows = (
            BuildScenario()
            .load(
                {
                    "ServiceNow": [
                        records.application(
                            "shop",
                            records.SHOP,
                            "Shop",
                            cmdb_relationships=[
                                ["servicenow-left", "CONTAINS"],
                                ["servicenow-right", "CONTAINS"],
                            ],
                        ),
                        records.snow("left", "cmdb_ci_service", "left", cmdb_relationships=below),
                        records.snow("right", "cmdb_ci_service", "right", cmdb_relationships=below),
                        records.snow(
                            "leaf",
                            "cmdb_ci_server",
                            "leaf",
                            technologies=[{"name": "nginx", "version": "1.24.0"}],
                        ),
                    ]
                }
            )
            .installed()
        )
        row = one(rows)
        self.assertEqual(
            (
                row["application_enterprise_entity_id"],
                element(row),
                row["application_attribution"],
            ),
            ("Shop", "leaf", ATTRIBUTED),
        )


class TestTheCatalogue(unittest.TestCase):
    def test_of_two_entries_under_one_name_the_more_severe_status_is_shown(self) -> None:
        rows = (
            BuildScenario()
            .load(
                {
                    "ArchitectureAsCode": [
                        records.element(
                            "arch-db",
                            "Shop Database",
                            "Database",
                            technologies=[records.technology("PostgreSQL", "16")],
                        ),
                        # The rules compare Postgres under the name PostgreSQL.
                        records.standard("Postgres", "prohibited", "Aurora"),
                        records.standard("PostgreSQL", "approved"),
                    ]
                }
            )
            .technologies()
        )
        row = one(rows)
        self.assertEqual(
            (row["catalogue_status"], row["catalogue_replacement"]), ("prohibited", "Aurora")
        )

    def test_a_catalogue_of_one_entry_is_a_catalogue(self) -> None:
        rows = (
            BuildScenario()
            .load(
                {
                    "ArchitectureAsCode": [
                        records.element(
                            "arch-db",
                            "Shop Database",
                            "Database",
                            technologies=[
                                records.technology("PostgreSQL", "16"),
                                records.technology("Redis", "7"),
                            ],
                        ),
                        records.standard("PostgreSQL", "approved"),
                    ]
                }
            )
            .technologies()
        )
        self.assertEqual(
            {row["technology"]: row["catalogue_status"] for row in rows},
            {"PostgreSQL": "approved", "Redis": UNCATALOGUED},
        )


class TestARepositoryWrittenAnotherWay(unittest.TestCase):
    def test_a_declared_name_that_ends_in_git_is_the_repository(self) -> None:
        rows = (
            BuildScenario()
            .load(
                {
                    "ArchitectureAsCode": [
                        records.element(
                            "arch-web",
                            "Shop Web",
                            repositories=["Example-Org/Shop-Web.git", "example-org/widget"],
                        )
                    ],
                    "GitHub": [
                        records.repository("example-org/shop-web", None),
                        # A name that only ends in the same letters is another.
                        records.repository("example-org/widgetgit", None),
                    ],
                }
            )
            .named(views.VIEW_APPLICATION_REPOSITORIES_CURRENT)
        )
        self.assertEqual(
            sorted((row["repository"], row["link_status"]) for row in rows),
            [
                ("example-org/shop-web", LINKED),
                ("example-org/widget", NOT_FOUND),
                ("example-org/widgetgit", NOT_DECLARED),
            ],
        )


class TestTheRules(unittest.TestCase):
    """The views follow the rules they are built from."""

    def rows(self, rules: build_rules.BuildRules, name: str) -> List[Row]:
        scenario = BuildScenario()
        with patch.object(build_rules, "load_rules", return_value=rules):
            scenario.load(records.estate())
        return scenario.named(name)

    def test_the_depth_of_the_rules_is_how_far_below_an_application_is_looked(self) -> None:
        shallow = dataclasses.replace(build_rules.load_rules(), containment_depth=1)
        rows = self.rows(shallow, views.VIEW_APPLICATION_COMPONENTS_CURRENT)
        module = one(rows, element_enterprise_entity_id="Checkout")
        self.assertIsNone(module["application_enterprise_entity_id"])
        self.assertEqual(module["application_attribution"], NOT_ATTRIBUTED)
        # Its parent is still the container that holds it.
        self.assertEqual(module["parent_enterprise_entity_id"], "Shop Web")
        self.assertEqual(one(rows, element_enterprise_entity_id="Shop Web")["containment_depth"], 1)

    def test_a_name_the_rules_do_not_list_is_compared_under_itself(self) -> None:
        plain = dataclasses.replace(build_rules.load_rules(), aliases=())
        rows = self.rows(plain, views.VIEW_APPLICATION_TECHNOLOGIES_CURRENT)
        # Postgres and PostgreSQL are then two technologies: nothing differs.
        self.assertEqual(one(rows, technology="Postgres")["version_comparison"], DECLARED_ONLY)
        self.assertEqual(
            one(rows, element_enterprise_entity_id="psql-shop-prod")["version_comparison"],
            DISCOVERED_ONLY,
        )
        self.assertFalse(some(rows, version_comparison=DIFFERS))

    def test_a_link_the_rules_do_not_name_leads_to_no_application(self) -> None:
        contained = dataclasses.replace(build_rules.load_rules(), application_links=("NONE",))
        rows = self.rows(contained, views.VIEW_APPLICATION_TECHNOLOGIES_CURRENT)
        for row in some(rows, where_found=CLOUD_SERVICE):
            self.assertEqual(row["application_attribution"], NOT_ATTRIBUTED)
        self.assertEqual(
            one(rows, technology="Postgres")["application_enterprise_entity_id"], "Shop"
        )

    def test_a_cloud_service_is_read_only_where_a_rule_names_its_type(self) -> None:
        shipped = build_rules.load_rules()
        azure = tuple(s for s in shipped.cloud_services if s.source == "Azure")
        rows = self.rows(
            dataclasses.replace(shipped, cloud_services=azure),
            views.VIEW_APPLICATION_TECHNOLOGIES_CURRENT,
        )
        self.assertEqual(
            {row["source_system"] for row in some(rows, where_found=CLOUD_SERVICE)}, {"Azure"}
        )

    def test_a_source_the_model_holds_no_table_for_is_refused_by_name(self) -> None:
        shipped = build_rules.load_rules()
        unknown = dataclasses.replace(shipped.cloud_services[0], source="Nowhere")
        rules = dataclasses.replace(shipped, cloud_services=(unknown,))
        with self.assertRaises(ValueError) as raised:
            views.view_bodies("arch", SCHEMAS, rules)
        self.assertEqual(
            str(raised.exception), "Nowhere is no source the canonical model holds a table for."
        )


class TestNothingOfIntelligenceIsShown(unittest.TestCase):
    """The views hold what an application is built from and nothing of what is
    known to be wrong with it: that stays behind the intelligence scope."""

    def test_no_column_is_an_intelligence_attribute(self) -> None:
        for name, columns in views.VIEW_COLUMNS.items():
            self.assertFalse(set(columns) & set(INTEL_ATTRIBUTES), name)
            for column in columns:
                for word in ("vulnerab", "exploit", "risk", "cve", "cpe", "vr_", "end_of_support"):
                    self.assertNotIn(word, column, name)

    def test_no_statement_reads_a_vulnerability_or_an_intelligence_attribute(self) -> None:
        for name, body in views.view_bodies("arch", SCHEMAS).items():
            for word in ("known_vulnerabilities", "cpe", "exploitation", "risk_score", "vr_"):
                self.assertNotIn(word, body, name)
            for attribute in INTEL_ATTRIBUTES:
                self.assertNotIn(attribute, body, name)

    def test_a_reader_without_the_scope_is_given_no_identifier_of_a_vulnerability(self) -> None:
        # The CMDB gives nginx on the server with the identifier vulnerabilities
        # are matched by; a known vulnerability is put on the same record.
        estate = records.estate()
        for node in estate["ServiceNow"]:
            if isinstance(node, ResourceNode) and node.name == "shop-app-01":
                node.known_vulnerabilities = ["CVE-2099-0001"]
        scenario = BuildScenario().load(estate)
        for name in views.APPLICATION_BUILD_VIEWS:
            text = json.dumps(scenario.view(name), default=str)
            self.assertNotIn("cpe:", text, name)
            self.assertNotIn("CVE-2099-0001", text, name)

    def test_neither_the_api_nor_the_mcp_server_serves_a_view(self) -> None:
        # Read through Unity Catalog alone, where the grants decide: there is
        # no answer of the API or of a tool to withhold a column from.
        for package in ("api", "mcp"):
            for path in sorted((SOURCE_ROOT / package).rglob("*")):
                if path.suffix not in (".py", ".json", ".yaml"):
                    continue
                text = path.read_text("utf-8")
                for name in views.APPLICATION_BUILD_VIEWS:
                    self.assertNotIn(name, text, str(path))

    def test_the_view_of_installed_software_is_the_only_detail_view(self) -> None:
        self.assertEqual(
            set(views.APPLICATION_BUILD_SHARED_VIEWS) | set(views.APPLICATION_BUILD_DETAIL_VIEWS),
            set(views.APPLICATION_BUILD_VIEWS),
        )
        self.assertFalse(
            set(views.APPLICATION_BUILD_SHARED_VIEWS) & set(views.APPLICATION_BUILD_DETAIL_VIEWS)
        )
        self.assertEqual(len(views.APPLICATION_BUILD_SHARED_VIEWS), 5)


class TestTheHandOff(unittest.TestCase):
    """What the views read reaches the staged record."""

    def test_declared_technologies_and_interfaces_are_staged_whole(self) -> None:
        node = ResourceNode(
            id="arch-web",
            name="Shop Web",
            depth=1,
            source="ArchitectureAsCode",
            technologies=[records.technology("nginx", "1.26")],
            security_interfaces=[
                {"id": "web-https", "protocol": "HTTPS", "authentication": "OAuth2", "api_key": "k"}
            ],
        )
        staged = redact_sensitive_fields(canonical_records(MagicMock(spec=[]), [node]))
        self.assertEqual(staged[0]["technologies"], [{"name": "nginx", "version": "1.26"}])
        # How a caller authenticates is no credential; a key beside it is one.
        self.assertEqual(
            staged[0]["security_interfaces"],
            [
                {
                    "id": "web-https",
                    "protocol": "HTTPS",
                    "authentication": "OAuth2",
                    "api_key": REDACTED,
                }
            ],
        )

    def resource(self, kind: str, properties: Any) -> Dict[str, Any]:
        return {
            "id": "/subscriptions/s/resourceGroups/rg/providers/x/y/psql",
            "name": "psql",
            "type": kind,
            "location": "westeurope",
            "resourceGroup": "rg",
            "properties": properties,
        }

    def kept(self, kind: str, properties: Any) -> Optional[Any]:
        pruned = _pruned(self.resource(kind, properties))
        extra = AzureConnector._extra_fields(pruned, pruned["id"])  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(extra.get(SERVICE_VERSION_FIELD), pruned.get(SERVICE_VERSION_FIELD))
        # The property itself is dropped as before: one bounded field is kept.
        if isinstance(properties, dict):
            self.assertNotIn("version", pruned["properties"])
            self.assertNotIn("kubernetesVersion", pruned["properties"])
        return extra.get(SERVICE_VERSION_FIELD)

    def test_azure_keeps_the_version_of_a_service_a_rule_names(self) -> None:
        server = "Microsoft.DBforPostgreSQL/flexibleServers"
        cluster = "microsoft.containerservice/managedclusters"
        self.assertEqual(self.kept(server, {"version": " 16 ", "state": "Ready"}), "16")
        # The version a cluster runs now, before the one it was asked for.
        self.assertEqual(
            self.kept(cluster, {"kubernetesVersion": "1.33", "currentKubernetesVersion": "1.33.2"}),
            "1.33.2",
        )
        self.assertEqual(self.kept(cluster, {"kubernetesVersion": "1.33"}), "1.33")

    def test_azure_keeps_no_version_that_is_not_a_short_line_of_text(self) -> None:
        server = "microsoft.dbforpostgresql/flexibleservers"
        for value in (16, None, "", "   ", "1" * 51, "16\n17", {"major": 16}, ["16"]):
            with self.subTest(value=value):
                self.assertIsNone(self.kept(server, {"version": value}))
        self.assertIsNone(self.kept(server, {}))
        self.assertIsNone(self.kept(server, None))

    def test_azure_keeps_no_version_of_a_type_no_rule_names(self) -> None:
        self.assertIsNone(self.kept("microsoft.network/virtualnetworks", {"version": "9"}))
        self.assertIsNone(self.kept("microsoft.sql/servers", {"version": "12.0"}))


MASKED_COLUMNS = {
    "application_enterprise_entity_id": KIND_ID,
    "element_enterprise_entity_id": KIND_ID,
    "parent_enterprise_entity_id": KIND_ID,
    "repository_enterprise_entity_id": KIND_ID,
    "technology": KIND_TEXT,
    "catalogue_replacement": KIND_TEXT,
    # Nothing the repository column hides is readable beside it, and an image
    # is hidden with its registry and path: its tag and digest are columns.
    "image": KIND_NAME,
    "repository": KIND_NAME,
    "repository_url": KIND_NAME,
    "interface_id": KIND_TEXT,
    "interface_authentication": KIND_TEXT,
    "interface_specification": KIND_TEXT,
}


class TestTheStatements(unittest.TestCase):
    def test_every_column_is_classified_and_masked_as_its_kind(self) -> None:
        known = load_classification()
        for name, columns in views.VIEW_COLUMNS.items():
            kinds = {column: known.column_kind(column) for column in columns}
            self.assertNotIn(KIND_UNCLASSIFIED, kinds.values(), name)
            masked = {column: kind for column, kind in kinds.items() if kind != KIND_PLAIN}
            self.assertEqual(
                masked, {c: k for c, k in MASKED_COLUMNS.items() if c in columns}, name
            )

    def test_the_views_are_the_six_named_and_own_no_table(self) -> None:
        derived = views.ApplicationBuildViews("arch", SCHEMAS)
        self.assertEqual(derived.tables(), ())
        made = derived.views()
        self.assertEqual(
            tuple(relation.name for relation, _, _ in made), views.APPLICATION_BUILD_VIEWS
        )
        self.assertEqual(len(views.APPLICATION_BUILD_VIEWS), 6)
        self.assertEqual(set(views.VIEW_COLUMNS), set(views.APPLICATION_BUILD_VIEWS))
        for relation, body, semantics in made:
            self.assertEqual(relation.schema, SCHEMAS.gold)
            self.assertTrue(body.startswith("WITH "))
            self.assertTrue(semantics.comment)
        derived.materialise()
        derived.evaluate(run_id(0))

    def test_every_row_names_its_application_its_basis_its_source_and_its_batch(self) -> None:
        for name, columns in views.VIEW_COLUMNS.items():
            with self.subTest(view=name):
                self.assertEqual(
                    columns[:2], ("application_enterprise_entity_id", "application_key")
                )
                self.assertTrue(
                    {"batch_id", "last_seen_batch_id", "last_read_batch_id"} & set(columns)
                )
                self.assertTrue({"source_system", "contributing_sources"} & set(columns))
                if name != views.VIEW_APPLICATION_BUILD_COVERAGE_CURRENT:
                    self.assertIn("basis", columns)
        self.assertEqual(
            views.INSTALLED_SOFTWARE_COLUMNS,
            tuple(
                column
                for column in views.TECHNOLOGIES_COLUMNS
                if not column.startswith(("image", "library"))
            ),
        )

    def test_every_column_is_described(self) -> None:
        for name, columns in views.VIEW_COLUMNS.items():
            described = dict(views.VIEW_SEMANTICS[name].columns)
            self.assertEqual(tuple(described), columns)
            for column in columns:
                self.assertTrue(described[column], column)

    def test_the_comments_name_the_rules_and_the_vocabularies(self) -> None:
        rules = build_rules.load_rules()
        described = dict(views.VIEW_SEMANTICS[views.VIEW_APPLICATION_TECHNOLOGIES_CURRENT].columns)
        for place in WHERE_FOUND:
            if place != INSTALLED_SOFTWARE:
                self.assertIn(place, described["where_found"])
        for comparison in sql.COMPARISONS:
            self.assertIn(comparison, described["version_comparison"])
        for kind in build_rules.TECHNOLOGY_KINDS:
            self.assertIn(kind, described["technology_kind"])
        for link in rules.application_links:
            self.assertIn(link, described["application_enterprise_entity_id"])
        self.assertIn(
            f"{rules.containment_depth} steps", described["application_enterprise_entity_id"]
        )
        coverage = dict(views.VIEW_SEMANTICS[views.VIEW_APPLICATION_BUILD_COVERAGE_CURRENT].columns)
        for status in sql.STATUSES:
            self.assertIn(status, coverage["build_status"])
        for area in sql.area_sources(rules):
            self.assertIn(area, coverage["build_area"])
        links = dict(views.VIEW_SEMANTICS[views.VIEW_APPLICATION_REPOSITORIES_CURRENT].columns)
        for status in sql.LINK_STATUSES:
            self.assertIn(status, links["link_status"])

    def test_a_name_that_is_not_one_is_refused(self) -> None:
        with self.assertRaises(ValidationError):
            views.ApplicationBuildViews("arch; DROP", SCHEMAS)
        with self.assertRaises(ValidationError):
            views.view_bodies("arch", CanonicalSchemas(gold="gold x"))

    def test_a_statement_holds_only_words_of_the_checked_rules(self) -> None:
        # A rules file cannot put a quote or a statement's end into a
        # statement: it is refused when read. The only semicolon joins the
        # versions a row differs from.
        for name, body in views.view_bodies("arch", SCHEMAS).items():
            self.assertNotIn(";", body.replace("'; '", ""), name)
            self.assertNotIn("--", body, name)
            self.assertNotIn("\\\\", body, name)


if __name__ == "__main__":
    unittest.main()
