"""The Ardoq fields of the name normalisation: the keys the name exchange stamps,
who owns them while a flag is off, and what the blueprint asks for (ADR 0059)."""

import ast
import unittest
from pathlib import Path
from typing import Set

from _testsupport import FakeFlags, every_gated_flag_on

from ardoq_sync import entrio_attributes as attributes
from ardoq_sync.architecture.ardoq_use_cases import (
    REPORTS,
    VIEWPOINTS,
    expected_report_names,
    use_cases_for,
)
from ardoq_sync.connectors import servicenow_names
from ardoq_sync.connectors.servicenow import DEPTH_RECORD
from ardoq_sync.default_registries import (
    DEFAULT_ATTRIBUTE_REGISTRY,
    DEFAULT_TYPE_REGISTRY,
    PRODUCT_ATTRIBUTES,
    PRODUCT_TYPE_NAMES,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.entrio import answers, lifecycle, names
from ardoq_sync.entrio import vendor_profile as vendors
from ardoq_sync.registries import RegistryManager
from ardoq_sync.sync import name_corrections
from ardoq_sync.sync.ardoq_readiness import PRODUCT_FLAGS, products_switched_on
from ardoq_sync.sync.gated_defaults import ardoq_settings
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.utils.feature_flags import (
    FF_FEATURE_ENTRIO_NAME_NORMALISATION,
    FF_FEATURE_ENTRIO_VENDOR_PROFILE,
)

NAME_FIELDS = set(attributes.NAME_ATTRIBUTE_FIELDS.values())
VENDOR_FIELDS = set(attributes.VENDOR_ATTRIBUTE_FIELDS.values())


PACKAGE = Path(__file__).resolve().parents[1] / "src" / "ardoq_sync"


REPORT_NAMES = frozenset(
    {
        "In-House Applications",
        "Lifecycle Date Differences",
        "Lifecycle Dates From Entrio",
        "Name Corrections Not Held",
        "Name Corrections Pending",
        "Name Corrections Refused",
        "Name Normalisation Status",
        "Product Hosting and Category",
        "Unmatched Names",
        "Unnormalised Discovered Software",
        "Vendor Concentration",
        "Vendor Name Differences",
    }
)


class TestKeys(unittest.TestCase):
    def test_the_fields_are_the_keys_the_name_exchange_stamps(self) -> None:
        self.assertEqual(
            set(attributes.NAME_ATTRIBUTES),
            {
                names.APPLICATION_SOURCING,
                answers.NORMALISED_VENDOR,
                answers.NORMALISED_PRODUCT,
                answers.MATCH_STATUS,
                answers.MATCH_REASON,
                answers.MATCH_SOURCE,
                answers.ENTRIO_ID,
                *answers.HISTORY_FIELDS,
                answers.CANDIDATES,
                answers.VENDOR_COMPARISON,
                attributes.NAME_CORRECTION,
                attributes.NAME_CORRECTION_RUNS,
                attributes.NAME_CORRECTION_REASON,
                *names.DISCOVERY_FIELDS,
                *lifecycle.LIFECYCLE_FIELDS,
            },
        )
        self.assertEqual(
            set(attributes.VENDOR_ATTRIBUTES),
            {
                *vendors.PROFILE_FIELDS,
                *vendors.EVENT_FIELDS,
                *vendors.SOLUTION_FIELDS,
                attributes.VENDOR_APPLICATIONS,
                attributes.VENDOR_PRODUCTS,
                attributes.VENDOR_DISCOVERED,
            },
        )
        # The two dates ServiceNow owns are its fields, whoever fills them.
        self.assertNotIn(lifecycle.END_OF_LIFE, attributes.ENTRIO_ATTRIBUTES)
        self.assertNotIn(lifecycle.END_OF_SUPPORT, attributes.ENTRIO_ATTRIBUTES)
        self.assertEqual(
            (
                attributes.NAME_MATCH_STATUS,
                attributes.NAME_MATCH_CANDIDATES,
                attributes.VENDOR_NAME_COMPARISON,
            ),
            (answers.MATCH_STATUS, answers.CANDIDATES, answers.VENDOR_COMPARISON),
        )
        self.assertEqual(attributes.DIFFER, answers.DIFFER)
        self.assertEqual(attributes.DIFFER, lifecycle.DIFFER)
        self.assertEqual(attributes.FROM_ENTRIO, lifecycle.SOURCE_ENTRIO)
        self.assertEqual(attributes.NOT_NORMALISED, names.SAM_NOT_NORMALISED)
        self.assertEqual(attributes.DISCOVERED_TYPE, servicenow_names.DISCOVERED_SOFTWARE_TYPE)
        self.assertEqual(attributes.IN_HOUSE, names.IN_HOUSE)
        self.assertEqual(attributes.NO_MATCH, answers.NO_MATCH)
        self.assertEqual(attributes.PENDING, name_corrections.CORRECTION_PENDING)
        self.assertEqual(attributes.REFUSED, name_corrections.CORRECTION_REFUSED)
        self.assertEqual(attributes.NOT_HELD, name_corrections.CORRECTION_NOT_HELD)
        self.assertEqual(attributes.WAITING_CORRECTIONS, name_corrections.WAITING)

    def test_what_names_a_record_for_databricks_alone_is_no_ardoq_field(self) -> None:
        for key in (names.NAME_KIND, names.SOURCE_VENDOR, names.SOURCE_PRODUCT):
            self.assertNotIn(key, DEFAULT_ATTRIBUTE_REGISTRY)

    def test_a_vendor_takes_a_type_of_its_own(self) -> None:
        key = f"ServiceNow_{attributes.VENDOR_TYPE}_{DEPTH_RECORD}"
        self.assertEqual(DEFAULT_TYPE_REGISTRY[key], "CMDB Vendor")
        discovered = f"ServiceNow_{attributes.DISCOVERED_TYPE}_{DEPTH_RECORD}"
        self.assertEqual(DEFAULT_TYPE_REGISTRY[discovered], "Discovered Software")
        self.assertEqual(
            PRODUCT_TYPE_NAMES[attributes.PRODUCT_NAMES], ("CMDB Vendor", "Discovered Software")
        )


class TestOwnership(unittest.TestCase):
    def settings(self) -> EngineSettings:
        registry, defaults = RegistryManager.merged_attributes({})
        return EngineSettings(attribute_registry=registry, attribute_registry_defaults=defaults)

    @staticmethod
    def owned(settings: EngineSettings) -> Set[str]:
        return ArdoqModelMapper.owned_fields(settings) | ArdoqModelMapper.default_owned_fields(
            "ServiceNow", settings
        )

    @staticmethod
    def others_on(**flags: bool) -> FakeFlags:
        return FakeFlags(**{**every_gated_flag_on(), **flags})

    def test_as_shipped_the_sync_neither_writes_nor_empties_a_field(self) -> None:
        full = self.settings()
        self.assertLessEqual(NAME_FIELDS | VENDOR_FIELDS, self.owned(full))
        off = ardoq_settings(FakeFlags(), full)
        self.assertEqual(self.owned(off) & (NAME_FIELDS | VENDOR_FIELDS), set())
        for attribute in attributes.ENTRIO_ATTRIBUTES:
            self.assertNotIn(attribute, off.attribute_registry)

    def test_each_flag_withholds_its_own_fields_and_no_other(self) -> None:
        full = self.settings()
        no_names = ardoq_settings(
            self.others_on(**{FF_FEATURE_ENTRIO_NAME_NORMALISATION: False}), full
        )
        self.assertEqual(self.owned(full) - self.owned(no_names), NAME_FIELDS)
        no_vendors = ardoq_settings(
            self.others_on(**{FF_FEATURE_ENTRIO_VENDOR_PROFILE: False}), full
        )
        self.assertEqual(self.owned(full) - self.owned(no_vendors), VENDOR_FIELDS)
        self.assertIs(ardoq_settings(self.others_on(), full), full)

    def test_a_field_the_operator_mapped_stays_theirs_with_the_flag_off(self) -> None:
        registry, defaults = RegistryManager.merged_attributes({"entrio_id": "Supplier_ID"})
        published = EngineSettings(
            attribute_registry=registry, attribute_registry_defaults=defaults
        )
        off = ardoq_settings(FakeFlags(), published)
        self.assertEqual(off.attribute_registry.get("entrio_id"), "Supplier_ID")


class TestBlueprint(unittest.TestCase):
    def test_the_product_is_switched_on_by_the_name_normalisation(self) -> None:
        self.assertIn(
            (attributes.PRODUCT_NAMES, FF_FEATURE_ENTRIO_NAME_NORMALISATION), PRODUCT_FLAGS
        )
        on = FakeFlags(**{FF_FEATURE_ENTRIO_NAME_NORMALISATION: True})
        self.assertIn(attributes.PRODUCT_NAMES, products_switched_on(on))
        self.assertNotIn(attributes.PRODUCT_NAMES, products_switched_on(FakeFlags()))
        self.assertEqual(
            {
                name
                for name, owners in PRODUCT_ATTRIBUTES.items()
                if attributes.PRODUCT_NAMES in owners
            },
            set(attributes.ENTRIO_ATTRIBUTES),
        )

    def test_the_use_case_and_its_reports_are_wanted_only_with_it_on(self) -> None:
        self.assertNotIn(attributes.USE_CASE_ID, [case.id for case in use_cases_for(())])
        self.assertFalse(set(attributes.REPORT_NAMES) & set(expected_report_names()))
        on = (attributes.PRODUCT_NAMES,)
        (use_case,) = [case for case in use_cases_for(on) if case.id == attributes.USE_CASE_ID]
        self.assertEqual(use_case.reports, attributes.REPORT_NAMES)
        self.assertLessEqual(set(attributes.REPORT_NAMES), set(expected_report_names(on)))
        self.assertLessEqual(NAME_FIELDS | VENDOR_FIELDS, set(use_case.fields))

    def test_a_report_lists_fields_the_sync_writes_and_the_right_records(self) -> None:
        known = set(DEFAULT_ATTRIBUTE_REGISTRY.values())
        reports = {report.name: report for report in REPORTS}
        for name in attributes.REPORT_NAMES:
            with self.subTest(report=name):
                self.assertLessEqual(set(reports[name].columns), known)
                self.assertEqual(reports[name].products, (attributes.PRODUCT_NAMES,))
        self.assertEqual(
            reports["In-House Applications"].scope, ("Application_Sourcing", "is", "In-House")
        )
        for state in ("Pending", "Refused", "Not Held"):
            report = reports[f"Name Corrections {state}"]
            self.assertEqual(report.scope, ("Name_Correction", "is", state.capitalize()))
            self.assertIn("Name_Correction_Reason", report.columns)

        self.assertEqual(reports["Unmatched Names"].scope, ("Name_Match_Status", "is", "No match"))
        self.assertEqual(
            reports["Lifecycle Dates From Entrio"].scope,
            ("End_Of_Life_Date_Source", "is", "Entrio"),
        )
        self.assertEqual(
            reports["Unnormalised Discovered Software"].scope,
            ("SAM_Normalisation", "is", "Not normalised"),
        )

    def test_no_report_lists_by_what_a_record_does_not_say(self) -> None:
        # How Ardoq reads a component without the field is not for a report to
        # rest on: a record is listed for what it says.
        self.assertEqual(sorted(attributes.REPORT_NAMES), sorted(REPORT_NAMES))
        self.assertEqual(
            attributes.REPORT_NAMES, tuple(name for name, _, _, _ in attributes.REPORTS)
        )
        for name, _, _, scope in attributes.REPORTS:
            with self.subTest(report=name):
                self.assertIn(scope[1:2], ((), ("is",)))
        self.assertNotIn("Name Corrections", attributes.REPORT_NAMES)

    def test_the_viewpoint_walks_from_a_record_to_its_vendor(self) -> None:
        (viewpoint,) = [view for view in VIEWPOINTS if view.name == "Application to Vendor"]
        self.assertIn("CMDB Vendor", viewpoint.component_types)
        self.assertIn("Discovered Software", viewpoint.component_types)
        self.assertEqual(viewpoint.products, (attributes.PRODUCT_NAMES,))


if __name__ == "__main__":
    unittest.main()


class TestTheTrustBoundary(unittest.TestCase):
    """The name exchange holds Entrio's key and writes to ServiceNow: it belongs to
    the sync engine, and neither the API nor the MCP server may load it."""

    ENGINE_ONLY = (
        "ardoq_sync.entrio",
        "ardoq_sync.sync.entrio_enrichment",
        "ardoq_sync.sync.name_corrections",
        "ardoq_sync.connectors.entrio",
        "ardoq_sync.connectors.servicenow_names",
    )

    def imports(self, path: Path) -> Set[str]:
        modules: Set[str] = set()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                modules.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                modules.add(node.module)
                modules.update(f"{node.module}.{alias.name}" for alias in node.names)
        return modules

    def test_neither_the_api_nor_the_mcp_server_imports_it(self) -> None:
        checked = 0
        for package in ("api", "mcp"):
            for path in sorted((PACKAGE / package).rglob("*.py")):
                checked += 1
                taken = {
                    module
                    for module in self.imports(path)
                    if any(
                        module == name or module.startswith(f"{name}.") for name in self.ENGINE_ONLY
                    )
                }
                with self.subTest(path=str(path.relative_to(PACKAGE))):
                    self.assertEqual(taken, set())
        self.assertGreater(checked, 20)

    def test_the_findings_on_names_import_nothing_of_the_name_exchange(self) -> None:
        for module in ("name_quality.py", "dq_exceptions.py"):
            taken = {
                name
                for name in self.imports(PACKAGE / "canonical" / module)
                if name.startswith("ardoq_sync.entrio.") or name == "ardoq_sync.entrio"
            }
            self.assertEqual(taken, set(), module)

    def test_the_views_take_names_from_it_and_nothing_that_calls_out(self) -> None:
        taken = {
            module
            for module in self.imports(PACKAGE / "canonical" / "name_normalisation.py")
            if module.startswith("ardoq_sync.entrio.") or module == "ardoq_sync.entrio"
        }
        self.assertLessEqual(
            taken,
            {
                "ardoq_sync.entrio",
                "ardoq_sync.entrio.names",
                "ardoq_sync.entrio.answers",
                "ardoq_sync.entrio.lifecycle",
                "ardoq_sync.entrio.vendor_profile",
            },
        )
        for name in ("names", "answers", "lifecycle", "vendor_profile"):
            modules = self.imports(PACKAGE / "entrio" / f"{name}.py")
            self.assertFalse({m for m in modules if "client" in m or "requests" in m}, name)
