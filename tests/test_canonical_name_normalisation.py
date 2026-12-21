"""The Gold views of the names ServiceNow holds and the names given for them,
run on the five tasks (ADR 0059).

The records are the ones the sync stages: ServiceNow nodes stamped by the
enrichment from the answers Entrio's documentation shows, loaded by the real
tasks into DuckDB, and read back through the views' own SQL.
"""

import unittest
from typing import Any, Dict, List

from _fake_entrio import CLEAN_NAMES
from test_canonical_resolution_scenarios import SCHEMAS
from test_canonical_security_findings_views import FindingsScenario
from test_canonical_servicenow import snow

from ardoq_sync.canonical import name_normalisation as views
from ardoq_sync.canonical.dq_exceptions import VIEW_DQ_EXCEPTIONS
from ardoq_sync.canonical.name_quality import NAME_ANOMALY_CODES
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.entrio import answers as book
from ardoq_sync.entrio.names import (
    APPLICATION_SOURCING,
    IN_HOUSE,
    KIND_APPLICATION,
    KIND_DISCOVERY,
    KIND_PRODUCT,
    NAME_KIND,
    SOURCE_PRODUCT,
    SOURCE_VENDOR,
    SOURCE_VERSION,
)
from ardoq_sync.entrio.portfolio import PortfolioRow, rows_from_view, sent_rows
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import ValidationError

NOW = "2026-12-20T00:00:00Z"
# (record, type, kind, vendor, product, version, sourcing)
RECORDS = (
    ("p1", "TechnologyProduct", KIND_PRODUCT, "MICRO FOCUS LLC", "LoadRunner", "12.6", ""),
    ("p2", "TechnologyProduct", KIND_PRODUCT, "Micro Focus", "PerformanceCenter", "", ""),
    ("p3", "TechnologyProduct", KIND_PRODUCT, "MICRO FOCUS LLC", "LoadRunner", "12.5", ""),
    ("a1", "BusinessApplication", KIND_APPLICATION, "Atlassian", "JIRA", "", "COTS"),
    ("a2", "BusinessApplication", KIND_APPLICATION, "", "Payments Hub", "", IN_HOUSE),
    ("a3", "BusinessApplication", KIND_APPLICATION, "Atlassian", "Jira (SaaS)", "", "SaaS"),
    ("d1", "DiscoveredSoftware", KIND_DISCOVERY, "Atlassian", "JIRA", "", ""),
)
# What the enrichment stamps beyond the names, as it does from Entrio's versions,
# a vendor's profile, Software Asset Management's names and the runs it counted.
EXTRA: Dict[str, Dict[str, Any]] = {
    "p1": {
        "end_of_life_date": "2025-06-30",
        "end_of_life_date_source": "Entrio",
        "entrio_end_of_life_date": "2025-06-30",
        "entrio_end_of_support_date": "2023-06-30",
        "name_correction_runs": 4,
        "name_match_candidates": 2,
    },
    # Entrio was asked and holds neither name: a finding for the product, and
    # none for the application built in house.
    "p2": {"name_match_status": "No match"},
    "a2": {"name_match_status": "No match"},
    # Sent, and not in the record's fields: within the runs allowed, no finding.
    "p3": {"name_correction": "Not held", "name_correction_runs": 3},
    # Refused by ServiceNow five runs ago: a finding as a pending one is.
    # Three records of one vendor, two Entrio IDs among them: the vendor takes
    # the one most of them carry, not the last in the order of their text.
    "a3": {
        "entrio_id": "E-100",
        "name_correction": "Refused",
        "name_correction_reason": "ServiceNow did not apply the import set row.",
        "name_correction_runs": 5,
    },
    "a1": {
        "entrio_id": "E-7",
        "vendor_hosting_models": "Saas",
        "vendor_taxonomy": "Collaboration > Work Management",
        "product_hosting_model": "Saas",
    },
    "d1": {
        "entrio_id": "E-100",
        "discovery_model_count": 2,
        "discovery_version_count": 1,
        "sam_normalisation": "Partly normalised",
        "sam_publisher_name": "Atlassian Pty",
        "vendor_name_comparison": "Differ",
    },
}
PORTFOLIO = [PortfolioRow(kind, vendor, product) for _, _, kind, vendor, product, _, _ in RECORDS]
VENDORS = [PortfolioRow("vendor", "MICRO FOCUS LLC", ""), PortfolioRow("vendor", "Atlassian", "")]


def named_records(stamped: bool = True) -> List[ResourceNode]:
    """The ServiceNow records as the connector names them and, when ``stamped``,
    as the enrichment stamps them from the documented answer."""
    answers = book.resolve({}, [*PORTFOLIO, *VENDORS], set(), CLEAN_NAMES, NOW)
    lookup = book.AnswerBook(answers, {})
    nodes: List[ResourceNode] = []
    for record, kind_of_record, kind, vendor, product, version, sourcing in RECORDS:
        fields: Dict[str, Any] = {
            NAME_KIND: kind,
            SOURCE_VENDOR: vendor,
            SOURCE_PRODUCT: product,
            SOURCE_VERSION: version,
            APPLICATION_SOURCING: sourcing,
        }
        if stamped:
            given = lookup.fields(kind, vendor, product)
            differs = given.get(book.NORMALISED_PRODUCT, product) != product
            fields.update(given)
            if kind != KIND_DISCOVERY:
                fields["name_correction"] = "Pending" if differs else "None"
            fields.update(EXTRA.get(record, {}))
        nodes.append(snow(record, kind_of_record, **{k: v for k, v in fields.items() if v}))
    return nodes


class NamesScenario(FindingsScenario):
    def view(self, name: str) -> List[Dict[str, Any]]:
        return self.warehouse.view_rows(quoted("arch", SCHEMAS.gold, name))


class TestTheViews(unittest.TestCase):
    scenario: NamesScenario

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = NamesScenario()
        cls.scenario.sync(0, {"ServiceNow": named_records()})

    def test_each_named_record_is_a_row_with_its_names(self) -> None:
        rows = {row["record_name"]: row for row in self.scenario.view(views.VIEW_NAMES)}
        self.assertEqual(len(rows), len(RECORDS))
        row = rows["ServiceNow p1"]
        self.assertEqual(tuple(row), views.VIEW_NAMES_COLUMNS)
        expected = {
            "name_kind": "product",
            "source_vendor_name": "MICRO FOCUS LLC",
            "source_product_name": "LoadRunner",
            "source_product_version": "12.6",
            "application_sourcing": None,
            "normalised_vendor_name": "OpenText",
            "normalised_product_name": "OpenText Loadrunner by OpenText",
            "name_match_status": "Matched",
            "name_match_reason": "M&A; Equivalent Name",
            "name_match_source": "Entrio",
            "entrio_id": None,
            "name_answered_on": "2026-12-20",
            "name_match_candidates": 2,
            "name_correction": "Pending",
            "name_correction_runs": 4,
            "end_of_life_date": "2025-06-30",
            "end_of_life_date_source": "Entrio",
            "entrio_end_of_life_date": "2025-06-30",
            "lifecycle_date_comparison": None,
            "discovery_model_count": None,
        }
        self.assertEqual({name: row[name] for name in expected}, expected)
        title = rows["ServiceNow d1"]
        self.assertEqual(
            (title["name_kind"], title["discovery_model_count"], title["sam_normalisation"]),
            ("discovery", 2, "Partly normalised"),
        )
        self.assertEqual(title["vendor_name_comparison"], "Differ")
        self.assertIsNone(title["name_correction"])
        self.assertEqual(rows["ServiceNow a1"]["product_hosting_model"], "Saas")
        self.assertEqual(rows["ServiceNow a2"]["application_sourcing"], IN_HOUSE)
        self.assertIsNone(rows["ServiceNow a2"]["normalised_product_name"])

    def test_the_portfolio_is_each_distinct_name_and_each_vendor_once(self) -> None:
        rows = self.scenario.view(views.VIEW_PORTFOLIO)
        self.assertEqual(tuple(rows[0]), views.VIEW_PORTFOLIO_COLUMNS)
        held = {(r["name_kind"], r["vendor_name"], r["product_name"]): r for r in rows}
        self.assertEqual(len(held), len(rows))
        self.assertEqual(held[("product", "MICRO FOCUS LLC", "LoadRunner")]["record_count"], 2)
        self.assertEqual(held[("product", "MICRO FOCUS LLC", "LoadRunner")]["version"], "12.6")
        self.assertEqual(held[("application", "", "Payments Hub")]["sourcing"], IN_HOUSE)
        self.assertEqual(held[("vendor", "Atlassian", "")]["record_count"], 3)
        self.assertEqual(held[("discovery", "Atlassian", "JIRA")]["record_count"], 1)
        self.assertEqual(
            sorted(key[1] for key in held if key[0] == "vendor"),
            ["Atlassian", "MICRO FOCUS LLC", "Micro Focus"],
        )

    def test_the_engine_reads_the_portfolio_as_the_view_gives_it(self) -> None:
        rows = rows_from_view(self.scenario.view(views.VIEW_PORTFOLIO))
        self.assertEqual(len(rows), 9)
        self.assertIn(PortfolioRow("application", "", "Payments Hub", "", IN_HOUSE), rows)

    def test_a_vendor_of_the_portfolio_says_which_kinds_of_record_name_it(self) -> None:
        held = {
            (row["name_kind"], row["vendor_name"]): row["record_kinds"]
            for row in self.scenario.view(views.VIEW_PORTFOLIO)
        }
        self.assertEqual(
            held[("vendor", "Atlassian")], "application;discovery;"
        )  # in the order of the kinds
        self.assertEqual(held[("vendor", "MICRO FOCUS LLC")], "product;")
        self.assertEqual(held[("product", "MICRO FOCUS LLC")], "")
        rows = rows_from_view(self.scenario.view(views.VIEW_PORTFOLIO))
        vendors = {row.vendor: row.of_kinds for row in rows if row.kind == "vendor"}
        self.assertEqual(vendors["Atlassian"], ("application", "discovery"))
        # With applications and discovered titles held back, their vendor stays.
        sent = sent_rows(rows, ("vendor", "product"))
        self.assertEqual(
            sorted(row.vendor for row in sent if row.kind == "vendor"),
            ["MICRO FOCUS LLC", "Micro Focus"],
        )

    def test_the_corrections_are_the_records_whose_names_differ(self) -> None:
        rows = self.scenario.view(views.VIEW_CORRECTIONS)
        self.assertEqual(tuple(rows[0]), views.VIEW_CORRECTIONS_COLUMNS)
        self.assertEqual(
            sorted(row["record_name"] for row in rows),
            ["ServiceNow a1", "ServiceNow a3", "ServiceNow p1", "ServiceNow p3"],
        )
        states = {row["record_name"]: row["name_correction"] for row in rows}
        self.assertEqual(
            states,
            {
                "ServiceNow a1": "Pending",
                "ServiceNow a3": "Refused",
                "ServiceNow p1": "Pending",
                "ServiceNow p3": "Not held",
            },
        )
        reasons = {row["record_name"]: row["name_correction_reason"] for row in rows}
        self.assertEqual(reasons["ServiceNow a3"], "ServiceNow did not apply the import set row.")
        self.assertIsNone(reasons["ServiceNow a1"])
        runs = {row["record_name"]: row["name_correction_runs"] for row in rows}
        self.assertEqual(runs["ServiceNow p1"], 4)
        dates = {row["record_name"]: row["entrio_end_of_life_date"] for row in rows}
        self.assertEqual(dates["ServiceNow p1"], "2025-06-30")

    def test_a_vendor_is_counted_under_its_normalised_name(self) -> None:
        rows = {row["vendor_name"]: row for row in self.scenario.view(views.VIEW_VENDORS)}
        self.assertEqual(tuple(next(iter(rows.values()))), views.VIEW_VENDORS_COLUMNS)
        self.assertEqual(sorted(rows), ["Atlassian", "Micro Focus", "OpenText"])
        opentext = rows["OpenText"]
        self.assertEqual((opentext["product_count"], opentext["application_count"]), (2, 0))
        self.assertEqual(opentext["spelling_count"], 1)
        self.assertEqual(rows["Atlassian"]["application_count"], 2)
        self.assertEqual(rows["Atlassian"]["application_share"], 1.0)
        self.assertEqual(rows["Atlassian"]["in_house_application_count"], 0)
        self.assertEqual(rows["Atlassian"]["product_count"], 0)
        self.assertEqual(rows["Atlassian"]["discovered_software_count"], 1)
        self.assertEqual(opentext["discovered_software_count"], 0)
        self.assertEqual(rows["Atlassian"]["vendor_hosting_models"], "Saas")
        self.assertEqual(rows["Atlassian"]["vendor_taxonomy"], "Collaboration > Work Management")
        self.assertIsNone(opentext["vendor_hosting_models"])
        self.assertEqual(rows["Atlassian"]["entrio_id"], "E-100")
        self.assertIsNone(opentext["entrio_id"])

    def test_a_vendor_s_entrio_id_is_the_one_most_of_its_records_carry(self) -> None:
        # The rule Ardoq's vendor is given its ID by: most records, then text.
        def records(*ids: str) -> List[ResourceNode]:
            return [
                snow(
                    f"v{number}",
                    "TechnologyProduct",
                    **{NAME_KIND: "product", SOURCE_VENDOR: "Atlassian", SOURCE_PRODUCT: "P"},
                    **({"entrio_id": entrio_id} if entrio_id else {}),
                )
                for number, entrio_id in enumerate(ids)
            ]

        cases = (
            (("E-7", "E-100", "E-100", "E-9", ""), "E-100"),
            (("E-9", "E-9", "E-100"), "E-9"),
            (("E-7", "E-100"), "E-100"),
            (("", ""), None),
        )
        for run, (ids, expected) in enumerate(cases):
            for nodes in (records(*ids), list(reversed(records(*ids)))):
                with self.subTest(ids=ids):
                    scenario = NamesScenario()
                    scenario.sync(run, {"ServiceNow": nodes})
                    (row,) = scenario.view(views.VIEW_VENDORS)
                    self.assertEqual(row["entrio_id"], expected)
                    self.assertEqual(row["product_count"], len(ids))

    def test_the_findings_on_names_are_data_quality_exceptions(self) -> None:
        found = {
            (row["anomaly_code"], row["source_record_id"]): row
            for row in self.scenario.view(VIEW_DQ_EXCEPTIONS)
            if row["anomaly_code"] in NAME_ANOMALY_CODES
        }
        self.assertEqual(
            sorted((code, record.rsplit("-", 1)[-1]) for code, record in found),
            [
                ("AMBIGUOUS_NAME", "p1"),
                ("OVERDUE_NAME_CORRECTION", "a3"),
                ("OVERDUE_NAME_CORRECTION", "p1"),
                ("UNRESOLVED_NAME", "p2"),
                ("VENDOR_NAME_MISMATCH", "d1"),
            ],
        )
        ambiguous = next(row for (code, _), row in found.items() if code == "AMBIGUOUS_NAME")
        self.assertEqual(
            (ambiguous["dama_dimension"], ambiguous["severity"], ambiguous["source_system"]),
            ("uniqueness", "MEDIUM", "ServiceNow"),
        )
        self.assertEqual(ambiguous["field_name"], "name_match_candidates")
        self.assertTrue(ambiguous["enterprise_entity_id"])
        self.assertNotIn("OpenText", ambiguous["issue_summary"])


class TestOverRuns(unittest.TestCase):
    def test_with_the_feature_off_every_view_is_empty(self) -> None:
        scenario = NamesScenario()
        plain = [snow(record, kind) for record, kind, *_ in RECORDS]
        scenario.sync(0, {"ServiceNow": plain})
        for name in views.NAME_NORMALISATION_VIEWS:
            with self.subTest(view=name):
                self.assertEqual(scenario.view(name), [])

    def test_only_the_newest_batch_is_read(self) -> None:
        scenario = NamesScenario()
        scenario.sync(0, {"ServiceNow": named_records()})
        scenario.sync(1, {"ServiceNow": named_records()[:1]})
        self.assertEqual(len(scenario.view(views.VIEW_NAMES)), 1)
        self.assertEqual(
            [(r["name_kind"], r["record_count"]) for r in scenario.view(views.VIEW_PORTFOLIO)],
            [("product", 1), ("vendor", 1)],
        )


class TestStatements(unittest.TestCase):
    def test_every_view_has_a_comment_for_each_of_its_columns(self) -> None:
        columns = {
            views.VIEW_NAMES: views.VIEW_NAMES_COLUMNS,
            views.VIEW_PORTFOLIO: views.VIEW_PORTFOLIO_COLUMNS,
            views.VIEW_CORRECTIONS: views.VIEW_CORRECTIONS_COLUMNS,
            views.VIEW_VENDORS: views.VIEW_VENDORS_COLUMNS,
        }
        created = views.NameNormalisationViews("arch", SCHEMAS)
        self.assertEqual(created.tables(), ())
        for relation, _, semantics in created.views():
            with self.subTest(view=relation.name):
                self.assertEqual(
                    tuple(name for name, _ in semantics.columns), columns[relation.name]
                )

    def test_a_catalog_name_that_is_not_one_is_refused(self) -> None:
        with self.assertRaises(ValidationError):
            views.view_bodies("arch; DROP", SCHEMAS)


if __name__ == "__main__":
    unittest.main()
