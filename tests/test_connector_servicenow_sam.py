"""ServiceNow Software Asset Management through the connector (ADR 0032): software
models as Technology Products, installs rolled up onto their configuration item,
entitlements, the licence position, reclamation, subscriptions, the shadow AI
mark and the derived cost rows."""

import unittest
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags
from test_connector_servicenow import INSTANCE, FakeTableApi, field, row, session, table_rows

from ardoq_sync import csdm
from ardoq_sync.connectors import servicenow_licensing as licensing
from ardoq_sync.connectors import servicenow_sam as sam
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.servicenow_vocabulary import record_node_id
from ardoq_sync.setting_parsers import ServiceNowSamTables, ServiceNowTables
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_SERVICENOW_AI_CONTROL_TOWER,
    FF_FEATURE_SERVICENOW_SAM,
)
from ardoq_sync.utils.security import redact_sensitive_fields

TODAY = date(2026, 12, 6)
CI_CLASSES = ("cmdb_ci_server", "cmdb_ci_linux_server")
TABLES = ServiceNowTables(
    ci_classes=CI_CLASSES,
    sam=ServiceNowSamTables(ai_keywords=("copilot", "gpt")),
    asset_cost_currency="EUR",
)
ON = FakeFlags(**{FF_FEATURE_SERVICENOW_SAM: True})
WITH_AI = FakeFlags(
    **{FF_FEATURE_SERVICENOW_SAM: True, FF_FEATURE_SERVICENOW_AI_CONTROL_TOWER: True}
)
CPE = "cpe:2.3:a:acme:widget:9:*:*:*:*:*:*:*"

# The Technology Product the connector already reads (p1, TRMP12345), as a model.
KNOWN_MODEL = row(
    sys_id="sm1",
    sys_class_name="cmdb_software_product_model",
    display_name="PostgreSQL",
    model_number="TRMP12345",
    product=field("np1", "PostgreSQL"),
)
NEW_MODEL = row(
    sys_id="sm2",
    sys_class_name="cmdb_software_product_model",
    display_name="Widget Server",
    version="9",
    cpe=CPE,
    manufacturer=field("v2", "Acme"),
    product=field("np2", "Widget Server"),
)
NO_CPE_MODEL = row(
    sys_id="sm3",
    sys_class_name="cmdb_software_product_model",
    display_name="Legacy Tool",
    product=field("np3", "Legacy Tool"),
)


def sam_rows() -> Dict[str, List[Dict[str, Any]]]:
    rows = table_rows()
    rows.update(
        {
            "cmdb_software_product_model": [KNOWN_MODEL, NEW_MODEL, NO_CPE_MODEL],
            "sam_sw_product_lifecycle": [
                row(
                    sys_id="l1",
                    norm_product="np2",
                    lifecycle_phase="End of Support",
                    start_date="2025-06-30",
                ),
                row(
                    sys_id="l2",
                    norm_product="np2",
                    lifecycle_phase="End of Life",
                    start_date="2027-06-30",
                ),
                row(
                    sys_id="l3",
                    software_model="sm3",
                    lifecycle_phase="End of Life",
                    start_date="2020-01-01",
                ),
                row(
                    sys_id="l4",
                    norm_product="np1",
                    lifecycle_phase="End of Life",
                    start_date="2031-11-01",
                ),
            ],
            "cmdb_sam_sw_install": [
                row(sys_id="i1", installed_on="c1", norm_product="np2", norm_version="9.1"),
                row(sys_id="i2", installed_on="c1", software_model="sm3"),
                row(sys_id="i3", installed_on="c1", norm_product="np1"),
                row(sys_id="i4", installed_on="gone", norm_product="np2"),
                row(sys_id="i5", installed_on="c1", norm_product="unknown"),
                row(sys_id="i6", installed_on="c1", **{"discovery_model.norm_product": "np2"}),
            ],
            "alm_license": [
                row(
                    sys_id="e1",
                    sys_class_name="alm_license",
                    display_name="Widget Server licence",
                    asset_tag="LIC-1",
                    license_number="AGR-77",
                    license_metric=field("m", "Per Core"),
                    rights="40",
                    cost="2500.125",
                    purchase_date="2026-04-02",
                    software_model="sm2",
                    currency="USD",
                    license_key="AAAA-BBBB-CCCC",
                ),
                row(
                    sys_id="e2", sys_class_name="alm_license", cost="10", purchase_date="2026-05-01"
                ),
                row(sys_id="e3", sys_class_name="alm_license", rights="many"),
            ],
            "samp_product_result": [
                row(
                    sys_id="r1",
                    product="np2",
                    unlicensed_installs="3",
                    true_up_cost="900",
                    rights_owned="40",
                ),
                row(sys_id="r2", product="np2", unlicensed_installs="2", true_up_cost="100.5"),
                row(sys_id="r3", product="np1", over_licensed_cost="50"),
                row(sys_id="r4", product="np3"),
                row(sys_id="r5", product="nowhere", true_up_cost="1"),
            ],
            "samp_sw_reclamation_candidate": [
                row(sys_id="x1", software_model="sm2", potential_savings="120.10"),
                row(sys_id="x2", norm_product="np2", potential_savings="30"),
                row(sys_id="x3", norm_product="np2", potential_savings="none"),
                row(sys_id="x4", norm_product="nowhere", potential_savings="5"),
            ],
            "samp_sw_subscription": [
                row(
                    sys_id="s1", norm_product=field("np2", "Widget Server"), user=field("u1", "Ada")
                ),
                row(
                    sys_id="s2", norm_product=field("np2", "Widget Server"), user=field("u2", "Bo")
                ),
                row(sys_id="s3", product=field("ext1", "Acme Copilot Pro")),
                row(sys_id="s4", product=field("ext2", "Copilotage")),
                row(sys_id="s5"),
            ],
        }
    )
    return rows


def connector(
    http: MagicMock, flags: Optional[FakeFlags] = ON, tables: ServiceNowTables = TABLES
) -> ServiceNowConnector:
    return ServiceNowConnector(http, INSTANCE, tables, flags=flags)


class SamCase(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        patcher = patch.object(ServiceNowConnector, "_today", return_value=TODAY)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.api = FakeTableApi(sam_rows())

    def read(
        self, flags: Optional[FakeFlags] = ON, tables: ServiceNowTables = TABLES
    ) -> ServiceNowConnector:
        self.snow = connector(session(self.api), flags, tables)
        self.tree = {node.id: node for node in self.snow.resource_tree_from(self.snow.fetch_data())}
        return self.snow

    def cost_rows(self) -> Dict[str, Dict[str, Optional[str]]]:
        return {str(found["record_id"]): found for found in self.snow.last_finops_records}


class TestFlag(SamCase):
    def test_off_requests_no_sam_table_and_builds_the_same_tree(self) -> None:
        self.read(None)
        plain = FakeTableApi(table_rows())
        before = connector(session(plain), None, ServiceNowTables(ci_classes=CI_CLASSES))
        expected = {node.id: node for node in before.resource_tree_from(before.fetch_data())}
        self.assertEqual(self.api.requests, plain.requests)
        self.assertEqual(self.tree, expected)
        self.assertFalse(self.snow.finops_read)

    def test_the_install_table_is_read_with_its_query(self) -> None:
        self.read()
        queries = {
            request["sysparm_query"]
            for request in self.api.requests
            if request["table"] == "cmdb_sam_sw_install"
        }
        self.assertTrue(all(query.startswith(sam.INSTALL_QUERY + "^") for query in queries))
        self.assertEqual(
            sam.INSTALL_QUERY, "installed_onISNOTEMPTY^discovery_model.norm_productISNOTEMPTY"
        )

    def test_no_request_names_a_licence_key_or_a_subscription_user(self) -> None:
        self.read()
        for request in self.api.requests:
            requested = request["sysparm_fields"].split(",")
            self.assertFalse([name for name in requested if "key" in name and "license" in name])
            if request["table"] == "samp_sw_subscription":
                self.assertNotIn("user", requested)

    def test_a_layer_set_to_nothing_is_not_read(self) -> None:
        self.read(
            tables=TABLES._replace(
                sam=ServiceNowSamTables(installs=None, reclamation=None, results=())
            )
        )
        read = {request["table"] for request in self.api.requests}
        self.assertFalse(
            read & {"cmdb_sam_sw_install", "samp_sw_reclamation_candidate", "samp_product_result"}
        )
        self.assertNotIn("installed_software_count", self.tree[record_node_id("c1")].extra_fields)


class TestProducts(SamCase):
    def test_a_model_that_is_a_product_already_read_adds_no_node(self) -> None:
        self.read()
        self.assertNotIn(record_node_id("sm1"), self.tree)
        known = self.tree[record_node_id("p1")].extra_fields
        self.assertEqual(known["end_of_life_date"], "2031-11-01")
        self.assertEqual(known["license_compliance_status"], csdm.OVER_LICENSED)

    def test_any_other_model_is_a_technology_product(self) -> None:
        self.read()
        widget = self.tree[record_node_id("sm2")]
        self.assertEqual(widget.resource_type, csdm.TECHNOLOGY_PRODUCT_TYPE)
        self.assertEqual(widget.name, "Widget Server")
        self.assertEqual(widget.extra_fields["csdm_class"], csdm.TECHNOLOGY_PRODUCT_MODEL)
        self.assertEqual(widget.extra_fields["end_of_support_date"], "2025-06-30")
        self.assertEqual(widget.extra_fields["end_of_life_date"], "2027-06-30")
        self.assertEqual(
            widget.technologies, [{"name": "Widget Server", "cpe": CPE, "version": "9"}]
        )

    def test_a_product_keeps_a_date_of_its_own(self) -> None:
        rows = sam_rows()
        rows["cmdb_software_product_model"] = [
            dict(NEW_MODEL, **row(end_of_life_date="2026-01-01"))
        ]
        self.api = FakeTableApi(rows)
        self.read()
        self.assertEqual(
            self.tree[record_node_id("sm2")].extra_fields["end_of_life_date"], "2026-01-01"
        )


def versioned_rows() -> Dict[str, List[Dict[str, Any]]]:
    """One normalised product, np9, with a model for each of two versions."""
    rows = sam_rows()
    rows["cmdb_software_product_model"] = [
        row(
            sys_id="j08",
            display_name="Java 8",
            version="8",
            cpe="cpe:2.3:a:oracle:jdk:1.8.0:*:*:*:*:*:*:*",
            product=field("np9", "Java"),
        ),
        row(
            sys_id="j17",
            display_name="Java 17",
            version="17",
            cpe="cpe:2.3:a:oracle:jdk:17:*:*:*:*:*:*:*",
            product=field("np9", "Java"),
        ),
    ]
    rows["sam_sw_product_lifecycle"] = [
        row(
            sys_id="l1",
            norm_product="np9",
            norm_version="8",
            lifecycle_phase="End of Life",
            start_date="2019-01-01",
        ),
        # Names the product and no version: it says nothing of either model.
        row(
            sys_id="l2", norm_product="np9", lifecycle_phase="End of Life", start_date="2001-01-01"
        ),
        row(
            sys_id="l3",
            software_model="j08",
            lifecycle_phase="End of Support",
            start_date="2030-01-01",
        ),
        row(
            sys_id="l4",
            norm_product="np9",
            version="8",
            lifecycle_phase="End of Support",
            start_date="2024-01-01",
        ),
    ]
    rows["cmdb_sam_sw_install"] = [
        row(sys_id="i1", installed_on="c1", norm_product="np9", norm_version="17"),
        row(sys_id="i2", installed_on="c1", norm_product="np9", norm_version="11"),
        row(sys_id="i3", installed_on="c1", norm_product="np9"),
    ]
    return rows


class TestDisplayedDates(SamCase):
    """A date is read as ServiceNow stores it, whatever format the user sees."""

    def test_a_new_model_keeps_the_stored_date_and_not_the_displayed_one(self) -> None:
        rows = sam_rows()
        rows["cmdb_software_product_model"] = [
            dict(NEW_MODEL, end_of_life_date=field("2020-01-31", "01/31/2020"))
        ]
        self.api = FakeTableApi(rows)
        self.read()
        self.assertEqual(
            self.tree[record_node_id("sm2")].extra_fields["end_of_life_date"], "2020-01-31"
        )
        self.assertEqual(
            self.tree[record_node_id("c1")].extra_fields["eol_software"], "Widget Server"
        )

    def test_a_product_read_before_takes_the_stored_date_of_its_model(self) -> None:
        # The Technology Product was read with its date as the user sees it; the
        # software model that is the same product gives the date as it is stored.
        shown = field("2020-01-31", "01/31/2020")
        rows = sam_rows()
        rows["sn_tech_product"] = [dict(rows["sn_tech_product"][0], end_of_life_date=shown)]
        rows["cmdb_software_product_model"] = [dict(KNOWN_MODEL, end_of_life_date=shown)]
        self.api = FakeTableApi(rows)
        self.read()
        self.assertEqual(
            self.tree[record_node_id("p1")].extra_fields["end_of_life_date"], "2020-01-31"
        )

    def test_the_life_cycle_replaces_a_date_that_is_no_date(self) -> None:
        rows = sam_rows()
        rows["cmdb_software_product_model"] = [dict(NEW_MODEL, end_of_life_date=field("", "soon"))]
        self.api = FakeTableApi(rows)
        self.read()
        self.assertEqual(
            self.tree[record_node_id("sm2")].extra_fields["end_of_life_date"], "2027-06-30"
        )


class TestVersions(SamCase):
    """Several models of one normalised product, one for each version."""

    def setUp(self) -> None:
        super().setUp()
        self.api = FakeTableApi(versioned_rows())

    def test_a_life_cycle_row_dates_the_model_of_its_version_only(self) -> None:
        self.read()
        old = self.tree[record_node_id("j08")].extra_fields
        new = self.tree[record_node_id("j17")].extra_fields
        self.assertEqual(old["end_of_life_date"], "2019-01-01")
        self.assertNotIn("end_of_life_date", new)
        self.assertNotIn("end_of_support_date", new)

    def test_the_earliest_date_wins_whichever_key_named_the_model(self) -> None:
        self.read()
        self.assertEqual(
            self.tree[record_node_id("j08")].extra_fields["end_of_support_date"], "2024-01-01"
        )

    def test_an_install_is_the_model_of_its_version_or_is_skipped(self) -> None:
        self.read()
        server = self.tree[record_node_id("c1")]
        self.assertEqual(
            server.technologies,
            [{"name": "Java 17", "cpe": "cpe:2.3:a:oracle:jdk:17:*:*:*:*:*:*:*", "version": "17"}],
        )
        self.assertEqual(server.extra_fields["installed_software_count"], 1)
        self.assertNotIn("end_of_life_date", server.extra_fields)
        self.assertNotIn("eol_software", server.extra_fields)
        snow = connector(session(self.api))
        inventory = sam.read_software_assets(snow.read_table, TABLES, snow.fetch_data(), TODAY)
        # Version 11 has no model, and an install without a version names neither.
        self.assertEqual(inventory.installs_skipped, 2)


class TestInstalls(SamCase):
    def test_installs_roll_up_onto_their_item(self) -> None:
        self.read()
        self.assertFalse([node_id for node_id in self.tree if node_id.endswith(("i1", "i2"))])
        server = self.tree[record_node_id("c1")]
        fields = server.extra_fields
        self.assertEqual(fields["installed_software_count"], 4)
        # Only a product with a well-formed CPE is a technology; ordered by name, version.
        self.assertEqual(
            server.technologies,
            [
                {
                    "name": "PostgreSQL",
                    "cpe": "cpe:2.3:a:postgresql:postgresql:16:*:*:*:*:*:*:*",
                    "version": "16",
                },
                {"name": "Widget Server", "cpe": CPE, "version": "9"},
                {"name": "Widget Server", "cpe": CPE, "version": "9.1"},
            ],
        )
        self.assertEqual(fields["end_of_support_date"], "2025-06-30")
        self.assertEqual(fields["end_of_life_date"], "2020-01-01")
        self.assertEqual(fields["eol_software"], "Legacy Tool; Widget Server")

    def test_an_install_naming_what_was_not_read_is_skipped_and_counted(self) -> None:
        snow = connector(session(self.api))
        records = snow.fetch_data()
        inventory = sam.read_software_assets(snow.read_table, TABLES, records, TODAY)
        self.assertEqual(inventory.installs_skipped, 2)

    def test_an_item_holds_at_most_fifty_technologies(self) -> None:
        rows = sam_rows()
        rows["cmdb_sam_sw_install"] = [
            row(
                sys_id=f"i{n:03d}", installed_on="c1", norm_product="np2", norm_version=f"1.{n:03d}"
            )
            for n in range(60)
        ]
        self.api = FakeTableApi(rows)
        self.read()
        server = self.tree[record_node_id("c1")]
        self.assertEqual(len(server.technologies), sam.MAX_TECHNOLOGIES)
        self.assertEqual(server.technologies[0]["version"], "1.000")
        self.assertEqual(server.extra_fields["installed_software_count"], 60)

    def test_an_item_with_many_installs_publishes_the_first_fifty_in_order(self) -> None:
        # Read in an order unlike the one published: what is dropped on the way
        # is never one of the fifty kept.
        rows = sam_rows()
        rows["cmdb_sam_sw_install"] = [
            row(
                sys_id=f"i{n:03d}",
                installed_on="c1",
                norm_product="np2",
                norm_version=f"1.{(n * 37) % 300:03d}",
            )
            for n in range(300)
        ]
        self.api = FakeTableApi(rows)
        self.read()
        server = self.tree[record_node_id("c1")]
        self.assertEqual(
            [found["version"] for found in server.technologies],
            [f"1.{n:03d}" for n in range(sam.MAX_TECHNOLOGIES)],
        )
        self.assertEqual(server.extra_fields["installed_software_count"], 300)

    def test_the_tables_with_a_row_for_each_install_are_read_a_page_at_a_time(self) -> None:
        rows = sam_rows()
        rows["cmdb_sam_sw_install"] = [
            row(sys_id=f"i{n:02d}", installed_on="c1", norm_product="np2", norm_version="9")
            for n in range(12)
        ]
        self.api = FakeTableApi(rows)
        with (
            patch.object(ServiceNowConnector, "PAGE_SIZE", 1),
            patch.object(ServiceNowConnector, "MAX_PAGES", 10),
        ):
            # More installs than a table held whole may have pages.
            self.read()
        streamed = {r["table"] for r in self.api.requests if "sysparm_no_count" in r}
        self.assertEqual(
            streamed,
            {"cmdb_sam_sw_install", "samp_sw_subscription", "samp_sw_reclamation_candidate"},
        )
        counted = [
            r["table"]
            for r in self.api.requests
            if r["table"] in streamed and "sysparm_no_count" not in r
        ]
        # Once with the first page, and once where the last is not full.
        self.assertEqual(sorted(counted), sorted([*streamed, *streamed]))
        self.assertEqual(
            self.tree[record_node_id("c1")].extra_fields["installed_software_count"], 12
        )


class TestLicensing(SamCase):
    def test_an_entitlement_is_a_node_known_by_its_tag_and_number(self) -> None:
        self.read()
        licence = self.tree[record_node_id("e1")]
        self.assertEqual(licence.resource_type, csdm.SOFTWARE_ENTITLEMENT_TYPE)
        fields = licence.extra_fields
        self.assertEqual(fields["csdm_class"], csdm.SOFTWARE_ENTITLEMENT)
        self.assertEqual(fields["entitlement_id"], "LIC-1")
        self.assertEqual(fields["license_number"], "AGR-77")
        self.assertEqual(fields["license_metric"], "Per Core")
        self.assertEqual(fields["purchased_rights"], 40)
        self.assertEqual(fields["license_cost"], 2500.125)
        self.assertEqual(fields["purchase_date"], "2026-04-02")
        self.assertEqual(fields["cmdb_relationships"], [[record_node_id("sm2"), sam.INSTANCE_OF]])
        bare = self.tree[record_node_id("e3")].extra_fields
        self.assertEqual(bare["entitlement_id"], "e3")
        self.assertNotIn("purchased_rights", bare)

    def test_no_licence_key_is_held_and_no_field_name_is_redacted(self) -> None:
        self.read()
        for node in self.tree.values():
            self.assertNotIn("AAAA-BBBB-CCCC", repr(node))
            fields = {name: "x" for name in node.extra_fields}
            self.assertEqual(redact_sensitive_fields(fields), fields)
        self.assertNotIn("AAAA-BBBB-CCCC", repr(list(self.snow.last_finops_records)))

    def test_a_result_sets_the_licence_position_of_its_product(self) -> None:
        self.read()
        widget = self.tree[record_node_id("sm2")].extra_fields
        self.assertEqual(widget["license_compliance_status"], csdm.NON_COMPLIANT)
        self.assertEqual(widget["unlicensed_installs"], 5)
        self.assertEqual(widget["true_up_cost"], 1000.5)
        self.assertEqual(widget["purchased_rights"], 40)
        self.assertEqual(widget["reclamation_savings"], 150.1)
        legacy = self.tree[record_node_id("sm3")].extra_fields
        self.assertEqual(legacy["license_compliance_status"], csdm.COMPLIANT)

    def test_statuses(self) -> None:
        one = Decimal(1)
        for unlicensed, true_up, over, expected in (
            (1, None, None, csdm.NON_COMPLIANT),
            (0, one, one, csdm.NON_COMPLIANT),
            (0, None, one, csdm.OVER_LICENSED),
            (0, None, None, csdm.COMPLIANT),
        ):
            self.assertEqual(licensing.compliance_status(unlicensed, true_up, over), expected)
        self.assertEqual(
            set(licensing.COMPLIANCE_STATUSES), {"COMPLIANT", "NON_COMPLIANT", "OVER_LICENSED"}
        )


class TestCostRows(SamCase):
    def test_the_derived_rows(self) -> None:
        self.read()
        self.assertTrue(self.snow.finops_read)
        rows = self.cost_rows()
        self.assertEqual(
            sorted(rows),
            [
                "sam-entitlement-e1",
                "sam-entitlement-e2",
                "sam-reclamation-sm2-EUR",
                "sam-trueup-sm2-EUR",
            ],
        )
        spend = rows["sam-entitlement-e1"]
        self.assertEqual(
            (
                spend["fiscal_period"],
                spend["actual_cost"],
                spend["currency_code"],
                spend["ci_sys_id"],
            ),
            ("2026-04", "2500.1250", "USD", "e1"),
        )
        self.assertEqual(spend["source_platform"], licensing.SOURCE_PLATFORM)
        self.assertEqual(spend["tbm_cost_pool"], licensing.COST_POOL)
        self.assertEqual(rows["sam-entitlement-e2"]["currency_code"], "EUR")
        true_up = rows["sam-trueup-sm2-EUR"]
        self.assertEqual(
            (
                true_up["fiscal_period"],
                true_up["forecast_cost"],
                true_up["actual_cost"],
                true_up["ci_sys_id"],
            ),
            ("2026-12", "1000.5000", "0", "sm2"),
        )
        saving = rows["sam-reclamation-sm2-EUR"]
        self.assertEqual(
            (saving["rightsizing_savings_opportunity"], saving["actual_cost"]), ("150.1000", "0")
        )

    def test_amounts_in_two_currencies_are_never_added_together(self) -> None:
        rows = sam_rows()
        rows["samp_product_result"] = [
            row(sys_id="r1", product="np2", true_up_cost="10", currency="EUR"),
            row(sys_id="r2", product="np2", true_up_cost="20000", currency="JPY"),
            row(sys_id="r3", product="np2", true_up_cost="5", currency="EUR"),
        ]
        rows["samp_sw_reclamation_candidate"] = [
            row(sys_id="x1", software_model="sm2", potential_savings="100", currency="USD"),
            row(sys_id="x2", norm_product="np2", potential_savings="5000", currency="JPY"),
        ]
        self.api = FakeTableApi(rows)
        self.read()
        found = {
            record_id: (
                cost["currency_code"],
                cost["forecast_cost"] or cost["rightsizing_savings_opportunity"],
            )
            for record_id, cost in self.cost_rows().items()
            if record_id.startswith(("sam-trueup", "sam-reclamation"))
        }
        self.assertEqual(
            found,
            {
                "sam-trueup-sm2-EUR": ("EUR", "15.0000"),
                "sam-trueup-sm2-JPY": ("JPY", "20000.0000"),
                "sam-reclamation-sm2-USD": ("USD", "100.0000"),
                "sam-reclamation-sm2-JPY": ("JPY", "5000.0000"),
            },
        )
        # One number cannot say two currencies, so the node holds none.
        widget = self.tree[record_node_id("sm2")].extra_fields
        self.assertNotIn("true_up_cost", widget)
        self.assertNotIn("reclamation_savings", widget)
        self.assertEqual(widget["license_compliance_status"], csdm.NON_COMPLIANT)

    def test_a_derived_row_is_one_record_from_month_to_month(self) -> None:
        # The same outstanding true-up restated next month updates its row.
        self.read()
        first = set(self.cost_rows())
        with patch.object(ServiceNowConnector, "_today", return_value=date(2027, 1, 9)):
            self.read()
        self.assertEqual(set(self.cost_rows()), first)
        self.assertEqual(self.cost_rows()["sam-trueup-sm2-EUR"]["fiscal_period"], "2027-01")

    def test_a_row_without_a_currency_is_left_out_and_counted(self) -> None:
        with self.assertLogs("ardoq_sync.connectors.servicenow_licensing", "INFO") as logs:
            self.read(tables=TABLES._replace(asset_cost_currency=None))
        self.assertEqual(sorted(self.cost_rows()), ["sam-entitlement-e1"])
        self.assertIn("1 cost rows, 3 left out for want of a currency", logs.output[-1])

    def test_a_result_of_a_product_not_read_is_skipped_and_counted(self) -> None:
        with self.assertLogs("ardoq_sync.connectors.servicenow_licensing", "INFO") as logs:
            self.read()
        # The result and the reclamation candidate that name the product "nowhere".
        self.assertIn("2 compliance results and reclamation candidates skipped", logs.output[-1])
        self.assertIn("4 cost rows, 0 left out", logs.output[-1])

    def test_beside_a_tbm_table_no_spend_row_is_derived_but_exposure_is(self) -> None:
        self.read(tables=TABLES._replace(tbm_costs="u_tbm"))
        derived = sorted(name for name in self.cost_rows() if name.startswith("sam-"))
        self.assertEqual(derived, ["sam-reclamation-sm2-EUR", "sam-trueup-sm2-EUR"])
        # The records' own cost fields still come from the TBM rows alone.
        self.assertEqual(self.tree[record_node_id("a1")].extra_fields["tbm_actual_cost"], 42.0)
        self.assertNotIn("tbm_actual_cost", self.tree[record_node_id("sm2")].extra_fields)


class TestSubscriptions(SamCase):
    def test_the_subscriptions_to_a_product_are_one_node_with_a_count(self) -> None:
        self.read()
        node = self.tree[record_node_id("saas-sm2")]
        self.assertEqual(node.resource_type, csdm.SAAS_SUBSCRIPTION_TYPE)
        self.assertEqual(node.name, "Widget Server")
        self.assertEqual(node.extra_fields["subscription_count"], 2)
        self.assertEqual(node.extra_fields["csdm_class"], csdm.SAAS_SUBSCRIPTION)
        self.assertEqual(
            node.extra_fields["cmdb_relationships"], [[record_node_id("sm2"), sam.INSTANCE_OF]]
        )
        outside = self.tree[record_node_id("saas-ext1")]
        self.assertEqual(outside.name, "Acme Copilot Pro")
        self.assertNotIn("cmdb_relationships", outside.extra_fields)
        for held in self.tree.values():
            self.assertNotIn("Ada", repr(held))

    def test_no_shadow_ai_mark_unless_ai_control_tower_was_read(self) -> None:
        self.read()
        self.assertNotIn("shadow_ai_candidate", self.tree[record_node_id("saas-ext1")].extra_fields)

    def test_a_keyword_marks_a_product_no_ai_record_names(self) -> None:
        self.read(WITH_AI)
        self.assertIs(
            self.tree[record_node_id("saas-ext1")].extra_fields["shadow_ai_candidate"], True
        )
        # A keyword is a whole word of the name.
        self.assertNotIn("shadow_ai_candidate", self.tree[record_node_id("saas-ext2")].extra_fields)
        self.assertNotIn("shadow_ai_candidate", self.tree[record_node_id("saas-sm2")].extra_fields)

    def test_no_mark_without_keywords_or_for_a_product_ai_control_tower_names(self) -> None:
        self.read(WITH_AI, TABLES._replace(sam=ServiceNowSamTables()))
        self.assertNotIn("shadow_ai_candidate", self.tree[record_node_id("saas-ext1")].extra_fields)
        known = sam.ai_identities(
            [{"id": "d1", "name": "Acme Copilot Pro"}], [("d1", "m9", "INSTANCE_OF")]
        )
        self.assertEqual(known, {"d1", "m9", "acme copilot pro"})
        rows = sam_rows()
        rows["cmdb_ai_system_component_product_model"] = [
            row(
                sys_id="m1",
                sys_class_name="cmdb_ai_system_component_product_model",
                name="Acme Copilot Pro",
            )
        ]
        self.api = FakeTableApi(rows)
        self.read(WITH_AI)
        self.assertNotIn("shadow_ai_candidate", self.tree[record_node_id("saas-ext1")].extra_fields)


class TestVocabulary(unittest.TestCase):
    def test_no_default_table_name_is_written_outside_the_settings(self) -> None:
        defaults = ServiceNowSamTables()
        names = (
            *defaults.models,
            *defaults.lifecycles,
            str(defaults.installs),
            *defaults.entitlements,
            *defaults.results,
            str(defaults.reclamation),
            *defaults.subscriptions,
        )
        for module in (sam, licensing):
            source = Path(str(module.__file__)).read_text(encoding="utf-8")
            self.assertLess(len(source.splitlines()), 400)
            for name in names:
                self.assertNotIn(name, source)


if __name__ == "__main__":
    unittest.main()
