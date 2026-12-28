"""ServiceNow Vulnerability Response through the connector (ADR 0032): active items
counted on the record they name, one remediation status, CVE IDs as the input of
threat intelligence, the opt-in tables, and what vulnerability response never
creates."""

import unittest
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags, FakeResponse
from test_connector_servicenow import INSTANCE, FakeTableApi, field, row, session, table_rows

from ardoq_sync import csdm
from ardoq_sync.connectors import servicenow_vr as vr
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.servicenow_vocabulary import record_node_id
from ardoq_sync.setting_parsers import ServiceNowTables, ServiceNowVrTables
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_SERVICENOW_HAM,
    FF_FEATURE_SERVICENOW_SAM,
    FF_FEATURE_SERVICENOW_VR,
)

TODAY = date(2026, 12, 6)
CI_CLASSES = ("cmdb_ci_server", "cmdb_ci_linux_server")
TABLES = ServiceNowTables(ci_classes=CI_CLASSES)
OPTED_IN = TABLES._replace(
    vr=ServiceNowVrTables(
        tasks=("sn_vul_vulnerability",),
        app_vulnerable_items=("sn_vul_app_vulnerable_item",),
        exceptions=("sn_vul_change_approval",),
    )
)
ON = FakeFlags(**{FF_FEATURE_SERVICENOW_VR: True})
SECOND_SERVER = row(sys_id="c2", sys_class_name="cmdb_ci_linux_server", name="db01")
SECRET_TEXT = "exploit proof: curl http://internal/admin"
CVE_LIST = "CVE-2023-0001, cve-2024-3094; not-a-cve <script>"


def item(sys_id: str, **fields: Any) -> Dict[str, Any]:
    values: Dict[str, Any] = {"cmdb_ci": "c1", "state": field("1", "Open")}
    values.update(fields)
    return row(sys_id=sys_id, sys_class_name="sn_vul_vulnerable_item", **values)


def vr_rows() -> Dict[str, List[Dict[str, Any]]]:
    rows = table_rows()
    rows["cmdb_ci_linux_server"] = [*rows["cmdb_ci_linux_server"], SECOND_SERVER]
    rows.update(
        {
            "sn_vul_vulnerable_item": [
                item(
                    "v1",
                    risk_score="92",
                    risk_rating=field("1", "1 - Critical"),
                    ttr_target_date="2026-11-30 00:00:00",
                    source=field("s1", "Qualys"),
                    vulnerability=field("x1", "CVE-2024-3094"),
                    description=SECRET_TEXT,
                    proof=SECRET_TEXT,
                ),
                item(
                    "v2",
                    risk_score="70",
                    risk_rating=field("2", "2 - High"),
                    ttr_target_date="2026-12-10",
                    source=field("s2", "Tenable"),
                    **{"vulnerability.cves_list": CVE_LIST},
                ),
                item(
                    "v3", risk_score="250", ttr_status=field("ok", "On Track"), cve="CVE-2022-22965"
                ),
                item(
                    "v4",
                    state=field("11", "Deferred"),
                    defer_until="2026-10-01",
                    risk_score="40",
                    cve="CVE-2021-44228",
                ),
                item("v5", state=field("3", "Closed"), risk_score="99"),
                item("v6", cmdb_ci="gone", risk_score="99"),
                item("v7", cmdb_ci=None),
            ],
        }
    )
    return rows


def connector(
    http: MagicMock, flags: Optional[FakeFlags] = ON, tables: ServiceNowTables = TABLES
) -> ServiceNowConnector:
    return ServiceNowConnector(http, INSTANCE, tables, flags=flags)


class VrCase(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        patcher = patch.object(ServiceNowConnector, "_today", return_value=TODAY)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.api = FakeTableApi(vr_rows())

    def read(
        self, flags: Optional[FakeFlags] = ON, tables: ServiceNowTables = TABLES
    ) -> Dict[str, Any]:
        self.snow = connector(session(self.api), flags, tables)
        self.tree = {node.id: node for node in self.snow.resource_tree_from(self.snow.fetch_data())}
        return self.tree


class TestFlag(VrCase):
    def test_off_requests_no_vr_table_and_builds_the_same_tree(self) -> None:
        plain_rows = table_rows()
        plain_rows["cmdb_ci_linux_server"] = [*plain_rows["cmdb_ci_linux_server"], SECOND_SERVER]
        plain = FakeTableApi(plain_rows)
        before = connector(session(plain), None)
        expected = {node.id: node for node in before.resource_tree_from(before.fetch_data())}
        self.assertEqual(self.read(None), expected)
        self.assertEqual(self.api.requests, plain.requests)

    def test_only_active_items_are_asked_for(self) -> None:
        self.read()
        queries = [
            request["sysparm_query"]
            for request in self.api.requests
            if request["table"] == "sn_vul_vulnerable_item"
        ]
        self.assertTrue(queries)
        self.assertTrue(all(query.startswith("active=true^") for query in queries))

    def test_the_items_and_the_tasks_are_read_a_page_at_a_time(self) -> None:
        with (
            patch.object(ServiceNowConnector, "PAGE_SIZE", 1),
            patch.object(ServiceNowConnector, "MAX_PAGES", 4),
        ):
            # More items than a table held whole may have pages.
            fields = self.read(tables=OPTED_IN)[record_node_id("c1")].extra_fields
        self.assertEqual(fields["vr_open_vit_count"], 4)
        # Counted for its first page and at its end: the other two tables hold no row.
        items = [r for r in self.api.requests if r["table"] == "sn_vul_vulnerable_item"]
        self.assertGreater(len(items), 4)
        self.assertEqual(
            [r.get("sysparm_no_count") for r in items], [None, *["true"] * (len(items) - 2), None]
        )

    def test_an_opt_in_table_is_read_only_when_it_is_set(self) -> None:
        self.read()
        read = {request["table"] for request in self.api.requests}
        self.assertFalse(
            read & {"sn_vul_vulnerability", "sn_vul_app_vulnerable_item", "sn_vul_change_approval"}
        )

    def test_a_page_that_is_not_whole_fails_the_source(self) -> None:
        for name, response in (
            ("status", FakeResponse(status_code=500)),
            ("redirect", FakeResponse(status_code=302)),
            ("shape", FakeResponse(payload={"result": {"sys_id": "x"}})),
            ("row", FakeResponse(payload={"result": ["x"]})),
            ("no sys_id", FakeResponse(payload={"result": [row(name="x")]})),
        ):
            api = FakeTableApi(vr_rows())

            def get(
                url: str,
                params: Mapping[str, str],
                api: FakeTableApi = api,
                response: FakeResponse = response,
                **kwargs: Any,
            ) -> FakeResponse:
                if url.rsplit("/", 1)[1] == "sn_vul_vulnerable_item":
                    return response
                return api.get(url, params, **kwargs)

            http = session(api)
            http.get.side_effect = get
            with self.subTest(case=name), self.assertRaises(APIError):
                connector(http).fetch_data()

    def test_vulnerability_response_derives_no_cost_row(self) -> None:
        self.read()
        self.assertFalse(self.snow.finops_read)
        self.assertEqual(list(self.snow.last_finops_records), [])


class TestRollup(VrCase):
    def test_the_items_of_a_record_are_counted_on_it(self) -> None:
        fields = self.read()[record_node_id("c1")].extra_fields
        self.assertEqual(fields["vr_open_vit_count"], 4)
        self.assertEqual(fields["vr_critical_vit_count"], 1)
        self.assertEqual(fields["vr_high_vit_count"], 1)
        # 250 is no risk score; the closed item's 99 is not counted.
        self.assertEqual(fields["vr_max_risk_score"], 92)
        self.assertEqual(fields["vr_overdue_sla_count"], 1)
        self.assertEqual(fields["vr_deferred_vit_count"], 1)
        self.assertEqual(fields["vr_expired_deferral_count"], 1)
        self.assertEqual(fields["vr_scanner_sources"], "Qualys, Tenable")
        self.assertEqual(fields["vr_remediation_status"], csdm.EXPIRED_DEFERRAL)
        self.assertNotIn("vr_open_task_count", fields)

    def test_a_record_no_active_item_names_is_clean(self) -> None:
        tree = self.read(tables=OPTED_IN._replace(vr=OPTED_IN.vr._replace(exceptions=())))
        for sys_id in ("c2", "a1"):
            fields = tree[record_node_id(sys_id)].extra_fields
            self.assertEqual(fields["vr_open_vit_count"], 0)
            self.assertEqual(fields["vr_remediation_status"], csdm.CLEAN)
            self.assertNotIn("vr_max_risk_score", fields)
        # A Technology Product is neither a configuration item nor an application.
        self.assertNotIn("vr_remediation_status", tree[record_node_id("p1")].extra_fields)

    def test_a_kind_whose_items_were_not_read_is_given_no_status(self) -> None:
        # No table of application items is set: nothing was read that could say
        # a Business Application is clean.
        tree = self.read()
        self.assertEqual(
            tree[record_node_id("c2")].extra_fields["vr_remediation_status"], csdm.CLEAN
        )
        app = tree[record_node_id("a1")].extra_fields
        self.assertFalse([name for name in app if name.startswith("vr_")])
        only_apps = OPTED_IN._replace(vr=OPTED_IN.vr._replace(vulnerable_items=()))
        self.api.tables["sn_vul_app_vulnerable_item"] = []
        tree = self.read(tables=only_apps)
        self.assertEqual(
            tree[record_node_id("a1")].extra_fields["vr_remediation_status"], csdm.CLEAN
        )
        server = tree[record_node_id("c2")].extra_fields
        self.assertFalse([name for name in server if name.startswith("vr_")])

    def test_what_names_nothing_read_and_what_is_closed_is_counted_apart(self) -> None:
        snow = connector(session(self.api))
        records = snow.fetch_data()
        result = vr.read_vulnerability_response(snow.read_table, TABLES, records, TODAY)
        self.assertEqual(
            (
                result.items_counted,
                result.items_skipped,
                result.closed_items,
                result.records_with_items,
            ),
            (4, 2, 1, 1),
        )

    def test_statuses(self) -> None:
        for fields, expected in (
            ({"ttr_status": field("x", "Target Missed")}, csdm.PAST_DUE_TTR),
            ({"ttr_status": field("x", "Approaching target")}, csdm.APPROACHING_TTR),
            ({"ttr_status": field("x", "In flight")}, csdm.WITHIN_TTR),
            # Text this reader does not know says nothing: the date decides.
            (
                {"ttr_status": field("x", "In flight"), "ttr_target_date": "2020-01-01"},
                csdm.PAST_DUE_TTR,
            ),
            ({"ttr_status": field("x", "Not Breached")}, csdm.WITHIN_TTR),
            # Whole words: Unmet is not Met, so the date decides.
            (
                {"ttr_status": field("x", "Target Unmet"), "ttr_target_date": "2020-01-01"},
                csdm.PAST_DUE_TTR,
            ),
            (
                {"ttr_status": field("x", "Target met"), "ttr_target_date": "2020-01-01"},
                csdm.WITHIN_TTR,
            ),
            (
                {"ttr_status": field("x", "On track"), "ttr_target_date": "2020-01-01"},
                csdm.WITHIN_TTR,
            ),
            (
                {"ttr_status": field("x", "Not past due"), "ttr_target_date": "2020-01-01"},
                csdm.WITHIN_TTR,
            ),
            (
                {"ttr_status": field("x", "Not near target"), "due_date": "2026-12-14"},
                csdm.WITHIN_TTR,
            ),
            (
                {"ttr_status": field("x", "Not on track"), "due_date": "2026-12-05"},
                csdm.PAST_DUE_TTR,
            ),
            ({"sla_status": field("x", "Breached")}, csdm.PAST_DUE_TTR),
            ({"ttr_status": field("x", "Within target")}, csdm.WITHIN_TTR),
            # The status wins over the date.
            (
                {"ttr_status": field("x", "On Track"), "ttr_target_date": "2020-01-01"},
                csdm.WITHIN_TTR,
            ),
            ({"ttr_target_date": "2026-12-05"}, csdm.PAST_DUE_TTR),
            ({"ttr_target_date": "2026-12-06"}, csdm.APPROACHING_TTR),
            ({"due_date": "2026-12-13"}, csdm.APPROACHING_TTR),
            ({"due_date": "2026-12-14"}, csdm.WITHIN_TTR),
            ({}, csdm.WITHIN_TTR),
            ({"state": field("d", "Deferred")}, csdm.DEFERRED),
            ({"state": field("d", "Deferred"), "until_date": "2026-12-06"}, csdm.DEFERRED),
            ({"state": field("d", "Deferred"), "until_date": "2026-12-05"}, csdm.EXPIRED_DEFERRAL),
        ):
            with self.subTest(fields=fields):
                self.assertEqual(vr.item_status(row(**fields), TODAY), expected)
        self.assertEqual(
            vr.item_status(row(state="Deferred"), TODAY, "2026-01-01"), csdm.EXPIRED_DEFERRAL
        )

    def test_the_labels_a_live_instance_gives_a_target_status(self) -> None:
        # The choices of ttr_status and risk_rating on a developer instance.
        soon, past = "2026-12-08 00:00:00", "2026-11-01 00:00:00"
        for label, target, expected in (
            ("Target Missed", "", csdm.PAST_DUE_TTR),
            ("Approaching Target", "", csdm.APPROACHING_TTR),
            ("Target Met", "", csdm.WITHIN_TTR),
            # Neither says how the item stands: its date does.
            ("In-flight", soon, csdm.APPROACHING_TTR),
            ("In-flight", past, csdm.PAST_DUE_TTR),
            ("No Target", "", csdm.WITHIN_TTR),
        ):
            with self.subTest(label=label, target=target):
                item = row(ttr_status=label, ttr_target_date=target)
                self.assertEqual(vr.item_status(item, TODAY), expected)
        counted = vr._Rollup()
        for rating in ("1 - Critical", "2 - High", "3 - Medium", "4 - Low", "5 - None"):
            vr._count(counted, row(risk_rating=rating), csdm.WITHIN_TTR)
        self.assertEqual((counted.open, counted.critical, counted.high), (5, 1, 1))

    def test_the_first_status_met_is_the_record_s(self) -> None:
        for found, expected in (
            ({csdm.DEFERRED, csdm.WITHIN_TTR}, csdm.WITHIN_TTR),
            ({csdm.DEFERRED}, csdm.DEFERRED),
            ({csdm.WITHIN_TTR, csdm.APPROACHING_TTR}, csdm.APPROACHING_TTR),
            ({csdm.APPROACHING_TTR, csdm.PAST_DUE_TTR}, csdm.PAST_DUE_TTR),
            ({csdm.PAST_DUE_TTR, csdm.EXPIRED_DEFERRAL}, csdm.EXPIRED_DEFERRAL),
        ):
            rollup = vr._Rollup(open=len(found), statuses=set(found))  # pyright: ignore[reportPrivateUsage]
            self.assertEqual(vr.rollup_fields(rollup)["vr_remediation_status"], expected)
        self.assertEqual(
            vr.REMEDIATION_STATUSES,
            (
                "CLEAN",
                "EXPIRED_DEFERRAL",
                "PAST_DUE_TTR",
                "APPROACHING_TTR",
                "WITHIN_TTR",
                "DEFERRED",
            ),
        )

    def test_at_most_ten_scanners(self) -> None:
        rows = vr_rows()
        rows["sn_vul_vulnerable_item"] = [
            item(f"v{n:02d}", source=field(f"s{n}", f"Scanner {n:02d}")) for n in range(12)
        ]
        self.api = FakeTableApi(rows)
        named = self.read()[record_node_id("c1")].extra_fields["vr_scanner_sources"].split(", ")
        self.assertEqual(named, [f"Scanner {n:02d}" for n in range(10)])


class TestCves(VrCase):
    def test_well_formed_cve_ids_are_the_record_s_known_vulnerabilities(self) -> None:
        server = self.read()[record_node_id("c1")]
        # The highest risk score first, then by ID.
        self.assertEqual(
            server.known_vulnerabilities,
            ["CVE-2024-3094", "CVE-2023-0001", "CVE-2021-44228", "CVE-2022-22965"],
        )
        self.assertEqual(self.tree[record_node_id("c2")].known_vulnerabilities, [])

    def test_text_that_is_no_cve_id_is_stored_nowhere(self) -> None:
        held = repr(list(self.read().values()))
        for text in ("not-a-cve", "<script>", SECRET_TEXT, "curl"):
            self.assertNotIn(text, held)
        requested = {
            name
            for request in self.api.requests
            if request["table"] == "sn_vul_vulnerable_item"
            for name in request["sysparm_fields"].split(",")
        }
        self.assertFalse(requested & {"description", "proof", "short_description", "work_notes"})

    def test_a_record_holds_at_most_two_hundred_cve_ids(self) -> None:
        rows = vr_rows()
        rows["sn_vul_vulnerable_item"] = [
            item(f"v{n:03d}", risk_score=str(n % 100), cve=f"CVE-2025-{10000 + n}")
            for n in range(230)
        ]
        self.api = FakeTableApi(rows)
        found = self.read()[record_node_id("c1")].known_vulnerabilities
        self.assertEqual(len(found), vr.MAX_CVES)
        self.assertEqual(found[:3], ["CVE-2025-10099", "CVE-2025-10199", "CVE-2025-10098"])

    def test_cve_ids(self) -> None:
        self.assertEqual(
            vr.cve_ids(row(cve="cve-2024-1 CVE-2024-12345678 CVE-2024-1234")), ["CVE-2024-1234"]
        )
        self.assertIsNone(vr.risk_score(row(risk_score="-1")))
        self.assertIsNone(vr.risk_score(row(risk_score="9.5")))
        self.assertEqual(vr.risk_score(row(risk_score="100")), 100)


class TestOptIn(VrCase):
    def setUp(self) -> None:
        super().setUp()
        rows = vr_rows()
        rows.update(
            {
                "sn_vul_app_vulnerable_item": [
                    row(
                        sys_id="av1",
                        sys_class_name="sn_vul_app_vulnerable_item",
                        business_application="a1",
                        state="Open",
                        risk_rating="Critical",
                        ttr_status="Target missed",
                        cve="CVE-2020-0001",
                    ),
                    # An application item never lands on a configuration item.
                    row(
                        sys_id="av2",
                        sys_class_name="sn_vul_app_vulnerable_item",
                        cmdb_ci="c2",
                        state="Open",
                    ),
                ],
                "sn_vul_vulnerability": [
                    row(sys_id="t1", sys_class_name="sn_vul_vulnerability", cmdb_ci="c1"),
                    row(sys_id="t2", sys_class_name="sn_vul_vulnerability", ci="c1"),
                    row(sys_id="t3", sys_class_name="sn_vul_vulnerability", cmdb_ci="a1"),
                ],
                "sn_vul_change_approval": [
                    row(
                        sys_id="x1",
                        sys_class_name="sn_vul_change_approval",
                        vulnerable_item="v8",
                        until_date="2026-01-31",
                    ),
                    row(
                        sys_id="x2",
                        sys_class_name="sn_vul_change_approval",
                        vulnerable_item="v8",
                        until_date="2025-12-31",
                    ),
                    row(
                        sys_id="x3",
                        sys_class_name="sn_vul_change_approval",
                        vulnerable_item="v4",
                        until_date="2030-01-01",
                    ),
                ],
            }
        )
        rows["sn_vul_vulnerable_item"] = [
            *rows["sn_vul_vulnerable_item"],
            item("v8", cmdb_ci="c2", state=field("d", "Deferred")),
        ]
        self.api = FakeTableApi(rows)

    def test_application_items_are_counted_on_their_business_application(self) -> None:
        tree = self.read(tables=OPTED_IN)
        app = tree[record_node_id("a1")]
        self.assertEqual(app.extra_fields["vr_open_vit_count"], 1)
        self.assertEqual(app.extra_fields["vr_critical_vit_count"], 1)
        self.assertEqual(app.extra_fields["vr_remediation_status"], csdm.PAST_DUE_TTR)
        self.assertEqual(app.known_vulnerabilities, ["CVE-2020-0001"])

    def test_tasks_are_counted_on_configuration_items_only(self) -> None:
        tree = self.read(tables=OPTED_IN)
        self.assertEqual(tree[record_node_id("c1")].extra_fields["vr_open_task_count"], 2)
        self.assertNotIn("vr_open_task_count", tree[record_node_id("a1")].extra_fields)

    def test_a_deferral_request_dates_an_item_that_has_no_date(self) -> None:
        tree = self.read(tables=OPTED_IN)
        second = tree[record_node_id("c2")].extra_fields
        self.assertEqual(second["vr_open_vit_count"], 1)
        self.assertEqual(second["vr_remediation_status"], csdm.EXPIRED_DEFERRAL)
        # An item's own date wins over a request's.
        self.assertEqual(tree[record_node_id("c1")].extra_fields["vr_expired_deferral_count"], 1)

    def test_an_extension_replaces_the_request_it_follows(self) -> None:
        self.api.tables["sn_vul_change_approval"].append(
            row(sys_id="x4", vulnerable_item="v8", until_date="2027-06-30")
        )
        second = self.read(tables=OPTED_IN)[record_node_id("c2")].extra_fields
        self.assertEqual(second["vr_remediation_status"], csdm.DEFERRED)

    def test_a_request_that_was_not_granted_defers_nothing(self) -> None:
        for name, state in (
            ("state", "Rejected"),
            ("approval", "Requested"),
            ("state", "Cancelled"),
            ("approval", "Not Yet Requested"),
            ("state", "Awaiting approval"),
            ("state", "Draft"),
        ):
            with self.subTest(state=state):
                api = FakeTableApi(dict(self.api.tables))
                api.tables["sn_vul_change_approval"] = [
                    *self.api.tables["sn_vul_change_approval"],
                    row(
                        sys_id="x4",
                        vulnerable_item="v8",
                        until_date="2027-06-30",
                        **{name: field(state.lower(), state)},
                    ),
                ]
                snow = connector(session(api), ON, OPTED_IN)
                records = snow.fetch_data()
                second = next(found for found in records if found["id"] == "c2")
                self.assertEqual(second["fields"]["vr_remediation_status"], csdm.EXPIRED_DEFERRAL)
                result = vr.read_vulnerability_response(snow.read_table, OPTED_IN, records, TODAY)
                self.assertEqual(result.requests_not_granted, 1)
        # An approved request keeps the approval it was never asked for.
        granted = row(
            sys_id="x5",
            vulnerable_item="v8",
            until_date="2027-06-30",
            state="Approved",
            approval=field("not_requested", "Not Yet Requested"),
        )
        self.api.tables["sn_vul_change_approval"].append(granted)
        second = self.read(tables=OPTED_IN)[record_node_id("c2")].extra_fields
        self.assertEqual(second["vr_remediation_status"], csdm.DEFERRED)

    def test_without_the_request_table_a_dateless_deferral_never_expires(self) -> None:
        second = self.read()[record_node_id("c2")].extra_fields
        self.assertEqual(second["vr_remediation_status"], csdm.DEFERRED)
        self.assertEqual(second["vr_expired_deferral_count"], 0)


class TestNothingElseIsCreated(VrCase):
    def test_vulnerability_response_adds_no_node_and_no_foreign_field(self) -> None:
        before = self.read(None)
        after = self.read()
        self.assertEqual(sorted(after), sorted(before))
        types = {node.resource_type for node in after.values()}
        self.assertFalse(
            types
            & {
                "Vulnerability",
                "Threat Actor",
                "Intrusion Set",
                "Campaign",
                "Malware",
                "Attack Technique",
            }
        )
        for node in after.values():
            names = set(node.extra_fields) - set(before[node.id].extra_fields)
            self.assertTrue(all(name.startswith("vr_") for name in names), names)
            self.assertFalse([name for name in node.extra_fields if name.startswith("dependabot_")])
            self.assertNotIn("exploitation_state", node.extra_fields)

    def test_the_three_products_off_make_the_requests_made_before(self) -> None:
        off = FakeFlags(
            **{
                FF_FEATURE_SERVICENOW_HAM: False,
                FF_FEATURE_SERVICENOW_SAM: False,
                FF_FEATURE_SERVICENOW_VR: False,
            }
        )
        plain = FakeTableApi(vr_rows())
        expected = self.read(None)
        requests_before = list(self.api.requests)
        snow = connector(session(plain), off)
        tree = {node.id: node for node in snow.resource_tree_from(snow.fetch_data())}
        self.assertEqual(plain.requests, requests_before)
        self.assertEqual(tree, expected)
        self.assertFalse(snow.finops_read)


class TestVocabulary(unittest.TestCase):
    def test_no_default_table_name_is_written_outside_the_settings(self) -> None:
        source = Path(str(vr.__file__)).read_text(encoding="utf-8")
        self.assertLess(len(source.splitlines()), 400)
        for name in ServiceNowVrTables().vulnerable_items:
            self.assertNotIn(name, source)


if __name__ == "__main__":
    unittest.main()
