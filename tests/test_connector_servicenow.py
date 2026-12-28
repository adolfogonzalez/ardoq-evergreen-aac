"""The ServiceNow CMDB connector: authentication, whole-or-fail paging, and the
applications, products, CIs, relationships, dog-tags and TBM costs it reads
(ADR 0022, ADR 0023)."""

import dataclasses
import itertools
import json
import unittest
from pathlib import Path
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple, cast
from unittest.mock import MagicMock, patch

import requests
from _testsupport import ConfigSandbox, FakeFlags, FakeResponse, setting
from requests.auth import HTTPBasicAuth

from ardoq_sync import servicenow_vocabulary
from ardoq_sync.config import Config
from ardoq_sync.connectors import servicenow_records as records
from ardoq_sync.connectors.servicenow import ROOT_ID, ServiceNowConnector
from ardoq_sync.connectors.servicenow_records import (
    business_app_fields,
    finops_rollup,
    fiscal_period_order,
    stream_layer,
)
from ardoq_sync.csdm import BUSINESS_APPLICATION, INFRASTRUCTURE_CI, SERVICE_DELIVERY
from ardoq_sync.servicenow_vocabulary import record_node_id
from ardoq_sync.setting_parsers import ServiceNowHamTables, ServiceNowTables, ServiceNowVrTables
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_SERVICENOW,
    FF_FEATURE_SERVICENOW_HAM,
    FF_FEATURE_SERVICENOW_SAM,
    FF_FEATURE_SERVICENOW_VR,
)

INSTANCE = "https://acme.service-now.com"
TABLES = ServiceNowTables(ci_classes=("cmdb_ci_server", "cmdb_ci_linux_server"), tbm_costs="u_tbm")


def field(value: Any, display: Optional[Any] = None) -> Dict[str, Any]:
    return {"value": value, "display_value": display if display is not None else value}


def row(**fields: Any) -> Dict[str, Any]:
    return {
        name: value if isinstance(value, dict) else field(value) for name, value in fields.items()
    }


APP = row(
    sys_id="a1",
    sys_class_name="cmdb_ci_business_app",
    number="APM00012",
    name="Orders",
    business_criticality=field("1", "1 - most critical"),
    data_classification=field("confidential", "Confidential"),
    **{"it_application_owner.email": "Owner@Example.com"},
    life_cycle_stage=field("s1", "Operational"),
    life_cycle_stage_status=field("s2", "In Use"),
    cost_center=field("cc1", "CC-100"),
    u_tbm_tower=field("t1", "Application"),
)
PRODUCT = row(
    sys_id="p1",
    sys_class_name="sn_tech_product",
    model_number="trmp12345",
    display_name="PostgreSQL",
    vendor=field("v1", "PostgreSQL Global"),
    version="16",
    cpe="cpe:2.3:a:postgresql:postgresql:16:*:*:*:*:*:*:*",
    life_cycle_stage=field("s1", "Operational"),
)
SERVER = row(
    sys_id="c1",
    sys_class_name="cmdb_ci_linux_server",
    name="web01",
    fqdn="web01.example.com",
    object_id="i-0abc12345def67890",
    last_discovered="2026-11-20 10:00:00",
    u_dog_tag="APM00012, bad-tag",
)


def table_rows() -> Dict[str, List[Dict[str, Any]]]:
    return {
        "cmdb_key_value": [
            row(
                sys_id="k1",
                configuration_item=field("c1", "web01"),
                key="dog-tag",
                value="TRMP12345",
            )
        ],
        "cmdb_ci_business_app": [APP],
        "sn_tech_product": [PRODUCT],
        # The server table returns the Linux server too, under its own class.
        "cmdb_ci_server": [SERVER],
        "cmdb_ci_linux_server": [SERVER],
        "cmdb_rel_ci": [
            row(sys_id="r1", parent="c1", child="a1", type=field("t", "Runs on::Runs")),
            row(sys_id="r2", parent="c1", child="a1", type=field("t", "Members::Member of")),
        ],
        "u_tbm": [
            row(
                sys_id="f1",
                u_fiscal_period="2026-10",
                u_currency_code="USD",
                u_actual_cost="100.5",
                u_budget_cost="90",
                u_dog_tag_apm="APM00012",
            ),
            row(
                sys_id="f2",
                u_fiscal_period="2026-11",
                u_currency_code="USD",
                u_actual_cost="40",
                u_dog_tag_apm="APM00012",
            ),
            row(
                sys_id="f3",
                u_fiscal_period="2026-11",
                u_currency_code="USD",
                u_actual_cost="2",
                u_dog_tag_apm="APM00012",
            ),
        ],
    }


def _sys_id(record: Mapping[str, Any]) -> str:
    return str(record["sys_id"]["value"])


def apps(count: int) -> List[Dict[str, Any]]:
    return [{**APP, "sys_id": field(f"a{n}")} for n in range(count)]


PRODUCT_TABLE_NAMES = frozenset(
    {
        "alm_hardware",
        "alm_license",
        "ast_contract",
        "clm_m2m_contract_asset",
        "cmdb_ci_chassis_server",
        "cmdb_ci_esx_server",
        "cmdb_ci_rack",
        "cmdb_hardware_model_lifecycle",
        "cmdb_hardware_product_model",
        "cmdb_sam_sw_install",
        "cmdb_software_product_model",
        "sam_sw_product_lifecycle",
        "samp_product_result",
        "samp_sw_reclamation_candidate",
        "samp_sw_subscription",
        "sn_vul_app_vulnerable_item",
        "sn_vul_change_approval",
        "sn_vul_vulnerability",
        "sn_vul_vulnerable_item",
    }
)


class FakeTableApi:
    """Answers each table a page at a time, as ServiceNow does: the rows the encoded
    query selects (``sys_id>`` and ``sys_class_nameNOT IN`` as well) in sys_id order,
    ``sysparm_limit`` of them from ``sysparm_offset``, less the rows at the table
    positions in ``hidden``, which an access rule filters after the limit; and of
    each row only the fields ``sysparm_fields`` names. Unless it is asked not to
    count, it says how many rows the query selects, the hidden ones among them."""

    def __init__(self, tables: Dict[str, List[Dict[str, Any]]], hidden: Sequence[int] = ()) -> None:
        self.tables = tables
        self.hidden_ids = {
            _sys_id(sorted(rows, key=_sys_id)[n])
            for rows in tables.values()
            for n in hidden
            if n < len(rows)
        }
        self.requests: List[Dict[str, Any]] = []

    def get(self, url: str, params: Mapping[str, str], **kwargs: Any) -> FakeResponse:
        table = url.rsplit("/", 1)[1]
        self.requests.append({"table": table, **params, **kwargs})
        offset, limit = int(params["sysparm_offset"]), int(params["sysparm_limit"])
        rows = sorted(self.tables.get(table, []), key=_sys_id)
        for clause in params["sysparm_query"].split("^"):
            if clause.startswith("sys_id>"):
                rows = [r for r in rows if _sys_id(r) > clause[len("sys_id>") :]]
            elif clause.startswith("sys_class_nameNOT IN"):
                excluded = clause[len("sys_class_nameNOT IN") :].split(",")
                rows = [r for r in rows if r["sys_class_name"]["value"] not in excluded]
        # Only the fields asked for, as ServiceNow answers: a field a reader uses
        # and never requests is absent here, as it would be there.
        asked = set(params["sysparm_fields"].split(","))
        page = [
            {name: value for name, value in r.items() if name in asked}
            for r in rows[offset : offset + limit]
            if _sys_id(r) not in self.hidden_ids
        ]
        answer = FakeResponse(payload={"result": page})
        if params.get("sysparm_no_count") != "true":
            answer.headers["X-Total-Count"] = str(len(rows))
        return answer


def session(api: Optional[FakeTableApi] = None) -> MagicMock:
    http = MagicMock(spec=requests.Session)
    http.headers = {}
    http.get.side_effect = (api or FakeTableApi(table_rows())).get
    return http


def connector(http: MagicMock, **kwargs: Any) -> ServiceNowConnector:
    return ServiceNowConnector(http, INSTANCE, TABLES, **kwargs)


class ServiceNowCase(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.SERVICENOW_INSTANCE_URL = INSTANCE
        Config.SERVICENOW_ARDOQ_WORKSPACE_ID = "ws-snow"
        for name in (
            "SERVICENOW_CLIENT_ID",
            "SERVICENOW_CLIENT_SECRET",
            "SERVICENOW_API_TOKEN",
            "SERVICENOW_API_USER",
            "SERVICENOW_API_PASSWORD",
        ):
            setattr(Config, name, None)
        Config.SERVICENOW_TABLES = TABLES

    def nodes(self, http: Optional[MagicMock] = None) -> Dict[str, Any]:
        snow = connector(http or session())
        return {node.id: node for node in snow.resource_tree_from(snow.fetch_data())}


class TestCreate(ServiceNowCase):
    enabled = FakeFlags(**{FF_CONNECTOR_SERVICENOW: True})

    def test_off_by_default_and_without_an_instance_or_workspace(self) -> None:
        Config.SERVICENOW_API_TOKEN = "tok"
        self.assertIsNone(ServiceNowConnector.create(FakeFlags(), session=session()))
        for name in ("SERVICENOW_INSTANCE_URL", "SERVICENOW_ARDOQ_WORKSPACE_ID"):
            with self.subTest(setting=name), setting(name, None):
                self.assertIsNone(ServiceNowConnector.create(self.enabled, session=session()))

    def test_without_credentials_the_source_is_off(self) -> None:
        with self.assertLogs("ardoq_sync.connectors.servicenow.ServiceNowConnector", "ERROR"):
            self.assertIsNone(ServiceNowConnector.create(self.enabled, session=session()))

    def test_a_token_is_sent_as_a_bearer(self) -> None:
        Config.SERVICENOW_API_TOKEN = "tok"
        created = ServiceNowConnector.create(self.enabled, session=session())
        assert created is not None
        self.assertEqual(created.session.headers["Authorization"], "Bearer tok")
        self.assertEqual(created.get_ardoq_workspace_id(), "ws-snow")

    def test_a_user_and_password_are_basic_auth(self) -> None:
        Config.SERVICENOW_API_USER, Config.SERVICENOW_API_PASSWORD = "svc", "pw"
        created = ServiceNowConnector.create(self.enabled, session=session())
        assert created is not None
        self.assertEqual(created.session.auth, HTTPBasicAuth("svc", "pw"))

    def test_client_credentials_are_exchanged_for_a_token(self) -> None:
        Config.SERVICENOW_CLIENT_ID, Config.SERVICENOW_CLIENT_SECRET = "id", "secret"
        http = session()
        http.post.return_value = FakeResponse(payload={"access_token": "issued"})
        created = ServiceNowConnector.create(self.enabled, session=http)
        assert created is not None
        created.fetch_data()
        self.assertEqual(http.post.call_args.args[0], f"{INSTANCE}/oauth_token.do")
        self.assertEqual(http.post.call_args.kwargs["data"]["grant_type"], "client_credentials")
        self.assertEqual(http.headers["Authorization"], "Bearer issued")

    def test_a_token_response_without_a_token_fails_the_source(self) -> None:
        http = session()
        http.post.return_value = FakeResponse(payload={"error": "invalid_client"})
        snow = connector(http, client_credentials=("id", "secret"))
        with self.assertRaisesRegex(APIError, "no access token"):
            snow.fetch_data()


class TestTokenRenewal(ServiceNowCase):
    def connector(self, *posts: FakeResponse) -> Tuple[ServiceNowConnector, MagicMock]:
        http = session()
        http.post.side_effect = list(posts)
        return connector(http, client_credentials=("id", "secret")), http

    def test_a_refused_token_is_renewed_once_and_the_page_retried(self) -> None:
        # One token served the whole read, which can outlast it.
        snow, http = self.connector(
            FakeResponse(payload={"access_token": "first"}),
            FakeResponse(payload={"access_token": "second"}),
        )
        snow._authenticate()
        http.get.side_effect = [FakeResponse(status_code=401), FakeResponse(payload={"result": []})]
        self.assertEqual(snow.read_table("cmdb_ci_business_app", ("sys_id",)), [])
        self.assertEqual(http.post.call_count, 2)
        self.assertEqual(http.headers["Authorization"], "Bearer second")

    def test_a_token_is_renewed_before_it_lapses(self) -> None:
        snow, http = self.connector(
            FakeResponse(payload={"access_token": "first", "expires_in": 1800}),
            FakeResponse(payload={"access_token": "second", "expires_in": 1800}),
        )
        with patch("ardoq_sync.connectors.servicenow.time.monotonic", return_value=0.0):
            snow._authenticate()
        with patch("ardoq_sync.connectors.servicenow.time.monotonic", return_value=1739.0):
            snow.read_table("cmdb_ci_business_app", ("sys_id",))
        self.assertEqual(http.post.call_count, 1)
        with patch("ardoq_sync.connectors.servicenow.time.monotonic", return_value=1741.0):
            snow.read_table("cmdb_ci_business_app", ("sys_id",))
        self.assertEqual(http.post.call_count, 2)
        self.assertEqual(http.headers["Authorization"], "Bearer second")

    def test_a_lifetime_answered_as_text_is_a_lifetime(self) -> None:
        snow, http = self.connector(
            FakeResponse(payload={"access_token": "first", "expires_in": "1800"}),
            FakeResponse(payload={"access_token": "second", "expires_in": "1800"}),
        )
        with patch("ardoq_sync.connectors.servicenow.time.monotonic", return_value=0.0):
            snow._authenticate()
        with patch("ardoq_sync.connectors.servicenow.time.monotonic", return_value=1741.0):
            snow.read_table("cmdb_ci_business_app", ("sys_id",))
        self.assertEqual(http.post.call_count, 2)

    def test_a_lifetime_that_is_no_number_is_no_lifetime(self) -> None:
        # ``str.isdigit`` is true of the first two; ``int`` raised on the first,
        # and on a text of several thousand digits.
        for lifetime in ("\u00b2", "18\u0663", "soon", "", "9" * 5_000, None, True):
            with self.subTest(lifetime=repr(lifetime)[:12]):
                snow, http = self.connector(
                    FakeResponse(payload={"access_token": "first", "expires_in": lifetime})
                )
                snow._authenticate()
                self.assertIsNone(snow._token_renew_at)
                self.assertEqual(http.headers["Authorization"], "Bearer first")

    def test_basic_auth_is_never_renewed(self) -> None:
        http = session()
        http.get.side_effect = None
        http.get.return_value = FakeResponse(status_code=401)
        with self.assertRaisesRegex(APIError, "status 401"):
            connector(http).read_table("cmdb_ci_business_app", ("sys_id",))
        http.post.assert_not_called()


def cost(period: Optional[str], actual: str, currency: Optional[str] = "USD") -> Dict[str, Any]:
    return {
        "fiscal_period": period,
        "currency_code": currency,
        "actual_cost": actual,
        "budget_cost": None,
        "dog_tag_apm": "APM00001",
    }


class TestFinopsRollup(unittest.TestCase):
    def test_periods_sort_by_time_not_by_text(self) -> None:
        # "2026-Q1" and "TBD" sort after "2026-12" as text.
        rows = [cost("2026-12", "10"), cost("2026-Q1", "1"), cost("TBD", "99"), cost(None, "7")]
        rolled = finops_rollup(rows)["APM00001"]
        self.assertEqual((rolled["tbm_fiscal_period"], rolled["tbm_actual_cost"]), ("2026-12", 10))

    def test_each_period_form_has_a_time_order(self) -> None:
        ordered = ["2025-12", "2026-Q1", "2026-04", "2026-Q2", "FY2026-P13", "FY2027-P01"]
        keys = [fiscal_period_order(p) for p in ordered]
        self.assertEqual(keys, sorted(keys, key=lambda k: k or (0, 0, "")))
        for text in ("", "2026-13", "2026-Q5", "FY2026-P14", "TBD"):
            with self.subTest(text=text):
                self.assertIsNone(fiscal_period_order(text))

    def test_currency_case_is_ignored(self) -> None:
        rolled = finops_rollup([cost("2026-11", "1", "usd"), cost("2026-11", "2", "USD ")])
        self.assertEqual(rolled["APM00001"]["tbm_currency"], "USD")
        self.assertEqual(rolled["APM00001"]["tbm_actual_cost"], 3.0)

    def test_amounts_are_summed_as_decimals_at_four_places(self) -> None:
        # As binary floats ten of these sum to 0.9999999999999999 and 1.005 * 3
        # rounds down; the canonical model holds the same amounts as DECIMAL(19,4).
        tenths = finops_rollup([cost("2026-11", "0.1") for _ in range(10)])["APM00001"]
        self.assertEqual(tenths["tbm_actual_cost"], 1.0)
        rolled = finops_rollup([cost("2026-11", a) for a in ("1.00005", "2.00005", " 0.1234 ")])
        self.assertEqual(rolled["APM00001"]["tbm_actual_cost"], 3.1235)
        for unusable in ("NaN", "Infinity", "ten", "1e999999999"):
            with self.subTest(unusable=unusable):
                # One row of the period with no usable amount, and the sum of
                # the others is not the period's cost: it is left out.
                mixed = finops_rollup([cost("2026-11", unusable), cost("2026-11", "2")])
                self.assertNotIn("tbm_actual_cost", mixed["APM00001"])
                self.assertEqual(mixed["APM00001"]["tbm_fiscal_period"], "2026-11")

    def test_a_cost_is_the_sum_of_every_row_of_the_period_or_it_is_left_out(self) -> None:
        def row(actual: object, budget: object, period: str = "2026-11") -> Dict[str, Any]:
            return {**cost(period, "0"), "actual_cost": actual, "budget_cost": budget}

        rolled = finops_rollup([row("900", "500"), row("", "500")])["APM00001"]
        self.assertNotIn("tbm_actual_cost", rolled)
        self.assertEqual(rolled["tbm_budget_cost"], 1000.0)
        rolled = finops_rollup([row("900", None), row("100", "500")])["APM00001"]
        self.assertEqual(rolled["tbm_actual_cost"], 1000.0)
        self.assertNotIn("tbm_budget_cost", rolled)
        # Only the rows of the newest period are asked for an amount.
        rolled = finops_rollup([row("", "", "2026-10"), row("7", "9")])["APM00001"]
        self.assertEqual((rolled["tbm_actual_cost"], rolled["tbm_budget_cost"]), (7.0, 9.0))

    def test_amounts_in_no_known_currency_are_not_summed(self) -> None:
        for currencies in ((None,), ("USD", "EUR"), ("dollars",)):
            rows = [cost("2026-11", "1", c) for c in currencies]
            with self.subTest(currencies=currencies):
                rolled = finops_rollup(rows)["APM00001"]
                self.assertEqual(rolled["tbm_fiscal_period"], "2026-11")
                self.assertNotIn("tbm_actual_cost", rolled)
                self.assertNotIn("tbm_currency", rolled)


class TestPaging(ServiceNowCase):
    def setUp(self) -> None:
        super().setUp()
        patcher = patch.object(ServiceNowConnector, "PAGE_SIZE", 2)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_every_page_starts_after_the_last_sys_id_read(self) -> None:
        # Offsets made ServiceNow read past every earlier page again.
        api = FakeTableApi({"cmdb_ci_business_app": apps(5)})
        rows = connector(session(api)).read_table("cmdb_ci_business_app", ("name",))
        self.assertEqual(len(rows), 5)
        self.assertEqual({r["sysparm_offset"] for r in api.requests}, {"0"})
        self.assertEqual(
            [r["sysparm_query"] for r in api.requests],
            [
                "ORDERBYsys_id",
                "sys_id>a1^ORDERBYsys_id",
                "sys_id>a3^ORDERBYsys_id",
                "sys_id>a4^ORDERBYsys_id",
            ],
        )
        self.assertEqual(api.requests[0]["sysparm_fields"], "sys_id,name")

    def test_a_short_page_does_not_end_the_table(self) -> None:
        # ServiceNow applies the limit before access rules, so a page can come back short.
        api = FakeTableApi({"t": apps(4)}, hidden=(1,))
        rows = connector(session(api)).read_table("t", ("sys_id",))
        self.assertEqual(len(rows), 3)
        self.assertEqual(len(api.requests), 4)

    def test_a_table_that_was_not_given_whole_says_so(self) -> None:
        """ServiceNow counts the rows an access rule leaves out, and says nothing
        else of them."""
        log = "ardoq_sync.connectors.servicenow.ServiceNowConnector"
        for hidden, given, least in (
            ((1,), 3, 1),
            ((0, 1), 2, 2),
            ((3,), 3, 1),
            ((0, 1, 2, 3), 0, 4),
            ((1, 3), 2, 1),
        ):
            snow = connector(session(FakeTableApi({"t": apps(4), "u": apps(4)}, hidden=hidden)))
            small = patch.object(ServiceNowConnector, "PAGE_SIZE", 2)
            with self.subTest(hidden=hidden), small, self.assertLogs(log, "WARNING") as logged:
                self.assertEqual(len(snow.read_table("t", ("sys_id",))), given)
                self.assertIn(
                    f"counted 4 rows of t as the read began and gave {given}; "
                    f"at least {least} were left out",
                    logged.output[0],
                )
            self.assertTrue(snow.is_withheld("t"))
            self.assertFalse(snow.is_withheld("u"))

    def test_pages_of_hidden_rows_alone_are_gone_past(self) -> None:
        """A page of them is empty and looks like the end."""
        for hidden, offsets in (
            ((2, 3, 4, 5), ["0", "0", "2", "4", "0"]),
            ((6, 7), ["0", "0", "0", "0"]),
        ):
            api = FakeTableApi({"t": apps(8)}, hidden=hidden)
            small = patch.object(ServiceNowConnector, "PAGE_SIZE", 2)
            with self.subTest(hidden=hidden), small:
                rows = connector(session(api)).read_table("t", ("sys_id",))
                self.assertEqual(len(rows), 8 - len(hidden))
                self.assertEqual([r["sysparm_offset"] for r in api.requests], offsets)

    def test_a_table_held_back_from_once_is_withheld_for_the_run(self) -> None:
        """Two reads of one table ask for other rows of it: the second one whole
        says nothing of what the first one lacks."""
        api = FakeTableApi({"t": apps(4)}, hidden=(1,))
        snow = connector(session(api))
        snow.read_table("t", ("sys_id",))
        api.hidden_ids.clear()
        snow.read_table("t", ("sys_id",))
        self.assertTrue(snow.is_withheld("t"))
        snow.fetch_data()
        self.assertFalse(snow.is_withheld("t"))

    def test_a_table_that_changes_while_it_is_read_is_judged_a_page_at_a_time(self) -> None:
        """A row added before the place the read has come to, or after it, hides
        none that was held back, and is itself none; nor is one deleted."""
        for hidden, short in (((), False), ((1,), True), ((5,), True)):
            for changed in (
                ["a0", "a00", "a1", "a2", "a3", "a4", "a5"],
                ["a0", "a1", "a2", "a3", "a4", "a5", "a6"],
                ["a0", "a1", "a2", "a4", "a5"],
            ):
                for name in ("read_table", "stream_table"):
                    api = FakeTableApi({"t": apps(6)}, hidden=hidden)
                    http = session(api)

                    def get(
                        url: str,
                        api: FakeTableApi = api,
                        changed: List[str] = changed,
                        **kwargs: Any,
                    ) -> FakeResponse:
                        answer = api.get(url, **kwargs)
                        api.tables["t"] = [row(sys_id=sys_id) for sys_id in changed]
                        return answer

                    http.get.side_effect = get
                    snow = connector(http)
                    small = patch.object(ServiceNowConnector, "PAGE_SIZE", 2)
                    with self.subTest(hidden=hidden, changed=changed, read=name), small:
                        given = [_sys_id(r) for r in getattr(snow, name)("t", ("sys_id",))]
                        self.assertEqual(len(given), len(set(given)))
                        self.assertEqual(snow.is_withheld("t"), short)

    def test_no_request_is_made_for_a_count_alone(self) -> None:
        for tables, hidden, pages in (
            ({"t": apps(3)}, (0,), 3),
            ({}, (), 1),
            ({"t": apps(3)}, (), 3),
            ({"t": apps(4)}, (), 3),
        ):
            api = FakeTableApi(tables, hidden=hidden)
            small = patch.object(ServiceNowConnector, "PAGE_SIZE", 2)
            with self.subTest(hidden=hidden, tables=tables), small:
                connector(session(api)).read_table("t", ("sys_id",))
                self.assertEqual([r["sysparm_limit"] for r in api.requests], ["2"] * pages)

    def test_a_table_without_a_count_is_not_known_to_be_whole(self) -> None:
        """A gateway that drops the header must not have hidden rows deleted."""
        log = "ardoq_sync.connectors.servicenow.ServiceNowConnector"
        for said in (None, "", "many", "-1"):
            api = FakeTableApi({"t": apps(4)}, hidden=(1,))
            http = session(api)

            def get(
                url: str, api: FakeTableApi = api, said: Any = said, **kwargs: Any
            ) -> FakeResponse:
                answer = api.get(url, **kwargs)
                answer.headers.pop("X-Total-Count")
                if said is not None:
                    answer.headers["X-Total-Count"] = said
                return answer

            http.get.side_effect = get
            snow = connector(http)
            with self.subTest(said=said), self.assertLogs(log, "WARNING") as logged:
                self.assertEqual(len(snow.read_table("t", ("sys_id",))), 3)
                self.assertIn("gave no count of the rows of t", logged.output[0])
            self.assertTrue(snow.is_withheld("t"))

    def test_each_read_is_ordered_with_display_values_and_no_redirects(self) -> None:
        api = FakeTableApi({})
        connector(session(api)).read_table("t", ("sys_id", "name"), "keyINdog-tag")
        (request,) = api.requests
        self.assertEqual(request["sysparm_query"], "keyINdog-tag^ORDERBYsys_id")
        self.assertEqual(request["sysparm_display_value"], "all")
        self.assertEqual(request["sysparm_exclude_reference_link"], "true")
        self.assertEqual(request["sysparm_fields"], "sys_id,name")
        self.assertIs(request["allow_redirects"], False)

    def test_a_failed_malformed_or_redirected_page_fails_the_source(self) -> None:
        for response, message in (
            (FakeResponse(status_code=500), "status 500"),
            (FakeResponse(status_code=302), "status 302"),
            (FakeResponse(payload={"result": {"a": 1}}), "malformed"),
            (FakeResponse(payload=["x"]), "malformed"),
        ):
            with self.subTest(message=message):
                http = MagicMock(spec=requests.Session)
                http.headers = {}
                http.get.return_value = response
                with self.assertRaisesRegex(APIError, message):
                    connector(http).read_table("t", ("sys_id",))

    def test_a_table_longer_than_the_page_limit_fails_the_source(self) -> None:
        api = FakeTableApi({"t": apps(10)})
        with patch.object(ServiceNowConnector, "MAX_PAGES", 3):
            with self.assertRaisesRegex(APIError, "more than 3 pages"):
                connector(session(api)).read_table("t", ("sys_id",))

    def test_a_table_read_a_page_at_a_time_is_never_held_whole(self) -> None:
        api = FakeTableApi({"t": apps(5)})
        rows = connector(session(api)).stream_table("t", ("sys_id",))
        self.assertEqual(api.requests, [])
        first = next(rows)
        self.assertEqual((_sys_id(first), len(api.requests)), ("a0", 1))
        self.assertEqual([_sys_id(found) for found in rows], ["a1", "a2", "a3", "a4"])
        # ServiceNow counts the table's rows for every page unless told not to; a
        # page that is not full is asked for again with the count, which ends it.
        self.assertEqual(
            [(r["sysparm_query"], r.get("sysparm_no_count")) for r in api.requests],
            [
                ("ORDERBYsys_id", None),
                ("sys_id>a1^ORDERBYsys_id", "true"),
                ("sys_id>a3^ORDERBYsys_id", "true"),
                ("sys_id>a3^ORDERBYsys_id", None),
            ],
        )

    def test_a_table_read_a_page_at_a_time_says_what_was_held_back(self) -> None:
        """Counted once, and again only for a page that is not full."""
        for hidden, asked in (
            ((), "0c 0 0 0 0 0c"),
            ((1,), "0c 0 0 0 0 0 0c"),
            ((2, 3, 4, 5), "0c 0 0c 2c 4c"),
            ((0, 1), "0c 2c 0 0 0 0c"),
            ((6, 7), "0c 0 0 0 0c"),
            ((7,), "0c 0 0 0 0c"),
            ((3,), "0c 0 0c 0 0 0 0 0c"),
        ):
            api = FakeTableApi({"t": apps(8)}, hidden=hidden)
            snow = connector(session(api))
            with self.subTest(hidden=hidden), patch.object(ServiceNowConnector, "PAGE_SIZE", 2):
                self.assertEqual(len(list(snow.stream_table("t", ("sys_id",)))), 8 - len(hidden))
                self.assertEqual(snow.is_withheld("t"), bool(hidden))
                self.assertEqual(
                    " ".join(
                        r["sysparm_offset"] + ("" if "sysparm_no_count" in r else "c")
                        for r in api.requests
                    ),
                    asked,
                )

    def test_a_page_that_was_not_counted_is_no_missing_count(self) -> None:
        """Of a table known to lack rows a later page is not counted again, and the
        warning still says that at least so many rows are missing."""
        api = FakeTableApi({"t": apps(12)}, hidden=(1, 5))
        snow = connector(session(api))
        with self.assertLogs(level="WARNING") as logs, patch.object(snow, "PAGE_SIZE", 3):
            self.assertEqual(len(list(snow.stream_table("t", ("sys_id",)))), 10)
        self.assertTrue(snow.is_withheld("t"))
        (line,) = logs.output
        self.assertIn("counted 12 rows of t as the read began and gave 10; at least 1", line)

    def test_what_is_said_to_be_missing_is_true_of_a_table_that_grows(self) -> None:
        """More rows may be given than were counted when the read began."""
        api = FakeTableApi({"t": apps(4)}, hidden=(1,))
        http = session(api)

        def get(url: str, **kwargs: Any) -> FakeResponse:
            answer = api.get(url, **kwargs)
            api.tables["t"] = apps(9)
            return answer

        http.get.side_effect = get
        with self.assertLogs(level="WARNING") as logs:
            self.assertEqual(len(connector(http).read_table("t", ("sys_id",))), 8)
        (line,) = logs.output
        self.assertIn("counted 4 rows of t as the read began and gave 8; at least 1", line)

    def test_a_table_that_fits_a_page_is_one_request(self) -> None:
        for rows, asked in ((0, 1), (1, 1), (2, 1), (3, 3)):
            api = FakeTableApi({"t": apps(rows)})
            with self.subTest(rows=rows):
                found = list(connector(session(api)).stream_table("t", ("sys_id",)))
                self.assertEqual((len(found), len(api.requests)), (rows, asked))

    def test_a_streamed_table_without_a_count_is_not_known_to_be_whole(self) -> None:
        # The first page lacks a row, and the second one alone does.
        for hidden in (1, 3):
            api = FakeTableApi({"t": apps(4)}, hidden=(hidden,))
            http = session(api)

            def get(url: str, api: FakeTableApi = api, **kwargs: Any) -> FakeResponse:
                answer = api.get(url, **kwargs)
                answer.headers.pop("X-Total-Count", None)
                return answer

            http.get.side_effect = get
            snow = connector(http)
            with self.subTest(hidden=hidden):
                self.assertEqual(len(list(snow.stream_table("t", ("sys_id",)))), 3)
                self.assertTrue(snow.is_withheld("t"))
                # What gave no count with the first page is not asked for one again.
                self.assertFalse([r for r in api.requests[1:] if "sysparm_no_count" not in r])

    def test_a_streamed_table_counted_with_its_first_page_alone_is_not_known(self) -> None:
        """A page that is not full, whose count was asked for and not given."""
        for hidden in ((), (3,)):
            api = FakeTableApi({"t": apps(6)}, hidden=hidden)
            http = session(api)
            pages = itertools.count()

            def get(
                url: str,
                api: FakeTableApi = api,
                pages: Iterator[int] = pages,
                **kwargs: Any,
            ) -> FakeResponse:
                answer = api.get(url, **kwargs)
                if next(pages):
                    answer.headers.pop("X-Total-Count", None)
                return answer

            http.get.side_effect = get
            snow = connector(http)
            with self.subTest(hidden=hidden), self.assertLogs(level="WARNING") as logs:
                self.assertEqual(len(list(snow.stream_table("t", ("sys_id",)))), 6 - len(hidden))
            self.assertTrue(snow.is_withheld("t"))
            self.assertIn("gave no count of the rows of t", logs.output[0])

    def test_a_table_held_whole_is_asked_for_as_it_always_was(self) -> None:
        api = FakeTableApi({"t": apps(3)})
        connector(session(api)).read_table("t", ("sys_id",))
        self.assertFalse([r for r in api.requests if "sysparm_no_count" in r])

    def test_a_table_read_a_page_at_a_time_has_a_page_limit_of_its_own(self) -> None:
        api = FakeTableApi({"t": apps(10)})
        with patch.object(ServiceNowConnector, "MAX_PAGES", 3):
            rows = list(connector(session(api)).stream_table("t", ("sys_id",)))
        self.assertEqual(len(rows), 10)
        with patch.object(ServiceNowConnector, "LARGE_TABLE_MAX_PAGES", 3):
            bounded = connector(session(api)).stream_table("t", ("sys_id",))
            with self.assertRaisesRegex(APIError, "more than 3 pages"):
                list(bounded)

    def test_a_page_that_fails_part_way_fails_the_read(self) -> None:
        api = FakeTableApi({"t": apps(4)})
        http = session(api)
        answers: List[Any] = [api.get, MagicMock(return_value=FakeResponse(status_code=500))]
        http.get.side_effect = lambda *args, **kwargs: answers.pop(0)(*args, **kwargs)  # pyright: ignore[reportUnknownLambdaType]
        rows = connector(http).stream_table("t", ("sys_id",))
        self.assertEqual(_sys_id(next(rows)), "a0")
        with self.assertRaisesRegex(APIError, "status 500"):
            list(rows)

    def test_a_layer_read_a_page_at_a_time_yields_each_row_once(self) -> None:
        api = FakeTableApi({"t": apps(3), "u": apps(4)})
        snow = connector(session(api))
        rows = stream_layer(snow.stream_table, ("t", "u"), ("sys_id",), "active=true")
        self.assertEqual([_sys_id(found) for found in rows], ["a0", "a1", "a2", "a3"])
        self.assertEqual(
            [(r["table"], r["sysparm_query"]) for r in api.requests[:1]],
            [("t", "active=true^sys_class_nameNOT INu^ORDERBYsys_id")],
        )
        one = stream_layer(snow.stream_table, ("t",), ("sys_id",))
        self.assertEqual(len(list(one)), 3)


class TestRecords(ServiceNowCase):
    def test_the_highest_classification_reads_as_the_models_highest(self) -> None:
        # A base instance offers Highly Sensitive, Confidential, Internal and Public.
        cases = [
            (field("highly_sensitive", "Highly Sensitive"), "Restricted"),
            (field("highly_sensitive", ""), "Restricted"),
            (field("internal", "Internal"), "Internal"),
            (field("public", "Public"), "Public"),
            (field("x", "Top Secret"), "Top Secret"),
        ]
        for classification, expected in cases:
            with self.subTest(classification=classification):
                fields = business_app_fields({**APP, "data_classification": classification})
                self.assertEqual(fields["data_sensitivity"], expected)
        unclassified = {k: v for k, v in APP.items() if k != "data_classification"}
        self.assertNotIn("data_sensitivity", business_app_fields(unclassified))

    def test_a_business_application_keeps_its_apm_key_owner_and_csdm_placement(self) -> None:
        app = self.nodes()[record_node_id("a1")]
        fields = app.extra_fields
        self.assertEqual((app.resource_type, app.c4_level), ("BusinessApplication", "Context"))
        self.assertEqual(fields["dog_tag_apm"], "APM00012")
        self.assertEqual(fields["owner_email"], "owner@example.com")
        self.assertEqual(fields["application_criticality"], "1 - most critical")
        self.assertEqual(fields["data_sensitivity"], "Confidential")
        self.assertEqual(
            (fields["csdm_lifecycle_stage"], fields["csdm_lifecycle_status"]),
            ("Operational", "In Use"),
        )
        self.assertEqual(
            (fields["csdm_class"], fields["tbm_tower"]), (BUSINESS_APPLICATION, "Application")
        )
        self.assertEqual(fields["cost_center"], "CC-100")

    def test_a_technology_product_keeps_its_trmp_key_and_cpe(self) -> None:
        product = self.nodes()[record_node_id("p1")]
        fields = product.extra_fields
        self.assertEqual((product.name, fields["dog_tag_trmp"]), ("PostgreSQL", "TRMP12345"))
        self.assertEqual(fields["technology_product_id"], "TRMP12345")
        self.assertEqual(fields["technology_vendor"], "PostgreSQL Global")
        self.assertEqual(product.technologies[0]["cpe"], PRODUCT["cpe"]["value"])

    def test_a_ci_names_its_runtime_resource_dog_tag_and_csdm_class(self) -> None:
        server = self.nodes()[record_node_id("c1")]
        fields = server.extra_fields
        self.assertEqual(server.resource_type, "cmdb_ci_linux_server")
        self.assertEqual(server.c4_level, "InfrastructureNode")
        self.assertEqual(
            fields["runtime_bindings"], ["aws|i-0abc12345def67890", "ansible|web01.example.com"]
        )
        self.assertEqual(fields["dog_tag_apm"], "APM00012")
        # The key-value tag adds the product; the malformed token is kept.
        self.assertEqual(fields["dog_tag_trmp"], "TRMP12345")
        self.assertEqual(fields["dog_tag_invalid"], ["bad-tag"])
        self.assertEqual(
            (fields["csdm_class"], fields["csdm_domain"]), (INFRASTRUCTURE_CI, SERVICE_DELIVERY)
        )

    def test_a_ci_read_from_two_class_tables_is_one_node(self) -> None:
        nodes = self.nodes()
        self.assertEqual(sum(1 for n in nodes.values() if n.id == record_node_id("c1")), 1)

    def test_a_parent_class_table_leaves_out_the_classes_read_on_their_own(self) -> None:
        # A subclass CI was downloaded from both tables.
        api = FakeTableApi(table_rows())
        connector(session(api)).fetch_data()
        reads = {r["table"]: r["sysparm_query"] for r in api.requests}
        self.assertTrue(
            reads["cmdb_ci_server"].startswith("sys_class_nameNOT INcmdb_ci_linux_server")
        )
        self.assertTrue(
            reads["cmdb_ci_linux_server"].startswith("sys_class_nameNOT INcmdb_ci_server")
        )

    def test_known_relationship_types_reach_the_canonical_model_and_ardoq(self) -> None:
        server = self.nodes()[record_node_id("c1")]
        self.assertEqual(
            server.extra_fields["cmdb_relationships"], [[record_node_id("a1"), "RUNS_ON"]]
        )
        self.assertEqual(server.connections, [record_node_id("a1")])

    def test_the_latest_period_of_costs_rolls_up_onto_its_application(self) -> None:
        app = self.nodes()[record_node_id("a1")].extra_fields
        self.assertEqual((app["tbm_fiscal_period"], app["tbm_actual_cost"]), ("2026-11", 42.0))
        self.assertEqual(app["tbm_currency"], "USD")

    def test_a_ci_tagged_to_an_application_does_not_take_its_spend(self) -> None:
        # The application's whole spend was copied onto each CI
        # its dog-tag names, so one application's cost was counted once per server.
        server = self.nodes()[record_node_id("c1")].extra_fields
        self.assertEqual(server["dog_tag_apm"], "APM00012")
        self.assertNotIn("tbm_actual_cost", server)
        self.assertNotIn("tbm_fiscal_period", server)

    def test_cost_rows_are_kept_for_the_canonical_model_not_the_catalogue(self) -> None:
        snow = connector(session())
        data = snow.fetch_data()
        self.assertEqual({r["kind"] for r in data}, {"business_app", "tech_product", "ci"})
        self.assertEqual([r["record_id"] for r in snow.last_finops_records], ["f1", "f2", "f3"])

    def test_what_the_run_read_is_dropped_once_it_is_used(self) -> None:
        snow = connector(session())
        data = snow.fetch_data()
        self.assertTrue(snow.last_relationships)
        snow.resource_tree_from(data)
        # The tree holds the relationships; the cost rows wait to be staged.
        self.assertEqual(snow.last_relationships, [])
        self.assertTrue(snow.last_finops_records)
        snow.release_run_data()
        self.assertEqual(snow.last_finops_records, [])

    def test_the_tree_is_the_instance_the_groups_and_the_records(self) -> None:
        nodes = self.nodes()
        self.assertEqual(nodes[ROOT_ID].depth, 0)
        groups = {n.name for n in nodes.values() if n.depth == 1}
        self.assertEqual(
            groups, {"BusinessApplication", "TechnologyProduct", "cmdb_ci_linux_server"}
        )

    def test_the_tree_is_built_from_the_runs_one_read(self) -> None:
        api = FakeTableApi(table_rows())
        snow = connector(session(api))
        data = snow.fetch_data()
        before = len(api.requests)
        snow.resource_tree_from(data)
        self.assertEqual(len(api.requests), before)


class TestLifecycle(ServiceNowCase):
    def test_a_pair_missing_one_half_or_unmapped_is_invalid(self) -> None:
        cases = (
            (row(life_cycle_stage=field("s", "Operational")), "INCOMPLETE_PAIR"),
            (row(life_cycle_stage_status=field("s", "In Use")), "INCOMPLETE_PAIR"),
            (
                row(life_cycle_stage=field("s", "TBD"), life_cycle_stage_status=field("t", "TBD")),
                "UNMAPPED_VALUE",
            ),
        )
        for record, reason in cases:
            with self.subTest(reason=reason):
                self.assertEqual(records.lifecycle_fields(record)["csdm_lifecycle_invalid"], reason)

    def test_without_a_pair_the_legacy_install_status_is_kept(self) -> None:
        fields = records.lifecycle_fields(row(install_status=field("1", "Installed")))
        self.assertEqual(fields, {"csdm_lifecycle_legacy_status": "Installed"})


class TestProductsOff(ServiceNowCase):
    """Hardware, software and vulnerability response each wait for a flag (ADR 0032)."""

    PRODUCT_TABLE_PREFIXES = (
        "alm_",
        "ast_",
        "cmdb_hardware",
        "cmdb_software",
        "cmdb_sam",
        "sam_",
        "samp_",
        "sn_vul",
        "cmdb_ci_esx_server",
        "cmdb_ci_rack",
        "cmdb_ci_chassis_server",
    )

    def _run(self, flags: Optional[FakeFlags]) -> Tuple[List[Dict[str, Any]], Any, Any, Any]:
        api = FakeTableApi(table_rows())
        snow = ServiceNowConnector(session(api), INSTANCE, TABLES, flags=flags)
        tree = snow.resource_tree_from(snow.fetch_data())
        return api.requests, tree, list(snow.last_finops_records), snow.finops_read

    def test_with_the_three_flags_off_the_calls_the_tree_and_the_cost_rows_are_the_same(
        self,
    ) -> None:
        off = FakeFlags(
            **{
                FF_FEATURE_SERVICENOW_HAM: False,
                FF_FEATURE_SERVICENOW_SAM: False,
                FF_FEATURE_SERVICENOW_VR: False,
            }
        )
        before = self._run(None)
        after = self._run(off)
        # The same requests, in the same order, with the same parameters.
        self.assertEqual(after[0], before[0])
        self.assertEqual(after[1:], before[1:])
        for request in after[0]:
            self.assertFalse(request["table"].startswith(self.PRODUCT_TABLE_PREFIXES), request)
        for node in after[1]:
            self.assertFalse(
                [
                    name
                    for name in node.extra_fields
                    if name.startswith("vr_")
                    or name in ("asset_tag", "installed_software_count", "lifecycle_posture")
                ]
            )

    def test_each_flag_alone_adds_only_its_own_tables(self) -> None:
        own = {
            FF_FEATURE_SERVICENOW_HAM: ("alm_hardware", "cmdb_hardware", "ast_", "cmdb_ci_"),
            FF_FEATURE_SERVICENOW_SAM: (
                "cmdb_software",
                "sam_",
                "samp_",
                "cmdb_sam",
                "alm_license",
            ),
            FF_FEATURE_SERVICENOW_VR: ("sn_vul",),
        }
        before = {request["table"] for request in self._run(None)[0]}
        for flag, prefixes in own.items():
            with self.subTest(flag=flag):
                added = {request["table"] for request in self._run(FakeFlags(**{flag: True}))[0]}
                added -= before
                self.assertTrue(added)
                self.assertTrue(all(name.startswith(prefixes) for name in added), added)


class TestRuntimeBindings(ServiceNowCase):
    def test_each_identifier_shape_names_its_provider(self) -> None:
        cases = {
            "ocid1.instance.oc1..aaa": ("oci", "ocid1.instance.oc1..aaa"),
            "/subscriptions/s/resourceGroups/g/providers/x/vm1": (
                "azure",
                "/subscriptions/s/resourceGroups/g/providers/x/vm1",
            ),
            "//compute.googleapis.com/projects/p/zones/z/instances/i": (
                "gcp",
                "//compute.googleapis.com/projects/p/zones/z/instances/i",
            ),
            "arn:aws:ec2:eu-west-1:123:instance/i-0abc12345": ("aws", "i-0abc12345"),
            "arn:aws:lambda:eu-west-1:123:function:orders": ("aws", "orders"),
            "4204a1b2-c3d4-e5f6-a7b8-c9d0e1f2a3b4": (
                "vmware",
                "4204a1b2-c3d4-e5f6-a7b8-c9d0e1f2a3b4",
            ),
            "vm-101": ("vmware", "vm-101"),
            "something-else": None,
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(servicenow_vocabulary.runtime_binding(value), expected)

    def test_a_service_offering_says_which_service_it_offers(self) -> None:
        business = row(
            sys_class_name="service_offering", service_classification=field("b", "Business Service")
        )
        technical = row(
            sys_class_name="service_offering",
            service_classification=field("t", "Technical Service"),
        )
        self.assertEqual(
            records.ci_resource_type(business, "service_offering"), "BusinessServiceOffering"
        )
        self.assertEqual(
            records.ci_resource_type(technical, "service_offering"), "TechnicalServiceOffering"
        )


PRODUCT_TABLES = ServiceNowTables(
    ci_classes=("cmdb_ci_server", "cmdb_ci_linux_server"),
    ham=ServiceNowHamTables(contract_assets="clm_m2m_contract_asset"),
    vr=ServiceNowVrTables(
        tasks=("sn_vul_vulnerability",),
        app_vulnerable_items=("sn_vul_app_vulnerable_item",),
        exceptions=("sn_vul_change_approval",),
    ),
)
ALL_PRODUCTS = FakeFlags(
    **{
        FF_FEATURE_SERVICENOW_HAM: True,
        FF_FEATURE_SERVICENOW_SAM: True,
        FF_FEATURE_SERVICENOW_VR: True,
    }
)


def product_tables() -> List[str]:
    """Every table the three products read (ADR 0032), as the settings name them."""
    ham, sam, vr = PRODUCT_TABLES.ham, PRODUCT_TABLES.sam, PRODUCT_TABLES.vr
    assert ham.contract_assets and sam.installs and sam.reclamation
    return [
        *ham.models,
        *ham.lifecycles,
        *ham.assets,
        *ham.contracts,
        ham.contract_assets,
        *ham.ci_classes,
        *sam.models,
        *sam.lifecycles,
        sam.installs,
        *sam.entitlements,
        *sam.results,
        sam.reclamation,
        *sam.subscriptions,
        *vr.vulnerable_items,
        *vr.tasks,
        *vr.app_vulnerable_items,
        *vr.exceptions,
    ]


class BrokenTableApi(FakeTableApi):
    """Answers one table with ``answer`` and every other as ServiceNow does."""

    def __init__(self, table: str, answer: Any) -> None:
        super().__init__(table_rows())
        self.table = table
        self.answer = answer
        self.asked = 0

    def get(self, url: str, params: Mapping[str, str], **kwargs: Any) -> FakeResponse:
        if url.rsplit("/", 1)[1] != self.table:
            return super().get(url, params, **kwargs)
        self.asked += 1
        answer = self.answer(self.asked) if callable(self.answer) else self.answer
        return cast(FakeResponse, answer)


def _page(*rows: Any) -> FakeResponse:
    return FakeResponse(payload={"result": list(rows)})


def _endless(asked: int) -> FakeResponse:
    return _page(row(sys_id=f"z{asked:06d}"))


class TestProductTablesAreReadWholeOrTheSourceFails(ServiceNowCase):
    """ADR 0016 holds for every table of the three products: a page that is not
    whole fails the run's ServiceNow source, whichever reader asked for it."""

    BROKEN: Tuple[Tuple[str, Any, str], ...] = (
        ("a server error", FakeResponse(status_code=500), "status 500"),
        ("a redirect", FakeResponse(status_code=302), "status 302"),
        ("a result that is no array", FakeResponse(payload={"result": {"a": 1}}), "malformed"),
        ("a row that is no object", _page("x"), "malformed"),
        ("a row with an unsafe sys_id", _page(row(sys_id="no such id!")), "without sys_id"),
        ("a row with no sys_id", _page(row(name="x")), "without sys_id"),
        # The same row for every page: the keyset never moves on.
        ("a page that does not advance", _page(row(sys_id="same")), "non-advancing"),
        # A table with no end.
        ("more pages than the limit", _endless, "more than"),
    )

    def fails(self, table: str, answer: Any, message: str) -> None:
        api = BrokenTableApi(table, answer)
        snow = ServiceNowConnector(session(api), INSTANCE, PRODUCT_TABLES, flags=ALL_PRODUCTS)
        with self.assertRaisesRegex(APIError, message):
            snow.fetch_data()
        self.assertGreater(api.asked, 0)

    def test_every_product_table_fails_the_source_on_a_page_that_is_not_whole(self) -> None:
        tables = product_tables()
        self.assertEqual(len(tables), len(set(tables)))
        self.assertEqual(sorted(tables), sorted(PRODUCT_TABLE_NAMES))
        with (
            patch.object(ServiceNowConnector, "MAX_PAGES", 5),
            patch.object(ServiceNowConnector, "LARGE_TABLE_MAX_PAGES", 7),
        ):
            for table in tables:
                for name, answer, message in self.BROKEN:
                    with self.subTest(table=table, page=name):
                        self.fails(table, answer, message)

    def test_whole_the_same_tables_are_read(self) -> None:
        api = FakeTableApi(table_rows())
        snow = ServiceNowConnector(session(api), INSTANCE, PRODUCT_TABLES, flags=ALL_PRODUCTS)
        snow.fetch_data()
        self.assertFalse(set(product_tables()) - {r["table"] for r in api.requests})


class TestTheProductsOffAreWhatTheConnectorWasBeforeThem(ServiceNowCase):
    """With Hardware Asset Management, Software Asset Management and Vulnerability
    Response off, the connector asks for and builds what it did before any of
    them existed (ADR 0032). ``data/servicenow_flags_off_main.json`` was recorded
    from the connector as it stood at commit 377d2c1, over these fixtures; a test
    that compared two runs of this code would pass whatever both runs did."""

    RECORDED = Path(__file__).parent / "data" / "servicenow_flags_off_main.json"
    OFF = {
        FF_FEATURE_SERVICENOW_HAM: False,
        FF_FEATURE_SERVICENOW_SAM: False,
        FF_FEATURE_SERVICENOW_VR: False,
    }

    def test_the_requests_tree_links_and_cost_rows_are_the_recorded_ones(self) -> None:
        recorded = json.loads(self.RECORDED.read_text(encoding="utf-8"))
        for name, flags in (("no flags", None), ("each flag off", FakeFlags(**self.OFF))):
            with self.subTest(name):
                api = FakeTableApi(table_rows())
                snow = ServiceNowConnector(session(api), INSTANCE, TABLES, flags=flags)
                tree = snow.resource_tree_from(snow.fetch_data())
                asked = [
                    {key: request[key] for key in recorded["requests"][0]}
                    for request in api.requests
                ]
                self.assertEqual(asked, recorded["requests"])
                parameters = {n for r in api.requests for n in r if n.startswith("sysparm_")}
                self.assertEqual(sorted(parameters), recorded["parameters"])
                built = json.loads(json.dumps([dataclasses.asdict(node) for node in tree]))
                self.assertEqual(built, recorded["tree"])
                links = json.loads(json.dumps(snow.last_relationships))
                self.assertEqual(links, recorded["relationships"])
                self.assertEqual(snow.last_finops_records, recorded["finops"])
