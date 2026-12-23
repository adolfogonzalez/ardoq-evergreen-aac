"""ServiceNow Hardware Asset Management through the connector (ADR 0032): the flag,
whole-or-fail reads, hardware models and their support dates, an asset folded onto
its configuration item or published alone, the hardware CI classes, leases and
the contract spend rows."""

import unittest
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional
from unittest.mock import MagicMock

from _testsupport import ConfigSandbox, FakeFlags, FakeResponse
from test_connector_servicenow import INSTANCE, FakeTableApi, field, row, session, table_rows

from ardoq_sync import csdm
from ardoq_sync.connectors import servicenow_ham as ham
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.connectors.servicenow_records import (
    date_of,
    lifecycle_dates,
    lifecycle_field,
    take_earlier,
    upper_snake,
)
from ardoq_sync.servicenow_vocabulary import record_node_id
from ardoq_sync.setting_parsers import ServiceNowHamTables, ServiceNowTables
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_FEATURE_SERVICENOW_HAM

LINK_TABLE = "clm_m2m_contract_asset"
CI_CLASSES = ("cmdb_ci_server", "cmdb_ci_linux_server")
TABLES = ServiceNowTables(
    ci_classes=CI_CLASSES,
    ham=ServiceNowHamTables(contract_assets=LINK_TABLE),
    asset_cost_currency="EUR",
)
ON = FakeFlags(**{FF_FEATURE_SERVICENOW_HAM: True})

MODEL = row(
    sys_id="hm1",
    sys_class_name="cmdb_hardware_product_model",
    name="PowerEdge R740",
    model_number="R740",
    manufacturer=field("v1", "Dell"),
)
ASSET = row(
    sys_id="as1",
    sys_class_name="alm_hardware",
    display_name="P1000 - PowerEdge R740",
    asset_tag="P1000",
    serial_number="SN-ASSET-1",
    ci=field("c1", "web01"),
    model=field("hm1", "PowerEdge R740"),
    install_status=field("1", "In use"),
    warranty_expiration="2027-03-31",
)
SECOND_ASSET = row(
    sys_id="as2",
    sys_class_name="alm_hardware",
    asset_tag="P1001",
    ci=field("c1", "web01"),
    install_status=field("6", "In stock"),
)
LOOSE_ASSET = row(
    sys_id="as3",
    sys_class_name="alm_hardware",
    display_name="P2000 - spare",
    asset_tag="P2000",
    serial_number="SN-LOOSE",
    model=field("hm1", "PowerEdge R740"),
    install_status=field("7", "Retired"),
    substatus=field("disposed", "Disposed"),
    warranty_expiration="soon",
)
GONE_ITEM_ASSET = row(
    sys_id="as4",
    sys_class_name="alm_hardware",
    asset_tag="P3000",
    ci=field("gone", "decommissioned"),
    install_status=field("1", "In use"),
)
ESX = row(sys_id="e1", sys_class_name="cmdb_ci_esx_server", name="esx01", serial_number="SN-ESX")


def ham_rows() -> Dict[str, List[Dict[str, Any]]]:
    rows = table_rows()
    rows.update(
        {
            "cmdb_hardware_product_model": [MODEL],
            "cmdb_hardware_model_lifecycle": [
                row(
                    sys_id="l1", model="hm1", lifecycle_phase="End of Life", start_date="2030-01-01"
                ),
                row(
                    sys_id="l2",
                    model="hm1",
                    lifecycle_phase="End of Support",
                    start_date="2028-06-30",
                ),
                row(
                    sys_id="l3",
                    model="hm1",
                    lifecycle_phase="End of Support",
                    start_date="2028-01-31",
                ),
                row(
                    sys_id="l4",
                    model="hm1",
                    phase="End of extended support",
                    start_date="2031-01-01",
                ),
                row(
                    sys_id="l5",
                    model="hm1",
                    lifecycle_phase="General availability",
                    start_date="2019-01-01",
                ),
                row(sys_id="l6", model="hm1", lifecycle_phase="End of Life", start_date="unknown"),
            ],
            "alm_hardware": [ASSET, SECOND_ASSET, LOOSE_ASSET, GONE_ITEM_ASSET],
            "ast_contract": [
                row(
                    sys_id="k1",
                    number="CNT001",
                    starts="2026-02-15",
                    ends="2029-02-14",
                    contract_model=field("lease", "Lease"),
                    total_cost="1200.50",
                    currency="USD",
                ),
                row(sys_id="k2", number="CNT002", starts="2026-03-01", total_cost="99.99"),
                row(sys_id="k3", number="CNT003", starts="2026-03-01", total_cost="not a number"),
                row(sys_id="k4", number="CNT004", total_cost="5"),
            ],
            LINK_TABLE: [
                row(sys_id="m1", contract=field("k1"), asset=field("as1")),
                row(sys_id="m2", contract=field("k2"), asset=field("as1")),
                row(sys_id="m3", contract=field("k2"), alm_asset=field("as3")),
            ],
            "cmdb_ci_esx_server": [ESX],
        }
    )
    return rows


def connector(
    http: MagicMock, flags: Optional[FakeFlags] = ON, tables: ServiceNowTables = TABLES
) -> ServiceNowConnector:
    return ServiceNowConnector(http, INSTANCE, tables, flags=flags)


def nodes(
    http: MagicMock, flags: Optional[FakeFlags] = ON, tables: ServiceNowTables = TABLES
) -> Dict[str, Any]:
    snow = connector(http, flags, tables)
    return {node.id: node for node in snow.resource_tree_from(snow.fetch_data())}


class TestFlag(ConfigSandbox):
    def test_off_requests_no_ham_table_and_builds_the_same_tree(self) -> None:
        for flags in (None, FakeFlags()):
            with self.subTest(flags=flags):
                api, plain = FakeTableApi(ham_rows()), FakeTableApi(table_rows())
                off = nodes(session(api), flags)
                before = nodes(session(plain), None, ServiceNowTables(ci_classes=CI_CLASSES))
                self.assertEqual(api.requests, plain.requests)
                self.assertEqual(off, before)

    def test_off_a_ci_of_a_hardware_class_is_the_record_it_was_before(self) -> None:
        tables = TABLES._replace(ci_classes=(*CI_CLASSES, "cmdb_ci_esx_server"))
        fields = nodes(session(FakeTableApi(ham_rows())), None, tables)[
            record_node_id("e1")
        ].extra_fields
        self.assertNotIn("csdm_class", fields)

    def test_on_reads_each_layer_once_and_whole(self) -> None:
        api = FakeTableApi(ham_rows())
        nodes(session(api))
        read = [request["table"] for request in api.requests]
        for table in (
            "cmdb_hardware_product_model",
            "cmdb_hardware_model_lifecycle",
            "alm_hardware",
            "ast_contract",
            LINK_TABLE,
            "cmdb_ci_esx_server",
        ):
            # One page of rows and the empty page that ends the read.
            self.assertEqual(read.count(table), 2, table)
        self.assertTrue(all(request["allow_redirects"] is False for request in api.requests))

    def test_a_layer_set_to_nothing_is_not_read(self) -> None:
        api = FakeTableApi(ham_rows())
        tables = TABLES._replace(ham=ServiceNowHamTables(contracts=(), ci_classes=()))
        tree = nodes(session(api), ON, tables)
        read = {request["table"] for request in api.requests}
        self.assertFalse(read & {"ast_contract", LINK_TABLE, "cmdb_ci_esx_server"})
        self.assertNotIn("lease_end_date", tree[record_node_id("c1")].extra_fields)


class TestWholeRead(ConfigSandbox):
    def _failing(self, table: str, response: FakeResponse) -> MagicMock:
        api = FakeTableApi(ham_rows())

        def get(url: str, params: Mapping[str, str], **kwargs: Any) -> FakeResponse:
            if url.rsplit("/", 1)[1] == table:
                return response
            return api.get(url, params, **kwargs)

        http = session(api)
        http.get.side_effect = get
        return http

    def test_a_page_that_is_not_whole_fails_the_source(self) -> None:
        for table in ("cmdb_hardware_product_model", "alm_hardware", "ast_contract", LINK_TABLE):
            for name, response in (
                ("status", FakeResponse(status_code=500)),
                ("redirect", FakeResponse(status_code=302)),
                ("shape", FakeResponse(payload={"result": {"sys_id": "x"}})),
                ("row", FakeResponse(payload={"result": ["x"]})),
                ("no sys_id", FakeResponse(payload={"result": [row(name="x")]})),
            ):
                with self.subTest(table=table, case=name), self.assertRaises(APIError):
                    connector(self._failing(table, response)).fetch_data()


class TestModels(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        self.tree = nodes(session(FakeTableApi(ham_rows())))

    def test_a_model_is_a_node_with_the_earliest_date_of_each_phase(self) -> None:
        model = self.tree[record_node_id("hm1")]
        self.assertEqual(model.resource_type, csdm.HARDWARE_PRODUCT_MODEL_TYPE)
        self.assertEqual(model.name, "PowerEdge R740")
        fields = model.extra_fields
        self.assertEqual(fields["csdm_class"], csdm.HARDWARE_PRODUCT_MODEL)
        self.assertEqual(fields["csdm_domain"], csdm.FOUNDATION)
        self.assertEqual((fields["model_number"], fields["vendor"]), ("R740", "Dell"))
        self.assertEqual(fields["end_of_life_date"], "2030-01-01")
        self.assertEqual(fields["end_of_support_date"], "2028-01-31")
        self.assertEqual(fields["end_of_extended_support_date"], "2031-01-01")

    def test_phases_and_dates(self) -> None:
        for phase, expected in (
            ("End of Life", "end_of_life_date"),
            ("EOL", "end_of_life_date"),
            ("end-of-support", "end_of_support_date"),
            ("End of Extended Support", "end_of_extended_support_date"),
            ("General availability", None),
            (None, None),
        ):
            with self.subTest(phase=phase):
                self.assertEqual(lifecycle_field(row(lifecycle_phase=phase)), expected)
        self.assertEqual(
            date_of(row(a="2026-02-30", b="2026-02-28 10:00:00"), ("a", "b")), "2026-02-28"
        )
        self.assertIsNone(date_of(row(a="28/02/2026"), ("a",)))
        self.assertEqual(
            lifecycle_dates([row(lifecycle_phase="End of Life", start_date="2030-01-01")]), {}
        )
        self.assertEqual(upper_snake(" In  use "), "IN_USE")

    def test_an_earlier_date_wins_and_text_that_is_no_date_is_replaced(self) -> None:
        fields: Dict[str, Any] = {"end_of_life_date": "2029-01-01", "end_of_support_date": "TBD"}
        take_earlier(
            fields, {"end_of_life_date": "2030-01-01", "end_of_support_date": "2028-01-01"}
        )
        self.assertEqual(
            fields, {"end_of_life_date": "2029-01-01", "end_of_support_date": "2028-01-01"}
        )


class TestAssets(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        self.tree = nodes(session(FakeTableApi(ham_rows())))

    def test_an_asset_with_a_configuration_item_is_folded_onto_it(self) -> None:
        self.assertNotIn(record_node_id("as1"), self.tree)
        fields = self.tree[record_node_id("c1")].extra_fields
        self.assertEqual(fields["asset_tag"], "P1000")
        self.assertEqual(fields["asset_lifecycle_state"], "IN_USE")
        self.assertEqual(fields["warranty_expiration_date"], "2027-03-31")
        self.assertEqual(fields["serial_number"], "SN-ASSET-1")
        self.assertEqual(fields["end_of_support_date"], "2028-01-31")
        # The hardware's own date, which installed software never moves.
        self.assertEqual(fields["hardware_end_of_support_date"], "2028-01-31")
        self.assertEqual(fields["lease_end_date"], "2029-02-14")

    def test_the_item_keeps_its_own_serial_number(self) -> None:
        rows = ham_rows()
        rows["cmdb_ci_linux_server"] = [
            dict(rows["cmdb_ci_linux_server"][0], **row(serial_number="SN-CI"))
        ]
        fields = nodes(session(FakeTableApi(rows)))[record_node_id("c1")].extra_fields
        self.assertEqual(fields["serial_number"], "SN-CI")

    def test_the_first_asset_by_sys_id_is_the_item_s_and_a_second_is_not_published(self) -> None:
        self.assertNotIn(record_node_id("as2"), self.tree)
        self.assertEqual(self.tree[record_node_id("c1")].extra_fields["asset_tag"], "P1000")
        inventory = ham.read_hardware_assets(
            connector(session(FakeTableApi(ham_rows()))).read_table,
            TABLES,
            [{"id": "c1", "kind": "ci", "fields": {}}],
        )
        self.assertEqual((inventory.folded, inventory.second_assets), (1, 1))

    def test_an_asset_that_names_no_item_is_a_node_of_its_own(self) -> None:
        loose = self.tree[record_node_id("as3")]
        self.assertEqual(loose.resource_type, csdm.HARDWARE_ASSET_TYPE)
        fields = loose.extra_fields
        self.assertEqual(fields["csdm_class"], csdm.HARDWARE_ASSET)
        self.assertEqual(fields["asset_lifecycle_state"], csdm.DISPOSED)
        self.assertNotIn("warranty_expiration_date", fields)
        self.assertEqual(fields["end_of_life_date"], "2030-01-01")
        self.assertEqual(fields["cmdb_relationships"], [[record_node_id("hm1"), ham.INSTANCE_OF]])

    def test_an_asset_of_an_item_the_run_did_not_read_is_counted_and_not_published(self) -> None:
        # Its item exists in a class the run does not read: publishing the asset
        # would report hardware with no configuration item, which it has.
        self.assertNotIn(record_node_id("as4"), self.tree)
        inventory = ham.read_hardware_assets(
            connector(session(FakeTableApi(ham_rows()))).read_table, TABLES, []
        )
        self.assertEqual(inventory.unread_items, 3)
        self.assertEqual([found["id"] for found in inventory.records], ["hm1", "as3"])

    def test_a_hardware_class_is_read_as_infrastructure(self) -> None:
        esx = self.tree[record_node_id("e1")]
        self.assertEqual(esx.resource_type, "cmdb_ci_esx_server")
        self.assertEqual(esx.extra_fields["csdm_class"], csdm.INFRASTRUCTURE_CI)
        self.assertEqual(esx.extra_fields["serial_number"], "SN-ESX")

    def test_a_contract_is_not_a_node(self) -> None:
        self.assertFalse([node_id for node_id in self.tree if "k1" in node_id or "k2" in node_id])

    def test_no_lease_end_without_the_link_table(self) -> None:
        tables = TABLES._replace(ham=ServiceNowHamTables())
        fields = nodes(session(FakeTableApi(ham_rows())), ON, tables)[
            record_node_id("c1")
        ].extra_fields
        self.assertNotIn("lease_end_date", fields)

    def _lease_end(self, *contracts: Dict[str, Any]) -> Optional[str]:
        rows = ham_rows()
        rows["ast_contract"] = list(contracts)
        rows[LINK_TABLE] = [
            row(sys_id=f"m{index}", contract=field(f"k{index + 1}"), asset=field("as1"))
            for index in range(len(contracts))
        ]
        fields = nodes(session(FakeTableApi(rows)))[record_node_id("c1")].extra_fields
        return fields.get("lease_end_date")

    def test_a_renewal_replaces_the_lease_it_follows(self) -> None:
        first = row(sys_id="k1", ends="2027-01-31", contract_model=field("l", "Lease"))
        renewal = row(sys_id="k2", ends="2030-01-31", contract_model=field("l", "Lease"))
        self.assertEqual(self._lease_end(first, renewal), "2030-01-31")

    def test_a_cancelled_or_draft_lease_ends_nothing(self) -> None:
        lease = row(sys_id="k1", ends="2027-01-31", contract_model=field("l", "Lease"))
        for state in ("Cancelled", "Canceled", "Draft"):
            with self.subTest(state=state):
                void = row(
                    sys_id="k2",
                    ends="2030-01-31",
                    contract_model=field("l", "Lease"),
                    state=field(state.lower(), state),
                )
                self.assertEqual(self._lease_end(lease, void), "2027-01-31")
                self.assertIsNone(self._lease_end(dict(void, sys_id=lease["sys_id"])))

    def test_only_the_whole_word_makes_a_contract_a_lease(self) -> None:
        for model, expected in (
            ("Software Release Agreement", None),
            ("Sublease", None),
            ("Operating lease", "2027-01-31"),
            ("Lease/Rental", "2027-01-31"),
        ):
            with self.subTest(model=model):
                found = row(sys_id="k1", ends="2027-01-31", contract_model=field("m", model))
                self.assertEqual(self._lease_end(found), expected)

    def test_a_link_read_twice_covers_the_asset_once(self) -> None:
        reader = MagicMock(
            return_value=[
                row(sys_id=f"m{index}", contract=field("k1"), asset=field(asset))
                for index, asset in enumerate(("as1", "as2", "as1", "as2", "as1"))
            ]
        )
        self.assertEqual(ham._covered_assets(reader, TABLES), {"k1": ["as1", "as2"]})


class TestContractSpend(ConfigSandbox):
    def _rows(self, tables: ServiceNowTables = TABLES) -> Dict[str, Dict[str, Optional[str]]]:
        snow = connector(session(FakeTableApi(ham_rows())), ON, tables)
        snow.fetch_data()
        self.assertTrue(snow.finops_read)
        return {str(found["record_id"]): found for found in snow.last_finops_records}

    def test_a_contract_with_a_cost_and_a_start_is_a_spend_row_in_its_month(self) -> None:
        rows = self._rows()
        self.assertEqual(sorted(rows), ["ham-contract-k1", "ham-contract-k2"])
        lease = rows["ham-contract-k1"]
        self.assertEqual(lease["fiscal_period"], "2026-02")
        self.assertEqual(lease["actual_cost"], "1200.5000")
        self.assertEqual(lease["currency_code"], "USD")
        self.assertEqual(lease["source_platform"], ham.SOURCE_PLATFORM)
        self.assertEqual(lease["tbm_cost_pool"], ham.COST_POOL)
        # Its one asset was folded, so the row names the configuration item.
        self.assertEqual(lease["ci_sys_id"], "c1")

    def test_a_contract_covering_two_names_nothing_and_takes_the_default_currency(self) -> None:
        two = self._rows()["ham-contract-k2"]
        self.assertIsNone(two["ci_sys_id"])
        self.assertEqual(two["currency_code"], "EUR")
        self.assertEqual(two["actual_cost"], "99.9900")

    def _spend(self, rows: Dict[str, List[Dict[str, Any]]]) -> Dict[str, Optional[str]]:
        snow = connector(session(FakeTableApi(rows)), ON, TABLES)
        snow.fetch_data()
        return {str(found["record_id"]): found["ci_sys_id"] for found in snow.last_finops_records}

    def test_a_contract_that_covers_no_hardware_read_is_no_hardware_spend(self) -> None:
        # ast_contract holds every contract of the estate: software, maintenance,
        # facilities. Only one linked to a hardware asset is hardware spend.
        rows = ham_rows()
        rows["ast_contract"].append(
            row(sys_id="k9", starts="2026-01-01", total_cost="5000", currency="USD")
        )
        rows[LINK_TABLE].append(row(sys_id="m9", contract=field("k9"), asset=field("licence")))
        self.assertEqual(sorted(self._spend(rows)), ["ham-contract-k1", "ham-contract-k2"])

    def test_no_spend_row_without_the_link_table(self) -> None:
        self.assertEqual(self._rows(TABLES._replace(ham=ServiceNowHamTables())), {})

    def test_a_contract_names_an_item_only_when_it_covers_nothing_else(self) -> None:
        # The second asset of the item was not published, and the contract still
        # covers it: its cost is not the first asset's alone.
        rows = ham_rows()
        rows[LINK_TABLE].append(row(sys_id="m4", contract=field("k1"), asset=field("as2")))
        self.assertIsNone(self._spend(rows)["ham-contract-k1"])
        # One asset of an item that was not read: hardware spend that names nothing.
        rows[LINK_TABLE] = [row(sys_id="m5", contract=field("k1"), asset=field("as4"))]
        self.assertEqual(self._spend(rows), {"ham-contract-k1": None})

    def test_a_row_without_a_currency_is_left_out(self) -> None:
        with self.assertLogs("ardoq_sync.connectors.servicenow_ham", "INFO") as logs:
            rows = self._rows(TABLES._replace(asset_cost_currency=None))
        self.assertEqual(sorted(rows), ["ham-contract-k1"])
        self.assertIn("1 contract cost rows, 1 left out for want of a currency", logs.output[-1])

    def test_no_spend_row_beside_a_tbm_cost_table(self) -> None:
        rows = self._rows(TABLES._replace(tbm_costs="u_tbm"))
        self.assertFalse([name for name in rows if name.startswith("ham-")])

    def test_a_derived_row_is_no_record_s_tbm_cost(self) -> None:
        fields = nodes(session(FakeTableApi(ham_rows())))[record_node_id("c1")].extra_fields
        self.assertNotIn("tbm_actual_cost", fields)


class TestVocabulary(unittest.TestCase):
    def test_no_default_table_name_is_written_outside_the_settings(self) -> None:
        defaults = ServiceNowHamTables()
        source = Path(ham.__file__).read_text(encoding="utf-8")
        for name in (*defaults.assets, *defaults.models, *defaults.lifecycles, *defaults.contracts):
            self.assertNotIn(name, source)

    def test_the_module_is_under_four_hundred_lines(self) -> None:
        lines = Path(ham.__file__).read_text(encoding="utf-8").splitlines()
        self.assertLess(len(lines), 400)


if __name__ == "__main__":
    unittest.main()
