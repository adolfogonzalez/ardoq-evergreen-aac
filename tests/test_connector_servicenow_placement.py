"""Where a ServiceNow record is active, and the bridges to the hosts it runs on
(ADR 0033): the added fields of the requests already made, the vCenter identifiers
and hypervisor names that bind, the added relationship types, and the location and
rack a hardware asset gives its configuration item. Off, nothing differs."""

from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

from _testsupport import ConfigSandbox, FakeFlags
from test_connector_servicenow import (
    APP,
    INSTANCE,
    SERVER,
    FakeTableApi,
    field,
    row,
    session,
    table_rows,
)
from test_connector_servicenow_ham import ASSET, ham_rows
from test_connector_servicenow_ham import TABLES as HAM_TABLES

from ardoq_sync import servicenow_vocabulary
from ardoq_sync.connectors import servicenow_records as records
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.connectors.servicenow_ham import ASSET_FIELDS, ASSET_PLACEMENT_FIELDS
from ardoq_sync.servicenow_vocabulary import record_node_id
from ardoq_sync.setting_parsers import ServiceNowTables
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_SERVICENOW_HAM,
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
)

CLASSES = ("cmdb_ci_server", "cmdb_ci_linux_server", "cmdb_ci_esx_server", "cmdb_ci_rack")
TABLES = ServiceNowTables(ci_classes=CLASSES)
ON = FakeFlags(**{FF_FEATURE_SITE_ROTATION_ATTESTATION: True})
BOTH = FakeFlags(**{FF_FEATURE_SITE_ROTATION_ATTESTATION: True, FF_FEATURE_SERVICENOW_HAM: True})
HAM_ONLY = FakeFlags(**{FF_FEATURE_SERVICENOW_HAM: True})

PLACED_SERVER = dict(
    SERVER,
    **row(
        operational_status=field("1", "Operational"),
        location=field("l1", "London DC1"),
        rack=field("rk1", "Rack 12"),
        correlation_id="vm-42",
    ),
)
ESX = row(
    sys_id="e1",
    sys_class_name="cmdb_ci_esx_server",
    name="esx01",
    fqdn="ESX01.example.com",
    correlation_id="host-123",
    object_id="domain-c7",
    vm_inst_id="datacenter-3",
    operational_status=field("4", "DR Standby"),
    chassis=field("ch1", "Chassis 4"),
)
RACK = row(
    sys_id="k9",
    sys_class_name="cmdb_ci_rack",
    name="Rack 12",
    fqdn="rack12.example.com",
    operational_status=field("9", "Unheard of"),
)
PLACED_APP = dict(
    APP, **row(operational_status=field("2", "Non-Operational"), location=field("l2", "Dublin"))
)
IN_RACK = "In Rack::Rack contains"
ADDED_TYPES = (
    ("Virtualized by::Virtualizes", "RUNS_ON"),
    ("Registered on::Has registered", "REALIZES"),
    ("Instantiates::Instantiated by", "REALIZES"),
    ("Members::Member of", "CONTAINS"),
    (IN_RACK, "CONTAINS"),
    ("Rack::Racked in", "CONTAINS"),
)


def placed_rows() -> Dict[str, List[Dict[str, Any]]]:
    rows = table_rows()
    rows.pop("u_tbm")
    rows["cmdb_ci_business_app"] = [PLACED_APP]
    rows["cmdb_ci_server"] = [PLACED_SERVER]
    rows["cmdb_ci_linux_server"] = [PLACED_SERVER]
    rows["cmdb_ci_esx_server"] = [ESX]
    rows["cmdb_ci_rack"] = [RACK]
    rows["cmdb_rel_ci"] = [
        row(sys_id="r0", parent="c1", child="a1", type=field("t", "Runs on::Runs")),
        *(
            row(sys_id=f"r{n}", parent="e1", child="c1", type=field("t", name))
            for n, (name, _) in enumerate(ADDED_TYPES, start=1)
        ),
    ]
    return rows


def read(
    api: FakeTableApi, flags: Optional[FakeFlags], tables: ServiceNowTables = TABLES
) -> Dict[str, Any]:
    http: MagicMock = session(api)
    snow = ServiceNowConnector(http, INSTANCE, tables, flags=flags)
    return {node.id: node for node in snow.resource_tree_from(snow.fetch_data())}


def asked(api: FakeTableApi, table: str) -> List[str]:
    request = next(r for r in api.requests if r["table"] == table)
    return str(request["sysparm_fields"]).split(",")


class TestOff(ConfigSandbox):
    def test_the_requests_and_the_tree_are_the_ones_before(self) -> None:
        for flags in (None, FakeFlags()):
            with self.subTest(flags=flags):
                api, plain = FakeTableApi(placed_rows()), FakeTableApi(placed_rows())
                off = read(api, flags)
                before = read(plain, None)
                self.assertEqual(api.requests, plain.requests)
                self.assertEqual(off, before)
                self.assertEqual(asked(api, "cmdb_ci_esx_server"), list(records.CI_FIELDS))
                self.assertEqual(
                    asked(api, "cmdb_ci_business_app"), list(records.BUSINESS_APP_FIELDS)
                )
                types = next(r for r in api.requests if r["table"] == "cmdb_rel_ci")
                self.assertEqual(
                    types["sysparm_query"].split("^")[0],
                    "type.nameIN" + ",".join(servicenow_vocabulary.RELATIONSHIP_TYPES),
                )

    def test_no_record_says_where_it_is_active_and_no_added_shape_binds(self) -> None:
        tree = read(FakeTableApi(placed_rows()), None)
        for node in tree.values():
            for name in ("active_state", "hosting_site", "hosting_unit"):
                self.assertNotIn(name, node.extra_fields)
        esx = tree[record_node_id("e1")].extra_fields
        self.assertNotIn("runtime_bindings", esx)
        self.assertNotIn("cmdb_relationships", esx)


class TestOn(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        self.api = FakeTableApi(placed_rows())
        self.tree = read(self.api, ON)

    def test_no_request_is_added_and_the_ones_made_name_the_added_fields(self) -> None:
        plain = FakeTableApi(placed_rows())
        read(plain, None)
        self.assertEqual(
            [r["table"] for r in self.api.requests], [r["table"] for r in plain.requests]
        )
        self.assertEqual(
            asked(self.api, "cmdb_ci_esx_server"),
            [*records.CI_FIELDS, "state", "ha_role", "u_ha_role", "rack", "u_rack", "chassis"],
        )
        self.assertEqual(
            asked(self.api, "cmdb_ci_business_app"),
            [*records.BUSINESS_APP_FIELDS, "operational_status", "location"],
        )
        self.assertEqual(asked(self.api, "sn_tech_product"), list(records.TECH_PRODUCT_FIELDS))

    def test_an_item_says_whether_and_where_it_is_active(self) -> None:
        server = self.tree[record_node_id("c1")].extra_fields
        self.assertEqual(
            (server["active_state"], server["hosting_site"], server["hosting_unit"]),
            ("ACTIVE", "London DC1", "Rack 12"),
        )
        # The stored status is the value it always was.
        self.assertEqual(server["operational_status"], "1")
        esx = self.tree[record_node_id("e1")].extra_fields
        self.assertEqual((esx["active_state"], esx["hosting_unit"]), ("STANDBY", "Chassis 4"))
        self.assertNotIn("hosting_site", esx)
        self.assertEqual(self.tree[record_node_id("k9")].extra_fields["active_state"], "UNKNOWN")

    def test_a_business_application_says_whether_and_where_it_is_active(self) -> None:
        app = self.tree[record_node_id("a1")].extra_fields
        self.assertEqual((app["active_state"], app["hosting_site"]), ("STOPPED", "Dublin"))
        self.assertNotIn("hosting_unit", app)

    def test_a_role_in_a_pair_makes_an_operational_item_a_standby(self) -> None:
        for name in ("ha_role", "u_ha_role"):
            for role in ("standby", "Passive", "DR"):
                with self.subTest(name=name, role=role):
                    record = dict(PLACED_SERVER, **row(**{name: role}))
                    fields = records.ci_fields(record, "cmdb_ci_linux_server", (), True)
                    self.assertEqual(fields["active_state"], "STANDBY")
        primary = dict(PLACED_SERVER, **row(ha_role="primary"))
        self.assertEqual(
            records.ci_fields(primary, "cmdb_ci_linux_server", (), True)["active_state"], "ACTIVE"
        )

    def test_a_vcenter_host_cluster_or_datacenter_identifier_binds(self) -> None:
        esx = self.tree[record_node_id("e1")].extra_fields
        self.assertEqual(
            esx["runtime_bindings"],
            [
                "vmware|domain-c7",
                "vmware|datacenter-3",
                "vmware|host-123",
                "ansible|esx01.example.com",
            ],
        )
        server = self.tree[record_node_id("c1")].extra_fields
        self.assertIn("vmware|vm-42", server["runtime_bindings"])
        for value in ("host-", "host-12a", "domain-7", "datacenter-", "resgroup-9"):
            self.assertIsNone(servicenow_vocabulary.runtime_binding(value, True), value)

    def test_a_rack_is_never_bound_by_its_name(self) -> None:
        self.assertNotIn("runtime_bindings", self.tree[record_node_id("k9")].extra_fields)

    def test_the_added_relationship_types_are_read_and_the_old_keep_their_meaning(self) -> None:
        types = next(r for r in self.api.requests if r["table"] == "cmdb_rel_ci")
        named = types["sysparm_query"].split("^")[0][len("type.nameIN") :].split(",")
        self.assertEqual(
            named, [*servicenow_vocabulary.RELATIONSHIP_TYPES, *(name for name, _ in ADDED_TYPES)]
        )
        esx = self.tree[record_node_id("e1")].extra_fields
        self.assertEqual(
            sorted(kind for _, kind in esx["cmdb_relationships"]),
            sorted(kind for name, kind in ADDED_TYPES if name != IN_RACK),
        )
        server = self.tree[record_node_id("c1")].extra_fields
        self.assertEqual(
            server["cmdb_relationships"],
            [[record_node_id("a1"), "RUNS_ON"], [record_node_id("e1"), "CONTAINS"]],
        )

    def test_the_rack_contains_the_item_whichever_end_states_it(self) -> None:
        for name, parent, child in (
            (IN_RACK, "c1", "k9"),
            ("Rack::Racked in", "k9", "c1"),
        ):
            with self.subTest(name=name):
                rows = placed_rows()
                rows["cmdb_rel_ci"] = [
                    row(sys_id="r1", parent=parent, child=child, type=field("t", name))
                ]
                tree = read(FakeTableApi(rows), ON)
                self.assertEqual(
                    tree[record_node_id("k9")].extra_fields["cmdb_relationships"],
                    [[record_node_id("c1"), "CONTAINS"]],
                )
                self.assertNotIn("cmdb_relationships", tree[record_node_id("c1")].extra_fields)


class TestHardwareAssets(ConfigSandbox):
    """The asset's location and rack, read only with both flags on."""

    @staticmethod
    def rows(**item: Any) -> Dict[str, List[Dict[str, Any]]]:
        rows = ham_rows()
        placed = dict(ASSET, **row(location=field("l9", "Paris DC2"), u_rack=field("u1", "R-7")))
        rows["alm_hardware"] = [placed, *rows["alm_hardware"][1:]]
        if item:
            server = dict(rows["cmdb_ci_linux_server"][0], **row(**item))
            rows["cmdb_ci_linux_server"] = [server]
            rows["cmdb_ci_server"] = [server]
        return rows

    def test_only_both_flags_name_the_asset_s_location_and_rack(self) -> None:
        for flags, expected in (
            (HAM_ONLY, list(ASSET_FIELDS)),
            (BOTH, [*ASSET_FIELDS, *ASSET_PLACEMENT_FIELDS]),
        ):
            api = FakeTableApi(self.rows())
            read(api, flags, HAM_TABLES)
            self.assertEqual(asked(api, "alm_hardware"), expected)
        self.assertEqual(ASSET_PLACEMENT_FIELDS, ("location", "rack", "u_rack"))

    def test_an_item_without_a_site_takes_its_asset_s(self) -> None:
        fields = read(FakeTableApi(self.rows()), BOTH, HAM_TABLES)[
            record_node_id("c1")
        ].extra_fields
        self.assertEqual((fields["hosting_site"], fields["hosting_unit"]), ("Paris DC2", "R-7"))

    def test_an_item_s_own_site_and_rack_are_never_replaced(self) -> None:
        rows = self.rows(location=field("l1", "London DC1"), rack=field("rk1", "Rack 12"))
        fields = read(FakeTableApi(rows), BOTH, HAM_TABLES)[record_node_id("c1")].extra_fields
        self.assertEqual(
            (fields["hosting_site"], fields["hosting_unit"]), ("London DC1", "Rack 12")
        )

    def test_with_hardware_alone_an_asset_places_nothing(self) -> None:
        fields = read(FakeTableApi(self.rows()), HAM_ONLY, HAM_TABLES)[
            record_node_id("c1")
        ].extra_fields
        self.assertNotIn("hosting_site", fields)
        self.assertNotIn("active_state", fields)

    def test_without_the_hardware_flag_the_feature_still_reads_the_item(self) -> None:
        api = FakeTableApi(self.rows(location=field("l1", "London DC1")))
        fields = read(api, ON, HAM_TABLES)[record_node_id("c1")].extra_fields
        self.assertEqual(fields["hosting_site"], "London DC1")
        self.assertNotIn("alm_hardware", {r["table"] for r in api.requests})
