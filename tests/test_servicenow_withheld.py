"""What a ServiceNow read says it may lack when ServiceNow held rows back
(ADR 0085): the types of each table, the types a class table may have held, and
what is still known to be gone."""

import unittest
from typing import Any, Dict, FrozenSet, List, Optional, Sequence
from unittest.mock import patch

from _testsupport import FakeFlags
from test_connector_servicenow import (
    INSTANCE,
    TABLES,
    FakeTableApi,
    field,
    row,
    session,
    table_rows,
)
from test_connector_servicenow_ai import ai_rows
from test_connector_servicenow_business import CAPABILITY, STAGE, STREAM, BusinessApi, business_rows
from test_connector_servicenow_ham import ham_rows
from test_connector_servicenow_sam import sam_rows

from ardoq_sync import csdm
from ardoq_sync.connectors.contract import ReadReport, UntoldTypes
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.connectors.servicenow_names import (
    DISCOVERED_SOFTWARE_TYPE,
    load_discovery_columns,
)
from ardoq_sync.connectors.servicenow_records import FORMER_NAME_KEY
from ardoq_sync.connectors.servicenow_withheld import (
    held_back_types,
    software_tables,
    withheld_cause,
)
from ardoq_sync.setting_parsers import (
    ServiceNowBusinessTables,
    ServiceNowTables,
    ServiceNowVrTables,
)
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_ENTRIO_NAME_NORMALISATION,
    FF_FEATURE_SERVICENOW_AI_CONTROL_TOWER,
    FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE,
    FF_FEATURE_SERVICENOW_HAM,
    FF_FEATURE_SERVICENOW_SAM,
)

SERVER, LINUX = TABLES.ci_classes
DISCOVERY = load_discovery_columns().table
Rows = Dict[str, List[Dict[str, Any]]]
ALL_ON = FakeFlags(
    **{
        FF_FEATURE_ENTRIO_NAME_NORMALISATION: True,
        FF_FEATURE_SERVICENOW_AI_CONTROL_TOWER: True,
        FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE: True,
        FF_FEATURE_SERVICENOW_HAM: True,
        FF_FEATURE_SERVICENOW_SAM: True,
    }
)


def every_layer() -> Rows:
    """The rows every layer's own tests read, and one discovery model."""
    rows: Rows = {}
    for layer in (table_rows(), ai_rows(), ham_rows(), sam_rows(), business_rows()):
        for table, found in layer.items():
            held = {r["sys_id"]["value"]: r for r in (*rows.get(table, []), *found)}
            rows[table] = list(held.values())
    columns = load_discovery_columns()
    rows[DISCOVERY] = [row(sys_id="dm1", **{columns.publisher: "Acme", columns.product: "Editor"})]
    return rows


def report_of(
    rows: Rows,
    hidden: Sequence[str] = (),
    flags: Optional[FakeFlags] = ALL_ON,
    tables: ServiceNowTables = TABLES,
) -> ReadReport:
    api = BusinessApi(rows)
    api.hidden_ids.update(hidden)
    source = ServiceNowConnector(session(api), INSTANCE, tables, flags=flags)
    source.fetch_data()
    return source.read_report()


class TestEachLayer(unittest.TestCase):
    """A row held back from the table of a layer leaves its types unread."""

    PRODUCTS = frozenset({csdm.TECHNOLOGY_PRODUCT_TYPE, csdm.SAAS_SUBSCRIPTION_TYPE})
    BY_TABLE: Dict[str, FrozenSet[str]] = {
        TABLES.business_apps: frozenset({csdm.BUSINESS_APPLICATION_TYPE}),
        TABLES.tech_products: PRODUCTS,
        TABLES.sam.models[0]: PRODUCTS,
        TABLES.sam.subscriptions[0]: frozenset({csdm.SAAS_SUBSCRIPTION_TYPE}),
        TABLES.sam.entitlements[0]: frozenset({csdm.SOFTWARE_ENTITLEMENT_TYPE}),
        TABLES.ham.models[0]: frozenset({csdm.HARDWARE_PRODUCT_MODEL_TYPE}),
        TABLES.ham.assets[0]: frozenset({csdm.HARDWARE_ASSET_TYPE}),
        CAPABILITY: frozenset({csdm.BUSINESS_CAPABILITY_CLASS}),
        STREAM: frozenset({csdm.VALUE_STREAM_TYPE}),
        STAGE: frozenset({csdm.VALUE_STREAM_STAGE_TYPE}),
        DISCOVERY: frozenset({DISCOVERED_SOFTWARE_TYPE}),
        **{t: frozenset({csdm.AI_PRODUCT_MODEL_TYPE}) for t in TABLES.ai_product_models},
        **{t: frozenset({csdm.AI_DIGITAL_ASSET_TYPE}) for t in TABLES.ai_digital_assets},
    }

    def test_a_read_that_was_given_every_row_lacks_nothing(self) -> None:
        report = report_of(every_layer())
        self.assertEqual(report.unread_resource_types, frozenset())
        self.assertEqual(dict(report.unread_causes), {})
        self.assertIsNone(report.untold_types)
        self.assertFalse(report.held_back)

    def test_one_row_held_back_leaves_the_types_of_its_table_unread(self) -> None:
        for table, kinds in self.BY_TABLE.items():
            rows = every_layer()
            extra = row(sys_id="zz-held", sys_class_name=field(table), name="Held back")
            rows[table] = [*rows.get(table, []), extra]
            with self.subTest(table=table):
                report = report_of(rows, hidden=("zz-held",))
                self.assertEqual(report.unread_resource_types, kinds)
                self.assertIsNone(report.untold_types)
                self.assertEqual(
                    dict(report.unread_causes),
                    {
                        kind: f"not every row of {table} is known to have been given"
                        for kind in kinds
                    },
                )

    def test_a_table_that_gives_no_record_leaves_no_type_unread(self) -> None:
        """Dog-tags, relations, installs and life cycles say something of a record
        and are none."""
        rows = every_layer()
        for table in (
            TABLES.key_values,
            TABLES.relationships,
            TABLES.sam.lifecycles[0],
            TABLES.sam.results[0],
            TABLES.ham.lifecycles[0],
            TABLES.ham.contracts[0],
        ):
            held = dict(rows, **{table: [*rows.get(table, []), row(sys_id="zz-held", type="none")]})
            with self.subTest(table=table):
                report = report_of(held, hidden=("zz-held",))
                self.assertEqual(report.unread_resource_types, frozenset())
                self.assertIsNone(report.untold_types)

    def test_the_next_read_says_its_own(self) -> None:
        api = FakeTableApi(table_rows())
        api.hidden_ids.add("a1")
        source = ServiceNowConnector(session(api), INSTANCE, TABLES)
        source.fetch_data()
        self.assertTrue(source.read_report().unread_resource_types)
        api.hidden_ids.clear()
        source.fetch_data()
        self.assertEqual(source.read_report().unread_resource_types, frozenset())
        self.assertEqual(dict(source.read_report().unread_causes), {})


class TestAClassTable(unittest.TestCase):
    """A class table also answers with the rows of the classes that extend it."""

    def test_the_type_of_the_row_held_back_is_not_known(self) -> None:
        rows = table_rows()
        rows[SERVER] = [
            *rows.get(SERVER, []),
            row(sys_id="zz-held", sys_class_name=field("cmdb_ci_unix_server"), name="Held"),
        ]
        report = report_of(rows, hidden=("zz-held",), flags=None)
        self.assertEqual(report.unread_resource_types, frozenset())
        assert report.untold_types is not None
        self.assertEqual(
            report.untold_types.cause, f"not every row of {SERVER} is known to have been given"
        )
        for kind in (SERVER, "cmdb_ci_unix_server", "cmdb_ci_never_seen", ""):
            self.assertTrue(report.may_lack(kind), kind)
        for kind in (LINUX, csdm.BUSINESS_APPLICATION_TYPE, csdm.HARDWARE_ASSET_TYPE):
            self.assertFalse(report.may_lack(kind), kind)

    def test_a_class_table_that_is_whole_rules_its_own_class_out(self) -> None:
        tables = ServiceNowTables(ci_classes=("cmdb_ci_service", "service_offering", LINUX))
        found = held_back_types(
            tables,
            {tables.business_apps, "cmdb_ci_service", "service_offering", LINUX},
            {"cmdb_ci_service"},
            ("Instance",),
        )
        assert found.untold is not None
        self.assertLessEqual(
            {
                LINUX,
                csdm.BUSINESS_OFFERING_TYPE,
                csdm.TECHNICAL_OFFERING_TYPE,
                csdm.ARCHITECTURE_DECISION_TYPE,
                "Instance",
            },
            found.untold.but_for,
        )
        self.assertNotIn("cmdb_ci_service", found.untold.but_for)

    def test_every_class_table_is_one_whichever_layer_reads_it(self) -> None:
        tables = ServiceNowTables(ci_classes=())
        for table in (*tables.ai_ci_classes, *tables.ham.ci_classes):
            with self.subTest(table=table):
                found = held_back_types(tables, {table}, {table})
                self.assertTrue(ReadReport(untold_types=found.untold).may_lack(table))

    def test_a_class_table_that_was_not_read_rules_nothing_out(self) -> None:
        """The hardware classes with their flag off: a server read through the
        table of its parent class has one of them as its type."""
        tables = ServiceNowTables(ci_classes=("cmdb_ci_computer",))
        found = held_back_types(tables, {"cmdb_ci_computer"}, {"cmdb_ci_computer"})
        assert found.untold is not None
        self.assertNotIn(tables.ham.ci_classes[0], found.untold.but_for)

    def test_both_types_of_an_offering_may_be_lacked(self) -> None:
        tables = ServiceNowTables(ci_classes=("service_offering",))
        found = held_back_types(tables, {"service_offering"}, {"service_offering"})
        report = ReadReport(untold_types=found.untold)
        self.assertTrue(report.may_lack(csdm.BUSINESS_OFFERING_TYPE))
        self.assertTrue(report.may_lack(csdm.TECHNICAL_OFFERING_TYPE))

    def test_a_capability_table_read_as_a_class_leaves_both_open(self) -> None:
        tables = ServiceNowTables(ci_classes=(CAPABILITY,))
        found = held_back_types(tables, {CAPABILITY}, {CAPABILITY})
        report = ReadReport(unread_resource_types=found.unread, untold_types=found.untold)
        self.assertTrue(report.may_lack(csdm.BUSINESS_CAPABILITY_CLASS))
        self.assertTrue(report.may_lack("u_cmdb_ci_capability_of_our_own"))

    def test_a_capability_read_as_an_item_is_of_a_class_like_any_other(self) -> None:
        """Its class has a table of the business layer, which is another table here
        or was not read at all."""
        own = ServiceNowBusinessTables(capabilities="u_capability")
        kind = csdm.BUSINESS_CAPABILITY_CLASS
        for tables, read, short, lacked in (
            (ServiceNowTables(ci_classes=(kind,), business=own), {kind}, kind, True),
            (ServiceNowTables(ci_classes=("cmdb_ci",)), {"cmdb_ci"}, "cmdb_ci", True),
            (ServiceNowTables(ci_classes=("cmdb_ci",)), {"cmdb_ci", kind}, "cmdb_ci", False),
        ):
            with self.subTest(classes=tables.ci_classes, read=sorted(read)):
                found = held_back_types(tables, read, {short})
                report = ReadReport(unread_resource_types=found.unread, untold_types=found.untold)
                self.assertEqual(report.may_lack(kind), lacked)


class TestCause(unittest.TestCase):
    def test_a_few_tables_are_named_and_the_rest_counted(self) -> None:
        for tables, named in (
            (["a"], "a"),
            (["a", "b", "c"], "a, b, c"),
            (["a", "b", "c", "d", "e"], "a, b, c and 2 more"),
        ):
            said = f"not every row of {named} is known to have been given"
            self.assertEqual(withheld_cause(tables), said)


class TestDiscoveredSoftware(unittest.TestCase):
    """The one read that goes on without its table."""

    def report(self, status: int, body: Any) -> ReadReport:
        api = BusinessApi(every_layer())
        api.failing[DISCOVERY] = (status, body)
        source = ServiceNowConnector(session(api), INSTANCE, TABLES, flags=ALL_ON)
        source.fetch_data()
        return source.read_report()

    def test_a_table_that_was_refused_is_unread_and_one_that_is_not_there_is_empty(self) -> None:
        refused = self.report(403, {"error": {"message": "User Not Authorized"}})
        self.assertEqual(refused.unread_resource_types, {DISCOVERED_SOFTWARE_TYPE})
        absent = self.report(400, {"error": {"message": f"Invalid table {DISCOVERY}"}})
        self.assertEqual(absent.unread_resource_types, frozenset())

    def test_models_past_the_bound_are_unread(self) -> None:
        columns = load_discovery_columns()
        rows = every_layer()
        rows[DISCOVERY] = [
            row(sys_id=f"dm{n}", **{columns.publisher: "Acme", columns.product: f"Tool {n}"})
            for n in range(3)
        ]
        for limit in ("MAX_DISCOVERY_MODELS", "MAX_DISCOVERED_TITLES"):
            for bound, unread in ((2, {DISCOVERED_SOFTWARE_TYPE}), (3, set[str]())):
                with (
                    self.subTest(limit=limit, bound=bound),
                    patch(f"ardoq_sync.connectors.servicenow_names.{limit}", bound),
                ):
                    self.assertEqual(report_of(rows).unread_resource_types, unread)


class TestSoftware(unittest.TestCase):
    def test_the_inputs_of_threat_intelligence(self) -> None:
        """Findings always; products only where installs that name them are read."""
        vr = ServiceNowVrTables(
            vulnerable_items=("vit",), app_vulnerable_items=("avit",), tasks=("vul",)
        )
        tables = TABLES._replace(vr=vr)
        installs, findings = tables.sam.installs, {"vit", "avit", "vul"}
        assert installs is not None
        self.assertEqual(software_tables(tables, set()), findings)
        self.assertEqual(
            software_tables(tables, {installs}),
            {*findings, installs, tables.tech_products, *tables.sam.models},
        )

    def test_a_product_held_back_leaves_an_install_without_its_name(self) -> None:
        for table in (TABLES.tech_products, TABLES.sam.models[0]):
            for flags, said in ((ALL_ON, True), (FakeFlags(), False)):
                rows = every_layer()
                rows[table] = [*rows.get(table, []), row(sys_id="zz-held", name="Held back")]
                with self.subTest(table=table, said=said):
                    report = report_of(rows, hidden=("zz-held",), flags=flags)
                    self.assertIs(report.software_held_back, said)

    def test_a_short_table_of_installs_is_said_and_one_of_records_is_not(self) -> None:
        installs = TABLES.sam.installs
        assert installs is not None
        for table, said in ((installs, True), (TABLES.business_apps, False)):
            rows = every_layer()
            extra = row(sys_id="zz-held", sys_class_name=field(table), name="Held back")
            rows[table] = [*rows.get(table, []), extra]
            with self.subTest(table=table):
                self.assertIs(report_of(rows, hidden=("zz-held",)).software_held_back, said)
                self.assertFalse(report_of(rows).software_held_back)


class TestMayLack(unittest.TestCase):
    def asked(self, report: ReadReport) -> List[bool]:
        return [report.may_lack(kind) for kind in ("a", "b", "", None)]

    def test_what_a_report_may_lack(self) -> None:
        a = frozenset({"a"})
        for report, expected in (
            (ReadReport(), [False, False, False, False]),
            (ReadReport(unread_resource_types=a), [True, False, False, True]),
            (
                ReadReport(unread_resource_types_by_root={"r1": a, "r2": frozenset()}),
                [True, False, False, True],
            ),
            (
                ReadReport(unread_resource_types_by_root={"r1": frozenset()}),
                [False, False, False, False],
            ),
            (
                ReadReport(untold_types=UntoldTypes(frozenset({"b"}), "why")),
                [True, False, True, True],
            ),
            (ReadReport(untyped_resources=1), [True, True, True, True]),
            # No tree listed it whole, so it is unread everywhere.
            (
                ReadReport(unread_resource_types_by_root={"r1": a, "r2": a | {"b"}}),
                [True, True, False, True],
            ),
        ):
            with self.subTest(report=report):
                self.assertEqual(self.asked(report), expected)
                by_root = report.unread_resource_types_by_root
                if all(by_root.values()) and by_root:
                    self.assertEqual(
                        [report.may_lack_everywhere(kind) for kind in ("a", "b", "", None)],
                        [True, False, False, True],
                    )
                    continue
                in_part = bool(by_root)
                self.assertEqual(
                    [report.may_lack_everywhere(kind) for kind in ("a", "b", "", None)],
                    [False] * 4 if in_part else expected,
                )

    def test_the_case_of_a_type_counts_only_where_the_source_sets_one(self) -> None:
        for folds in (True, False):
            in_part = ReadReport(
                unread_resource_types_by_root={"r1": frozenset({"A"}), "r2": frozenset()},
                case_insensitive_types=folds,
            )
            self.assertIs(in_part.may_lack("a"), folds)
            self.assertFalse(in_part.may_lack_everywhere("A"))
            report = ReadReport(
                unread_resource_types=frozenset({"Microsoft.Web/Sites"}),
                case_insensitive_types=folds,
            )
            self.assertIs(report.may_lack("microsoft.web/sites"), folds)


class TestWhatIsRead(unittest.TestCase):
    def test_a_row_held_back_changes_no_record_of_the_others(self) -> None:
        """What was given is what is read: only what is said of the rest differs."""
        rows = every_layer()
        without = {t: [r for r in f if r["sys_id"]["value"] != "c1"] for t, f in rows.items()}
        read: List[Any] = []
        for held, hidden in ((rows, "c1"), (without, "")):
            api = BusinessApi(held)
            api.hidden_ids.add(hidden)
            source = ServiceNowConnector(session(api), INSTANCE, TABLES, flags=ALL_ON)
            read.append(source.fetch_data())
        self.assertEqual(read[0], read[1])
        self.assertFalse([r for r in read[0] if FORMER_NAME_KEY in r])


if __name__ == "__main__":
    unittest.main()
