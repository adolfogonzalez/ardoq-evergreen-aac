"""ServiceNow business architecture through the connector (ADR 0046): capabilities
enriched in place with their level, parent and delivery model, value streams and
their stages added, the capabilities that enable a stage, and an instance that
lacks a table or a column.

The rows are shaped as a developer instance answered them on 2026-12-18: every
field a value with its display value, a reference's display value the name of
the record it names, the instance's own level column counting from zero, and a
table it does not have answered with status 400 and ``Invalid table``.
"""

from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from _testsupport import ConfigSandbox, FakeFlags, FakeResponse
from test_connector_servicenow import INSTANCE, FakeTableApi, field, row, session, table_rows

from ardoq_sync import csdm
from ardoq_sync.connectors import servicenow_business as business
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.connectors.servicenow_records import APPS, MissingTableError, names_missing_table
from ardoq_sync.models import ResourceNode
from ardoq_sync.servicenow_vocabulary import record_node_id
from ardoq_sync.setting_parsers import (
    SERVICENOW_BUSINESS_COLUMNS,
    ServiceNowBusinessTables,
    ServiceNowTables,
    servicenow_tables,
)
from ardoq_sync.settings_sources import EnvironmentSettings
from ardoq_sync.utils.bounded_lists import joined_within, without_more
from ardoq_sync.utils.exceptions import APIError, IntegrationError
from ardoq_sync.utils.flag_keys import FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE

CAPABILITY = "cmdb_ci_business_capability"
STREAM = "u_cmdb_ci_value_stream"
STAGE = "u_cmdb_ci_value_stream_stage"
ENABLES = field("t9", "Enabled by::Enables")
CI_CLASSES = ("cmdb_ci_server", "cmdb_ci_linux_server", CAPABILITY)
TABLES = ServiceNowTables(ci_classes=CI_CLASSES)
ON = FakeFlags(**{FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE: True})


def capability(
    sys_id: str, name: str, parent: Optional[str] = None, **fields: Any
) -> Dict[str, Any]:
    values: Dict[str, Any] = {
        "sys_class_name": field(CAPABILITY, "Business Capability"),
        "name": name,
        # The instance computes this, counting from zero; the reader does not use it.
        "hierarchy_level": "0",
    }
    # As the instance answers: a capability at the top has the column, empty.
    values["parent"] = field(parent, f"name of {parent}") if parent else field("")
    values.update(fields)
    return row(sys_id=sys_id, **values)


def stream(sys_id: str, name: str, **fields: Any) -> Dict[str, Any]:
    return row(sys_id=sys_id, sys_class_name=field(STREAM, "Value Stream"), name=name, **fields)


def stage(
    sys_id: str, name: str, of: Optional[str], sequence: Any, **fields: Any
) -> Dict[str, Any]:
    values: Dict[str, Any] = {"u_sequence": sequence, **fields}
    if of:
        values["u_value_stream"] = field(of, "Syndicated Financing")
    return row(
        sys_id=sys_id, sys_class_name=field(STAGE, "Value Stream Stage"), name=name, **values
    )


def business_rows() -> Dict[str, List[Dict[str, Any]]]:
    rows = table_rows()
    rows[CAPABILITY] = [
        capability(
            "cap1",
            "Corporate Lending & Credit",
            correlation_id="CAP-02",
            short_description="Extending and servicing credit.",
            u_delivery_model="In-House",
            u_executing_entities="Apex Bank NY; Apex Bank EU",
        ),
        capability(
            "cap2",
            "Leveraged Finance",
            "cap1",
            correlation_id="CAP-02.03",
            u_delivery_model="Joint Execution",
            u_executing_entities="Apex Bank NY; Partner IB / JV",
        ),
        capability(
            "cap3",
            "Leveraged Underwriting & Commitment",
            "cap2",
            correlation_id="CAP-02.03.02",
            u_delivery_model="Joint Execution",
        ),
        capability("cap4", "Customer Onboarding"),
    ]
    rows[STREAM] = [
        stream(
            "vs1",
            "Syndicated Financing",
            correlation_id="VS-02",
            short_description="Arranging and servicing loans.",
            u_trigger_event="A sponsor asks for financing.",
            u_value_delivered="The facility is funded.",
            u_client_segment="Financial Sponsors",
            u_stream_type="Client-Triggered",
        ),
        stream("vs2", "Onboarding"),
    ]
    rows[STAGE] = [
        stage(
            "st1",
            "Underwrite & Syndicate",
            "vs1",
            "4",
            correlation_id="VS-02.04",
            u_execution_type="Joint Alliance / Partner Handoff",
            u_participating_entities="Apex Bank NY; Partner IB",
        ),
        stage("st2", "Originate", "vs1", "1", correlation_id="VS-02.01"),
        stage("st3", "Loose", None, "many"),
    ]
    rows["cmdb_rel_ci"] = [
        *rows["cmdb_rel_ci"],
        row(sys_id="e1", parent="st1", child="cap3", type=ENABLES),
        row(sys_id="e2", parent="st1", child="cap2", type=ENABLES),
        # Twice, to a record that is no capability, and of another type.
        row(sys_id="e3", parent="st1", child="cap3", type=ENABLES),
        row(sys_id="e4", parent="st1", child="a1", type=ENABLES),
        row(sys_id="e5", parent="st2", child="cap1", type=field("t", "Depends on::Used by")),
        # The CMDB relates the old capability to an application.
        row(sys_id="e6", parent="cap4", child="a1", type=field("t", "Depends on::Used by")),
    ]
    return rows


BUSINESS_COLUMN_NAMES = frozenset(
    {
        "capability_id",
        "capability_parent",
        "client_segment",
        "delivery_model",
        "executing_entities",
        "execution_type",
        "participating_entities",
        "stage_id",
        "stage_sequence",
        "stage_value_stream",
        "stream_type",
        "trigger_event",
        "value_delivered",
        "value_stream_id",
    }
)


class BusinessApi(FakeTableApi):
    """A Table API that answers a table the instance lacks as ServiceNow does, a
    table in ``failing`` with the status and body given, and a ``type.name=``
    query with the rows of that type only."""

    def __init__(self, tables: Dict[str, List[Dict[str, Any]]]) -> None:
        super().__init__(tables)
        self.missing: Set[str] = set()
        # The instance matches a relationship type's name whatever its case.
        self.fold_case = True
        self.failing: Dict[str, Tuple[int, Any]] = {}

    def get(self, url: str, params: Mapping[str, str], **kwargs: Any) -> FakeResponse:
        table = url.rsplit("/", 1)[1]
        if table in self.missing or table in self.failing:
            self.requests.append({"table": table, **params, **kwargs})
            error = {"message": f"Invalid table {table}", "detail": None}
            return FakeResponse(*self.failing.get(table, (400, {"error": error})))
        clauses = params["sysparm_query"].split("^")
        wanted = [c[len("type.name=") :] for c in clauses if c.startswith("type.name=")]
        if not wanted:
            return super().get(url, params, **kwargs)
        names = [w.casefold() if self.fold_case else w for w in wanted]
        kept = [
            r
            for r in self.tables.get(table, [])
            if (
                r["type"]["display_value"].casefold()
                if self.fold_case
                else r["type"]["display_value"]
            )
            in names
        ]
        self.requests.append({"table": table, **params, **kwargs})
        return FakeTableApi(dict(self.tables, **{table: kept})).get(url, params, **kwargs)


class BusinessCase(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        self.api = BusinessApi(business_rows())

    def read(
        self, flags: Optional[FakeFlags] = ON, tables: ServiceNowTables = TABLES
    ) -> Dict[str, ResourceNode]:
        snow = ServiceNowConnector(session(self.api), INSTANCE, tables, flags=flags)
        self.tree = {node.id: node for node in snow.resource_tree_from(snow.fetch_data())}
        return self.tree

    def fields(self, sys_id: str) -> Dict[str, Any]:
        return self.tree[record_node_id(sys_id)].extra_fields

    def links(self, sys_id: str) -> List[List[str]]:
        return sorted(self.fields(sys_id).get("cmdb_relationships", []))


class TestFlag(BusinessCase):
    def test_off_requests_nothing_more_and_builds_the_same_tree(self) -> None:
        rows = business_rows()
        for table in (STREAM, STAGE):
            del rows[table]
        plain = BusinessApi(rows)
        before = ServiceNowConnector(session(plain), INSTANCE, TABLES, flags=None)
        expected = {node.id: node for node in before.resource_tree_from(before.fetch_data())}
        self.assertEqual(self.read(FakeFlags()), expected)
        self.assertEqual(self.api.requests, plain.requests)
        tables = {request["table"] for request in self.api.requests}
        self.assertFalse(tables & {STREAM, STAGE})
        self.assertNotIn(business.CAPABILITY_LEVEL, self.fields("cap1"))

    def test_on_reads_three_tables_and_one_relationship_type(self) -> None:
        self.read()
        on = [request for request in self.api.requests]
        self.read(FakeFlags())
        off = len(self.api.requests) - len(on)
        added = on[off:]
        self.assertEqual(
            {request["table"] for request in added}, {CAPABILITY, STREAM, STAGE, "cmdb_rel_ci"}
        )
        queries = [r["sysparm_query"] for r in added if r["table"] == "cmdb_rel_ci"]
        self.assertTrue(all(q.startswith("type.name=Enabled by::Enables^") for q in queries))
        for request in added:
            self.assertFalse(request["allow_redirects"])


class TestCapabilities(BusinessCase):
    def test_a_capability_is_enriched_in_place_and_never_added_twice(self) -> None:
        tree = self.read()
        capabilities = [n for n in tree.values() if n.resource_type == CAPABILITY]
        self.assertEqual(
            sorted(n.name for n in capabilities),
            sorted(
                [
                    "Corporate Lending & Credit",
                    "Leveraged Finance",
                    "Leveraged Underwriting & Commitment",
                    "Customer Onboarding",
                ]
            ),
        )
        fields = self.fields("cap3")
        self.assertEqual(fields["csdm_class"], csdm.BUSINESS_CAPABILITY)
        self.assertEqual(fields[business.CAPABILITY_ID], "CAP-02.03.02")
        self.assertEqual(fields[business.DELIVERY_MODEL], "Joint Execution")
        self.assertEqual(fields[business.CAPABILITY_PARENT], "name of cap2")
        self.assertNotIn(business.EXECUTING_ENTITIES, fields)
        self.assertEqual(
            self.fields("cap2")[business.EXECUTING_ENTITIES], "Apex Bank NY; Partner IB / JV"
        )
        self.assertEqual(
            self.fields("cap1")[business.BUSINESS_DESCRIPTION], "Extending and servicing credit."
        )

    def test_the_level_is_counted_from_the_parents_and_starts_at_one(self) -> None:
        self.read()
        levels = {
            sid: self.fields(sid)[business.CAPABILITY_LEVEL]
            for sid in ("cap1", "cap2", "cap3", "cap4")
        }
        self.assertEqual(levels, {"cap1": "L1", "cap2": "L2", "cap3": "L3", "cap4": "L1"})

    def test_a_parent_contains_its_children(self) -> None:
        self.read()
        self.assertIn([record_node_id("cap2"), "CONTAINS"], self.links("cap1"))
        self.assertIn([record_node_id("cap3"), "CONTAINS"], self.links("cap2"))
        self.assertIn(record_node_id("cap2"), self.tree[record_node_id("cap1")].connections)

    def test_a_capability_counts_its_stages_streams_and_applications(self) -> None:
        self.read()
        self.assertEqual(self.fields("cap3")[business.CAPABILITY_STAGES], 1)
        self.assertEqual(
            self.fields("cap3")[business.CAPABILITY_VALUE_STREAMS], "Syndicated Financing"
        )
        self.assertEqual(self.fields("cap1")[business.CAPABILITY_STAGES], 0)
        self.assertNotIn(business.CAPABILITY_VALUE_STREAMS, self.fields("cap1"))
        self.assertEqual(self.fields("cap4")[business.CAPABILITY_APPLICATIONS], 1)
        self.assertEqual(self.fields("cap3")[business.CAPABILITY_APPLICATIONS], 0)

    def test_a_capability_names_no_more_value_streams_than_are_kept(self) -> None:
        rows = business_rows()
        names = [f"S{number:02d}" for number in range(business.MAX_NAMES + 4)]
        for number, name in enumerate(names):
            rows[STREAM].append(stream(f"vsy{number}", name))
            rows[STAGE].append(stage(f"sty{number}", f"Stage {number}", f"vsy{number}", "1"))
            rows["cmdb_rel_ci"].append(
                row(sys_id=f"ey{number}", parent=f"sty{number}", child="cap3", type=ENABLES)
            )
        self.api = BusinessApi(rows)
        self.read()
        self.assertEqual(
            self.fields("cap3")[business.CAPABILITY_VALUE_STREAMS],
            ", ".join(names[: business.MAX_NAMES]) + " ... and 5 more",
        )

    def test_a_capability_s_value_streams_are_cut_between_two_names(self) -> None:
        # ADR 0067: a list longer than the field keeps whole names only, and
        # ends with the count of those it left out.
        rows = business_rows()
        names = [f"Financing stream {number:02d} of the group's lending" for number in range(14)]
        for number, name in enumerate(names):
            rows[STREAM].append(stream(f"vsx{number}", name))
            rows[STAGE].append(stage(f"stx{number}", f"Stage {number}", f"vsx{number}", "1"))
            rows["cmdb_rel_ci"].append(
                row(sys_id=f"ex{number}", parent=f"stx{number}", child="cap3", type=ENABLES)
            )
        self.api = BusinessApi(rows)
        self.read()
        every = sorted([*names, "Syndicated Financing"])
        text = self.fields("cap3")[business.CAPABILITY_VALUE_STREAMS]
        self.assertEqual(text, joined_within(every, business.MAX_TEXT_LENGTH))
        listed, count = without_more(text)
        kept = listed.split(", ")
        self.assertEqual(kept, every[: len(kept)])
        self.assertEqual(count, f" ... and {len(every) - len(kept)} more")
        self.assertLess(len(kept), len(every))
        self.assertLessEqual(len(text), business.MAX_TEXT_LENGTH)
        self.assertEqual(self.fields("cap3")[business.CAPABILITY_STAGES], 15)

    def test_a_description_is_cut_between_two_words(self) -> None:
        rows = business_rows()
        long = "Arranging and servicing loans for sponsors. " * 20
        rows[STREAM].append(
            stream("vs9", "Lending", short_description=long, correlation_id="V" * 80)
        )
        self.api = BusinessApi(rows)
        self.read()
        kept = self.fields("vs9")[business.BUSINESS_DESCRIPTION]
        self.assertEqual(kept, long[: business.MAX_TEXT_LENGTH].rsplit(" ", 1)[0])
        # An identifier is one word: it is cut where its limit falls, as before.
        self.assertEqual(self.fields("vs9")[business.VALUE_STREAM_ID], "V" * business.MAX_ID_LENGTH)

    def test_a_capability_no_class_table_returned_is_added_once(self) -> None:
        tables = TABLES._replace(ci_classes=("cmdb_ci_server", "cmdb_ci_linux_server"))
        tree = self.read(tables=tables)
        node = tree[record_node_id("cap2")]
        self.assertEqual(node.resource_type, CAPABILITY)
        self.assertEqual(node.extra_fields["csdm_class"], csdm.BUSINESS_CAPABILITY)
        self.assertEqual(node.extra_fields[business.CAPABILITY_LEVEL], "L2")
        self.assertEqual(len(tree), len({node.id for node in tree.values()}))

    def test_a_loop_or_a_missing_parent_gives_no_wrong_level(self) -> None:
        self.assertEqual(
            business.capability_levels({"a": "b", "b": "a", "c": "gone", "d": "d", "e": None}),
            {"c": 1, "e": 1},
        )
        chain: Dict[str, Optional[str]] = {f"n{i}": f"n{i - 1}" if i else None for i in range(20)}
        levels = business.capability_levels(chain)
        self.assertEqual(levels["n11"], 12)
        self.assertNotIn("n12", levels)


class TestValueStreams(BusinessCase):
    def test_a_value_stream_and_its_stages_are_records_of_their_own_type(self) -> None:
        tree = self.read()
        node = tree[record_node_id("vs1")]
        self.assertEqual(node.resource_type, csdm.VALUE_STREAM_TYPE)
        self.assertEqual(
            {k: v for k, v in node.extra_fields.items() if k != "cmdb_relationships"},
            {
                "sys_id": "vs1",
                "sys_class_name": STREAM,
                "csdm_class": csdm.VALUE_STREAM,
                "csdm_domain": csdm.DESIGN_AND_PLANNING,
                business.VALUE_STREAM_ID: "VS-02",
                business.TRIGGER_EVENT: "A sponsor asks for financing.",
                business.VALUE_DELIVERED: "The facility is funded.",
                business.CLIENT_SEGMENT: "Financial Sponsors",
                business.STREAM_TYPE: "Client-Triggered",
                business.BUSINESS_DESCRIPTION: "Arranging and servicing loans.",
                business.STREAM_STAGES: 2,
            },
        )
        self.assertEqual(self.fields("vs2")[business.STREAM_STAGES], 0)
        self.assertEqual(
            self.links("vs1"),
            [[record_node_id("st1"), "CONTAINS"], [record_node_id("st2"), "CONTAINS"]],
        )
        self.assertEqual(tree[record_node_id("st1")].resource_type, csdm.VALUE_STREAM_STAGE_TYPE)

    def test_a_stage_names_its_stream_place_and_who_takes_part(self) -> None:
        self.read()
        fields = self.fields("st1")
        self.assertEqual(fields[business.STAGE_ID], "VS-02.04")
        self.assertEqual(fields[business.STAGE_VALUE_STREAM], "Syndicated Financing")
        self.assertEqual(fields[business.STREAM_TYPE], "Client-Triggered")
        self.assertEqual(fields[business.STAGE_SEQUENCE], 4)
        self.assertEqual(fields[business.EXECUTION_TYPE], "Joint Alliance / Partner Handoff")
        self.assertEqual(fields[business.PARTICIPATING_ENTITIES], "Apex Bank NY; Partner IB")
        loose = self.fields("st3")
        self.assertNotIn(business.STAGE_VALUE_STREAM, loose)
        self.assertNotIn(business.STREAM_TYPE, loose)
        self.assertNotIn(business.STREAM_TYPE, self.fields("vs2"))
        self.assertNotIn(business.STAGE_SEQUENCE, loose)

    def test_a_stage_is_enabled_by_each_capability_once(self) -> None:
        self.read()
        self.assertEqual(
            self.links("st1"),
            [[record_node_id("cap2"), "ENABLED_BY"], [record_node_id("cap3"), "ENABLED_BY"]],
        )
        self.assertEqual(self.fields("st1")[business.STAGE_CAPABILITIES], 2)
        # A relationship of another type stays what the CMDB says and enables nothing.
        self.assertEqual(self.fields("st2")[business.STAGE_CAPABILITIES], 0)
        self.assertEqual(self.links("st2"), [[record_node_id("cap1"), "DEPENDS_ON"]])

    def test_a_stream_a_class_table_also_returned_is_one_record(self) -> None:
        tables = TABLES._replace(ci_classes=(*CI_CLASSES, STREAM))
        tree = self.read(tables=tables)
        node = tree[record_node_id("vs1")]
        self.assertEqual(node.resource_type, csdm.VALUE_STREAM_TYPE)
        self.assertEqual(node.extra_fields["csdm_class"], csdm.VALUE_STREAM)
        self.assertEqual(sum(1 for n in tree.values() if n.name == "Syndicated Financing"), 1)

    def test_two_reads_give_the_same_tree(self) -> None:
        first = self.read()
        self.assertEqual(self.read(), first)

    def test_a_sequence_is_a_small_whole_number(self) -> None:
        for text, expected in (
            ("0", 0),
            ("9999", 9999),
            ("10000", None),
            ("-1", None),
            ("1.5", None),
            ("", None),
        ):
            with self.subTest(text=text):
                self.assertEqual(
                    business.stage_sequence(row(sys_id="s", u_sequence=text), "u_sequence"),
                    expected,
                )


class TestInstanceWithoutIt(BusinessCase):
    def test_a_missing_table_is_reported_and_the_rest_is_read(self) -> None:
        self.api.missing = {STREAM}
        with self.assertLogs(business.logger, "WARNING") as logged:
            tree = self.read()
        self.assertIn("has no table u_cmdb_ci_value_stream", logged.output[0])
        self.assertFalse([n for n in tree.values() if n.resource_type == csdm.VALUE_STREAM_TYPE])
        self.assertEqual(self.fields("cap3")[business.CAPABILITY_LEVEL], "L3")
        self.assertEqual(self.fields("st1")[business.STAGE_CAPABILITIES], 2)
        self.assertNotIn(business.STAGE_VALUE_STREAM, self.fields("st1"))

    def test_every_table_missing_leaves_the_tree_as_it_was(self) -> None:
        self.api.missing = {STREAM, STAGE}
        tables = TABLES._replace(business=ServiceNowBusinessTables(capabilities=None))
        with self.assertLogs(business.logger, "WARNING") as logged:
            tree = self.read(tables=tables)
        self.assertEqual(len(logged.output), 2)
        self.assertNotIn(business.CAPABILITY_LEVEL, self.fields("cap1"))
        self.assertFalse([n for n in tree.values() if n.resource_type.startswith("ValueStream")])

    def test_a_missing_column_sets_no_field(self) -> None:
        columns = ServiceNowBusinessTables(
            delivery_model="u_absent", execution_type="u_absent", stream_type="u_absent"
        )
        self.read(tables=TABLES._replace(business=columns))
        self.assertNotIn(business.STREAM_TYPE, self.fields("vs1"))
        self.assertNotIn(business.STREAM_TYPE, self.fields("st1"))
        self.assertNotIn(business.DELIVERY_MODEL, self.fields("cap2"))
        self.assertNotIn(business.EXECUTION_TYPE, self.fields("st1"))
        self.assertEqual(self.fields("cap2")[business.CAPABILITY_LEVEL], "L2")

    def test_a_missing_parent_column_states_no_hierarchy(self) -> None:
        # An absent column is not "no parent": nothing says every capability is L1.
        columns = ServiceNowBusinessTables(capability_parent="u_absent")
        with self.assertLogs(business.logger, "WARNING") as logged:
            self.read(tables=TABLES._replace(business=columns))
        self.assertEqual(len(logged.output), 1)
        self.assertIn("the parent column u_absent", logged.output[0])
        for sys_id in ("cap1", "cap2", "cap3", "cap4"):
            fields = self.fields(sys_id)
            self.assertNotIn(business.CAPABILITY_LEVEL, fields)
            self.assertNotIn(business.CAPABILITY_PARENT, fields)
        self.assertEqual(self.links("cap1"), [])
        self.assertEqual(self.fields("cap2")[business.DELIVERY_MODEL], "Joint Execution")

    def test_a_table_that_was_not_read_gives_no_count_of_it(self) -> None:
        # Unread is unknown, not zero.
        for unread in ("missing", "none"):
            with self.subTest(stages=unread):
                self.api = BusinessApi(business_rows())
                tables = TABLES
                if unread == "missing":
                    self.api.missing = {STAGE}
                else:
                    tables = TABLES._replace(business=ServiceNowBusinessTables(stages=None))
                self.read(tables=tables)
                self.assertNotIn(business.STREAM_STAGES, self.fields("vs1"))
                self.assertNotIn(business.CAPABILITY_STAGES, self.fields("cap3"))
                self.assertEqual(self.fields("cap4")[business.CAPABILITY_APPLICATIONS], 1)
        self.api = BusinessApi(business_rows())
        self.api.missing = {CAPABILITY}
        with self.assertRaises(MissingTableError):
            # The capability class is a core CI class here: its absence fails the source.
            self.read()
        self.api = BusinessApi(business_rows())
        without = TABLES._replace(business=ServiceNowBusinessTables(capabilities=None))
        self.read(tables=without)
        self.assertNotIn(business.STAGE_CAPABILITIES, self.fields("st1"))
        self.assertEqual(self.fields("vs1")[business.STREAM_STAGES], 2)

    def test_renamed_tables_and_columns_are_read(self) -> None:
        rows = business_rows()
        rows["x_streams"] = rows.pop(STREAM)
        for item in rows[CAPABILITY]:
            if "u_delivery_model" in item:
                item["x_model"] = item.pop("u_delivery_model")
        self.api = BusinessApi(rows)
        renamed = ServiceNowBusinessTables(value_streams="x_streams", delivery_model="x_model")
        self.read(tables=TABLES._replace(business=renamed))
        self.assertEqual(self.fields("cap2")[business.DELIVERY_MODEL], "Joint Execution")
        self.assertEqual(self.fields("vs1")[business.VALUE_STREAM_ID], "VS-02")

    def test_any_other_failure_still_fails_the_source(self) -> None:
        # ADR 0016: only a table the instance says it lacks is done without.
        for status, payload in (
            (403, {"error": {"message": "User Not Authorized"}}),
            (500, {"error": {"message": "Invalid table"}}),
            (400, {"error": {"message": "Invalid query"}}),
        ):
            with self.subTest(status=status):
                self.api.failing = {STAGE: (status, payload)}
                snow = ServiceNowConnector(session(self.api), INSTANCE, TABLES, flags=ON)
                with self.assertRaises(APIError) as raised:
                    snow.fetch_data()
                self.assertNotIsInstance(raised.exception, MissingTableError)

    def test_a_core_table_the_instance_lacks_still_fails_the_source(self) -> None:
        self.api.missing = {"sn_tech_product"}
        with self.assertRaises(MissingTableError):
            self.read()

    def test_what_names_a_missing_table(self) -> None:
        self.assertTrue(names_missing_table(400, '{"error":{"message":"Invalid table x"}}'))
        self.assertTrue(names_missing_table(404, "INVALID TABLE"))
        self.assertFalse(names_missing_table(400, "Invalid query"))
        self.assertFalse(names_missing_table(403, "Invalid table x"))
        self.assertFalse(names_missing_table(400, " " * 4096 + "Invalid table x"))


class TestShapesOfAnInstance(BusinessCase):
    def test_a_stage_table_that_extends_the_stream_table_gives_no_stage_as_a_stream(
        self,
    ) -> None:
        # The parent table answers with its children's rows too.
        rows = business_rows()
        rows[STREAM] = [*rows[STREAM], *rows[STAGE]]
        self.api = BusinessApi(rows)
        tree = self.read()
        streams = [n.name for n in tree.values() if n.resource_type == csdm.VALUE_STREAM_TYPE]
        self.assertEqual(sorted(streams), ["Onboarding", "Syndicated Financing"])
        self.assertEqual(tree[record_node_id("st1")].resource_type, csdm.VALUE_STREAM_STAGE_TYPE)
        self.assertNotIn(business.STREAM_STAGES, self.fields("st1"))
        self.assertEqual(self.fields("vs1")[business.STREAM_STAGES], 2)
        asked = {r["table"]: r["sysparm_query"] for r in self.api.requests}
        self.assertTrue(asked[STREAM].startswith(f"sys_class_nameNOT IN{CAPABILITY},{STAGE}"))
        self.assertTrue(asked[STAGE].startswith(f"sys_class_nameNOT IN{CAPABILITY},{STREAM}"))

        # A reader that does not apply the query still gets no stage as a stream.
        def read_table(table: str, fields: Sequence[str], query: str) -> List[Dict[str, Any]]:
            return rows.get(table, [])

        found = business.read_business_architecture(
            read_table, ServiceNowBusinessTables(), "cmdb_rel_ci", [], []
        )
        self.assertEqual((found.value_streams, found.stages), (2, 3))

    def test_a_capability_in_a_loop_states_no_parent(self) -> None:
        rows = business_rows()
        rows[CAPABILITY] = [
            capability("x1", "Self", "x1"),
            capability("y1", "A", "y2"),
            capability("y2", "B", "y1"),
            capability("z1", "Top"),
            capability("z2", "Under", "z1"),
        ]
        rows["cmdb_rel_ci"] = []
        self.api = BusinessApi(rows)
        self.read()
        for sys_id in ("x1", "y1", "y2"):
            fields = self.fields(sys_id)
            self.assertNotIn(business.CAPABILITY_LEVEL, fields)
            self.assertNotIn(business.CAPABILITY_PARENT, fields)
            self.assertEqual(self.links(sys_id), [])
        self.assertEqual(self.fields("z2")[business.CAPABILITY_PARENT], "name of z1")
        self.assertEqual(self.links("z1"), [[record_node_id("z2"), "CONTAINS"]])

    def test_the_relationship_name_matches_whatever_its_case(self) -> None:
        # Seen live: type.name= matches without regard to case.
        named = ServiceNowBusinessTables(enables="ENABLED BY::enables")
        self.read(tables=TABLES._replace(business=named))
        self.assertEqual(self.fields("st1")[business.STAGE_CAPABILITIES], 2)

    def test_a_stage_enabled_under_a_type_already_read_is_connected_once(self) -> None:
        named = ServiceNowBusinessTables(enables="Depends on::Used by")
        tree = self.read(tables=TABLES._replace(business=named))
        self.assertEqual(
            self.links("st2"),
            [[record_node_id("cap1"), "DEPENDS_ON"], [record_node_id("cap1"), "ENABLED_BY"]],
        )
        self.assertEqual(tree[record_node_id("st2")].connections, [record_node_id("cap1")])

    def test_a_table_named_twice_is_read_as_the_first_kind_only(self) -> None:
        twice = ServiceNowBusinessTables(value_streams=CAPABILITY)
        with self.assertLogs(business.logger, "WARNING") as logged:
            tree = self.read(tables=TABLES._replace(business=twice))
        self.assertIn("more than one kind of record", logged.output[0])
        self.assertEqual(tree[record_node_id("cap1")].resource_type, CAPABILITY)
        self.assertFalse([n for n in tree.values() if n.resource_type == csdm.VALUE_STREAM_TYPE])
        self.assertNotIn(business.STAGE_VALUE_STREAM, self.fields("st1"))

    def test_a_record_of_another_kind_is_not_made_a_capability(self) -> None:
        rows = business_rows()
        rows[CAPABILITY].append(capability("a1", "An application"))

        def read_table(table: str, fields: Sequence[str], query: str) -> List[Dict[str, Any]]:
            return rows.get(table, [])

        held: Dict[str, Any] = {
            "id": "a1",
            "name": "App",
            "kind": APPS,
            "type": "BusinessApplication",
            "fields": {},
        }
        found = business.read_business_architecture(
            read_table, ServiceNowBusinessTables(), "cmdb_rel_ci", [held], []
        )
        self.assertEqual(found.capabilities, 4)
        self.assertEqual(held["fields"], {})

    def test_a_hierarchy_held_as_relationships_too_is_one_containment(self) -> None:
        rows = business_rows()
        rows["cmdb_rel_ci"].append(
            row(sys_id="c1", parent="cap1", child="cap2", type=field("t", "Contains::Contained by"))
        )
        self.api = BusinessApi(rows)
        tree = self.read()
        self.assertEqual(self.links("cap1"), [[record_node_id("cap2"), "CONTAINS"]])
        self.assertEqual(tree[record_node_id("cap1")].connections.count(record_node_id("cap2")), 1)


class TestReaderAlone(ConfigSandbox):
    """The reader given a table reader that keeps none of the connector's promises."""

    def test_a_repeated_or_nameless_row_and_an_unasked_type_are_left_out(self) -> None:
        rows = business_rows()
        rows[STREAM] = [*rows[STREAM], rows[STREAM][0], row(name="No ID")]
        rows[STAGE] = [*rows[STAGE], rows[STAGE][0], row(name="No ID")]

        def read_table(table: str, fields: Sequence[str], query: str) -> List[Dict[str, Any]]:
            return rows.get(table, [])

        found = business.read_business_architecture(
            read_table, ServiceNowBusinessTables(), "cmdb_rel_ci", [], []
        )
        self.assertEqual((found.capabilities, found.value_streams, found.stages), (4, 2, 3))
        # The relationship of another type from a stage to a capability enables nothing.
        self.assertEqual(found.stage_capabilities, 2)
        self.assertEqual(len(found.records), 9)
        self.assertEqual(found.not_read, [])


class TestSettings(ConfigSandbox):
    def tables(self, **values: str) -> ServiceNowBusinessTables:
        return servicenow_tables(EnvironmentSettings(values)).business

    def test_the_defaults_are_named_in_one_place(self) -> None:
        self.assertEqual(self.tables(), ServiceNowBusinessTables())
        self.assertEqual(ServiceNowTables().business, ServiceNowBusinessTables())
        self.assertEqual(sorted(SERVICENOW_BUSINESS_COLUMNS), sorted(BUSINESS_COLUMN_NAMES))

    def test_tables_columns_and_the_relationship_are_settings(self) -> None:
        found = self.tables(
            SERVICENOW_BA_CAPABILITY_TABLE="x_capability",
            SERVICENOW_BA_VALUE_STREAM_TABLE="none",
            SERVICENOW_BA_STAGE_TABLE="x_stage",
            SERVICENOW_BA_COLUMNS="delivery_model=x_model, stage_sequence=x_order",
            SERVICENOW_BA_ENABLES_RELATIONSHIP="Depends on::Used by",
        )
        self.assertEqual(
            found,
            ServiceNowBusinessTables(
                capabilities="x_capability",
                value_streams=None,
                stages="x_stage",
                enables="Depends on::Used by",
                delivery_model="x_model",
                stage_sequence="x_order",
            ),
        )

    def test_a_name_that_could_change_a_request_is_refused(self) -> None:
        for values in (
            {"SERVICENOW_BA_STAGE_TABLE": "x/../y"},
            {"SERVICENOW_BA_COLUMNS": "delivery_model=x^ORactive=true"},
            {"SERVICENOW_BA_COLUMNS": "unknown=x"},
            {"SERVICENOW_BA_COLUMNS": "capabilities=x"},
            {"SERVICENOW_BA_COLUMNS": "delivery_model=a,delivery_model=b"},
            {"SERVICENOW_BA_COLUMNS": "delivery_model"},
            {"SERVICENOW_BA_ENABLES_RELATIONSHIP": "Enabled by::Enables^ORtype.nameISNOTEMPTY"},
            {"SERVICENOW_BA_ENABLES_RELATIONSHIP": "Enables"},
            {"SERVICENOW_BA_ENABLES_RELATIONSHIP": "A::" + "b" * 90},
        ):
            with self.subTest(values=values):
                with self.assertRaises(IntegrationError):
                    self.tables(**values)
