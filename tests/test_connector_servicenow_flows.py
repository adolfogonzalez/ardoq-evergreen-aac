"""The CMDB relationship types that say data moves or that one item connects to
another (ADR 0074): read only when asked for, typed for the canonical model and
never a connection of the node, which is what becomes a reference in Ardoq. Off,
no request and no node differs."""

from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

from _testsupport import ConfigSandbox, FakeFlags
from test_connector_servicenow import (
    INSTANCE,
    SERVER,
    FakeTableApi,
    field,
    row,
    session,
    table_rows,
)

from ardoq_sync import servicenow_vocabulary
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.data_flows import rules as flow_rules
from ardoq_sync.servicenow_vocabulary import (
    FLOW_RELATIONSHIP_KINDS,
    FLOW_RELATIONSHIP_TYPES,
    RELATIONSHIP_TYPES,
    record_node_id,
)
from ardoq_sync.setting_parsers import ServiceNowTables
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_SERVICENOW_FLOW_RELATIONSHIPS,
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
)

ON = FakeFlags(**{FF_FEATURE_SERVICENOW_FLOW_RELATIONSHIPS: True})
RECORDS = {record_node_id(key) for key in ("a1", "c1", "p1")}
STATES = (flow_rules.STATE_FOUND, flow_rules.STATE_NONE_FOUND)
WITH_PLACEMENT = FakeFlags(
    **{FF_FEATURE_SERVICENOW_FLOW_RELATIONSHIPS: True, FF_FEATURE_SITE_ROTATION_ATTESTATION: True}
)


def flow_rows() -> Dict[str, List[Dict[str, Any]]]:
    rows = table_rows()
    rows["cmdb_rel_ci"] = [
        row(sys_id="r1", parent="c1", child="a1", type=field("t", "Runs on::Runs")),
        *(
            row(sys_id=f"f{n}", parent="a1", child="c1", type=field("t", name))
            for n, name in enumerate(FLOW_RELATIONSHIP_TYPES)
        ),
        # A dependency and a flow between the same two records.
        row(sys_id="d1", parent="c1", child="p1", type=field("t", "Depends on::Used by")),
        row(
            sys_id="d2",
            parent="c1",
            child="p1",
            type=field("t", "Receives data from::Sends data to"),
        ),
    ]
    return rows


def read(api: FakeTableApi, flags: Optional[FakeFlags]) -> Dict[str, Any]:
    http: MagicMock = session(api)
    snow = ServiceNowConnector(http, INSTANCE, ServiceNowTables(), flags=flags)
    return {node.id: node for node in snow.resource_tree_from(snow.fetch_data())}


def named(api: FakeTableApi) -> List[str]:
    types = next(r for r in api.requests if r["table"] == "cmdb_rel_ci")
    return str(types["sysparm_query"]).split("^")[0][len("type.nameIN") :].split(",")


class TestOff(ConfigSandbox):
    def test_the_requests_and_the_tree_are_the_ones_before(self) -> None:
        plain = FakeTableApi(table_rows())
        before = read(plain, None)
        for flags in (None, FakeFlags()):
            with self.subTest(flags=flags):
                api = FakeTableApi(table_rows())
                self.assertEqual(read(api, flags), before)
                self.assertEqual(api.requests, plain.requests)
                self.assertEqual(named(api), list(RELATIONSHIP_TYPES))

    def test_a_flow_the_instance_holds_is_not_read(self) -> None:
        tree = read(FakeTableApi(flow_rows()), None)
        application = tree[record_node_id("a1")]
        self.assertNotIn("cmdb_relationships", application.extra_fields)
        self.assertEqual(application.connections, [])
        server = tree[record_node_id("c1")]
        self.assertEqual(
            sorted(server.extra_fields["cmdb_relationships"]),
            [[record_node_id("a1"), "RUNS_ON"], [record_node_id("p1"), "DEPENDS_ON"]],
        )


class TestOn(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        self.api = FakeTableApi(flow_rows())
        self.tree = read(self.api, ON)

    def test_the_types_are_added_to_the_one_relationship_read(self) -> None:
        self.assertEqual(named(self.api), [*RELATIONSHIP_TYPES, *FLOW_RELATIONSHIP_TYPES])
        plain = FakeTableApi(flow_rows())
        read(plain, None)
        # The same requests in the same order: one of them names more types.
        self.assertEqual(
            [request["table"] for request in self.api.requests],
            [request["table"] for request in plain.requests],
        )
        differing = {
            str(ours["table"])
            for ours, theirs in zip(self.api.requests, plain.requests, strict=True)
            if ours != theirs
        }
        self.assertEqual(differing, {"cmdb_rel_ci"})

    def test_they_stand_beside_the_placement_types(self) -> None:
        api = FakeTableApi(flow_rows())
        read(api, WITH_PLACEMENT)
        types = named(api)
        self.assertEqual(types[: len(RELATIONSHIP_TYPES)], list(RELATIONSHIP_TYPES))
        self.assertEqual(types[-len(FLOW_RELATIONSHIP_TYPES) :], list(FLOW_RELATIONSHIP_TYPES))
        self.assertEqual(len(types), len(set(types)))

    def test_each_is_typed_for_the_canonical_model(self) -> None:
        application = self.tree[record_node_id("a1")]
        self.assertEqual(
            application.extra_fields["cmdb_relationships"],
            [[record_node_id("c1"), kind] for kind in FLOW_RELATIONSHIP_TYPES.values()],
        )

    def test_none_is_a_connection_and_so_none_is_a_reference_in_ardoq(self) -> None:
        # The application has flows only: no connection at all.
        self.assertEqual(self.tree[record_node_id("a1")].connections, [])
        # The server keeps the connections its other relationships give it, and
        # the product it depends on stays one although a flow names it too.
        server = self.tree[record_node_id("c1")]
        self.assertEqual(sorted(server.connections), [record_node_id("a1"), record_node_id("p1")])
        self.assertEqual(
            sorted(server.extra_fields["cmdb_relationships"]),
            [
                [record_node_id("a1"), "RUNS_ON"],
                [record_node_id("p1"), "DEPENDS_ON"],
                [record_node_id("p1"), "RECEIVES_DATA_FROM"],
            ],
        )

    def test_the_other_nodes_are_the_ones_before_but_for_what_was_looked_for(self) -> None:
        before = read(FakeTableApi(flow_rows()), None)
        self.assertEqual(set(self.tree), set(before))
        for key, node in self.tree.items():
            # Every record says its flows were read, and nothing else of a
            # record without one differs.
            fields = dict(node.extra_fields)
            if key not in RECORDS:
                # A group and the instance are no record of the CMDB.
                self.assertEqual(node, before[key], key)
                continue
            self.assertIn(fields.pop(flow_rules.CMDB_FLOWS_FIELD, None), STATES, key)
            if key not in (record_node_id("a1"), record_node_id("c1")):
                self.assertEqual(fields, before[key].extra_fields, key)
                self.assertEqual(node.connections, before[key].connections, key)
                self.assertEqual(node.relationships, before[key].relationships, key)

    def test_each_record_says_whether_a_flow_of_it_was_found(self) -> None:
        states = {
            key: node.extra_fields[flow_rules.CMDB_FLOWS_FIELD]
            for key, node in self.tree.items()
            if key in RECORDS
        }
        self.assertEqual(set(states), RECORDS)
        # The parent of a flow relationship holds it: the application of its
        # flows to the server, and the server of the one to the product.
        self.assertEqual(states[record_node_id("a1")], "Found")
        self.assertEqual(states[record_node_id("c1")], "Found")
        self.assertEqual(states[record_node_id("p1")], "None found")
        self.assertEqual(set(states.values()), {"Found", "None found"})
        # A dependency alone is no flow that was found.
        rows = flow_rows()
        rows["cmdb_rel_ci"] = [
            row(sys_id="r1", parent="c1", child="a1", type=field("t", "Runs on::Runs")),
            row(sys_id="d1", parent="c1", child="p1", type=field("t", "Depends on::Used by")),
        ]
        plain = read(FakeTableApi(rows), ON)
        self.assertEqual(len(plain[record_node_id("c1")].extra_fields["cmdb_relationships"]), 2)
        self.assertEqual(
            {plain[key].extra_fields[flow_rules.CMDB_FLOWS_FIELD] for key in RECORDS},
            {"None found"},
        )


class TestWhatIsNotAsked(ConfigSandbox):
    def test_a_record_does_not_say_its_flows_were_read(self) -> None:
        for flags in (None, FakeFlags()):
            for node in read(FakeTableApi(flow_rows()), flags).values():
                self.assertNotIn(flow_rules.CMDB_FLOWS_FIELD, node.extra_fields)


class TestTheAddressARecordHolds(ConfigSandbox):
    def addressed(self, address: Any, flags: Optional[FakeFlags] = None) -> Dict[str, Any]:
        rows = table_rows()
        server = {**SERVER, "ip_address": address}
        rows["cmdb_ci_server"] = [server]
        rows["cmdb_ci_linux_server"] = [server]
        fields: Dict[str, Any] = read(FakeTableApi(rows), flags)[record_node_id("c1")].extra_fields
        return fields

    def test_it_is_written_once_more_in_the_form_every_source_writes(self) -> None:
        for held, canonical in (
            ("10.1.1.1", "10.1.1.1"),
            ("010.001.001.001", "10.1.1.1"),
            ("2001:DB8::1", "2001:db8::1"),
            ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
            (" 10.1.1.1 ", "10.1.1.1"),
        ):
            for flags in (None, ON):
                with self.subTest(held=held, flags=flags):
                    fields = self.addressed(held, flags)
                    self.assertEqual(fields[flow_rules.CMDB_CANONICAL_ADDRESS_FIELD], canonical)
                    # What the CMDB holds is kept as it was read.
                    self.assertEqual(fields["ip_address"], held.strip())

    def test_what_is_no_one_address_gets_none(self) -> None:
        for held in ("", "not-an-address", "10.1.1.1, 10.1.1.2", "10.1.1", "10.1.1.256"):
            with self.subTest(held=held):
                self.assertNotIn(flow_rules.CMDB_CANONICAL_ADDRESS_FIELD, self.addressed(held))
        self.assertNotIn(
            flow_rules.CMDB_CANONICAL_ADDRESS_FIELD,
            read(FakeTableApi(table_rows()), None)[record_node_id("c1")].extra_fields,
        )


class TestTheVocabulary(ConfigSandbox):
    def test_every_type_read_is_graded_by_the_rules(self) -> None:
        graded = {rule.relationship_type: rule for rule in flow_rules.load_rules().types}
        for kind in FLOW_RELATIONSHIP_KINDS:
            self.assertIn(kind, graded)
        self.assertEqual(graded["RECEIVES_DATA_FROM"].grade, "RECORDED")
        self.assertEqual(graded["EXCHANGES_DATA_WITH"].grade, "RECORDED")
        self.assertEqual(graded["CONNECTS_TO"].grade, "DEPENDENCY")
        self.assertEqual(graded["CONNECTED_BY"].grade, "DEPENDENCY")
        # The parent of "Receives data from" receives: the data leaves the child.
        self.assertEqual(graded["RECEIVES_DATA_FROM"].starts_from, "target")
        self.assertEqual(graded["CONNECTED_BY"].starts_from, "target")

    def test_no_flow_type_takes_the_meaning_of_another_type(self) -> None:
        self.assertFalse(FLOW_RELATIONSHIP_KINDS & set(RELATIONSHIP_TYPES.values()))
        self.assertFalse(set(FLOW_RELATIONSHIP_TYPES) & set(RELATIONSHIP_TYPES))
        self.assertEqual(len(FLOW_RELATIONSHIP_KINDS), len(FLOW_RELATIONSHIP_TYPES))
        for name in FLOW_RELATIONSHIP_TYPES:
            self.assertEqual(len(name.split("::")), 2)
        self.assertIs(servicenow_vocabulary.FLOW_RELATIONSHIP_TYPES, FLOW_RELATIONSHIP_TYPES)
