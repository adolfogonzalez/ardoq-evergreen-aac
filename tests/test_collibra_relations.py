"""Collibra's relations, told by the ID of their type (ADR 0073).

The relations endpoint of Collibra's Core API names a relation's type by ID
and never by name, so the connector is told which types to read and what each
means. These tests hold, against a stand-in that answers in the documented
shape:

- the rules of ``COLLIBRA_RELATION_TYPES``: their defaults, their form and
  what is refused;
- that a relation counts only by its own ``type.id``, whatever a type's role
  says and whatever a server answers;
- that a table is placed under its system through what lies between them,
  and a flow between two columns is lifted to their tables and systems;
- that an asset with nothing says why: none found, not reported or not read;
- that every read is bounded, and which reads fail the source when cut;
- that the curated model keeps a recorded flow's type and states no flow
  twice;
- and exactly which requests to the Ardoq stand-in the corrected read adds.

No Collibra instance was available: nothing here is proven against one.
"""

import dataclasses
import functools
import hashlib
import json
import unittest
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, cast
from unittest.mock import patch

import _review_sources
from _fake_collibra import BASE_URL, FakeCollibra, asset, relation, relation_type, uuid
from _review_answers import VIEW_ENTITY_CURRENT
from _review_run import ReviewRun, run_review
from _testsupport import ConfigSandbox, FakeFlags, FakeResponse
from test_canonical_resolution_scenarios import SCHEMAS, Scenario

from ardoq_sync import collibra_relation_rules as rules
from ardoq_sync import engine_settings
from ardoq_sync.canonical.relationships import (
    CANONICAL_RELATIONSHIP_TABLE,
    COLLIBRA_RELATIONSHIPS_PATH,
    CONNECTS,
)
from ardoq_sync.collibra_relation_rules import (
    CONTAINMENT_FIELD,
    CONTAINS,
    DEFAULT_RELATION_RULES,
    ELEMENT,
    FLOWS,
    FLOWS_FIELD,
    FLOWS_TO,
    FOUND,
    HEAD,
    NONE_FOUND,
    NOT_READ_CUT,
    NOT_READ_OFF,
    NOT_REPORTED_NO_TYPE,
    NOT_REPORTED_OFF_TREE,
    RELATIONSHIPS_FIELD,
    TAIL,
    RelationRule,
    parse_relation_rules,
    state_without,
)
from ardoq_sync.config import Config
from ardoq_sync.connectors import collibra, collibra_relations
from ardoq_sync.connectors.collibra import CollibraConnector, ReadCut
from ardoq_sync.connectors.collibra_relations import Relations, ends_of, resolve_rules
from ardoq_sync.engine_settings import SETTING_NAMES, EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.settings_sources import EnvironmentSettings, SecretsManager
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_COLLIBRA

LOGGER = "ardoq_sync.connectors.collibra.CollibraConnector"
BEFORE = Path(__file__).parent / "data" / "review_ardoq_requests_before_collibra_relations.json"
# The numbers of the relation types of the stand-in.
HAS_SCHEMA, SCHEMA_TABLE, TABLE_DATABASE, GROUPS, COLUMN_TABLE, SET_ELEMENT, TARGETS = range(1, 8)
CUSTOM_CONTAINS, CUSTOM_FLOWS, RELATED = 20, 21, 22

OUT_OF_THE_BOX = [
    relation_type(HAS_SCHEMA, "TechnologyAssetHasSchema", "has", "belongs to"),
    relation_type(SCHEMA_TABLE, "SchemaContainsTable", "contains", "is part of"),
    relation_type(TABLE_DATABASE, "TableIsPartOfDatabase", "is part of", "contains"),
    relation_type(GROUPS, "TechnologyAssetGroupsTechnologyAsset", "groups", "is grouped by"),
    relation_type(COLUMN_TABLE, "ColumnIsPartOfTable", "is part of", "contains"),
    relation_type(SET_ELEMENT, "DataSetContainsDataElement", "contains", "is part of"),
    relation_type(TARGETS, "DataElementTargetsDataElement", "targets", "sources"),
    relation_type(CUSTOM_CONTAINS, "SystemContainsTable_C", "contains", "is part of"),
    relation_type(CUSTOM_FLOWS, "TableFlowsToTable_C", "flows to", "flows from"),
    relation_type(RELATED, "AssetRelatedToAsset", "related to", "impacted by"),
]
DIRECT = (
    RelationRule("SystemContainsTable_C", CONTAINS),
    RelationRule("TableFlowsToTable_C", FLOWS),
)
TWO_SYSTEMS = [
    asset("s1", "CRM", "System"),
    asset("s2", "DWH", "System"),
    asset("t1", "customers", "Table"),
    asset("t2", "orders", "Table"),
]


def build(
    assets: Sequence[Mapping[str, Any]],
    relations: Sequence[Mapping[str, Any]],
    relation_rules: Optional[Sequence[RelationRule]] = None,
    relation_types: Sequence[Mapping[str, Any]] = tuple(OUT_OF_THE_BOX),
    domains: Sequence[Mapping[str, Any]] = (),
) -> Tuple[Dict[str, ResourceNode], FakeCollibra]:
    """The tree the connector builds from the stand-in's answers, by node ID."""
    server = FakeCollibra(assets, relation_types, relations, domains)
    connector = CollibraConnector(server.session(), BASE_URL, relation_rules=relation_rules)
    return {node.id: node for node in connector.fetch_resource_tree()}, server


class RulesTest(unittest.TestCase):
    """``COLLIBRA_RELATION_TYPES``: the documented defaults and what is refused."""

    def test_left_out_the_rules_are_the_documented_out_of_the_box_types(self) -> None:
        for raw in (None, "", "  "):
            with self.subTest(raw=raw):
                self.assertEqual(parse_relation_rules(raw), DEFAULT_RELATION_RULES)
        self.assertEqual(
            [(rule.type_ref, rule.meaning, rule.end) for rule in DEFAULT_RELATION_RULES],
            [
                ("SchemaContainsTable", CONTAINS, HEAD),
                ("TableIsPartOfDatabase", CONTAINS, TAIL),
                ("TechnologyAssetHasSchema", CONTAINS, HEAD),
                ("TechnologyAssetGroupsTechnologyAsset", CONTAINS, HEAD),
                ("ColumnIsPartOfTable", ELEMENT, TAIL),
                ("DataSetContainsDataElement", ELEMENT, HEAD),
                ("DataElementTargetsDataElement", FLOWS, HEAD),
            ],
        )
        self.assertEqual(EngineSettings().collibra_relation_types, DEFAULT_RELATION_RULES)
        self.assertIn(rules.SETTING, SETTING_NAMES)

    def test_none_reads_no_relation(self) -> None:
        for raw in ("none", " NONE "):
            with self.subTest(raw=raw):
                self.assertEqual(parse_relation_rules(raw), ())

    def test_a_rule_names_a_type_by_public_id_or_resource_id_with_its_meaning_and_end(
        self,
    ) -> None:
        resource_id = "12345678-AAAA-bbbb-cccc-1234567890AB"
        found = parse_relation_rules(
            f"SystemImplementsDataSet=contains, TableFlowsToTable_C = FLOWS : Tail ,"
            f"{resource_id}=element:head,"
        )
        self.assertEqual(
            found,
            (
                RelationRule("SystemImplementsDataSet", CONTAINS, HEAD),
                RelationRule("TableFlowsToTable_C", FLOWS, TAIL),
                RelationRule(resource_id.lower(), ELEMENT, HEAD),
            ),
        )
        self.assertEqual([rule.by_resource_id for rule in found], [False, False, True])

    def test_a_rule_that_is_not_well_formed_stops_the_run_and_is_not_repeated(self) -> None:
        forty = ",".join(f"Type{number}_C=flows" for number in range(rules.MAX_RELATION_RULES))
        self.assertEqual(len(parse_relation_rules(forty)), rules.MAX_RELATION_RULES)
        for raw in (
            "SchemaContainsTable",
            "SchemaContainsTable=",
            "=contains",
            "SchemaContainsTable=holds",
            "SchemaContainsTable=contains:left",
            "SchemaContainsTable=contains:",
            "Schema ContainsTable=contains",
            "Schema/../x=contains",
            "Schema%2Fx=contains",
            "9SchemaContainsTable=contains",
            "Schema\u0663=contains",
            "Sch\u00e9ma=contains",
            "A" * 101 + "=contains",
            "12345678-aaaa-bbbb-cccc-1234567890a=contains",
            "SchemaContainsTable=contains,SchemaContainsTable=flows",
            "12345678-AAAA-bbbb-cccc-1234567890ab=flows,12345678-aaaa-bbbb-cccc-1234567890ab=flows",
            forty + ",OneMore_C=flows",
            "A=flows," * 2000,
            "A_C=flows" + "," * rules.MAX_SETTING_LENGTH,
            "none,SchemaContainsTable=contains",
        ):
            with self.subTest(raw=raw[:60]):
                with self.assertRaises(ConfigurationError) as caught:
                    parse_relation_rules(raw)
                self.assertIn(rules.SETTING, str(caught.exception))
                self.assertNotIn("Schema", str(caught.exception))

    def test_the_engine_reads_the_setting_and_hands_it_to_the_connector(self) -> None:
        def read(values: Mapping[str, str]) -> Any:
            source = cast(SecretsManager, EnvironmentSettings(dict(values)))
            return engine_settings._source_settings(source)["collibra_relation_types"]

        self.assertEqual(read({}), DEFAULT_RELATION_RULES)
        self.assertEqual(read({rules.SETTING: "none"}), ())
        self.assertEqual(
            read({rules.SETTING: "TableFlowsToTable_C=flows"}),
            (RelationRule("TableFlowsToTable_C", FLOWS),),
        )
        with self.assertRaises(ConfigurationError):
            read({rules.SETTING: "TableFlowsToTable_C"})

    def test_what_an_asset_with_nothing_says(self) -> None:
        cases = {
            # configured, cut, relations, placed, others
            (False, False, 0, 0, False): NOT_READ_OFF,
            (False, True, 5, 5, True): NOT_READ_OFF,
            (True, True, 5, 5, False): NOT_READ_CUT,
            (True, True, 0, 0, True): NOT_READ_CUT,
            (True, False, 5, 1, False): NONE_FOUND,
            (True, False, 5, 0, False): NOT_REPORTED_OFF_TREE,
            (True, False, 5, 0, True): NOT_REPORTED_OFF_TREE,
            (True, False, 0, 0, True): NOT_REPORTED_NO_TYPE,
            (True, False, 0, 0, False): NONE_FOUND,
        }
        for given, expected in cases.items():
            with self.subTest(given=given):
                self.assertEqual(state_without(*given), expected)
                # Without the list of relation types nothing configured was read.
                self.assertEqual(
                    state_without(*given, listed=False),
                    rules.NOT_READ_TYPES if given[0] else NOT_READ_OFF,
                )
        self.assertEqual(len(set(rules.STATES)), 8)
        for state in rules.STATES:
            self.assertTrue(state.startswith(("Found", "None found", "Not reported", "Not read")))


class ResolvedTypesTest(unittest.TestCase):
    """A rule finds its type by public ID or resource ID, and a relation is of
    a type by its own ``type.id`` alone."""

    def test_a_rule_finds_its_type_by_public_id_or_by_resource_id(self) -> None:
        given = (
            RelationRule("SchemaContainsTable", CONTAINS),
            RelationRule(uuid(TARGETS), FLOWS),
            RelationRule("NoSuchType_C", FLOWS),
            RelationRule(uuid(999), CONTAINS),
            # Public IDs are told apart by case, as Collibra writes them.
            RelationRule("schemacontainstable", ELEMENT),
        )
        held: List[object] = [*OUT_OF_THE_BOX, "text", {"id": 7}, {"id": "t-1", "publicId": "X"}]
        resolved, missing = resolve_rules(given, held)
        self.assertEqual(resolved, {uuid(SCHEMA_TABLE): given[0], uuid(TARGETS): given[1]})
        self.assertEqual(missing, ["NoSuchType_C", uuid(999), "schemacontainstable"])

    def test_a_type_id_in_upper_case_and_a_type_without_public_id_are_found(self) -> None:
        held = [{"id": uuid(0xABC).upper(), "role": "x"}]
        by_id = RelationRule(uuid(0xABC), FLOWS)
        self.assertEqual(resolve_rules((by_id,), held), ({uuid(0xABC): by_id}, []))
        self.assertEqual(
            resolve_rules((RelationRule("X", FLOWS),), held)[1], ["X"], "no public ID to match"
        )

    def test_a_type_whose_id_is_no_uuid_is_not_used(self) -> None:
        held = [{"id": "../relations", "publicId": "Odd_C"}, {"id": 7, "publicId": "Odd_C"}]
        self.assertEqual(resolve_rules((RelationRule("Odd_C", FLOWS),), held), ({}, ["Odd_C"]))
        # A public ID that is no text names nothing; the type is still found by ID.
        by_id = RelationRule(uuid(5), FLOWS)
        listed: List[object] = [{"id": uuid(5), "publicId": ["Odd_C"]}]
        self.assertEqual(
            resolve_rules((RelationRule("Odd_C", FLOWS), by_id), listed),
            ({uuid(5): by_id}, ["Odd_C"]),
        )
        self.assertIsNone(collibra_relations.uuid_of("../relations"))
        self.assertIsNone(collibra_relations.uuid_of(uuid(1) + "/x"))

    def test_of_two_types_that_answer_one_public_id_the_first_is_kept(self) -> None:
        rule = RelationRule("Twice_C", FLOWS)
        held = [{"id": uuid(2), "publicId": "Twice_C"}, {"id": uuid(1), "publicId": "Twice_C"}]
        self.assertEqual(resolve_rules((rule,), held), ({uuid(2): rule}, []))
        # An entry whose ID cannot be used does not take the public ID.
        odd: List[object] = [{"id": "no-uuid", "publicId": "Twice_C"}, *held]
        self.assertEqual(resolve_rules((rule,), odd), ({uuid(2): rule}, []))

    def test_of_two_rules_that_name_one_type_the_first_is_kept(self) -> None:
        first = RelationRule("SchemaContainsTable", CONTAINS)
        second = RelationRule(uuid(SCHEMA_TABLE), FLOWS)
        resolved, missing = resolve_rules((first, second), OUT_OF_THE_BOX)
        self.assertEqual((resolved, missing), ({uuid(SCHEMA_TABLE): first}, []))

    def test_a_relation_counts_by_its_own_type_id_and_gives_its_ends_as_the_rule_names_them(
        self,
    ) -> None:
        head = RelationRule("X", CONTAINS)
        tail = RelationRule("X", CONTAINS, TAIL)
        stated = relation("a", "b", 5)
        self.assertEqual(ends_of(stated, uuid(5), head), ("a", "b"))
        self.assertEqual(ends_of(stated, uuid(5), tail), ("b", "a"))
        upper = {**stated, "type": {"id": uuid(5).upper()}}
        self.assertEqual(ends_of(upper, uuid(5), head), ("a", "b"))
        long_id = "x" * collibra_relations.MAX_ID_LENGTH
        self.assertEqual(ends_of(relation(long_id, "b", 5), uuid(5), head), (long_id, "b"))
        refused: Dict[str, object] = {
            "another type": relation("a", "b", 6),
            # The shape the documented API never returns: a type known by name.
            "a type name alone": {**stated, "type": {"name": "Contains"}},
            "a type name beside another ID": {**stated, "type": {"id": uuid(6), "name": "X"}},
            "no type": {key: value for key, value in stated.items() if key != "type"},
            "a type that is no object": {**stated, "type": uuid(5)},
            "no source": {**stated, "source": {}},
            "no target": {**stated, "target": None},
            "an ID that is no text": {**stated, "source": {"id": 7}},
            "an empty ID": {**stated, "target": {"id": ""}},
            "an ID longer than is kept": relation(long_id + "x", "b", 5),
            "one asset at both ends": relation("a", "a", 5),
            "no object": "relation",
        }
        for name, given in refused.items():
            with self.subTest(name):
                self.assertIsNone(ends_of(given, uuid(5), head))


class NearestTest(unittest.TestCase):
    """The way up from an asset to the nearest asset of the tree."""

    def test_the_nearest_wanted_asset_above_is_found_through_what_lies_between(self) -> None:
        held = Relations()
        for holder, part in (("schema", "table"), ("database", "schema"), ("system", "database")):
            held.add_containment(holder, part)
        held.add_containment("far", "system")
        wanted = frozenset({"system", "far"})
        self.assertEqual(held.nearest("table", wanted), ["system"])
        self.assertEqual(held.nearest("system", wanted), ["system"])
        self.assertEqual(held.nearest("table", frozenset({"other"})), [])
        self.assertEqual(held.nearest("alone", wanted), [])

    def test_several_equally_near_are_given_sorted_and_a_ring_ends(self) -> None:
        held = Relations()
        for holder in ("s2", "s1", "s3"):
            held.add_containment(holder, "table")
        self.assertEqual(held.nearest("table", frozenset({"s1", "s2", "s3"})), ["s1", "s2", "s3"])
        ring = Relations()
        ring.add_containment("b", "a")
        ring.add_containment("a", "b")
        self.assertEqual(ring.nearest("a", frozenset({"system"})), [])

    def test_every_holder_of_a_step_is_followed_not_only_the_first(self) -> None:
        held = Relations()
        held.add_containment("schema-a", "table")
        held.add_containment("schema-b", "table")
        held.add_containment("system", "schema-b")
        self.assertEqual(held.nearest("table", frozenset({"system"})), ["system"])

    def test_an_element_s_table_that_was_not_read_leads_on_to_what_holds_it(self) -> None:
        held = Relations()
        held.add_element("view", "column")
        held.add_containment("schema", "view")
        held.add_containment("system", "schema")
        self.assertEqual(held.nearest("column", frozenset({"system"}), elements=True), ["system"])

    def test_what_an_asset_belongs_to_and_what_contains_it_are_both_followed(self) -> None:
        held = Relations()
        held.add_element("view", "column")
        held.add_containment("system", "column")
        self.assertEqual(held.nearest("column", frozenset({"system"}), elements=True), ["system"])

    def test_the_way_up_ends_after_the_steps_allowed(self) -> None:
        held = Relations()
        chain = [f"level-{number}" for number in range(collibra_relations.MAX_STEPS + 2)]
        for lower, upper in zip(chain, chain[1:], strict=False):
            held.add_containment(upper, lower)
        within = chain[collibra_relations.MAX_STEPS]
        beyond = chain[collibra_relations.MAX_STEPS + 1]
        self.assertEqual(held.nearest(chain[0], frozenset({within})), [within])
        self.assertEqual(held.nearest(chain[0], frozenset({beyond})), [])

    def test_an_element_leads_to_its_table_only_when_asked(self) -> None:
        held = Relations()
        held.add_element("table", "column")
        wanted = frozenset({"table"})
        self.assertEqual(held.nearest("column", wanted, elements=True), ["table"])
        self.assertEqual(held.nearest("column", wanted), [])
        held.flows.update({("column", "table"), ("other", "column")})
        self.assertEqual(held.flow_ends(wanted), {"column", "other"})

    def test_one_step_leads_to_a_bounded_number_of_holders(self) -> None:
        held = Relations()
        names = [f"h{number:03d}" for number in range(collibra_relations.MAX_HOLDERS + 1)]
        for holder in names:
            held.add_containment(holder, "table")
            held.add_containment("system", holder)
        last = Relations()
        for holder in names:
            last.add_containment(holder, "table")
        last.add_containment("system", names[-1])
        self.assertEqual(held.nearest("table", frozenset({"system"})), ["system"])
        self.assertEqual(last.nearest("table", frozenset({"system"})), [])
        # Every holder of a step is looked at; only the first by ID are followed.
        self.assertEqual(last.nearest("table", frozenset({names[-1]})), [names[-1]])


class ContainmentTest(ConfigSandbox):
    """A table is placed under the system that contains it."""

    def test_a_relation_of_a_configured_type_places_a_table_under_its_system(self) -> None:
        nodes, server = build(TWO_SYSTEMS, [relation("s1", "t1", CUSTOM_CONTAINS)], DIRECT)
        self.assertEqual(nodes["collibra-table-t1"].parent_id, "collibra-system-s1")
        self.assertIsNone(nodes["collibra-table-t2"].parent_id)
        asked = server.asked_of("relations")
        self.assertEqual(
            [query.get("relationTypeId") for query in asked],
            [uuid(CUSTOM_CONTAINS), uuid(CUSTOM_FLOWS), None],
        )
        self.assertEqual(
            asked[0], {"relationTypeId": uuid(CUSTOM_CONTAINS), "limit": 1000, "cursor": ""}
        )

    def test_the_end_a_rule_names_is_the_holder(self) -> None:
        as_tail = (RelationRule("SystemContainsTable_C", CONTAINS, TAIL),)
        stated = [relation("t1", "s1", CUSTOM_CONTAINS)]
        nodes, _ = build(TWO_SYSTEMS, stated, as_tail)
        self.assertEqual(nodes["collibra-table-t1"].parent_id, "collibra-system-s1")
        # Read the other way round, the table would hold the system: nothing is placed.
        nodes, _ = build(TWO_SYSTEMS, stated, DIRECT)
        self.assertIsNone(nodes["collibra-table-t1"].parent_id)
        self.assertEqual(
            nodes["collibra-table-t1"].extra_fields[CONTAINMENT_FIELD], NOT_REPORTED_OFF_TREE
        )

    def test_the_documented_types_place_a_table_through_its_schema_or_database(self) -> None:
        nodes, _ = build(
            TWO_SYSTEMS,
            [
                relation("s1", "schema-1", HAS_SCHEMA),
                relation("schema-1", "t1", SCHEMA_TABLE),
                # A table is the head of "is part of" a database, which a system groups.
                relation("t2", "database-2", TABLE_DATABASE),
                relation("s2", "database-2", GROUPS),
            ],
        )
        self.assertEqual(nodes["collibra-table-t1"].parent_id, "collibra-system-s1")
        self.assertEqual(nodes["collibra-table-t2"].parent_id, "collibra-system-s2")
        for node_id in ("collibra-table-t1", "collibra-system-s2"):
            self.assertEqual(nodes[node_id].extra_fields[CONTAINMENT_FIELD], FOUND)

    def test_what_an_element_belongs_to_places_no_table(self) -> None:
        # The schema is an end of a flow and, oddly, an element of a data set a
        # system holds: that is where its flow is lifted to, not where its
        # table is.
        assets = [*TWO_SYSTEMS, asset("d1", "feed", "Data Set")]
        stated = [
            relation("schema-1", "t1", SCHEMA_TABLE, 1),
            relation("d1", "schema-1", SET_ELEMENT, 2),
            relation("s1", "d1", CUSTOM_CONTAINS, 3),
            relation("schema-1", "t2", TARGETS, 4),
        ]
        given = (*DEFAULT_RELATION_RULES, DIRECT[0])
        nodes, _ = build(assets, stated, given)
        self.assertEqual(nodes["collibra-table-d1"].parent_id, "collibra-system-s1")
        self.assertIsNone(nodes["collibra-table-t1"].parent_id)
        self.assertEqual(nodes["collibra-table-d1"].connections, ["collibra-table-t2"])

    def test_a_type_is_not_read_for_what_its_role_says(self) -> None:
        # The roles of both types say "contains"; only the configured one counts.
        nodes, server = build(
            TWO_SYSTEMS,
            [relation("s1", "t1", SCHEMA_TABLE), relation("s2", "t2", CUSTOM_CONTAINS)],
            (RelationRule("SystemContainsTable_C", CONTAINS),),
        )
        self.assertIsNone(nodes["collibra-table-t1"].parent_id)
        self.assertEqual(nodes["collibra-table-t2"].parent_id, "collibra-system-s2")
        self.assertNotIn(
            uuid(SCHEMA_TABLE), [q.get("relationTypeId") for q in server.asked_of("relations")]
        )

    def test_a_server_that_answers_every_relation_places_only_those_of_the_type(self) -> None:
        server = FakeCollibra(
            TWO_SYSTEMS,
            OUT_OF_THE_BOX,
            [
                relation("s1", "t1", CUSTOM_CONTAINS),
                relation("s2", "t1", RELATED),
                relation("s2", "t2", RELATED),
                relation("t1", "t2", RELATED),
            ],
        )
        server.ignores_the_type = True
        connector = CollibraConnector(server.session(), BASE_URL, relation_rules=DIRECT)
        with self.assertLogs(LOGGER, "INFO") as logs:
            nodes = {node.id: node for node in connector.fetch_resource_tree()}
        self.assertEqual(nodes["collibra-table-t1"].parent_id, "collibra-system-s1")
        self.assertIsNone(nodes["collibra-table-t2"].parent_id)
        self.assertEqual(nodes["collibra-table-t1"].connections, [])
        # Three of four answers to the first read, and all four to the second.
        self.assertIn("7 answers skipped", "\n".join(logs.output))

    def test_of_two_systems_equally_near_the_first_by_id_is_taken_and_counted(self) -> None:
        stated = [relation("s2", "t1", CUSTOM_CONTAINS), relation("s1", "t1", CUSTOM_CONTAINS)]
        server = FakeCollibra(TWO_SYSTEMS, OUT_OF_THE_BOX, stated)
        connector = CollibraConnector(server.session(), BASE_URL, relation_rules=DIRECT)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            nodes = {node.id: node for node in connector.fetch_resource_tree()}
        self.assertEqual(nodes["collibra-table-t1"].parent_id, "collibra-system-s1")
        self.assertIn("1 Collibra tables are contained by more than one system", logs.output[0])

    def test_a_system_takes_the_sensitivity_of_a_table_it_holds_through_a_schema(self) -> None:
        type_id = "12345678-aaaa-bbbb-cccc-1234567890ab"
        server = FakeCollibra(
            TWO_SYSTEMS,
            OUT_OF_THE_BOX,
            [relation("s1", "schema-1", HAS_SCHEMA), relation("schema-1", "t1", SCHEMA_TABLE)],
            attributes=[
                {"id": "a1", "type": {"id": type_id}, "asset": {"id": "t1"}, "value": "Restricted"}
            ],
        )
        connector = CollibraConnector(server.session(), BASE_URL, sensitivity_type_ids=[type_id])
        nodes = {node.id: node for node in connector.fetch_resource_tree()}
        self.assertEqual(nodes["collibra-system-s1"].extra_fields["Data_Sensitivity"], "Restricted")
        self.assertNotIn("Data_Sensitivity", nodes["collibra-system-s2"].extra_fields)

    def test_a_system_says_when_its_sensitivity_is_its_tables_and_not_its_own(self) -> None:
        type_id = "12345678-aaaa-bbbb-cccc-1234567890ab"
        for own, table, value, marked in (
            # Nothing stated on the system: the value is the table's, and says so.
            (None, "Internal", "Internal", 1),
            (None, "Restricted", "Restricted", 3),
            (None, "Unsorted", "Unsorted", -1),
            # The table's is above the system's own: the same.
            ("Internal", "Confidential", "Confidential", 2),
            # The system's own is as high or higher: it is Collibra's statement.
            ("Confidential", "Confidential", "Confidential", None),
            ("Restricted", "Internal", "Restricted", None),
            ("Internal", None, "Internal", None),
        ):
            with self.subTest(own=own, table=table):
                stated = [("s1", own), ("t1", table)]
                server = FakeCollibra(
                    TWO_SYSTEMS,
                    OUT_OF_THE_BOX,
                    [relation("s1", "t1", CUSTOM_CONTAINS)],
                    attributes=[
                        {
                            "id": f"a-{held}",
                            "type": {"id": type_id},
                            "asset": {"id": held},
                            "value": v,
                        }
                        for held, v in stated
                        if v is not None
                    ],
                )
                connector = CollibraConnector(
                    server.session(),
                    BASE_URL,
                    relation_rules=DIRECT,
                    sensitivity_type_ids=[type_id],
                )
                nodes = {node.id: node for node in connector.fetch_resource_tree()}
                fields = nodes["collibra-system-s1"].extra_fields
                self.assertEqual(fields["data_sensitivity"], value)
                self.assertEqual(fields.get(rules.ROLLED_UP_RANK_FIELD), marked)
                # A table's value is always its own.
                self.assertNotIn(
                    rules.ROLLED_UP_RANK_FIELD, nodes["collibra-table-t1"].extra_fields
                )


class FlowsTest(ConfigSandbox):
    """A recorded flow reaches the tables it runs between, and their systems."""

    CONTAINED = [relation("s1", "t1", CUSTOM_CONTAINS), relation("s2", "t2", CUSTOM_CONTAINS)]

    def test_a_flow_between_two_tables_connects_them_and_their_systems(self) -> None:
        nodes, _ = build(TWO_SYSTEMS, [*self.CONTAINED, relation("t1", "t2", CUSTOM_FLOWS)], DIRECT)
        self.assertEqual(nodes["collibra-table-t1"].connections, ["collibra-table-t2"])
        self.assertEqual(nodes["collibra-table-t2"].connections, [])
        self.assertEqual(nodes["collibra-system-s1"].connections, ["collibra-system-s2"])
        self.assertEqual(nodes["collibra-system-s2"].connections, [])
        for node in nodes.values():
            self.assertEqual(node.extra_fields[FLOWS_FIELD], FOUND, node.id)

    def test_the_end_a_rule_names_is_the_sender(self) -> None:
        reversed_rules = (DIRECT[0], RelationRule("TableFlowsToTable_C", FLOWS, TAIL))
        nodes, _ = build(
            TWO_SYSTEMS, [*self.CONTAINED, relation("t1", "t2", CUSTOM_FLOWS)], reversed_rules
        )
        self.assertEqual(nodes["collibra-table-t2"].connections, ["collibra-table-t1"])
        self.assertEqual(nodes["collibra-table-t1"].connections, [])
        self.assertEqual(nodes["collibra-system-s2"].connections, ["collibra-system-s1"])

    def test_a_flow_between_two_columns_is_lifted_to_their_tables_and_systems(self) -> None:
        nodes, server = build(
            TWO_SYSTEMS,
            [
                relation("s1", "schema-1", HAS_SCHEMA),
                relation("schema-1", "t1", SCHEMA_TABLE),
                relation("s2", "schema-2", HAS_SCHEMA),
                relation("schema-2", "t2", SCHEMA_TABLE),
                relation("column-1", "t1", COLUMN_TABLE),
                relation("column-2", "t2", COLUMN_TABLE),
                relation("column-3", "t2", COLUMN_TABLE),
                # "Data Element targets Data Element": the head sends.
                relation("column-1", "column-2", TARGETS),
            ],
        )
        self.assertEqual(nodes["collibra-table-t1"].connections, ["collibra-table-t2"])
        self.assertEqual(nodes["collibra-table-t2"].connections, [])
        self.assertEqual(nodes["collibra-system-s1"].connections, ["collibra-system-s2"])
        self.assertEqual(
            nodes["collibra-table-t1"].extra_fields[RELATIONSHIPS_FIELD],
            [["collibra-table-t2", FLOWS_TO]],
        )
        # Containment first, then the flows, then where their ends belong.
        self.assertEqual(
            [query["relationTypeId"] for query in server.asked_of("relations")],
            [uuid(n) for n in (HAS_SCHEMA, SCHEMA_TABLE, TABLE_DATABASE, GROUPS, TARGETS)]
            + [uuid(COLUMN_TABLE), uuid(SET_ELEMENT)],
        )

    def test_only_the_elements_a_flow_names_are_kept(self) -> None:
        columns = [relation(f"column-{n}", "t1", COLUMN_TABLE, n) for n in range(50)]
        server = FakeCollibra(
            TWO_SYSTEMS,
            OUT_OF_THE_BOX,
            [*columns, relation("column-7", "t2", TARGETS)],
        )
        connector = CollibraConnector(server.session(), BASE_URL)
        held, tallies, listed = connector._read_relations(frozenset({"s1", "s2", "t1", "t2"}))
        self.assertTrue(listed)
        self.assertEqual(held.element_holders, {"column-7": {"t1"}})
        self.assertEqual(tallies[ELEMENT].relations, 50)
        nodes = {node.id: node for node in connector.fetch_resource_tree()}
        self.assertEqual(nodes["collibra-table-t1"].connections, ["collibra-table-t2"])

    def test_without_a_flow_between_elements_their_tables_are_not_asked_for(self) -> None:
        for flows in ([], [relation("t1", "t2", TARGETS)]):
            with self.subTest(flows=len(flows)):
                _, server = build(TWO_SYSTEMS, [relation("column-1", "t1", COLUMN_TABLE), *flows])
                asked = [query.get("relationTypeId") for query in server.asked_of("relations")]
                self.assertNotIn(uuid(COLUMN_TABLE), asked)
                self.assertNotIn(uuid(SET_ELEMENT), asked)

    def test_an_element_of_a_table_and_of_a_data_set_lifts_to_both(self) -> None:
        assets = [*TWO_SYSTEMS, asset("d1", "customer set", "Data Set")]
        nodes, _ = build(
            assets,
            [
                relation("column-1", "t1", COLUMN_TABLE),
                relation("d1", "column-1", SET_ELEMENT),
                relation("column-2", "t2", COLUMN_TABLE),
                relation("column-1", "column-2", TARGETS),
            ],
        )
        self.assertEqual(nodes["collibra-table-d1"].connections, ["collibra-table-t2"])
        self.assertEqual(nodes["collibra-table-t1"].connections, ["collibra-table-t2"])

    def test_a_flow_inside_one_table_or_one_system_draws_no_line_to_itself(self) -> None:
        nodes, _ = build(
            TWO_SYSTEMS,
            [
                relation("s1", "t1", CUSTOM_CONTAINS),
                relation("s1", "t2", CUSTOM_CONTAINS),
                relation("t1", "t2", CUSTOM_FLOWS),
                relation("column-1", "t1", COLUMN_TABLE),
                relation("column-2", "t1", COLUMN_TABLE),
                relation("column-1", "column-2", TARGETS),
            ],
            (*DIRECT, *DEFAULT_RELATION_RULES),
        )
        self.assertEqual(nodes["collibra-table-t1"].connections, ["collibra-table-t2"])
        self.assertEqual(nodes["collibra-system-s1"].connections, [])
        self.assertEqual(nodes["collibra-system-s1"].extra_fields[FLOWS_FIELD], NONE_FOUND)

    def test_a_flow_that_reaches_a_system_directly_joins_the_systems(self) -> None:
        nodes, _ = build(
            TWO_SYSTEMS,
            [relation("s2", "t2", CUSTOM_CONTAINS), relation("s1", "t2", CUSTOM_FLOWS)],
            DIRECT,
        )
        self.assertEqual(nodes["collibra-system-s1"].connections, ["collibra-system-s2"])
        self.assertEqual(nodes["collibra-table-t2"].connections, [])

    def test_a_flow_to_a_view_that_was_not_read_joins_the_systems_and_is_found(self) -> None:
        # The receiving column is in a view the connector did not read, in a
        # schema of the other system: the flow reaches that system.
        stated = [
            relation("s1", "schema-1", HAS_SCHEMA, 1),
            relation("schema-1", "t1", SCHEMA_TABLE, 2),
            relation("s2", "schema-2", HAS_SCHEMA, 3),
            relation("schema-2", "view", SCHEMA_TABLE, 4),
            relation("schema-2", "t2", SCHEMA_TABLE, 5),
            relation("column-1", "t1", COLUMN_TABLE, 6),
            relation("column-v", "view", COLUMN_TABLE, 7),
            relation("column-1", "column-v", TARGETS, 8),
        ]
        nodes, _ = build(TWO_SYSTEMS, stated)
        self.assertEqual(nodes["collibra-system-s1"].connections, ["collibra-system-s2"])
        self.assertEqual(nodes["collibra-table-t1"].connections, [])
        # The table's own column sends: it has a flow, drawn between the systems.
        for node_id in ("collibra-table-t1", "collibra-system-s1", "collibra-system-s2"):
            self.assertEqual(nodes[node_id].extra_fields[FLOWS_FIELD], FOUND, node_id)
        self.assertEqual(nodes["collibra-table-t2"].extra_fields[FLOWS_FIELD], NONE_FOUND)
        # And the other way round: a view that sends to a table.
        back = [*stated[:7], relation("column-v", "column-1", TARGETS, 8)]
        nodes, _ = build(TWO_SYSTEMS, back)
        self.assertEqual(nodes["collibra-system-s2"].connections, ["collibra-system-s1"])
        self.assertEqual(nodes["collibra-table-t1"].extra_fields[FLOWS_FIELD], FOUND)

    def test_a_flow_that_joins_nothing_is_not_placed_and_its_ends_say_so(self) -> None:
        # The same, with the table under no system: a table and a system are
        # the ends, and no line of the model joins the two.
        stated = [
            relation("s2", "schema-2", HAS_SCHEMA, 3),
            relation("schema-2", "view", SCHEMA_TABLE, 4),
            relation("schema-2", "t2", SCHEMA_TABLE, 5),
            relation("column-1", "t1", COLUMN_TABLE, 6),
            relation("column-v", "view", COLUMN_TABLE, 7),
            relation("column-1", "column-v", TARGETS, 8),
        ]
        with self.assertLogs(LOGGER, "INFO") as logs:
            nodes, _ = build(TWO_SYSTEMS, stated)
        self.assertEqual([node.connections for node in nodes.values()], [[], [], [], []])
        for node_id in ("collibra-table-t1", "collibra-system-s2"):
            self.assertEqual(
                nodes[node_id].extra_fields[FLOWS_FIELD], rules.NOT_REPORTED_UNDRAWN, node_id
            )
        # Nothing was drawn, so no other asset is said to have none.
        for node_id in ("collibra-table-t2", "collibra-system-s1"):
            self.assertEqual(
                nodes[node_id].extra_fields[FLOWS_FIELD], NOT_REPORTED_OFF_TREE, node_id
            )
        text = "\n".join(logs.output)
        self.assertIn("1 flows in 1 types, 0 drawn, 1 lifted and not drawn, 0 not lifted", text)
        self.assertIn("2 Collibra assets have flows that join no two tables", text)

    def test_an_asset_with_a_drawn_flow_is_found_whatever_else_joins_nothing(self) -> None:
        stated = [
            relation("column-1", "t1", COLUMN_TABLE, 1),
            relation("column-2", "t1", COLUMN_TABLE, 2),
            relation("column-3", "t2", COLUMN_TABLE, 3),
            relation("column-1", "column-2", TARGETS, 4),
            relation("column-1", "column-3", TARGETS, 5),
        ]
        with self.assertLogs(LOGGER, "INFO") as logs:
            nodes, _ = build(TWO_SYSTEMS, stated)
        self.assertEqual(nodes["collibra-table-t1"].connections, ["collibra-table-t2"])
        self.assertEqual(nodes["collibra-table-t1"].extra_fields[FLOWS_FIELD], FOUND)
        # It is not counted among the assets whose flows join nothing.
        self.assertNotIn("join no two tables", "\n".join(logs.output))
        # Alone, the flow inside the table draws nothing and says so.
        nodes, _ = build(TWO_SYSTEMS, stated[:4])
        self.assertEqual(
            nodes["collibra-table-t1"].extra_fields[FLOWS_FIELD], rules.NOT_REPORTED_UNDRAWN
        )

    def test_the_same_flow_stated_twice_is_one_connection_in_a_stable_order(self) -> None:
        assets = [*TWO_SYSTEMS, asset("t3", "invoices", "Table")]
        stated = [
            relation("t1", "t3", CUSTOM_FLOWS, 1),
            relation("t1", "t2", CUSTOM_FLOWS, 2),
            relation("t1", "t2", CUSTOM_FLOWS, 3),
        ]
        for order in (stated, stated[::-1]):
            nodes, _ = build(assets, order, DIRECT)
            self.assertEqual(
                nodes["collibra-table-t1"].connections, ["collibra-table-t2", "collibra-table-t3"]
            )

    def test_every_connection_keeps_its_type_for_the_curated_model(self) -> None:
        domains = [
            {"id": "d1", "name": "Customer Data", "community": {"id": "c1", "name": "Sales"}}
        ]
        assets = [{**held, "domain": {"id": "d1"}} for held in TWO_SYSTEMS]
        nodes, _ = build(assets, [relation("t1", "t2", CUSTOM_FLOWS)], DIRECT, domains=domains)
        table = nodes["collibra-table-t1"]
        self.assertEqual(table.connections, ["collibra-domain-d1", "collibra-table-t2"])
        self.assertEqual(
            table.extra_fields[RELATIONSHIPS_FIELD],
            [["collibra-domain-d1", "CONNECTS"], ["collibra-table-t2", "Flows To"]],
        )
        self.assertEqual(
            nodes["collibra-table-t2"].extra_fields[RELATIONSHIPS_FIELD],
            [["collibra-domain-d1", "CONNECTS"]],
        )
        self.assertNotIn(RELATIONSHIPS_FIELD, nodes["collibra-domain-d1"].extra_fields)
        self.assertEqual(f"$.extra_fields.{RELATIONSHIPS_FIELD}", COLLIBRA_RELATIONSHIPS_PATH)
        self.assertEqual((rules.CONNECTS, FLOWS_TO), (CONNECTS, "Flows To"))


class AbsenceTest(ConfigSandbox):
    """An asset with no containment or no flow says which of three it is: none
    was found, none was reported, or it was not read."""

    def states(self, nodes: Mapping[str, ResourceNode], node_id: str) -> Tuple[str, str]:
        fields = nodes[node_id].extra_fields
        return fields[CONTAINMENT_FIELD], fields[FLOWS_FIELD]

    def test_with_no_rule_nothing_is_asked_and_the_assets_say_not_read(self) -> None:
        nodes, server = build(TWO_SYSTEMS, [relation("s1", "t1", CUSTOM_CONTAINS)], ())
        self.assertEqual(server.asked_of("relationTypes") + server.asked_of("relations"), [])
        for node_id in ("collibra-system-s1", "collibra-table-t1"):
            self.assertEqual(self.states(nodes, node_id), (NOT_READ_OFF, NOT_READ_OFF))
        self.assertIsNone(nodes["collibra-table-t1"].parent_id)

    def test_relations_of_other_types_only_are_not_reported_and_never_none_found(self) -> None:
        cases = {
            "no configured type exists": [OUT_OF_THE_BOX[-1]],
            "the configured types hold no relation": OUT_OF_THE_BOX,
        }
        for name, types in cases.items():
            with self.subTest(name):
                server = FakeCollibra(TWO_SYSTEMS, types, [relation("s1", "t1", RELATED)])
                connector = CollibraConnector(server.session(), BASE_URL)
                with self.assertLogs(LOGGER, "WARNING") as logs:
                    nodes = {node.id: node for node in connector.fetch_resource_tree()}
                self.assertEqual(
                    self.states(nodes, "collibra-table-t1"),
                    (NOT_REPORTED_NO_TYPE, NOT_REPORTED_NO_TYPE),
                )
                self.assertEqual(
                    [line.split(":", 2)[2] for line in logs.output],
                    [
                        f"Collibra containment for assets that show none: {NOT_REPORTED_NO_TYPE}",
                        f"Collibra flows for assets that show none: {NOT_REPORTED_NO_TYPE}",
                    ],
                )
                # One request for one relation of any type, asked once.
                self.assertEqual(
                    [q for q in server.asked_of("relations") if "relationTypeId" not in q],
                    [{"limit": 1}],
                )

    def test_a_catalogue_with_no_relation_at_all_says_none_found(self) -> None:
        nodes, server = build(TWO_SYSTEMS, [])
        self.assertEqual(self.states(nodes, "collibra-system-s1"), (NONE_FOUND, NONE_FOUND))
        self.assertEqual(len([q for q in server.asked_of("relations") if q == {"limit": 1}]), 1)

    def test_relations_that_join_nothing_that_was_read_are_not_reported(self) -> None:
        nodes, server = build(
            TWO_SYSTEMS,
            [
                relation("other-system", "other-schema", HAS_SCHEMA),
                relation("column-8", "column-9", TARGETS),
            ],
        )
        self.assertEqual(
            self.states(nodes, "collibra-table-t1"),
            (NOT_REPORTED_OFF_TREE, NOT_REPORTED_OFF_TREE),
        )
        self.assertNotIn({"limit": 1}, server.asked_of("relations"))

    def test_an_asset_with_none_says_none_found_once_others_were_placed(self) -> None:
        nodes, _ = build(
            TWO_SYSTEMS,
            [relation("s1", "t1", CUSTOM_CONTAINS), relation("t1", "t2", CUSTOM_FLOWS)],
            DIRECT,
        )
        self.assertEqual(self.states(nodes, "collibra-table-t1"), (FOUND, FOUND))
        self.assertEqual(self.states(nodes, "collibra-system-s1"), (FOUND, NONE_FOUND))
        self.assertEqual(self.states(nodes, "collibra-table-t2"), (NONE_FOUND, FOUND))
        self.assertEqual(self.states(nodes, "collibra-system-s2"), (NONE_FOUND, NONE_FOUND))

    def test_one_meaning_switched_off_is_not_read_while_the_other_is(self) -> None:
        nodes, _ = build(
            TWO_SYSTEMS,
            [relation("s1", "t1", CUSTOM_CONTAINS), relation("t1", "t2", CUSTOM_FLOWS)],
            DIRECT[:1],
        )
        self.assertEqual(self.states(nodes, "collibra-table-t1"), (FOUND, NOT_READ_OFF))
        self.assertEqual(nodes["collibra-table-t1"].connections, [])

    def test_the_types_collibra_lacks_are_counted_and_logged_without_control_characters(
        self,
    ) -> None:
        given = (RelationRule("Forged\nline", FLOWS), RelationRule("SchemaContainsTable", CONTAINS))
        server = FakeCollibra(TWO_SYSTEMS, OUT_OF_THE_BOX, [])
        connector = CollibraConnector(server.session(), BASE_URL, relation_rules=given)
        with self.assertLogs(LOGGER, "INFO") as logs:
            connector.fetch_resource_tree()
        line = next(line for line in logs.output if "it lacks" in line)
        self.assertIn("Collibra holds 1 of the 2 configured relation types", line)
        self.assertNotIn("\n", line)


class BoundedReadsTest(ConfigSandbox):
    """Every read ends: by cursor, a page at a time, to a limit."""

    def flows(self, count: int) -> List[Dict[str, Any]]:
        return [
            relation("t1", f"t{number}", CUSTOM_FLOWS, number) for number in range(2, count + 2)
        ]

    def test_relations_are_read_by_cursor_a_page_at_a_time(self) -> None:
        assets = [asset("t1", "a", "Table")] + [asset(f"t{n}", "x", "Table") for n in range(2, 7)]
        server = FakeCollibra(assets, OUT_OF_THE_BOX, self.flows(5))
        server.page_size = 2
        connector = CollibraConnector(server.session(), BASE_URL, relation_rules=DIRECT[1:])
        nodes = {node.id: node for node in connector.fetch_resource_tree()}
        self.assertEqual(len(nodes["collibra-table-t1"].connections), 5)
        self.assertEqual(
            [query.get("cursor") for query in server.asked_of("relations")], ["", "2", "4"]
        )
        for query in server.asked_of("relations"):
            self.assertEqual(set(query), {"relationTypeId", "limit", "cursor"})

    def test_a_server_that_knows_no_cursor_is_read_by_offset(self) -> None:
        assets = [asset("t1", "a", "Table"), asset("t2", "b", "Table")]
        server = FakeCollibra(assets, OUT_OF_THE_BOX, self.flows(1))
        server.knows_cursors = False
        connector = CollibraConnector(server.session(), BASE_URL, relation_rules=DIRECT[1:])
        with patch.object(collibra, "RELATIONS_PAGE_SIZE", 1):
            nodes = {node.id: node for node in connector.fetch_resource_tree()}
        self.assertEqual(nodes["collibra-table-t1"].connections, ["collibra-table-t2"])
        self.assertEqual(
            [(q.get("cursor"), q.get("offset")) for q in server.asked_of("relations")],
            [("", None), (None, 1)],
        )

    def test_flows_past_the_limit_are_cut_counted_and_said_to_be_not_read(self) -> None:
        assets = [asset("t1", "a", "Table")] + [asset(f"t{n}", "x", "Table") for n in range(2, 9)]
        server = FakeCollibra(assets, OUT_OF_THE_BOX, self.flows(7))
        server.page_size = 2
        connector = CollibraConnector(server.session(), BASE_URL, relation_rules=DIRECT[1:])
        with patch.object(collibra, "MAX_PAGES", 2), self.assertLogs(LOGGER, "WARNING") as logs:
            nodes = {node.id: node for node in connector.fetch_resource_tree()}
        self.assertEqual(len(server.asked_of("relations")), 2)
        self.assertEqual(len(nodes["collibra-table-t1"].connections), 4)
        self.assertEqual(nodes["collibra-table-t1"].extra_fields[FLOWS_FIELD], FOUND)
        self.assertEqual(nodes["collibra-table-t8"].extra_fields[FLOWS_FIELD], NOT_READ_CUT)
        self.assertIn("were cut at 2 pages; 4 of the meaning are read so far", logs.output[0])
        self.assertIn(f"Collibra flows for assets that show none: {NOT_READ_CUT}", logs.output[-1])

    def test_a_cut_read_of_elements_leaves_unplaced_flows_not_read(self) -> None:
        assets = [asset("t1", "a", "Table"), asset("t2", "b", "Table"), asset("t3", "c", "Table")]
        stated = [
            relation("column-1", "t1", COLUMN_TABLE, 1),
            relation("column-2", "t2", COLUMN_TABLE, 2),
            relation("column-3", "t3", COLUMN_TABLE, 3),
            relation("column-1", "column-2", TARGETS, 4),
            relation("column-1", "column-3", TARGETS, 5),
        ]
        server = FakeCollibra(assets, OUT_OF_THE_BOX, stated)
        server.page_size = 2
        connector = CollibraConnector(server.session(), BASE_URL)
        with patch.object(collibra, "MAX_PAGES", 1), self.assertLogs(LOGGER, "INFO") as logs:
            nodes = {node.id: node for node in connector.fetch_resource_tree()}
        self.assertEqual(nodes["collibra-table-t1"].connections, ["collibra-table-t2"])
        self.assertEqual(nodes["collibra-table-t3"].extra_fields[FLOWS_FIELD], NOT_READ_CUT)
        counts = next(line for line in logs.output if "Collibra relations:" in line)
        self.assertIn("1 drawn, 0 lifted and not drawn, 1 not lifted", counts)

    def test_a_cut_read_of_elements_that_left_no_flow_unplaced_is_none_found(self) -> None:
        assets = [asset("t1", "a", "Table"), asset("t2", "b", "Table"), asset("t3", "c", "Table")]
        stated = [
            relation("column-1", "t1", COLUMN_TABLE, 1),
            relation("column-2", "t2", COLUMN_TABLE, 2),
            relation("column-9", "t3", COLUMN_TABLE, 3),
            relation("column-1", "column-2", TARGETS, 4),
        ]
        server = FakeCollibra(assets, OUT_OF_THE_BOX, stated)
        server.page_size = 2
        connector = CollibraConnector(server.session(), BASE_URL)
        with patch.object(collibra, "MAX_PAGES", 1), self.assertLogs(LOGGER, "WARNING") as logs:
            nodes = {node.id: node for node in connector.fetch_resource_tree()}
        self.assertIn("were cut at 1 pages", logs.output[0])
        self.assertFalse([line for line in logs.output if "Collibra flows for assets" in line])
        self.assertEqual(nodes["collibra-table-t1"].connections, ["collibra-table-t2"])
        self.assertEqual(nodes["collibra-table-t3"].extra_fields[FLOWS_FIELD], NONE_FOUND)

    def test_by_offset_a_read_that_ends_on_the_limit_is_whole_and_one_row_more_is_a_cut(
        self,
    ) -> None:
        for rows, cut in ((4, False), (5, True)):
            with self.subTest(rows=rows):
                stated = [
                    relation("s1", f"t{number}", CUSTOM_CONTAINS, number) for number in range(rows)
                ]
                server = FakeCollibra(TWO_SYSTEMS, OUT_OF_THE_BOX, stated)
                server.knows_cursors = False
                connector = CollibraConnector(server.session(), BASE_URL, relation_rules=DIRECT[:1])
                with (
                    patch.object(collibra, "MAX_PAGES", 2),
                    patch.object(collibra, "RELATIONS_PAGE_SIZE", 2),
                ):
                    if cut:
                        with self.assertRaises(ReadCut):
                            connector.fetch_resource_tree()
                    else:
                        nodes = {node.id: node for node in connector.fetch_resource_tree()}
                        self.assertEqual(nodes["collibra-table-t1"].parent_id, "collibra-system-s1")
                # The question past the limit: one row, where the next page would start.
                last = server.asked_of("relations")[-1]
                self.assertEqual((last.get("limit"), last.get("offset")), (1, 4))
                self.assertNotIn("cursor", last)

    def test_the_relation_types_are_asked_for_a_full_page_at_a_time(self) -> None:
        _, server = build(TWO_SYSTEMS, [relation("s1", "t1", CUSTOM_CONTAINS)], DIRECT)
        self.assertEqual(server.asked_of("relationTypes"), [{"limit": 1000, "offset": 0}])
        # Over several pages the list is whole when it is as long as its total.
        server = FakeCollibra(TWO_SYSTEMS, OUT_OF_THE_BOX, [relation("s1", "t1", CUSTOM_CONTAINS)])
        connector = CollibraConnector(server.session(), BASE_URL, relation_rules=DIRECT)
        with patch.object(collibra, "RELATION_TYPES_PAGE_SIZE", 4):
            nodes = {node.id: node for node in connector.fetch_resource_tree()}
        self.assertEqual(nodes["collibra-table-t1"].parent_id, "collibra-system-s1")
        self.assertEqual([query["offset"] for query in server.asked_of("relationTypes")], [0, 4, 8])

    def test_a_list_of_relation_types_that_may_not_be_whole_is_not_resolved_from(self) -> None:
        twice = [*OUT_OF_THE_BOX[:-1], OUT_OF_THE_BOX[0]]
        for label, types, total, size in (
            ("a total above the rows read", OUT_OF_THE_BOX, len(OUT_OF_THE_BOX) + 1, 1000),
            ("a total below the rows read", OUT_OF_THE_BOX, len(OUT_OF_THE_BOX) - 1, 1000),
            ("a type listed twice", twice, len(twice), 1000),
            ("several pages and no total", OUT_OF_THE_BOX, None, 4),
        ):
            with self.subTest(label):
                server = FakeCollibra(TWO_SYSTEMS, types, [relation("s1", "t1", CUSTOM_CONTAINS)])
                server.totals["relationTypes"] = total
                flows_only = [rule for rule in DIRECT if rule.meaning == FLOWS]
                connector = CollibraConnector(server.session(), BASE_URL, relation_rules=flows_only)
                with (
                    patch.object(collibra, "RELATION_TYPES_PAGE_SIZE", size),
                    self.assertLogs(LOGGER, "WARNING") as logs,
                ):
                    nodes = {node.id: node for node in connector.fetch_resource_tree()}
                self.assertEqual(server.asked_of("relations"), [], "nothing is resolved")
                for node in nodes.values():
                    self.assertEqual(node.extra_fields[CONTAINMENT_FIELD], rules.NOT_READ_OFF)
                    self.assertEqual(node.extra_fields[FLOWS_FIELD], rules.NOT_READ_TYPES)
                self.assertIn("relation types were not read whole", logs.output[0])
                # With a rule of containment the tables would all leave their
                # systems, so the source fails as it does for cut containment.
                server = FakeCollibra(TWO_SYSTEMS, types, [relation("s1", "t1", CUSTOM_CONTAINS)])
                server.totals["relationTypes"] = total
                for configured in (DIRECT, [r for r in DIRECT if r.meaning == CONTAINS]):
                    connector = CollibraConnector(
                        server.session(), BASE_URL, relation_rules=configured
                    )
                    with (
                        patch.object(collibra, "RELATION_TYPES_PAGE_SIZE", size),
                        self.assertLogs(LOGGER, "WARNING"),
                        self.assertRaisesRegex(APIError, "relationTypes .* not read whole"),
                    ):
                        connector.fetch_resource_tree()
                self.assertEqual(server.asked_of("relations"), [])
        # One page without a total is whole: there is no second page to disagree with.
        server = FakeCollibra(TWO_SYSTEMS, OUT_OF_THE_BOX, [relation("s1", "t1", CUSTOM_CONTAINS)])
        server.totals["relationTypes"] = None
        connector = CollibraConnector(server.session(), BASE_URL, relation_rules=DIRECT)
        nodes = {node.id: node for node in connector.fetch_resource_tree()}
        self.assertEqual(nodes["collibra-table-t1"].parent_id, "collibra-system-s1")

    def elements(self) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Three tables and a data set; a column of the first sends to a column of
        the second and to an element of the data set, behind many other columns."""
        assets = [asset(f"t{n}", "x", "Table") for n in (1, 2, 3)] + [asset("d1", "y", "Data Set")]
        others = [relation(uuid(900 + n), "t3", COLUMN_TABLE, n) for n in range(6)]
        stated = [
            *others,
            relation(uuid(101), "t1", COLUMN_TABLE, 11),
            relation(uuid(102), "t2", COLUMN_TABLE, 12),
            *[relation("d1", uuid(950 + n), SET_ELEMENT, 20 + n) for n in range(4)],
            relation("d1", uuid(103), SET_ELEMENT, 13),
            relation(uuid(101), uuid(102), TARGETS, 14),
            relation(uuid(101), uuid(103), TARGETS, 15),
        ]
        return assets, stated

    def test_after_a_cut_the_ends_of_flows_are_asked_for_one_at_a_time(self) -> None:
        assets, stated = self.elements()
        server = FakeCollibra(assets, OUT_OF_THE_BOX, stated)
        server.page_size = 2
        connector = CollibraConnector(server.session(), BASE_URL)
        with patch.object(collibra, "MAX_PAGES", 2), self.assertLogs(LOGGER, "WARNING") as logs:
            nodes = {node.id: node for node in connector.fetch_resource_tree()}
        self.assertEqual(
            nodes["collibra-table-t1"].connections, ["collibra-table-t2", "collibra-table-d1"]
        )
        # Every end was asked for, so an asset without a flow has none.
        self.assertEqual(nodes["collibra-table-t3"].extra_fields[FLOWS_FIELD], NONE_FOUND)
        asked = next(line for line in logs.output if "one at a time" in line)
        self.assertIn("3 of the 3 ends of flows", asked)
        self.assertIn("whole for them", asked)
        lookups = [q for q in server.asked_of("relations") if "sourceId" in q or "targetId" in q]
        # A column is the source of "is part of"; an element the target of "contains".
        self.assertEqual(
            [(q["relationTypeId"], q.get("sourceId"), q.get("targetId")) for q in lookups],
            [(uuid(COLUMN_TABLE), uuid(end), None) for end in (101, 102, 103)]
            + [(uuid(SET_ELEMENT), None, uuid(end)) for end in (101, 102, 103)],
        )
        for query in lookups:
            self.assertEqual(set(query) - {"sourceId", "targetId"}, {"relationTypeId", "limit"})

    def test_an_end_the_cut_read_gave_a_table_is_not_asked_for_again(self) -> None:
        assets, stated = self.elements()
        first = relation(uuid(102), "t2", COLUMN_TABLE, 12)
        server = FakeCollibra(assets, OUT_OF_THE_BOX, [first, *stated])
        server.page_size = 2
        connector = CollibraConnector(server.session(), BASE_URL)
        with patch.object(collibra, "MAX_PAGES", 2), self.assertLogs(LOGGER, "WARNING") as logs:
            connector.fetch_resource_tree()
        lookups = [q for q in server.asked_of("relations") if "sourceId" in q or "targetId" in q]
        self.assertEqual(
            {q.get("sourceId") or q.get("targetId") for q in lookups},
            {uuid(101), uuid(103)},
        )
        self.assertIn("2 of the 2 ends of flows", "\n".join(logs.output))

    def test_no_more_than_a_thousand_ends_are_asked_for(self) -> None:
        self.assertEqual(collibra.MAX_ELEMENT_LOOKUPS, 1000)
        self.assertEqual(collibra.RELATION_TYPES_PAGE_SIZE, 1000)
        self.assertEqual(collibra.ELEMENT_LOOKUPS_SECONDS, 300)

    def test_a_request_for_one_end_that_fails_leaves_the_read_cut_and_keeps_the_source(
        self,
    ) -> None:
        class Failing(FakeCollibra):
            def get(
                self, url: str, params: Optional[Mapping[str, Any]] = None, **_: object
            ) -> FakeResponse:
                if (params or {}).get("sourceId") == uuid(102):
                    self.asked.append(("relations", dict(params or {})))
                    return FakeResponse(502)
                return super().get(url, params)

        assets, stated = self.elements()
        server = Failing(assets, OUT_OF_THE_BOX, stated)
        server.page_size = 2
        connector = CollibraConnector(server.session(), BASE_URL)
        with patch.object(collibra, "MAX_PAGES", 2), self.assertLogs(LOGGER, "WARNING") as logs:
            nodes = {node.id: node for node in connector.fetch_resource_tree()}
        # What was read before the failure is kept, and nothing is asked after it.
        self.assertEqual(len(nodes), 4)
        lookups = [q for q in server.asked_of("relations") if "sourceId" in q or "targetId" in q]
        self.assertEqual([q.get("sourceId") for q in lookups], [uuid(101), uuid(102)])
        self.assertEqual(nodes["collibra-table-t1"].connections, [])
        self.assertEqual(nodes["collibra-table-t1"].extra_fields[FLOWS_FIELD], NOT_READ_CUT)
        self.assertEqual(nodes["collibra-table-t3"].extra_fields[FLOWS_FIELD], NOT_READ_CUT)
        text = "\n".join(logs.output)
        self.assertIn("in 1 of 6 requests", text)
        self.assertIn("still cut", text)
        self.assertIn("stopped after 1 of 6: a request failed: Collibra relations fetch", text)
        self.assertIn("status 502", text)

    def test_the_requests_for_the_ends_stop_when_their_time_is_up(self) -> None:
        assets, stated = self.elements()
        for label, clock, made in (
            ("no time at all", [0.0, 300.0], 0),
            ("time for two", [0.0, 0.0, 299.9, 300.0], 2),
        ):
            with self.subTest(label):
                server = FakeCollibra(assets, OUT_OF_THE_BOX, stated)
                server.page_size = 2
                connector = CollibraConnector(server.session(), BASE_URL)
                with (
                    patch.object(collibra, "MAX_PAGES", 2),
                    patch("ardoq_sync.connectors.collibra.time.monotonic", side_effect=clock),
                    self.assertLogs(LOGGER, "WARNING") as logs,
                ):
                    nodes = {node.id: node for node in connector.fetch_resource_tree()}
                lookups = [
                    q for q in server.asked_of("relations") if "sourceId" in q or "targetId" in q
                ]
                self.assertEqual(len(lookups), made)
                text = "\n".join(logs.output)
                self.assertIn(f"stopped after {made} of 6: the time allowed ran out", text)
                self.assertIn("still cut", text)
                self.assertEqual(nodes["collibra-table-t3"].extra_fields[FLOWS_FIELD], NOT_READ_CUT)

    def test_the_ends_asked_for_one_at_a_time_are_bounded_and_uuids_only(self) -> None:
        assets, stated = self.elements()
        for label, limit, more, asked in (
            ("more ends than are asked for", 2, [], 2),
            ("an end whose ID is no UUID", 1000, [relation("t1", "../x", TARGETS, 16)], 3),
        ):
            with self.subTest(label):
                server = FakeCollibra(assets, OUT_OF_THE_BOX, [*stated, *more])
                server.page_size = 2
                connector = CollibraConnector(server.session(), BASE_URL)
                with (
                    patch.object(collibra, "MAX_PAGES", 2),
                    patch.object(collibra, "MAX_ELEMENT_LOOKUPS", limit),
                    self.assertLogs(LOGGER, "WARNING") as logs,
                ):
                    nodes = {node.id: node for node in connector.fetch_resource_tree()}
                lookups = [
                    q for q in server.asked_of("relations") if "sourceId" in q or "targetId" in q
                ]
                self.assertEqual(len(lookups), asked * 2)
                self.assertTrue(all("/" not in str(q) for q in lookups))
                self.assertIn("still cut", "\n".join(logs.output))
                self.assertEqual(nodes["collibra-table-t3"].extra_fields[FLOWS_FIELD], NOT_READ_CUT)

    def test_a_server_that_answers_a_full_page_for_one_end_leaves_the_read_cut(self) -> None:
        assets, stated = self.elements()
        server = FakeCollibra(assets, OUT_OF_THE_BOX, stated)
        server.ignores_the_end = True
        connector = CollibraConnector(server.session(), BASE_URL)
        with (
            patch.object(collibra, "MAX_PAGES", 2),
            patch.object(collibra, "RELATIONS_PAGE_SIZE", 2),
            self.assertLogs(LOGGER, "WARNING") as logs,
        ):
            nodes = {node.id: node for node in connector.fetch_resource_tree()}
        # One request for each end and type, however much the server would answer.
        lookups = [q for q in server.asked_of("relations") if "sourceId" in q or "targetId" in q]
        self.assertEqual(len(lookups), 6)
        asked = next(line for line in logs.output if "one at a time" in line)
        self.assertIn("6 answers were full pages", asked)
        self.assertIn("still cut", asked)
        self.assertEqual(nodes["collibra-table-t3"].extra_fields[FLOWS_FIELD], NOT_READ_CUT)

    def test_containment_past_the_limit_fails_the_source(self) -> None:
        stated = [relation("s1", f"t{number}", CUSTOM_CONTAINS, number) for number in range(5)]
        server = FakeCollibra(TWO_SYSTEMS, OUT_OF_THE_BOX, stated)
        server.page_size = 2
        connector = CollibraConnector(server.session(), BASE_URL, relation_rules=DIRECT)
        # The limit is an APIError like any failed page: the source fails for the run.
        with patch.object(collibra, "MAX_PAGES", 2):
            with self.assertRaisesRegex(APIError, "more than 2 pages") as raised:
                connector.fetch_resource_tree()
        self.assertIsInstance(raised.exception, ReadCut)

    def test_a_failed_page_of_any_relation_read_fails_the_source(self) -> None:
        class Failing(FakeCollibra):
            def get(
                self, url: str, params: Optional[Mapping[str, Any]] = None, **_: object
            ) -> FakeResponse:
                if url.endswith("/relations") and (params or {}).get("cursor") == "2":
                    return FakeResponse(502)
                return super().get(url, params)

        for given in (DIRECT[:1], DIRECT[1:]):
            with self.subTest(meaning=given[0].meaning):
                number = CUSTOM_CONTAINS if given[0].meaning == CONTAINS else CUSTOM_FLOWS
                stated = [relation("s1", f"t{n}", number, n) for n in range(5)]
                server = Failing(TWO_SYSTEMS, OUT_OF_THE_BOX, stated)
                server.page_size = 2
                connector = CollibraConnector(server.session(), BASE_URL, relation_rules=given)
                with self.assertLogs(LOGGER, "ERROR"), self.assertRaises(APIError) as raised:
                    connector.fetch_resource_tree()
                self.assertNotIsInstance(raised.exception, ReadCut)

    def test_only_fixed_addresses_of_the_core_api_are_read_and_nothing_is_written(self) -> None:
        given = parse_relation_rules("SystemContainsTable_C=contains,TableFlowsToTable_C=flows")
        nodes, server = build(TWO_SYSTEMS, [relation("s1", "t1", CUSTOM_CONTAINS)], given)
        self.assertTrue(nodes)
        self.assertEqual(
            {endpoint for endpoint, _ in server.asked},
            {"assetTypes", "assets", "domains", "relationTypes", "relations"},
        )
        # A type's public ID is looked up in the answer and never sent anywhere.
        sent = json.dumps([query for _, query in server.asked])
        self.assertNotIn("_C", sent)
        self.assertEqual(
            [
                name
                for name in ("post", "put", "patch", "delete", "request")
                if hasattr(server, name)
            ],
            [],
        )

    def test_the_connector_takes_its_rules_from_the_settings(self) -> None:
        Config.COLLIBRA_BASE_URL = BASE_URL
        Config.COLLIBRA_ARDOQ_WORKSPACE_ID = "ws-collibra"
        Config.COLLIBRA_API_KEY = "not-a-key"
        Config.COLLIBRA_RELATION_TYPES = DIRECT
        made = CollibraConnector.create(
            FakeFlags(**{FF_CONNECTOR_COLLIBRA: True}), session=FakeCollibra().session()
        )
        assert isinstance(made, CollibraConnector)
        self.assertEqual(made.relation_rules, DIRECT)


def collibra_node(
    asset_id: str, name: str, kind: str, connections: Sequence[str] = (), **extra: Any
) -> ResourceNode:
    return ResourceNode(
        id=asset_id,
        name=name,
        depth=0 if kind == "CollibraSystem" else 1,
        source="Collibra",
        resource_type=kind,
        extra_fields=dict(extra),
        connections=list(connections),
    )


class CuratedTypeTest(unittest.TestCase):
    """The curated model keeps the type of a recorded flow, once."""

    def relationships(self, scenario: Scenario) -> Set[Tuple[str, str, str, str]]:
        return {
            (
                row["source_enterprise_entity_id"],
                row["relationship_type"],
                row["target_enterprise_entity_id"],
                row["record_status"],
            )
            for row in scenario.table(SCHEMAS.silver_canonical, CANONICAL_RELATIONSHIP_TABLE)
        }

    def test_a_flow_is_a_flow_and_the_domain_link_a_plain_connection(self) -> None:
        scenario = Scenario()
        typed = [["collibra-domain-d1", "CONNECTS"], ["collibra-table-t2", "Flows To"]]
        plain = ["collibra-domain-d1", "collibra-table-t2"]
        records = [
            collibra_node("collibra-domain-d1", "Customer Data", "CollibraDomain"),
            collibra_node("collibra-table-t2", "orders", "CollibraDataset"),
        ]
        first = collibra_node("collibra-table-t1", "customers", "CollibraDataset", plain)
        # A record written before the typed list was kept states plain connections.
        scenario.sync(0, {"Collibra": [first, *records]})
        table, domain, other = (
            scenario.entity("Collibra", f"collibra-{name}")
            for name in ("table-t1", "domain-d1", "table-t2")
        )
        self.assertEqual(
            self.relationships(scenario),
            {(table, CONNECTS, domain, "ACTIVE"), (table, CONNECTS, other, "ACTIVE")},
        )
        now = collibra_node(
            "collibra-table-t1",
            "customers",
            "CollibraDataset",
            plain,
            **{RELATIONSHIPS_FIELD: typed},
        )
        scenario.sync(1, {"Collibra": [now, *records]})
        # The flow is stated once, as a flow: the plain connection it was is stale.
        self.assertEqual(
            self.relationships(scenario),
            {
                (table, CONNECTS, domain, "ACTIVE"),
                (table, FLOWS_TO, other, "ACTIVE"),
                (table, CONNECTS, other, "STALE"),
            },
        )

    def test_the_tree_the_connector_builds_reaches_the_curated_model_typed(self) -> None:
        nodes, _ = build(
            TWO_SYSTEMS,
            [
                relation("s1", "t1", CUSTOM_CONTAINS),
                relation("s2", "t2", CUSTOM_CONTAINS),
                relation("t1", "t2", CUSTOM_FLOWS),
            ],
            DIRECT,
        )
        scenario = Scenario()
        scenario.sync(0, {"Collibra": list(nodes.values())})
        entity = {
            name: scenario.entity("Collibra", f"collibra-{name}")
            for name in ("system-s1", "system-s2", "table-t1", "table-t2")
        }
        self.assertEqual(
            self.relationships(scenario),
            {
                (entity["system-s1"], "CONTAINS", entity["table-t1"], "ACTIVE"),
                (entity["system-s2"], "CONTAINS", entity["table-t2"], "ACTIVE"),
                (entity["table-t1"], FLOWS_TO, entity["table-t2"], "ACTIVE"),
                (entity["system-s1"], FLOWS_TO, entity["system-s2"], "ACTIVE"),
            },
        )


Operation = Tuple[str, str, str]


def operations(body: bytes) -> List[Operation]:
    """Each operation of a batch request: its collection, its verb and itself."""
    held: Dict[str, Dict[str, List[Any]]] = json.loads(body)
    return [
        (collection, verb, json.dumps(item, sort_keys=True))
        for collection, verbs in held.items()
        for verb, items in verbs.items()
        for item in items
    ]


@functools.cache
def run_with_relations() -> ReviewRun:
    return run_review()


@functools.cache
def run_without_relations() -> ReviewRun:
    return run_review(
        configure=lambda settings: dataclasses.replace(settings, collibra_relation_types=())
    )


class RolledUpSensitivityTest(unittest.TestCase):
    """A system's sensitivity that Collibra's connector took from the table it
    holds never lowers what the CMDB states for the same application in the
    curated model, on the offline review's records: one run of the engine and
    the DuckDB model for each case."""

    def survived(
        self, table_says: str, cmdb_says: str = "Confidential"
    ) -> Tuple[object, object, object]:
        """The application's sensitivity, its provenance and its risk score in
        the curated model, where the catalogue's table says ``table_says`` and
        ServiceNow says ``cmdb_says``."""
        held = _review_sources.recorded("collibra")
        for attribute in held["attributes"]:
            if attribute["value"] == "Confidential":
                attribute["value"] = table_says
        was = {"value": "confidential", "display_value": "Confidential"}
        now = {"value": cmdb_says, "display_value": cmdb_says}
        cmdb_text = json.dumps(_review_sources.recorded("servicenow"))
        self.assertEqual(cmdb_text.count(json.dumps(was)), 1)
        cmdb = cast(Dict[str, Any], json.loads(cmdb_text.replace(json.dumps(was), json.dumps(now))))

        def recorded(source: str) -> Dict[str, Any]:
            return {"collibra": held, "servicenow": cmdb}.get(source) or original(source)

        original = _review_sources.recorded
        with patch.object(_review_sources, "recorded", recorded):
            run = run_review()
        self.assertEqual(list(run.failed), [])
        found = [
            row
            for row in run.gold(VIEW_ENTITY_CURRENT)
            if row["canonical_name"] == "Payments Platform"
        ]
        self.assertEqual(len(found), 1)
        provenance = cast(Mapping[str, object], found[0]["_attr_provenance"])
        return (
            found[0]["data_sensitivity"],
            provenance["data_sensitivity"],
            found[0]["inherent_risk_score"],
        )

    def test_a_lower_roll_up_leaves_the_stated_classification(self) -> None:
        lower = self.survived("Internal")
        self.assertEqual(lower[:2], ("CONFIDENTIAL", "ServiceNow"))
        # The risk score is the one of the classification that survived.
        self.assertEqual(lower, self.survived("Public"))

    def test_a_higher_roll_up_survives_under_the_catalogue_s_name(self) -> None:
        higher = self.survived("Restricted")
        self.assertEqual(higher[:2], ("RESTRICTED", "Collibra"))

    def test_a_stated_label_that_is_none_of_the_model_s_words_keeps_its_place(self) -> None:
        for cmdb_says, table_says in (
            ("Highly Confidential", "Internal"),
            ("Strictly Confidential", "Public"),
            ("Top Secret", "Internal"),
            # Not even by a higher value: what the label means is not known.
            ("Highly Confidential", "Restricted"),
        ):
            with self.subTest(cmdb_says=cmdb_says, table_says=table_says):
                self.assertEqual(
                    self.survived(table_says, cmdb_says)[:2], (cmdb_says.upper(), "ServiceNow")
                )

    def test_a_stated_level_is_ranked_whatever_its_case_and_padding(self) -> None:
        for cmdb_says in ("CONFIDENTIAL", "confidential", "  Confidential \t"):
            with self.subTest(cmdb_says=cmdb_says):
                self.assertEqual(
                    self.survived("Internal", cmdb_says)[:2], ("CONFIDENTIAL", "ServiceNow")
                )
        self.assertEqual(
            self.survived("Restricted", " confidential ")[:2], ("RESTRICTED", "Collibra")
        )

    def test_an_empty_stated_value_states_nothing(self) -> None:
        for cmdb_says in ("", "   "):
            with self.subTest(cmdb_says=cmdb_says):
                self.assertEqual(self.survived("Internal", cmdb_says)[:2], ("INTERNAL", "Collibra"))


class ArdoqRequestsTest(unittest.TestCase):
    """What the corrected read sends to Ardoq that was not sent before, on the
    offline review's records: the placing of two tables under their systems,
    the two connections of one recorded flow, and the sensitivity a system
    takes from a table it now holds. Every other request is the same, byte
    for byte. Ardoq is a stand-in here."""

    SYSTEM, OTHER_SYSTEM = (f"collibra-system-{uuid(number)}" for number in (0xD001, 0xD002))
    TABLE, OTHER_TABLE = (f"collibra-table-{uuid(number)}" for number in (0xD003, 0xD004))

    def test_with_no_relation_read_the_requests_are_those_recorded_before_the_change(self) -> None:
        # The file is the record the offline review kept before relations were
        # told by type ID: the old read found none in the documented shape.
        recorded: Dict[str, List[str]] = json.loads(BEFORE.read_text("ascii"))
        sent = [
            f"{method} {url} {hashlib.sha256(body).hexdigest()[:16]} ({len(body)} bytes)"
            for method, url, body in run_without_relations().requests
        ]
        self.assertEqual(sent, recorded["canonical data model on"])

    def test_only_the_batch_of_the_collibra_workspace_differs(self) -> None:
        before, after = run_without_relations(), run_with_relations()
        self.assertEqual(len(before.requests), len(after.requests))
        changed = [
            (now[0], now[1])
            for was, now in zip(before.requests, after.requests, strict=True)
            if was != now
        ]
        self.assertEqual(changed, [("POST", "https://ardoq.test/api/v2/batch")])
        body = next(
            now[2] for was, now in zip(before.requests, after.requests, strict=True) if was != now
        )
        self.assertIn(after.workspaces["collibra"].encode("ascii"), body)

    def changed_batches(self) -> Tuple[List[Operation], List[Operation]]:
        before, after = run_without_relations(), run_with_relations()
        was, now = next(
            (operations(old[2]), operations(new[2]))
            for old, new in zip(before.requests, after.requests, strict=True)
            if old != new
        )
        return [op for op in was if op not in now], [op for op in now if op not in was]

    def test_the_new_references_are_two_placings_and_the_two_ends_of_one_flow(self) -> None:
        gone, new = self.changed_batches()
        self.assertEqual([op for op in gone if op[0] == "references"], [])
        references = sorted(
            (held["body"]["source"], held["body"]["type"], held["body"]["target"])
            for collection, verb, item in new
            if collection == "references" and verb == "upsert"
            for held in [json.loads(item)]
        )
        self.assertEqual(
            references,
            sorted(
                [
                    (self.SYSTEM, "Contains", self.TABLE),
                    (self.OTHER_SYSTEM, "Contains", self.OTHER_TABLE),
                    (self.TABLE, "Connects", self.OTHER_TABLE),
                    (self.SYSTEM, "Connects", self.OTHER_SYSTEM),
                ]
            ),
        )
        self.assertEqual(len([op for op in new if op[0] == "references"]), 4)

    def test_the_changed_components_gain_a_parent_or_a_system_s_sensitivity_and_no_more(
        self,
    ) -> None:
        gone, new = self.changed_batches()
        was = {
            json.loads(item)["batchId"]: json.loads(item)
            for kind, _, item in gone
            if kind == "components"
        }
        now = {
            json.loads(item)["batchId"]: json.loads(item)
            for kind, _, item in new
            if kind == "components"
        }
        self.assertEqual(sorted(was), sorted(now))
        self.assertEqual(sorted(now), sorted([self.SYSTEM, self.TABLE, self.OTHER_TABLE]))
        self.assertEqual({op[0] for op in gone + new}, {"components", "references"})

        def difference(batch_id: str) -> Dict[str, Tuple[Any, Any]]:
            old, held = was[batch_id]["body"], now[batch_id]["body"]
            fields = {
                f"customFields.{key}": (old["customFields"].get(key), value)
                for key, value in held["customFields"].items()
                if old["customFields"].get(key) != value
            }
            rest = {
                key: (old.get(key), held.get(key))
                for key in sorted(set(old) | set(held))
                if key != "customFields" and old.get(key) != held.get(key)
            }
            self.assertEqual(sorted(old["customFields"]), sorted(held["customFields"]))
            return {**rest, **fields}

        self.assertEqual(difference(self.TABLE), {"parent": (None, self.SYSTEM)})
        self.assertEqual(difference(self.OTHER_TABLE), {"parent": (None, self.OTHER_SYSTEM)})
        # The system holds a confidential table now, and its quality score
        # follows from the field it gained.
        self.assertEqual(
            difference(self.SYSTEM),
            {
                "customFields.Data_Sensitivity": (None, "Confidential"),
                "customFields.Data_Quality_Score": (0, 33),
                "customFields.Missing_Required_Fields": (
                    "Application_Criticality, Data_Sensitivity, Owner",
                    "Application_Criticality, Owner",
                ),
            },
        )

    def test_no_field_of_the_read_s_own_is_sent_to_ardoq(self) -> None:
        for _, _, body in run_with_relations().requests:
            for name in (RELATIONSHIPS_FIELD, CONTAINMENT_FIELD, FLOWS_FIELD, "Not reported"):
                self.assertNotIn(name.encode("ascii"), body)


if __name__ == "__main__":
    unittest.main()
