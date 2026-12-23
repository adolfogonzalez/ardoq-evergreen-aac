"""A ServiceNow record's name is cut between two words, and the component an
earlier release pushed under a name cut inside one is renamed in place
(ADR 0068): what each reader names a record, the fields that repeat the name,
the former names a read states, the three kinds of environment a run renames
in, and what the canonical model's match by name makes of the new name."""

import dataclasses
import unittest
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

import test_connector_servicenow_ai as ai_tests
import test_connector_servicenow_business as business_tests
import test_connector_servicenow_ham as ham_tests
import test_connector_servicenow_sam as sam_tests
import test_servicenow_names as names_tests
from _testsupport import ConfigSandbox
from test_canonical_identity_xref import carried, ids, named, resolve
from test_connector_servicenow import (
    INSTANCE,
    TABLES,
    FakeTableApi,
    field,
    row,
    session,
    table_rows,
)
from test_cut_name_rename import across, parts_in, renames_sent, text_held, words
from test_masked_client import DEV, MASKING_ON, PROD, WS, Deployment

from ardoq_sync.canonical.bronze_silver import (
    _cleansed_row,  # pyright: ignore[reportPrivateUsage]
)
from ardoq_sync.canonical.identity_clustering import KEY_REMOVED, SPLIT, mint_enterprise_id
from ardoq_sync.cmdb_first import elements
from ardoq_sync.connectors import servicenow_business as business
from ardoq_sync.connectors import servicenow_names
from ardoq_sync.connectors.servicenow import DEPTH_RECORD, SOURCE_NAME, ServiceNowConnector
from ardoq_sync.connectors.servicenow_records import (
    APPS,
    CIS,
    FORMER_NAME_KEY,
    MAX_FIELD_LENGTH,
    PRODUCTS,
    bounded_names,
    name_cut_inside_a_word,
    record_names,
    shown_names,
    take_former_names,
    tech_product_fields,
    whole_words_of,
)
from ardoq_sync.connectors.servicenow_sam import MAX_TEXT_LENGTH as MAX_SUBSCRIPTION_NAME
from ardoq_sync.entrio.names import KIND_DISCOVERY, SOURCE_PRODUCT, name_key
from ardoq_sync.entrio.names import MAX_NAME_LENGTH as MAX_TITLE_LENGTH
from ardoq_sync.models import ResourceNode
from ardoq_sync.servicenow_vocabulary import record_node_id
from ardoq_sync.sync.cmdb_first import CmdbItem
from ardoq_sync.sync.cut_name_rename import former_names_of
from ardoq_sync.utils.text import words_within

HOST = "web01.corp.example.com"
MAIL = "jane.doe@example.com"
NO_BREAK_SPACE = "\u00a0"


def long_name(key: str, limit: int = MAX_FIELD_LENGTH, value: str = HOST) -> str:
    """A name of ``key`` longer than ``limit`` with ``value`` across the bound,
    seven of its characters before it."""
    return across(value, 7, limit, lead=f"Record {key} ")


def as_before(whole: str, limit: int = MAX_FIELD_LENGTH) -> str:
    """What releases before the cut between words named a record: the text
    without the space around it, cut at ``limit`` whatever stands there."""
    return whole.strip()[:limit]


def named_row(sys_id: str, **columns: Any) -> Dict[str, Any]:
    return row(sys_id=sys_id, **columns)


class TestTheNameOfARecord(unittest.TestCase):
    def names(self, limit: int = MAX_FIELD_LENGTH, **columns: Any) -> Dict[str, Optional[str]]:
        return record_names(named_row("s1", **columns), ("display_name", "name"), "s1", limit)

    def test_a_name_within_the_bound_is_as_before_and_has_no_former_name(self) -> None:
        for length in (1, 2, 511, 512):
            whole = words(length).strip() or "a"
            with self.subTest(length=length):
                self.assertEqual(self.names(name=whole), {"name": whole})
        # To the character: its own spaces, marks and case.
        odd = f"  Caf\u00e9  {NO_BREAK_SPACE} R&D \u2014 (EU)  "
        self.assertEqual(self.names(name=odd), {"name": odd.strip()})

    def test_a_longer_name_ends_at_the_last_space_within_the_bound(self) -> None:
        for kept in range(1, len(HOST)):
            whole = across(HOST, kept, MAX_FIELD_LENGTH)
            found = self.names(name=whole)
            with self.subTest(kept=kept):
                self.assertEqual(found["name"], words_within(whole, MAX_FIELD_LENGTH))
                self.assertLessEqual(len(str(found["name"])), MAX_FIELD_LENGTH)
                self.assertEqual(parts_in(HOST, str(found["name"])), [])
                self.assertEqual(found[FORMER_NAME_KEY], as_before(whole))
                if kept >= 4:
                    self.assertNotEqual(parts_in(HOST, str(found[FORMER_NAME_KEY])), [])

    def test_a_word_that_ends_on_the_bound_is_kept_and_nothing_is_renamed(self) -> None:
        whole = f"{words(MAX_FIELD_LENGTH - len(HOST))}{HOST} tail"
        self.assertEqual(self.names(name=whole), {"name": whole[:MAX_FIELD_LENGTH]})

    def test_a_former_name_that_ended_in_a_space_is_stated_as_it_was_pushed(self) -> None:
        whole = f"{words(MAX_FIELD_LENGTH - 2)}b tail"
        self.assertEqual(whole[MAX_FIELD_LENGTH - 1], " ")
        found = self.names(name=whole)
        self.assertEqual(found["name"], whole[: MAX_FIELD_LENGTH - 1])
        self.assertEqual(found[FORMER_NAME_KEY], whole[:MAX_FIELD_LENGTH])

    def test_any_space_is_a_place_to_cut(self) -> None:
        whole = across(HOST, 7, MAX_FIELD_LENGTH).replace(" ", NO_BREAK_SPACE)
        found = self.names(name=whole)
        self.assertEqual(found["name"], whole[: MAX_FIELD_LENGTH - 7].rstrip())
        self.assertTrue(str(found["name"]).endswith("a"))

    def test_one_word_too_long_names_nothing_and_the_next_column_is_read(self) -> None:
        token = "x" * (MAX_FIELD_LENGTH + 1)
        self.assertEqual(
            self.names(display_name=token, name="Orders"),
            {"name": "Orders", FORMER_NAME_KEY: token[:MAX_FIELD_LENGTH]},
        )
        # With no other column, the identifier a record without a name takes.
        self.assertEqual(
            self.names(name=token), {"name": "s1", FORMER_NAME_KEY: token[:MAX_FIELD_LENGTH]}
        )
        self.assertEqual(self.names(display_name="", name=None), {"name": "s1"})
        self.assertEqual(record_names(named_row("s1"), ("name",), None), {"name": None})

    def test_the_bound_is_the_readers_own(self) -> None:
        whole = across(HOST, 7, 200)
        found = self.names(200, name=whole)
        self.assertEqual(found["name"], words_within(whole, 200))
        self.assertEqual(found[FORMER_NAME_KEY], whole[:200])
        self.assertEqual(
            name_cut_inside_a_word(named_row("s1", name=whole), ("name",), 200), whole[:200]
        )
        self.assertIsNone(name_cut_inside_a_word(named_row("s1"), ("name",)))

    def test_two_names_alike_after_the_cut_are_two_records_with_two_former_names(self) -> None:
        shared = words(MAX_FIELD_LENGTH - 7)
        first = self.names(name=f"{shared}{HOST} one")
        second = self.names(name=f"{shared}web02.corp.example.com two")
        self.assertEqual(first["name"], second["name"])
        self.assertNotEqual(first[FORMER_NAME_KEY], second[FORMER_NAME_KEY])

    def test_the_former_names_are_taken_off_the_records(self) -> None:
        records: List[Dict[str, Any]] = [
            {"id": "a", "name": "A", FORMER_NAME_KEY: "A b"},
            {"id": "b", "name": "B"},
            {"id": "", "name": "C", FORMER_NAME_KEY: "C d"},
            {"id": "d", "name": "D", FORMER_NAME_KEY: ""},
            {"id": "e", "name": "E", FORMER_NAME_KEY: 7},
            {"id": None, "name": "F", FORMER_NAME_KEY: "F g"},
        ]
        self.assertEqual(take_former_names(records), {"a": "A b"})
        self.assertEqual([FORMER_NAME_KEY in record for record in records], [False] * 6)

    def test_a_record_named_by_what_another_shows(self) -> None:
        whole = across(HOST, 7, 200)
        self.assertEqual(
            bounded_names(whole, whole, "ref", 200),
            {"name": words_within(whole, 200), FORMER_NAME_KEY: whole[:200]},
        )
        self.assertEqual(bounded_names("Widget", "Widget", "ref", 200), {"name": "Widget"})
        # Nothing shown, or one word too long: the reference, an identifier.
        self.assertEqual(bounded_names("", "", "r" * 300, 200), {"name": "r" * 200})
        self.assertEqual(
            bounded_names("x" * 201, "x" * 201, "ref", 200),
            {"name": "ref", FORMER_NAME_KEY: "x" * 200},
        )
        # A former name that ended in a space is stated with it, as it was pushed.
        spaced = f"{'a' * 199} tail"
        self.assertEqual(
            bounded_names(spaced, spaced, "ref", 200),
            {"name": "a" * 199, FORMER_NAME_KEY: f"{'a' * 199} "},
        )
        product = {"name": "Now", FORMER_NAME_KEY: "Before"}
        self.assertEqual(shown_names(product, {}, ()), {"name": "Now", "former": "Before"})
        self.assertEqual(shown_names({"name": "Now"}, {}, ()), {"name": "Now", "former": "Now"})
        token = "x" * 600
        self.assertEqual(
            shown_names(None, row(a=token, b="Next"), ("a", "b")),
            {"name": "Next", "former": token[:MAX_FIELD_LENGTH]},
        )

    def test_a_text_as_long_as_the_bound_loses_the_word_it_may_have_been_cut_in(self) -> None:
        self.assertEqual(whole_words_of("Acme gpt"), "Acme gpt")
        short = f"{'x' * (MAX_FIELD_LENGTH - 5)}-gpt"
        self.assertEqual(whole_words_of(short), short)
        cut = f"{'x' * (MAX_FIELD_LENGTH - 4)}-GPT"
        self.assertEqual(whole_words_of(cut), f"{'x' * (MAX_FIELD_LENGTH - 4)}-")
        ended = f"{'x' * (MAX_FIELD_LENGTH - 5)}-gpt)"
        self.assertEqual(whole_words_of(ended), ended)
        self.assertEqual(whole_words_of(f"gpt {'x' * MAX_FIELD_LENGTH}"[:MAX_FIELD_LENGTH]), "gpt ")
        # A digit is of a word, as a keyword may hold one ("llama3" of "llama30").
        lead = "x" * (MAX_FIELD_LENGTH - 5)
        self.assertEqual(whole_words_of(f"{lead}-llama3"), f"{lead}-")
        self.assertEqual(whole_words_of(f"{lead} 2024"), f"{lead} ")
        # An underscore and a letter of another script end a keyword where
        # they follow it, so the word before either is whole and is kept.
        for end in ("_", "\u00e9"):
            self.assertEqual(whole_words_of(f"{lead}-gpt{end}"), f"{lead}-gpt{end}")


Reader = Callable[[Dict[str, List[Dict[str, Any]]]], ServiceNowConnector]


def lengthened(
    rows: Dict[str, List[Dict[str, Any]]], tables: Tuple[str, ...]
) -> Tuple[Dict[str, List[Dict[str, Any]]], Dict[str, str]]:
    """``rows`` with every name of ``tables`` longer than the bound, and those
    names by ``sys_id``."""
    out = dict(rows)
    whole: Dict[str, str] = {}
    for table in tables:
        changed: List[Dict[str, Any]] = []
        for held in rows.get(table, []):
            sys_id = str(held["sys_id"]["value"])
            whole[sys_id] = long_name(sys_id)
            name = field(whole[sys_id])
            changed.append({**held, "display_name": name, "name": name})
        out[table] = changed
    return out, whole


def record_nodes(snow: ServiceNowConnector) -> Dict[str, ResourceNode]:
    tree = snow.resource_tree_from(snow.fetch_data())
    return {node.id: node for node in tree if node.depth == DEPTH_RECORD}


# Each reader that names a record, with the rows its own tests read and the
# tables whose rows it names: one row of the table for a reader.
READERS: Tuple[
    Tuple[str, Callable[[], Dict[str, List[Dict[str, Any]]]], Reader, Tuple[str, ...]], ...
] = (
    (
        "an application, a product and a configuration item",
        table_rows,
        lambda rows: ServiceNowConnector(session(FakeTableApi(rows)), INSTANCE, TABLES),
        ("cmdb_ci_business_app", "sn_tech_product", "cmdb_ci_server", "cmdb_ci_linux_server"),
    ),
    (
        "an AI product model and digital asset",
        ai_tests.ai_rows,
        lambda rows: ai_tests.connector(session(FakeTableApi(rows))),
        (*ai_tests.TABLES.ai_product_models, *ai_tests.TABLES.ai_digital_assets),
    ),
    (
        "a capability, a value stream and a stage",
        business_tests.business_rows,
        lambda rows: ServiceNowConnector(
            session(business_tests.BusinessApi(rows)),
            INSTANCE,
            business_tests.TABLES,
            flags=business_tests.ON,
        ),
        (business_tests.CAPABILITY, business_tests.STREAM, business_tests.STAGE),
    ),
    (
        "a hardware model and asset",
        ham_tests.ham_rows,
        lambda rows: ham_tests.connector(session(FakeTableApi(rows))),
        (*ham_tests.TABLES.ham.models, *ham_tests.TABLES.ham.assets),
    ),
    (
        "a software model and an entitlement",
        sam_tests.sam_rows,
        lambda rows: sam_tests.connector(session(FakeTableApi(rows))),
        (*sam_tests.TABLES.sam.models, *sam_tests.TABLES.sam.entitlements),
    ),
)


class TestEveryReader(ConfigSandbox):
    def test_each_names_its_records_between_words_and_states_the_former_name(self) -> None:
        for title, rows_of, read, tables in READERS:
            rows, whole = lengthened(rows_of(), tables)
            snow = read(rows)
            nodes = record_nodes(snow)
            former = former_names_of(snow)
            found = {
                key: nodes[record_node_id(key)] for key in whole if record_node_id(key) in nodes
            }
            with self.subTest(reader=title):
                # Every table named gave a record: the check is of something.
                for table in tables:
                    keys = {str(held["sys_id"]["value"]) for held in rows.get(table, [])}
                    self.assertTrue(keys & set(found) or not rows.get(table), table)
                self.assertGreaterEqual(len(found), 2)
                for key, node in found.items():
                    self.assertEqual(node.name, words_within(whole[key], MAX_FIELD_LENGTH))
                    self.assertEqual(parts_in(HOST, node.name), [])
                    self.assertEqual(former[node.id], as_before(whole[key]))
                # Nothing else is given a former name, and no node carries one.
                self.assertEqual(sorted(former), sorted(node.id for node in found.values()))
                self.assertNotIn(FORMER_NAME_KEY, repr(list(nodes.values())))

    def test_a_capability_read_from_its_own_table_alone_is_named_alike(self) -> None:
        rows, whole = lengthened(business_tests.business_rows(), (business_tests.CAPABILITY,))
        tables = business_tests.TABLES._replace(
            ci_classes=("cmdb_ci_server", "cmdb_ci_linux_server")
        )
        snow = ServiceNowConnector(
            session(business_tests.BusinessApi(rows)), INSTANCE, tables, flags=business_tests.ON
        )
        nodes = record_nodes(snow)
        former = former_names_of(snow)
        self.assertTrue(whole)
        for key, name in whole.items():
            node = nodes[record_node_id(key)]
            self.assertEqual(node.name, words_within(name, MAX_FIELD_LENGTH))
            self.assertEqual(former[node.id], as_before(name))

    def test_only_a_product_is_named_by_its_display_name_first(self) -> None:
        named = row(sys_id="s1", display_name="Shown", name="Named")
        record = ServiceNowConnector._record  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(record(PRODUCTS, named, {})["name"], "Shown")
        for kind in (APPS, CIS):
            self.assertEqual(record(kind, named, {})["name"], "Named")

    def test_a_model_is_named_by_its_display_name_and_then_by_its_name(self) -> None:
        token = "x" * (MAX_FIELD_LENGTH + 1)
        for title, rows_of, read, tables in (
            ("a hardware model", ham_tests.ham_rows, READERS[3][2], ham_tests.TABLES.ham.models),
            ("a software model", sam_tests.sam_rows, READERS[4][2], sam_tests.TABLES.sam.models),
        ):
            for shown, expected in (("Shown ", "Shown "), (token, "Named ")):
                rows = rows_of()
                keys: List[str] = []
                for table in tables:
                    keys += [str(held["sys_id"]["value"]) for held in rows[table]]
                    rows[table] = [
                        {
                            **held,
                            "display_name": field(shown + str(held["sys_id"]["value"])),
                            "name": field(f"Named {held['sys_id']['value']}"),
                        }
                        for held in rows[table]
                    ]
                nodes = record_nodes(read(rows))
                # A model a product of the CMDB stands for is no node of its own.
                found = [key for key in keys if record_node_id(key) in nodes]
                with self.subTest(reader=title, shown=shown[:8]):
                    self.assertTrue(found)
                    for key in found:
                        self.assertEqual(nodes[record_node_id(key)].name, expected + key)

    def test_an_entitlement_one_word_names_nothing_of_is_called_by_its_tag(self) -> None:
        rows = sam_tests.sam_rows()
        table = sam_tests.TABLES.sam.entitlements[0]
        token = "x" * (MAX_FIELD_LENGTH + 1)
        rows[table] = [{**held, "display_name": field(token)} for held in rows[table]]
        snow = READERS[4][2](rows)
        node = record_nodes(snow)[record_node_id("e1")]
        self.assertEqual(node.name, "LIC-1")
        self.assertEqual(former_names_of(snow)[node.id], token[:MAX_FIELD_LENGTH])

    def test_a_read_of_names_within_the_bound_states_none_and_changes_nothing(self) -> None:
        for title, rows_of, read, _ in READERS:
            snow = read(rows_of())
            data = snow.fetch_data()
            with self.subTest(reader=title):
                self.assertEqual(former_names_of(snow), {})
                self.assertNotIn(FORMER_NAME_KEY, repr(data))

    def test_each_read_says_its_own_former_names(self) -> None:
        rows, whole = lengthened(table_rows(), ("cmdb_ci_business_app",))
        api = FakeTableApi(rows)
        snow = ServiceNowConnector(session(api), INSTANCE, TABLES)
        # The records handed on carry no former name: it is stated, not kept.
        self.assertNotIn(FORMER_NAME_KEY, repr(snow.fetch_data()))
        self.assertEqual(sorted(former_names_of(snow)), [record_node_id(key) for key in whole])
        api.tables["cmdb_ci_business_app"] = table_rows()["cmdb_ci_business_app"]
        snow.fetch_data()
        self.assertEqual(former_names_of(snow), {})

    def test_a_read_that_fails_states_no_former_name_of_the_one_before(self) -> None:
        rows, _ = lengthened(table_rows(), ("cmdb_ci_business_app",))
        http = session(FakeTableApi(rows))
        snow = ServiceNowConnector(http, INSTANCE, TABLES)
        snow.fetch_data()
        self.assertNotEqual(former_names_of(snow), {})
        http.get.side_effect = RuntimeError("down")
        with self.assertRaises(RuntimeError):
            snow.fetch_data()
        self.assertEqual(former_names_of(snow), {})


class TestTheFieldsThatRepeatAName(ConfigSandbox):
    def test_a_products_own_field_is_its_name(self) -> None:
        whole = long_name("p1")
        fields = tech_product_fields(named_row("p1", display_name=whole, name="Short"))
        self.assertEqual(fields["technology_product"], words_within(whole, MAX_FIELD_LENGTH))
        # One word too long: the next column, as the record's name.
        fields = tech_product_fields(named_row("p1", display_name="x" * 600, name="Short"))
        self.assertEqual(fields["technology_product"], "Short")
        self.assertEqual(tech_product_fields(named_row("p1"))["technology_product"], "")

    def test_the_name_sent_to_be_cleansed_is_the_text_it_always_was(self) -> None:
        # The answers are found again by this text, so it keeps the former cut.
        for flags in (names_tests.NAMES_ON, names_tests.NAMES_AND_SAM):
            rows, whole = lengthened(
                {**sam_tests.sam_rows(), **table_rows()},
                ("sn_tech_product", *sam_tests.TABLES.sam.models),
            )
            snow = ServiceNowConnector(
                session(FakeTableApi(rows)), INSTANCE, sam_tests.TABLES, flags=flags
            )
            nodes = record_nodes(snow)
            checked = 0
            for key, name in whole.items():
                node = nodes.get(record_node_id(key))
                if node is None or SOURCE_PRODUCT not in node.extra_fields:
                    continue
                checked += 1
                with self.subTest(product=key):
                    self.assertEqual(node.extra_fields[SOURCE_PRODUCT], as_before(name))
                    self.assertEqual(
                        node.extra_fields["technology_product"],
                        words_within(name, MAX_FIELD_LENGTH),
                    )
            self.assertGreaterEqual(checked, 1)
        # Within the bound, the two are one text, as before.
        snow = ServiceNowConnector(
            session(FakeTableApi(table_rows())), INSTANCE, TABLES, flags=names_tests.NAMES_ON
        )
        product = record_nodes(snow)[record_node_id("p1")]
        self.assertEqual(product.extra_fields[SOURCE_PRODUCT], "PostgreSQL")

    def test_a_stage_names_its_value_stream_as_the_stream_is_named(self) -> None:
        rows, whole = lengthened(business_tests.business_rows(), (business_tests.STREAM,))
        snow = ServiceNowConnector(
            session(business_tests.BusinessApi(rows)),
            INSTANCE,
            business_tests.TABLES,
            flags=business_tests.ON,
        )
        nodes = record_nodes(snow)
        streams = {nodes[record_node_id(key)].name for key in whole}
        named_streams = [
            node.extra_fields[business.STAGE_VALUE_STREAM]
            for node in nodes.values()
            if business.STAGE_VALUE_STREAM in node.extra_fields
        ]
        self.assertTrue(named_streams)
        self.assertLessEqual(set(named_streams), streams)
        self.assertEqual(parts_in(HOST, " ".join(named_streams)), [])
        # A capability lists the streams of its stages by the same names.
        listed = [
            node.extra_fields[business.CAPABILITY_VALUE_STREAMS]
            for node in nodes.values()
            if business.CAPABILITY_VALUE_STREAMS in node.extra_fields
        ]
        self.assertTrue(listed)
        self.assertLessEqual(set(listed), streams)

    def test_the_cmdb_name_of_a_resource_is_the_items_name(self) -> None:
        rows, whole = lengthened(table_rows(), ("cmdb_ci_server", "cmdb_ci_linux_server"))
        node = record_nodes(ServiceNowConnector(session(FakeTableApi(rows)), INSTANCE, TABLES))[
            record_node_id("c1")
        ]
        item = CmdbItem.of(node, elements.load())
        self.assertEqual(item.name, words_within(whole["c1"], MAX_FIELD_LENGTH))


class SoftwareCase(sam_tests.SamCase):
    def with_names(self, **names: str) -> None:
        """The software rows with the models and the subscribed products of
        ``names`` (by ``sys_id``) named so."""
        rows = sam_tests.sam_rows()
        for table in rows:
            rows[table] = [
                {**held, "display_name": field(names[key]), "name": field(names[key])}
                if (key := str(held["sys_id"]["value"])) in names
                else held
                for held in rows[table]
            ]
        self.api = FakeTableApi(rows)


class TestSoftware(SoftwareCase):
    def test_software_past_its_support_is_listed_by_whole_words(self) -> None:
        self.read()
        listed = [
            (node.id, node.extra_fields["eol_software"])
            for node in self.tree.values()
            if "eol_software" in node.extra_fields
        ]
        self.assertTrue(listed)
        node_id, before = listed[0]
        products = [
            key
            for key in ("sm1", "sm2", "sm3", "p1")
            if record_node_id(key) in self.tree and self.tree[record_node_id(key)].name in before
        ]
        self.assertTrue(products)
        whole = long_name(products[0], MAX_SUBSCRIPTION_NAME).replace(";", ",")
        self.with_names(**{products[0]: whole})
        self.read()
        entry = self.tree[node_id].extra_fields["eol_software"]
        self.assertIn(words_within(whole, MAX_SUBSCRIPTION_NAME), entry)
        self.assertEqual(parts_in(HOST, entry), [])
        # One word too long is left out of the list, as a product with no name.
        self.with_names(**{products[0]: "x" * (MAX_SUBSCRIPTION_NAME + 1)})
        self.read()
        self.assertNotIn("xxxx", str(self.tree[node_id].extra_fields.get("eol_software", "")))

    def test_a_subscription_is_named_between_words_and_renamed_from_its_former_name(self) -> None:
        whole = long_name("sm2", MAX_SUBSCRIPTION_NAME)
        self.with_names(sm2=whole)
        self.read()
        node = self.tree[record_node_id("saas-sm2")]
        self.assertEqual(node.name, words_within(whole, MAX_SUBSCRIPTION_NAME))
        self.assertEqual(parts_in(HOST, node.name), [])
        former = former_names_of(self.snow)
        self.assertEqual(former[node.id], whole[:MAX_SUBSCRIPTION_NAME])
        # Its product is within its own, longer bound: nothing to rename there.
        self.assertNotIn(record_node_id("sm2"), former)
        self.assertEqual(self.tree[record_node_id("sm2")].name, whole)

    def test_a_subscription_whose_former_name_ended_in_a_space_is_renamed_from_it(self) -> None:
        whole = f"{'a' * (MAX_SUBSCRIPTION_NAME - 1)} tail"
        self.with_names(sm2=whole)
        self.read()
        node = self.tree[record_node_id("saas-sm2")]
        self.assertEqual(node.name, "a" * (MAX_SUBSCRIPTION_NAME - 1))
        self.assertEqual(former_names_of(self.snow)[node.id], f"{node.name} ")

    def test_a_subscription_to_a_product_renamed_itself_follows_what_it_was(self) -> None:
        between = MAX_FIELD_LENGTH - MAX_SUBSCRIPTION_NAME - len(HOST) - 1
        whole = f"{words(MAX_SUBSCRIPTION_NAME - 7)}{HOST} {words(between)}{HOST} tail"
        self.with_names(sm2=whole)
        self.read()
        former = former_names_of(self.snow)
        self.assertEqual(former[record_node_id("sm2")], whole[:MAX_FIELD_LENGTH])
        self.assertEqual(former[record_node_id("saas-sm2")], whole[:MAX_SUBSCRIPTION_NAME])
        self.assertEqual(
            self.tree[record_node_id("saas-sm2")].name,
            words_within(whole, MAX_SUBSCRIPTION_NAME),
        )

    def test_a_subscription_to_a_product_named_anew_is_renamed_from_what_it_was(self) -> None:
        # One word too long: the product, and with it the subscription, is
        # called by its identifier, and each was called by the word's start.
        token = "x" * (MAX_FIELD_LENGTH + 1)
        self.with_names(sm2=token)
        self.read()
        former = former_names_of(self.snow)
        self.assertEqual(self.tree[record_node_id("sm2")].name, "sm2")
        self.assertEqual(self.tree[record_node_id("saas-sm2")].name, "sm2")
        self.assertEqual(former[record_node_id("sm2")], token[:MAX_FIELD_LENGTH])
        self.assertEqual(former[record_node_id("saas-sm2")], token[:MAX_SUBSCRIPTION_NAME])

    def test_a_subscription_within_the_bound_and_one_without_a_name_are_as_before(self) -> None:
        self.read()
        self.assertEqual(self.tree[record_node_id("saas-sm2")].name, "Widget Server")
        self.assertEqual(self.tree[record_node_id("saas-ext1")].name, "Acme Copilot Pro")
        self.assertEqual(former_names_of(self.snow), {})
        # One word too long is no name: the product's reference stands for it.
        rows = sam_tests.sam_rows()
        table = sam_tests.TABLES.sam.subscriptions[0]
        rows[table] = [
            {
                **held,
                **{
                    column: field(value["value"], "x" * 300)
                    for column, value in held.items()
                    if value.get("display_value") == "Acme Copilot Pro"
                },
            }
            for held in rows[table]
        ]
        self.api = FakeTableApi(rows)
        self.read()
        outside = self.tree[record_node_id("saas-ext1")]
        self.assertEqual(outside.name, "ext1")
        self.assertEqual(former_names_of(self.snow)[outside.id], "x" * MAX_SUBSCRIPTION_NAME)

    def shadow(self, shown: str, ai_model: Optional[str] = None, ref: str = "ext1") -> bool:
        rows = sam_tests.sam_rows()
        if ai_model is not None:
            table = "cmdb_ai_system_component_product_model"
            rows[table] = [row(sys_id="m1", sys_class_name=table, name=ai_model)]
        table = sam_tests.TABLES.sam.subscriptions[0]
        rows[table] = [
            {
                **held,
                **{
                    column: field(ref, shown)
                    for column, value in held.items()
                    if value.get("display_value") == "Acme Copilot Pro"
                },
            }
            for held in rows[table]
        ]
        self.api = FakeTableApi(rows)
        self.read(sam_tests.WITH_AI)
        return "shadow_ai_candidate" in self.tree[record_node_id(f"saas-{ref}")].extra_fields

    def test_a_keyword_is_a_whole_word_of_what_is_displayed_for_the_product(self) -> None:
        lead = words(MAX_SUBSCRIPTION_NAME - 4)
        # Found before, within the record's bound: found now.
        self.assertTrue(self.shadow(f"Acme Copilot {lead}"))
        # A keyword the bound fell after, in a word the name now leaves out.
        self.assertTrue(self.shadow(f"{lead}copilot-enterprise suite"))
        # A keyword past the record's bound was not read before, and is now.
        self.assertTrue(self.shadow(f"{lead}suite with copilot"))
        self.assertFalse(self.shadow("Acme Suite"))

    def test_a_keyword_in_a_word_no_name_is_made_of_is_found_as_it_was(self) -> None:
        # Joined by hyphens, the text is one word longer than any bound: the
        # subscription is called by its reference, and the keyword still read.
        joined = f"acme-copilot-{'suite-' * 100}"
        self.assertGreater(len(joined), MAX_FIELD_LENGTH)
        self.assertTrue(self.shadow(joined))
        self.assertEqual(self.tree[record_node_id("saas-ext1")].name, "ext1")
        # A word that begins within the bound and ends past the field's.
        self.assertTrue(self.shadow(f"Acme {joined}"))
        self.assertEqual(self.tree[record_node_id("saas-ext1")].name, "Acme")
        self.assertFalse(self.shadow(f"acme-{'suite-' * 110}"))

    def test_the_start_of_a_longer_word_is_not_a_keyword(self) -> None:
        # The former cut of a name ended "gptzilla" as "gpt": a product marked
        # for a word it does not hold is marked no more.
        cut_at_the_name = f"{words(MAX_SUBSCRIPTION_NAME - 3)}gptzilla suite"
        self.assertEqual(cut_at_the_name[:MAX_SUBSCRIPTION_NAME][-4:], " gpt")
        self.assertFalse(self.shadow(cut_at_the_name))
        self.assertFalse(self.shadow(f"{'x' * (MAX_SUBSCRIPTION_NAME - 4)}-gptzilla-suite"))
        # Nor is it where the field's own bound ends a word no name is made of.
        self.assertFalse(self.shadow(f"{'x' * (MAX_FIELD_LENGTH - 4)}-gptzilla-suite"))
        self.assertTrue(self.shadow(f"{'x' * (MAX_FIELD_LENGTH - 5)}-gpt-zilla-suite"))

    def test_a_product_ai_control_tower_names_by_a_long_name_is_not_marked(self) -> None:
        # The product is found among the AI records by all of its name, where
        # the subscription's shorter name was looked for and never found.
        name = f"Acme Copilot {words(MAX_SUBSCRIPTION_NAME)}".strip()
        self.assertGreater(len(name), MAX_SUBSCRIPTION_NAME)
        self.assertTrue(self.shadow(name))
        self.assertFalse(self.shadow(name, ai_model=name))
        self.assertTrue(self.shadow(name, ai_model="Another Model"))

    def test_the_reference_of_a_product_is_no_text_a_keyword_is_looked_for_in(self) -> None:
        # One word too long is no name: the subscription is called by its
        # reference, which is an identifier and was never read for a keyword.
        self.assertFalse(self.shadow("x" * (MAX_FIELD_LENGTH + 1), ref="copilot"))
        self.assertEqual(self.tree[record_node_id("saas-copilot")].name, "copilot")
        self.assertTrue(self.shadow("Acme Copilot", ref="copilot"))

    def test_a_keyword_is_looked_for_in_the_name_and_in_what_was_displayed(self) -> None:
        marked = sam_tests.sam._is_shadow_ai  # pyright: ignore[reportPrivateUsage]
        self.assertTrue(marked("acme gpt", "r", ("gpt",), set(), "acme"))
        self.assertTrue(marked("acme", "r", ("gpt",), set(), "GPT suite"))
        self.assertFalse(marked("acme", "r", ("gpt",), set()))
        # The name is what an AI record is found by, whatever was displayed.
        self.assertFalse(marked("acme", "r", ("gpt",), {"acme"}, "acme gpt"))
        # So is its reference.
        self.assertFalse(marked("acme gpt", "r", ("gpt",), {"r"}, "acme gpt"))
        # The two texts are two: a keyword of two words is in one of them.
        self.assertTrue(marked("acme pro gpt", "r", ("pro gpt",), set(), "suite"))
        self.assertFalse(marked("acme pro", "r", ("pro gpt",), set(), "gpt suite"))
        # A keyword may hold a digit.
        self.assertTrue(marked("acme", "r", ("llama3",), set(), "acme-llama3-suite"))
        self.assertFalse(marked("acme", "r", ("llama3",), set(), "acme-llama30-suite"))


class TestADiscoveredTitle(ConfigSandbox):
    """The exception ADR 0068 states: the title of discovered software is a
    ServiceNow component's name still cut inside a word, because the node's
    identifier is a hash of that name. The increment that settles the names
    sent to be cleansed changes this test with the cut."""

    def test_a_title_longer_than_its_bound_still_ends_inside_a_word(self) -> None:
        whole = across(HOST, 7, MAX_TITLE_LENGTH)
        models = [row(sys_id="d1", publisher="Acme", display_name=whole, version="1")]
        snow = names_tests.connector(
            session(names_tests.api_with_discovery(models)), flags=names_tests.NAMES_AND_SAM
        )
        titles = [
            record
            for record in snow.fetch_data()
            if record["kind"] == servicenow_names.DISCOVERED_SOFTWARE
        ]
        self.assertEqual([title["name"] for title in titles], [whole[:MAX_TITLE_LENGTH]])
        self.assertNotEqual(parts_in(HOST, titles[0]["name"]), [])
        self.assertNotEqual(titles[0]["name"], words_within(whole, MAX_TITLE_LENGTH))
        # Its identifier is made of the name, so no former name can be stated.
        self.assertEqual(
            titles[0]["id"],
            servicenow_names.DISCOVERED_ID_PREFIX
            + name_key(KIND_DISCOVERY, "Acme", whole[:MAX_TITLE_LENGTH]),
        )
        self.assertNotIn(record_node_id(titles[0]["id"]), former_names_of(snow))


def estate() -> Tuple[List[ResourceNode], Dict[str, str]]:
    """A read of a CMDB whose application, product and server have names an
    earlier release cut inside a host name: the tree as it is read now and the
    former names it states. An application's name is masked as text and a
    server's whole."""
    rows = table_rows()
    for table, value in (
        ("cmdb_ci_business_app", HOST),
        ("sn_tech_product", MAIL),
        ("cmdb_ci_server", "10.20.30.40"),
        ("cmdb_ci_linux_server", "10.20.30.40"),
    ):
        rows[table] = [
            {
                **held,
                **{
                    column: field(long_name(str(held["sys_id"]["value"]), value=value))
                    for column in ("display_name", "name")
                    if column in held
                },
            }
            for held in rows[table]
        ]
    snow = ServiceNowConnector(session(FakeTableApi(rows)), INSTANCE, TABLES)
    return snow.resource_tree_from(snow.fetch_data()), former_names_of(snow)


RENAMED = tuple(record_node_id(key) for key in ("a1", "p1", "c1"))


class TestRenamedInPlaceInEveryEnvironment(Deployment):
    """A component pushed under a name cut inside a word is renamed by the next
    run where it stands: same ``_id``, what people added kept, nothing deleted,
    and a run after that renames nothing."""

    def as_earlier(
        self, nodes: List[ResourceNode], former: Mapping[str, str]
    ) -> List[ResourceNode]:
        return [dataclasses.replace(n, name=former.get(n.id, n.name)) for n in nodes]

    def by_hand(self, priority: int) -> Tuple[str, str]:
        """A reference and a field people added in an environment, between the
        first two components it holds."""
        server = self.servers[priority]
        first, second = sorted(self.ids(priority))[:2]
        server.references[f"r-hand-{priority}"] = {
            "_id": f"r-hand-{priority}",
            "rootWorkspace": WS,
            "source": first,
            "target": second,
            "type": 2,
        }
        for component in server.components_in(WS):
            component.setdefault("customFields", {})["Owner_Note"] = "kept by hand"
        return first, second

    def renamed_in_place(self, flags: Optional[Mapping[str, bool]], *priorities: int) -> None:
        self.deploy(*priorities)
        nodes, former = estate()
        self.assertEqual(sorted(former), sorted(RENAMED))
        marks = self.run_once(flags, self.as_earlier(nodes, former), {}, source=SOURCE_NAME)
        before = {priority: self.ids(priority) for priority in priorities}
        names_before = {priority: set(self.held(priority)) for priority in priorities}
        for priority in priorities:
            self.assertEqual(len(before[priority]), len(nodes))
            self.by_hand(priority)
            self.servers[priority].batch_requests.clear()

        marks = self.run_once(
            flags, nodes, marks, days=1, source=SOURCE_NAME, former_names=dict(former)
        )
        self.assertEqual(marks, {})
        after_names: Dict[int, set[str]] = {}
        for priority in priorities:
            server = self.servers[priority]
            with self.subTest(environment=priority):
                self.assertEqual(self.ids(priority), before[priority])
                self.assertEqual(self.deletes(priority), [])
                self.assertEqual(len(renames_sent(server)), len(RENAMED))
                self.assertIn(f"r-hand-{priority}", server.references)
                for component in server.components_in(WS):
                    self.assertEqual(component["customFields"]["Owner_Note"], "kept by hand")
                after_names[priority] = set(self.held(priority))
                self.assertEqual(len(names_before[priority] - after_names[priority]), len(RENAMED))
                held = text_held(server.components_in(WS))
                if priority == DEV and flags:
                    for value in (HOST, MAIL, "10.20.30.40"):
                        self.assertEqual(parts_in(value, held), [])
                else:
                    self.assertLessEqual({n.name for n in nodes}, after_names[priority])
            server.batch_requests.clear()

        # A run after it: nothing is renamed, deleted or made.
        sent: Dict[int, Tuple[List[Tuple[str, str]], List[Dict[str, Any]]]] = {}
        for day in (2, 3):
            for priority in priorities:
                self.servers[priority].request_log.clear()
            marks = self.run_once(
                flags, nodes, marks, days=day, source=SOURCE_NAME, former_names=dict(former)
            )
            self.assertEqual(marks, {})
            for priority in priorities:
                server = self.servers[priority]
                with self.subTest(environment=priority, day=day):
                    self.assertEqual(renames_sent(server), [])
                    self.assertEqual(self.deletes(priority), [])
                    self.assertEqual(self.ids(priority), before[priority])
                    self.assertEqual(set(self.held(priority)), after_names[priority])
                    # The run after the rename asks what a steady run asks.
                    now = (list(server.request_log), list(server.batch_requests))
                    self.assertEqual(sent.setdefault(priority, now), now)
                    self.assertTrue(now[0])
                server.batch_requests.clear()

    def test_in_a_primary_that_holds_real_names(self) -> None:
        self.renamed_in_place(None, PROD)

    def test_in_a_masked_primary(self) -> None:
        self.renamed_in_place(MASKING_ON, DEV)

    def test_in_a_masked_secondary_beside_its_primary(self) -> None:
        self.renamed_in_place(MASKING_ON, PROD, DEV)

    def test_without_the_former_names_the_components_would_be_made_anew(self) -> None:
        self.deploy(PROD)
        nodes, former = estate()
        marks = self.run_once(None, self.as_earlier(nodes, former), {}, source=SOURCE_NAME)
        before = self.ids(PROD)
        self.run_once(None, nodes, marks, days=1, source=SOURCE_NAME)
        self.assertEqual(len(set(self.ids(PROD)) - set(before)), len(RENAMED))

    def holder(self, description: str) -> Tuple[ResourceNode, Dict[str, str], Dict[str, str]]:
        """A run of an earlier release, then a component that holds the name
        the application now takes: the application's node, the former names
        and the marks."""
        self.deploy(PROD)
        nodes, former = estate()
        marks = self.run_once(None, self.as_earlier(nodes, former), {}, source=SOURCE_NAME)
        application = next(node for node in nodes if node.id == RENAMED[0])
        self.servers[PROD].components["c-other"] = {
            "_id": "c-other",
            "rootWorkspace": WS,
            "name": application.name,
            "description": description,
        }
        self.before = self.ids(PROD)
        self.was = {c["name"]: c["_id"] for c in self.servers[PROD].components_in(WS)}
        self.servers[PROD].batch_requests.clear()
        self.nodes = nodes
        # A run gives a node another name where its own is taken.
        self.wanted = application.name
        return application, former, marks

    def test_a_new_name_the_source_already_holds_renames_nothing_and_deletes_nothing(self) -> None:
        application, former, marks = self.holder("Source: ServiceNow | Type: BusinessApplication")
        with self.assertLogs("ardoq_sync.sync.cut_name_rename", "WARNING") as logs:
            marks = self.run_once(
                None, self.nodes, marks, days=1, source=SOURCE_NAME, former_names=dict(former)
            )
        self.assertIn("1 component(s) keep a name", "\n".join(logs.output))
        self.assertEqual(len(renames_sent(self.servers[PROD])), len(RENAMED) - 1)
        self.assertEqual(self.deletes(PROD), [])
        self.assertEqual(self.ids(PROD), self.before)
        # The component under the former name is left as it is, and unmarked.
        self.assertEqual(
            self.held(PROD)[former[application.id]]["_id"], self.was[former[application.id]]
        )
        self.assertEqual(marks, {})

    def qualified_and_still_renamed(self, description: str) -> None:
        application, former, marks = self.holder(description)
        marks = self.run_once(
            None, self.nodes, marks, days=1, source=SOURCE_NAME, former_names=dict(former)
        )
        self.assertEqual(len(renames_sent(self.servers[PROD])), len(RENAMED))
        self.assertEqual((self.deletes(PROD), self.ids(PROD), marks), ([], self.before, {}))
        by_id = {c["_id"]: c["name"] for c in self.servers[PROD].components_in(WS)}
        self.assertEqual(by_id["c-other"], self.wanted)
        renamed = by_id[self.was[former[application.id]]]
        self.assertNotIn(renamed, (former[application.id], self.wanted))
        self.assertEqual(renamed, application.name)
        self.assertEqual(parts_in(HOST, renamed), [])

    def test_a_new_name_a_component_made_by_hand_holds_is_qualified_and_still_renamed(self) -> None:
        self.qualified_and_still_renamed("Made by hand")

    def test_a_new_name_another_sources_component_holds_is_qualified_and_still_renamed(
        self,
    ) -> None:
        self.qualified_and_still_renamed("Source: VMware | Type: VirtualMachine")


SERVICENOW = "ServiceNow:servicenow-ci-c1"


def cleansed(name: str) -> Optional[str]:
    found: Any = _cleansed_row("ServiceNow", "c1", {"id": "c1", "name": name}, "{}", "run", "now")[
        "cleansed_name"
    ]
    return found


class TestTheMatchByName(unittest.TestCase):
    """The canonical model matches two sources' records of one type by their
    name. A name cut anew is another name to it, as one somebody changed in
    ServiceNow is."""

    def test_only_a_name_cut_inside_a_word_is_another_name_to_the_match(self) -> None:
        short = record_names(named_row("c1", name="Web 01"), ("name",), "c1")
        self.assertEqual(cleansed(str(short["name"])), "web 01")
        whole = long_name("c1")
        found = record_names(named_row("c1", name=whole), ("name",), "c1")
        self.assertNotEqual(cleansed(str(found["name"])), cleansed(str(found[FORMER_NAME_KEY])))
        # A former name that differed by the space it ended in is the same name.
        spaced = f"{words(MAX_FIELD_LENGTH - 2)}b tail"
        found = record_names(named_row("c1", name=spaced), ("name",), "c1")
        self.assertEqual(cleansed(str(found["name"])), cleansed(str(found[FORMER_NAME_KEY])))

    def test_a_record_matched_to_nothing_keeps_its_enterprise_id(self) -> None:
        first = resolve([], {SERVICENOW: None})
        self.assertEqual(ids(first), {SERVICENOW: mint_enterprise_id(SERVICENOW)})
        # The crosswalk is by source and record ID: no name is in it.
        after = resolve([], carried(first))
        self.assertEqual(ids(after), ids(first))
        self.assertEqual((after.events, after.minted), ([], set()))

    def test_a_record_matched_only_by_the_former_name_leaves_and_says_so(self) -> None:
        for other in ("Collibra:asset-9", "VMware:vm-9"):
            merged = resolve([named(SERVICENOW, other)], {SERVICENOW: None, other: None})
            least = min(SERVICENOW, other)
            entity = mint_enterprise_id(least)
            self.assertEqual(ids(merged), {SERVICENOW: entity, other: entity})
            # The next run: the name no longer matches, and nothing else did.
            split = resolve([], carried(merged))
            left = max(SERVICENOW, other)
            with self.subTest(other=other):
                # The record whose key the ID was made from keeps it; the other
                # takes the ID of its own key, and one event says why.
                self.assertEqual(ids(split), {least: entity, left: mint_enterprise_id(left)})
                self.assertEqual(
                    [
                        (
                            e.event_type,
                            e.retired_enterprise_id,
                            e.surviving_enterprise_id,
                            e.reason_rule,
                        )
                        for e in split.events
                    ],
                    [(SPLIT, entity, mint_enterprise_id(left), KEY_REMOVED)],
                )
                self.assertEqual(split.minted, {mint_enterprise_id(left)})
                rules = {a.node: a.match_rule for a in split.assignments}
                self.assertEqual(rules, {least: "SINGLETON", left: "SINGLETON"})
                # A run after that changes nothing more.
                settled = resolve([], carried(split))
                self.assertEqual((ids(settled), settled.events), (ids(split), []))

    def test_a_record_held_by_another_key_as_well_stays_in_its_entity(self) -> None:
        other = "VMware:vm-9"
        both = [
            named(SERVICENOW, other),
            dataclasses.replace(named(SERVICENOW, other), rule="EXACT_NATURAL_KEY"),
        ]
        merged = resolve(both, {SERVICENOW: None, other: None})
        after = resolve(both[1:], carried(merged))
        self.assertEqual((ids(after), after.events), (ids(merged), []))


if __name__ == "__main__":
    unittest.main()
