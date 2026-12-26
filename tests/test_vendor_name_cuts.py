"""The vendor of a ServiceNow AI product model is cut between two words
(ADR 0068), and the vendor of a hardware model is left as it is cut, because
the product reference makes a node's name and two node IDs of it."""

import unittest
from typing import Any, Dict, List

import test_connector_servicenow_ai as ai_tests
import test_connector_servicenow_ham as ham_tests
from _name_cut_scenarios import RenamedInPlace
from _testsupport import ConfigSandbox, FakeFlags
from test_cut_name_rename import across, parts_in, text_held, words
from test_masked_client import DEV, MASKING_ON, PROD, WS

from ardoq_sync.architecture.product_capabilities import EMPTY_LIBRARY
from ardoq_sync.architecture.product_reference import ProductReferenceModel, vendor_id
from ardoq_sync.config import Config
from ardoq_sync.connectors import servicenow_ai
from ardoq_sync.connectors.servicenow import SOURCE_NAME
from ardoq_sync.connectors.servicenow_ai import MAX_FAMILY_LENGTH, product_model_fields
from ardoq_sync.connectors.servicenow_ham import MAX_TEXT_LENGTH, model_fields
from ardoq_sync.entrio.names import NAME_KIND, SOURCE_VENDOR
from ardoq_sync.models import ResourceNode
from ardoq_sync.servicenow_vocabulary import record_node_id
from ardoq_sync.sync.cut_name_rename import former_names_of
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_ENTRIO_NAME_NORMALISATION,
    FF_FEATURE_SERVICENOW_AI_CONTROL_TOWER,
    FF_FEATURE_SERVICENOW_HAM,
)
from ardoq_sync.utils.text import words_within

HOST = "web01.corp.example.com"
LONG = across(HOST, 7, MAX_FAMILY_LENGTH)
CUT = LONG[:MAX_FAMILY_LENGTH]
WHOLE_WORDS = words_within(LONG, MAX_FAMILY_LENGTH)
CONTEXT_COLUMN = servicenow_ai._CONTEXT_FIELDS[0]  # pyright: ignore[reportPrivateUsage]
PARAMETER_COLUMN = servicenow_ai._PARAMETER_FIELDS[0]  # pyright: ignore[reportPrivateUsage]


def model(vendor: str, column: str = "manufacturer") -> Dict[str, Any]:
    return {**ai_tests.MODEL, column: ai_tests.field("v9", vendor)}


class TestAnAiProductModelsVendor(unittest.TestCase):
    def test_a_vendor_within_the_bound_is_as_it_always_was(self) -> None:
        exact = words(MAX_FAMILY_LENGTH - 2) + "bb"
        for vendor in ("Northwind AI", exact, "x" * MAX_FAMILY_LENGTH):
            with self.subTest(vendor=vendor[-12:]):
                self.assertEqual(product_model_fields(model(vendor))["vendor"], vendor)

    def test_a_longer_vendor_ends_between_two_words(self) -> None:
        fields = product_model_fields(model(LONG))
        self.assertEqual(fields["vendor"], WHOLE_WORDS)
        self.assertEqual(fields["vendor"], words(MAX_FAMILY_LENGTH - 7).rstrip())
        self.assertEqual(parts_in(HOST, fields["vendor"]), [])
        self.assertNotEqual(parts_in(HOST, CUT), [])
        # The column read first is the one cut.
        fields = product_model_fields({**model("Other"), "vendor": ai_tests.field("v1", LONG)})
        self.assertEqual(fields["vendor"], WHOLE_WORDS)

    def test_a_bound_that_falls_on_a_space_cuts_as_before(self) -> None:
        vendor = words(MAX_FAMILY_LENGTH - 2) + "bb tail"
        self.assertEqual(product_model_fields(model(vendor))["vendor"], vendor[:MAX_FAMILY_LENGTH])

    def test_one_word_longer_than_the_bound_is_cut_at_it_as_before(self) -> None:
        word = "x" * (MAX_FAMILY_LENGTH + 30)
        self.assertEqual(product_model_fields(model(word))["vendor"], word[:MAX_FAMILY_LENGTH])

    def test_the_fields_that_hold_one_identifier_are_cut_as_before(self) -> None:
        number = "TRMP " + "9" * 300
        row = {**ai_tests.MODEL, "version": ai_tests.field(number)}
        self.assertEqual(product_model_fields(row)["version"], number[:MAX_FAMILY_LENGTH])

    def test_only_the_vendor_is_cut_as_a_name(self) -> None:
        # A model number, a version, a CPE and the two counts are identifiers:
        # each is cut at its bound, whatever stands there, words or not.
        self.assertEqual(
            servicenow_ai._NAME_FIELDS,  # pyright: ignore[reportPrivateUsage]
            frozenset({"vendor"}),
        )
        for name, column, limit in (
            ("model_number", "model_number", MAX_FAMILY_LENGTH),
            ("version", "version", MAX_FAMILY_LENGTH),
            ("cpe", "cpe", servicenow_ai.MAX_FRAMEWORKS_LENGTH),
            ("cpe", "u_cpe", servicenow_ai.MAX_FRAMEWORKS_LENGTH),
            ("ai_context_window", CONTEXT_COLUMN, servicenow_ai.MAX_COUNT_LENGTH),
            ("ai_parameter_count", PARAMETER_COLUMN, servicenow_ai.MAX_COUNT_LENGTH),
        ):
            with self.subTest(field=name, column=column):
                text = ("ab " * limit)[: limit - 3] + "longword tail"
                self.assertNotEqual(words_within(text, limit), text[:limit])
                row = {
                    key: value
                    for key, value in ai_tests.MODEL.items()
                    if key not in ("cpe", "u_cpe")
                }
                row[column] = ai_tests.field(text)
                self.assertEqual(product_model_fields(row)[name], text[:limit])


class TestWhatAVendorFeeds(ConfigSandbox):
    """Read before the cut was changed: neither vendor is a name the name
    exchange keys, and a hardware model's is made into a node's name and IDs."""

    def test_neither_model_is_given_a_name_to_be_cleansed(self) -> None:
        for tests, flag, rows in (
            (ai_tests, FF_FEATURE_SERVICENOW_AI_CONTROL_TOWER, ai_tests.ai_rows()),
            (ham_tests, FF_FEATURE_SERVICENOW_HAM, ham_tests.ham_rows()),
        ):
            flags = FakeFlags(**{flag: True, FF_FEATURE_ENTRIO_NAME_NORMALISATION: True})
            tree = tests.nodes(tests.session(tests.FakeTableApi(rows)), flags)
            models = [
                node
                for node in tree.values()
                if node.resource_type in ("AIProductModel", "HardwareProductModel")
            ]
            with self.subTest(flag=flag):
                self.assertTrue(models)
                for node in models:
                    self.assertIn("vendor", node.extra_fields)
                    self.assertNotIn(SOURCE_VENDOR, node.extra_fields)
                    self.assertNotIn(NAME_KIND, node.extra_fields)

    def test_an_ai_vendor_states_no_former_name_and_changes_no_id(self) -> None:
        rows = ai_tests.ai_rows()
        table = next(name for name, held in rows.items() if ai_tests.MODEL in held)
        rows[table] = [model(LONG)]
        snow = ai_tests.connector(ai_tests.session(ai_tests.FakeTableApi(rows)))
        tree = {node.id: node for node in snow.resource_tree_from(snow.fetch_data())}
        node = tree[record_node_id("m1")]
        self.assertEqual((node.name, node.extra_fields["vendor"]), ("Aurora", WHOLE_WORDS))
        self.assertEqual(former_names_of(snow), {})

    def test_a_hardware_vendor_keeps_its_cut_and_is_a_node_s_name_and_id(self) -> None:
        row = {**ham_tests.MODEL, "manufacturer": ham_tests.field("v1", LONG)}
        fields = model_fields(row, {})
        self.assertEqual(MAX_TEXT_LENGTH, MAX_FAMILY_LENGTH)
        self.assertEqual(fields["vendor"], CUT)
        node = ResourceNode(
            id=record_node_id("hm1"),
            name="PowerEdge R740",
            depth=2,
            source=SOURCE_NAME,
            resource_type="HardwareProductModel",
            extra_fields=fields,
        )
        reference = ProductReferenceModel(EMPTY_LIBRARY)
        reference.add_tree(SOURCE_NAME, [node])
        built = {found.id: found for found in reference.tree()}
        # The vendor's node is named by the text and keyed by a slug of it,
        # and so is the product: another cut would be another node.
        self.assertEqual(built[vendor_id(CUT)].name, CUT)
        self.assertNotEqual(vendor_id(CUT), vendor_id(WHOLE_WORDS))
        self.assertEqual(
            [found.parent_id for found in built.values() if found.name == "PowerEdge R740"],
            [vendor_id(CUT)],
        )


class TestTheFieldIsUpdatedInPlace(RenamedInPlace):
    """A model whose vendor an earlier release cut inside a word keeps its
    component: the field is updated where it stands, nothing is renamed or
    deleted, in every kind of environment."""

    def node(self, vendor: str) -> ResourceNode:
        return ResourceNode(
            id=record_node_id("m1"),
            name="Aurora",
            depth=0,
            source=SOURCE_NAME,
            resource_type="AIProductModel",
            extra_fields={"vendor": vendor},
        )

    def held(self, priority: int) -> str:  # type: ignore[override]
        return text_held(self.servers[priority].components_in(WS))

    def updated(self, flags: Any, priorities: List[int]) -> None:
        Config.ATTRIBUTE_REGISTRY = {**Config.ATTRIBUTE_REGISTRY, "vendor": "Vendor"}
        self.deploy(*priorities)
        marks = self.run_once(flags, [self.node(CUT)], {}, source=SOURCE_NAME)
        before = {priority: self.ids(priority) for priority in priorities}
        self.run_once(flags, [self.node(WHOLE_WORDS)], marks, days=1, source=SOURCE_NAME)
        for priority in priorities:
            with self.subTest(environment=priority):
                self.assertEqual(self.ids(priority), before[priority])
                self.assertEqual(self.deletes(priority), [])
                if priority == PROD or not flags:
                    self.assertIn(WHOLE_WORDS, self.held(priority))
                    self.assertNotIn(CUT, self.held(priority))
                else:
                    self.assertEqual(parts_in(HOST, self.held(priority)), [])

    def test_where_names_are_real(self) -> None:
        self.updated(None, [PROD])

    def test_in_a_masked_primary(self) -> None:
        self.updated(MASKING_ON, [DEV])

    def test_in_a_masked_secondary(self) -> None:
        self.updated(MASKING_ON, [PROD, DEV])


if __name__ == "__main__":
    unittest.main()
