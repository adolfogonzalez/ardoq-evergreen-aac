"""An Ansible inventory's name is cut between two words, and the group an
earlier release pushed under a name cut inside one is renamed in place
(ADR 0068): the name, the former names the connector states, and the three
kinds of environment a run renames in."""

from typing import Any, Dict, List, Tuple
from unittest.mock import MagicMock

from _name_cut_scenarios import RenamedInPlace
from _testsupport import ConfigSandbox
from test_cut_name_rename import across, parts_in, text_held, words
from test_masked_client import DEV, MASKING_ON, PROD, WS

from ardoq_sync.connectors.ansible import (
    MAX_INVENTORY_NAME,
    AnsibleConnector,
    inventory_name,
    inventory_name_cut_inside_a_word,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.cut_name_rename import former_names_of
from ardoq_sync.utils.text import words_within

LIMIT = MAX_INVENTORY_NAME
HOST = "web01.corp.example.com"
ADDRESS = "10.20.30.40"
VALUES = (HOST, ADDRESS)
NO_BREAK_SPACE = "\u00a0"
ONE_WORD = "x" * (LIMIT + 1)
PLATFORM = across(HOST, 5, LIMIT, lead="Platform ")
NETWORK = across(ADDRESS, 4, LIMIT, lead="Network ")


def of(name: object) -> Dict[str, Any]:
    """A host of an inventory AWX names ``name``."""
    return {"summary_fields": {"inventory": {"name": name}}}


def names(name: object) -> Tuple[str, str]:
    return inventory_name(of(name)), inventory_name_cut_inside_a_word(of(name))


class TestTheName(ConfigSandbox):
    def test_a_name_within_the_bound_is_as_before(self) -> None:
        for length in (1, LIMIT - 1, LIMIT):
            whole = words(length).strip() or "a"
            with self.subTest(length=length):
                self.assertEqual(names(whole), (whole, whole))
        self.assertEqual(names("x" * LIMIT), ("x" * LIMIT, "x" * LIMIT))
        # One line, as before: every run of space is one space.
        self.assertEqual(names("customer\n  platform "), ("customer platform",) * 2)

    def test_a_longer_name_ends_at_the_last_space_within_the_bound(self) -> None:
        for kept in range(1, len(HOST)):
            whole = across(HOST, kept, LIMIT, lead="Platform ")
            name, former = names(whole)
            with self.subTest(kept=kept):
                self.assertEqual(name, words_within(whole, LIMIT))
                self.assertEqual(parts_in(HOST, name), [])
                self.assertEqual(former, whole[:LIMIT])
        # A no-break space is a space of the line.
        self.assertEqual(parts_in(HOST, names(PLATFORM.replace(" ", NO_BREAK_SPACE))[0]), [])
        # The bound counts the line, not the text it was made of.
        spread = PLATFORM.replace(" ", "  \n")
        self.assertEqual(names(spread), (words_within(PLATFORM, LIMIT), PLATFORM[:LIMIT]))

    def test_one_word_too_long_and_what_is_no_text_name_nothing(self) -> None:
        self.assertEqual(names(ONE_WORD), ("", ONE_WORD[:LIMIT]))
        for held in (None, 7, ["a"], "", "   "):
            with self.subTest(held=held):
                self.assertEqual(names(held), ("", ""))
        for record in ({}, {"summary_fields": 7}, {"summary_fields": {"inventory": 7}}):
            self.assertEqual(inventory_name(record), "")
            self.assertEqual(inventory_name_cut_inside_a_word(record), "")


def hosts(**inventories: object) -> List[Dict[str, Any]]:
    """A host in each inventory, by its number the name AWX gives it."""
    return [
        {"id": number, "name": f"host-{number}", "inventory": int(number), **of(name)}
        for number, name in ((key.lstrip("n"), value) for key, value in inventories.items())
    ]


LONG = {"n5": PLATFORM, "n6": NETWORK, "n7": ONE_WORD, "n8": "short"}
FORMER = {
    "ansible-awx-inventory#5": PLATFORM[:LIMIT],
    "ansible-awx-inventory#6": NETWORK[:LIMIT],
    "ansible-awx-inventory#7": ONE_WORD[:LIMIT],
}


def read(connector: AnsibleConnector, held: List[Dict[str, Any]]) -> Dict[str, ResourceNode]:
    connector.fetch_job_templates = lambda: []  # type: ignore[method-assign]
    return {node.id: node for node in connector.resource_tree_from(held)}


class TestWhatAReadStates(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        self.connector = AnsibleConnector(MagicMock(), "https://awx.example.com")

    def test_each_renamed_group_states_its_former_name_by_its_id(self) -> None:
        nodes = read(self.connector, hosts(**LONG))
        self.assertEqual(former_names_of(self.connector), FORMER)
        self.assertEqual(nodes["ansible-awx-inventory#5"].name, words_within(PLATFORM, LIMIT))
        self.assertEqual(nodes["ansible-awx-inventory#6"].name, words_within(NETWORK, LIMIT))
        # One word too long: named by its number, as an inventory without a name.
        self.assertEqual(nodes["ansible-awx-inventory#7"].name, "Inventory Group 7")
        self.assertEqual(nodes["ansible-awx-inventory#8"].name, "short")
        for node in nodes.values():
            for value in VALUES:
                self.assertEqual(parts_in(value, node.name), [])

    def test_an_inventory_without_a_name_states_none(self) -> None:
        held = [{"id": 1, "name": "a", "inventory": 5}, {"id": 2, "name": "b"}]
        nodes = read(self.connector, held)
        self.assertEqual(nodes["ansible-awx-inventory#5"].name, "Inventory Group 5")
        self.assertEqual(dict(self.connector.read_report().former_names), {})

    def test_each_tree_states_its_own_former_names(self) -> None:
        read(self.connector, hosts(**LONG))
        self.assertEqual(len(former_names_of(self.connector)), 3)
        read(self.connector, hosts(n8="short"))
        self.assertEqual(former_names_of(self.connector), {})
        read(self.connector, hosts(**LONG))
        self.assertEqual(read(self.connector, []), {})
        self.assertEqual(former_names_of(self.connector), {})


class TestRenamedInPlaceInEveryEnvironment(RenamedInPlace):
    def read(self) -> Tuple[List[ResourceNode], Dict[str, str], str]:
        connector = AnsibleConnector(MagicMock(), "https://awx.example.com")
        nodes = list(read(connector, hosts(**LONG)).values())
        return nodes, former_names_of(connector), connector.source_name

    def test_in_a_primary_that_holds_real_names(self) -> None:
        self.renamed_in_place(self.read, None, PROD, values=VALUES)

    def test_in_a_masked_primary(self) -> None:
        self.renamed_in_place(self.read, MASKING_ON, DEV, values=VALUES)

    def test_in_a_masked_secondary_beside_its_primary(self) -> None:
        self.renamed_in_place(self.read, MASKING_ON, PROD, DEV, values=VALUES)

    def test_a_masked_environment_showed_no_part_of_a_value_before_either(self) -> None:
        # An inventory's name is masked whole: the gain is where names are real.
        self.deploy(DEV)
        nodes, former, source = self.read()
        self.run_once(MASKING_ON, self.as_earlier(nodes, former), {}, source=source)
        held = text_held(self.servers[DEV].components_in(WS))
        self.assertEqual([part for value in VALUES for part in parts_in(value, held)], [])

    def test_without_the_former_names_the_groups_would_be_made_anew(self) -> None:
        self.deploy(PROD)
        nodes, former, source = self.read()
        marks = self.run_once(None, self.as_earlier(nodes, former), {}, source=source)
        before = self.ids(PROD)
        self.run_once(None, nodes, marks, days=1, source=source)
        self.assertEqual(len(set(self.ids(PROD)) - set(before)), len(former))
