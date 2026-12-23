"""An IriusRisk name is cut between two words, and the component an earlier
release pushed under a name cut inside one is renamed in place (ADR 0068):
the name of a project, a component, a threat and a countermeasure with the
component and the project it is in, the former names the connector states,
and the three kinds of environment a run renames in."""

import unittest
from typing import Any, Dict, List, Optional, Tuple

from _name_cut_scenarios import RenamedInPlace
from _testsupport import FakeResponse
from test_connectors_data import IriusTestCase, hal_page
from test_cut_name_rename import across, parts_in, text_held, words
from test_masked_client import DEV, MASKING_ON, PROD, WS

from ardoq_sync.config import Config
from ardoq_sync.connectors.iriusrisk import (
    MAX_NAME_LENGTH,
    IriusRiskConnector,
    name_cut_inside_a_word,
    node_name,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.cut_name_rename import former_names_of
from ardoq_sync.utils.text import words_within

HOST = "web01.corp.example.com"
MAIL = "jane.doe@example.com"
ADDRESS = "10.20.30.40"
VALUES = (HOST, MAIL, ADDRESS)
NO_BREAK_SPACE = "\u00a0"
# What is left of a name before the three dots that say it was cut.
ROOM = MAX_NAME_LENGTH - 3


def long_text(value: str = HOST, kept: int = 5, lead: str = "Threat ") -> str:
    """A text longer than a name may be, with ``value`` across the cut."""
    return across(value, kept, ROOM, lead=lead)


class TestTheName(unittest.TestCase):
    def test_a_name_within_the_limit_is_as_before(self) -> None:
        for length in (1, MAX_NAME_LENGTH - 1, MAX_NAME_LENGTH):
            whole = "n" * length
            with self.subTest(length=length):
                self.assertEqual(node_name("id", whole), whole)
                self.assertEqual(name_cut_inside_a_word(whole), whole)
        self.assertEqual(node_name("t1", "threat", "web", "shop"), "threat (web, shop)")
        self.assertEqual(name_cut_inside_a_word("threat", "web", "shop"), "threat (web, shop)")
        self.assertEqual(node_name("c1", "web", "shop"), "web (shop)")
        edge = words(MAX_NAME_LENGTH - len(" (web)")).strip()
        self.assertEqual(len(f"{edge} (web)"), MAX_NAME_LENGTH - 1)
        self.assertEqual(node_name("id", edge, "web"), f"{edge} (web)")

    def test_a_longer_name_ends_at_the_last_space_and_says_it_was_cut(self) -> None:
        for kept in range(1, len(HOST)):
            whole = long_text(kept=kept)
            name, former = node_name("id", whole), name_cut_inside_a_word(whole)
            with self.subTest(kept=kept):
                self.assertEqual(name, words_within(whole, ROOM) + "...")
                self.assertEqual(parts_in(HOST, name), [])
                self.assertEqual(former, whole[:ROOM] + "...")
                self.assertLessEqual(len(name), MAX_NAME_LENGTH)
                self.assertEqual(len(former), MAX_NAME_LENGTH)
        spaced = long_text().replace(" ", NO_BREAK_SPACE)
        self.assertEqual(parts_in(HOST, node_name("id", spaced)), [])

    def test_the_limit_counts_the_three_dots(self) -> None:
        fits = words(ROOM).strip()
        self.assertEqual(node_name("id", f"{fits} more words"), f"{fits}...")
        # A word that ends where the old cut fell is as it was.
        whole = f"{'n' * ROOM} more"
        self.assertEqual(node_name("id", whole), name_cut_inside_a_word(whole))
        self.assertEqual(node_name("id", f"{'n' * (ROOM + 1)} more"), "id")

    def test_the_cut_may_fall_in_what_the_name_is_in(self) -> None:
        component = across(MAIL, 4, ROOM - len("SQL injection ("), lead="Store of ")
        name = node_name("t1", "SQL injection", component, "Shop")
        self.assertEqual(name, words_within(f"SQL injection ({component}, Shop)", ROOM) + "...")
        self.assertTrue(name.startswith("SQL injection (Store of a"))
        self.assertEqual(parts_in(MAIL, name), [])
        self.assertNotEqual(
            parts_in(MAIL, name_cut_inside_a_word("SQL injection", component, "Shop")), []
        )

    def test_one_word_too_long_is_named_by_its_identifier(self) -> None:
        token = "x" * (MAX_NAME_LENGTH + 1)
        self.assertEqual(node_name("p-ref", token), "p-ref")
        self.assertEqual(node_name("c1", token, "Shop"), "c1 (Shop)")
        self.assertEqual(node_name("t1", token, "web", "Shop"), "t1 (web, Shop)")
        self.assertEqual(name_cut_inside_a_word(token, "web"), "x" * ROOM + "...")
        # A first word as long as the room is kept.
        self.assertEqual(node_name("id", f"{'x' * ROOM} (yy"), f"{'x' * ROOM}...")

    def test_named_by_its_identifier_it_is_still_within_the_limit(self) -> None:
        token = "x" * (MAX_NAME_LENGTH + 1)
        component = long_text(HOST, lead="Store of ")
        name = node_name("t1", token, component, "Shop")
        self.assertEqual(name, words_within(f"t1 ({component}, Shop)", ROOM) + "...")
        self.assertEqual(parts_in(HOST, name), [])
        # An identifier is no words: one too long is cut at the limit.
        self.assertEqual(node_name(token, token), "x" * ROOM + "...")
        self.assertEqual(node_name(token, token, "web"), "x" * ROOM + "...")
        self.assertEqual(node_name("y" * MAX_NAME_LENGTH, token), "y" * MAX_NAME_LENGTH)
        self.assertEqual(node_name("y" * ROOM, token, "web"), f"{'y' * ROOM}...")
        self.assertEqual(node_name("y" * (ROOM + 1), token, "web"), f"{'y' * ROOM}...")


PROJECT = long_text(HOST, lead="Shop ")
COMPONENT = long_text(MAIL, kept=4, lead="Store of ")
THREAT = long_text(ADDRESS, kept=4, lead="Injection ")
ONE_WORD = "x" * (MAX_NAME_LENGTH + 1)


class LongNames(IriusTestCase):
    """A project whose own name, a component of it, a threat and a
    countermeasure are each longer than a name may be."""

    projects: List[Dict[str, Any]]
    components: List[Dict[str, Any]]
    threats: List[Dict[str, Any]]
    countermeasures: List[Dict[str, Any]]

    def setUp(self) -> None:
        super().setUp()
        Config.IRIUSRISK_PROJECTS = ["shop"]
        self.projects = [{"id": "p-uuid", "name": "Shop", "referenceId": "shop"}]
        self.components = [
            {"id": "c1", "referenceId": "db", "name": "Database"},
            {"id": "c2", "referenceId": "store", "name": COMPONENT},
        ]
        self.threats = [
            {"id": "t1", "name": "SQL injection", "component": {"id": "c1"}},
            {"id": "t2", "name": THREAT, "component": {"id": "c1"}},
        ]
        self.countermeasures = [
            {"id": "m1", "name": "Use parameterized queries", "component": {"id": "c1"}},
            {"id": "m2", "name": ONE_WORD, "component": {"id": "c1"}},
        ]
        self.session.get.side_effect = self.get
        self.session.post.side_effect = self.post

    def get(self, *_: object, **__: object) -> FakeResponse:
        return FakeResponse(payload=hal_page(self.projects))

    def post(
        self,
        url: str,
        params: Optional[Dict[str, int]] = None,
        json: Optional[Dict[str, Any]] = None,
        timeout: Optional[int] = None,
    ) -> FakeResponse:
        pages = {
            "components": self.components,
            "threats": self.threats,
            "countermeasures": self.countermeasures,
        }
        return FakeResponse(payload=hal_page(pages[url.rsplit("/", 2)[-2]]))

    def tree(self) -> Dict[str, ResourceNode]:
        return {node.id: node for node in self.connector.fetch_resource_tree()}


class TestWhatAReadStates(LongNames):
    def test_each_renamed_node_states_its_former_name_by_its_id(self) -> None:
        nodes = self.tree()
        former = former_names_of(self.connector)
        self.assertEqual(
            former,
            {
                # Named in its component and project, the cut falls in its own name.
                "iriusrisk-component-c2": name_cut_inside_a_word(COMPONENT, "Shop"),
                "iriusrisk-threats-t2": name_cut_inside_a_word(THREAT, "Database", "Shop"),
                "iriusrisk-countermeasures-m2": "x" * ROOM + "...",
            },
        )
        self.assertEqual(nodes["iriusrisk-countermeasures-m2"].name, "m2 (Database, Shop)")
        self.assertEqual(
            nodes["iriusrisk-component-c2"].name, words_within(COMPONENT, ROOM) + "..."
        )
        for node_id, was in former.items():
            self.assertNotEqual(nodes[node_id].name, was)
            for value in VALUES:
                self.assertEqual(parts_in(value, nodes[node_id].name), [])
        # What is within the limit is as it was, and no ID is made of a name.
        self.assertEqual(nodes["iriusrisk-threats-t1"].name, "SQL injection (Database, Shop)")
        self.assertEqual(nodes["iriusrisk-project-p-uuid"].name, "Shop")

    def test_a_project_s_long_name_is_cut_in_every_name_it_is_in(self) -> None:
        self.projects[0]["name"] = PROJECT
        nodes = self.tree()
        former = former_names_of(self.connector)
        self.assertEqual(
            nodes["iriusrisk-project-p-uuid"].name, words_within(PROJECT, ROOM) + "..."
        )
        self.assertEqual(former["iriusrisk-project-p-uuid"], PROJECT[:ROOM] + "...")
        self.assertEqual(
            former["iriusrisk-threats-t1"],
            name_cut_inside_a_word("SQL injection", "Database", PROJECT),
        )
        self.assertGreaterEqual(len(former), 4)
        self.assertLessEqual(set(former), set(nodes))
        for node in nodes.values():
            self.assertEqual(parts_in(HOST, node.name), [])
            self.assertLessEqual(len(node.name), MAX_NAME_LENGTH)

    def test_a_project_named_by_one_word_too_long_is_named_by_its_reference(self) -> None:
        self.projects[0]["name"] = ONE_WORD
        self.components, self.threats, self.countermeasures = [], [], []
        nodes = self.tree()
        self.assertEqual(nodes["iriusrisk-project-p-uuid"].name, "shop")
        self.assertEqual(
            former_names_of(self.connector), {"iriusrisk-project-p-uuid": "x" * ROOM + "..."}
        )

    def test_a_component_named_by_one_word_too_long_is_named_by_its_id(self) -> None:
        self.components[1]["name"] = ONE_WORD
        nodes = self.tree()
        self.assertEqual(nodes["iriusrisk-component-c2"].name, "c2 (Shop)")
        self.assertEqual(
            former_names_of(self.connector)["iriusrisk-component-c2"], "x" * ROOM + "..."
        )

    def test_a_tree_of_names_within_the_limit_states_none(self) -> None:
        self.components, self.threats = self.components[:1], self.threats[:1]
        self.countermeasures = self.countermeasures[:1]
        self.assertEqual(len(self.tree()), 4)
        self.assertEqual(former_names_of(self.connector), {})

    def test_each_tree_states_its_own_former_names(self) -> None:
        self.tree()
        self.assertEqual(len(former_names_of(self.connector)), 3)
        self.components, self.threats, self.countermeasures = [], [], []
        self.tree()
        self.assertEqual(former_names_of(self.connector), {})
        self.setUp()
        self.tree()
        self.assertEqual(len(former_names_of(self.connector)), 3)
        Config.IRIUSRISK_PROJECTS = []
        self.assertEqual(self.connector.resource_tree_from([]), [])
        self.assertEqual(former_names_of(self.connector), {})

    def test_the_component_an_architecture_links_to_is_the_renamed_node(self) -> None:
        nodes = self.tree()
        self.assertIs(
            self.connector.last_component_index[("shop", "store")],
            nodes["iriusrisk-component-c2"],
        )


class TestRenamedInPlaceInEveryEnvironment(RenamedInPlace):
    def read(self) -> Tuple[List[ResourceNode], Dict[str, str], str]:
        case = LongNames("tree")
        case.setUp()
        self.addCleanup(case.tearDown)
        nodes = list(case.tree().values())
        connector: IriusRiskConnector = case.connector
        return nodes, former_names_of(connector), "IriusRisk"

    def test_in_a_primary_that_holds_real_names(self) -> None:
        self.renamed_in_place(self.read, None, PROD, values=VALUES)

    def test_in_a_masked_primary(self) -> None:
        self.renamed_in_place(self.read, MASKING_ON, DEV, values=VALUES)

    def test_in_a_masked_secondary_beside_its_primary(self) -> None:
        self.renamed_in_place(self.read, MASKING_ON, PROD, DEV, values=VALUES)

    def test_an_earlier_release_left_a_part_of_a_value_in_a_masked_environment(self) -> None:
        self.deploy(DEV)
        nodes, former, source = self.read()
        self.run_once(MASKING_ON, self.as_earlier(nodes, former), {}, source=source)
        held = text_held(self.servers[DEV].components_in(WS))
        self.assertNotEqual([part for value in VALUES for part in parts_in(value, held)], [])

    def test_without_the_former_names_the_components_would_be_made_anew(self) -> None:
        self.deploy(PROD)
        nodes, former, source = self.read()
        marks = self.run_once(None, self.as_earlier(nodes, former), {}, source=source)
        before = self.ids(PROD)
        self.run_once(None, nodes, marks, days=1, source=source)
        self.assertEqual(len(set(self.ids(PROD)) - set(before)), len(former))
