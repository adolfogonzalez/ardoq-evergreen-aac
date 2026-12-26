"""Names cut between two words, and the components an earlier release named by a
cut inside a word renamed in place (ADR 0026, ADR 0061): the Lucidchart
connector's names, titles and custom data, the plan each environment makes, and
runs through the aligner, the tree stage and a masked DEV against the fake
Ardoq. Every name, address and key is a seeded fake."""

import dataclasses
import hashlib
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple
from unittest.mock import MagicMock, patch

from _ardoq_doubles import one_environment
from _fake_ardoq import BASE_URL, FakeArdoq, fake_session
from _testsupport import ConfigSandbox, FakeFlags, make_node
from test_connector_lucidchart import (
    BASE,
    DOC_A,
    FakeLucid,
    contents,
    document,
    page,
    shape,
    unpaced,
)
from test_manager import TreeStub, bare_manager
from test_masked_client import DEV, MASKING_ON, PROD, WS, Deployment
from test_unread_kinds import Memory

from ardoq_sync import lucid_design_attributes as design
from ardoq_sync.catalog_identity import GC_STALE_DAYS_LIMIT
from ardoq_sync.config import Config
from ardoq_sync.connectors import lucidchart
from ardoq_sync.connectors.contract import ReadReport
from ardoq_sync.connectors.lucidchart import (
    GROUP,
    MAX_CUSTOM_DATA_KEY_LENGTH,
    MAX_NAME_LENGTH,
    MAX_TEXT_LENGTH,
    SHAPE,
    LucidchartConnector,
    item_name,
    name_cut_inside_a_word,
    node_id,
    plain_text,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.aligner import ModelAligner
from ardoq_sync.sync.calm_identity import Rename
from ardoq_sync.sync.client import ArdoqClient, owner_of
from ardoq_sync.sync.cut_name_rename import (
    FORMER_NAME_FIELD,
    carries_former_names,
    former_names_of,
    former_pushed_names,
    kept_former_names,
    marked_where_not_renamed,
    plan_cut_name_renames,
    with_former_names,
    with_stated_former_names,
)
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_FEATURE_ALIGNER_ORPHAN_DELETION
from ardoq_sync.utils.logging import AUDIT_LOG_NAME

NOW = datetime(2026, 12, 22, tzinfo=timezone.utc)
SOURCE = "Lucidchart"
# One of each kind of value masking finds only whole.
SENSITIVE: Mapping[str, str] = {
    "host": "web01.corp.example.com",
    "mail": "jane.doe@example.com",
    "address": "10.20.30.40",
    "account": "123456789012",
    "arn": "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc123def4567890",
    "uuid": "1b2c3d4e-0000-1111-2222-333344445555",
    "arm": "/subscriptions/1b2c3d4e-0000-1111-2222-333344445555/resourceGroups/rg-pay",
}


def words(length: int) -> str:
    """Words of one or two letters, each followed by one space: ``length``
    characters in all."""
    head = "aa " if length % 2 else ""
    return head + "a " * ((length - len(head)) // 2)


def across(value: str, kept: int, bound: int = MAX_NAME_LENGTH, lead: str = "") -> str:
    """``lead``, words, then ``value`` across ``bound`` with ``kept`` of its
    characters before it, then a word."""
    return f"{lead}{words(bound - kept - len(lead))}{value} tail"


def as_cut_before(text: str, bound: int = MAX_NAME_LENGTH) -> str:
    """What releases before the cut between words made of a text without
    markup: its words joined by one space, cut at ``bound`` whatever stands there."""
    return " ".join(text.split())[:bound]


def windows(value: str) -> List[str]:
    """Every part of ``value`` four characters long: what a cut could leave."""
    return [value[start : start + 4] for start in range(len(value) - 3)]


def parts_in(value: str, held: str) -> List[str]:
    return [part for part in windows(value) if part in held]


def text_held(components: List[Dict[str, Any]]) -> str:
    """What components hold of a node's text: their names, their fields and
    their descriptions without the lines the sync writes of its own (the
    masking mark and the source and type), whose words a value may share."""
    own = ("Masking mark: ", "Source: ")
    return json.dumps(
        [
            [
                component.get("name"),
                component.get("customFields"),
                [
                    line
                    for line in str(component.get("description") or "").splitlines()
                    if not line.startswith(own)
                ],
            ]
            for component in components
        ]
    )


def read(
    title: str = "Designs",
    page_title: str = "Page 1",
    shapes: Optional[List[Dict[str, Any]]] = None,
    groups: Optional[List[Dict[str, Any]]] = None,
    designs: bool = False,
    **fields: Any,
) -> Tuple[LucidchartConnector, Dict[str, ResourceNode]]:
    """The connector after one read of one document of one page, and the tree
    it read by node ID."""
    fake = FakeLucid()
    fake.documents(document(DOC_A, title, **fields))
    fake.serve(
        DOC_A, contents(DOC_A, page("p1", page_title, shapes=shapes or [], groups=groups or []))
    )
    reader = unpaced(
        LucidchartConnector("secret-key", BASE, session=fake.session, design_workspace=designs)
    )
    return reader, {node.id: node for node in reader.fetch_resource_tree()}


DOC_NODE = node_id("doc", DOC_A)
PAGE_NODE = node_id("page", DOC_A, "p1")


def item_node(item_id: str, kind: str = SHAPE) -> str:
    return node_id(kind, DOC_A, "p1", item_id)


class TestNamesAreCutBetweenWords(ConfigSandbox):
    def test_no_name_holds_a_part_of_a_value_across_the_bound(self) -> None:
        for kind, value in SENSITIVE.items():
            for kept in range(1, len(value)):
                with self.subTest(kind=kind, kept=kept):
                    text = across(value, kept)
                    reader, nodes = read(text, text, [shape("s1", text)])
                    cut = words(MAX_NAME_LENGTH - kept).rstrip()
                    for node in (DOC_NODE, PAGE_NODE, item_node("s1")):
                        self.assertEqual(nodes[node].name, cut)
                        self.assertEqual(parts_in(value, nodes[node].name), [])
                        # The name the earlier release gave it, cut inside the value.
                        self.assertEqual(former_names_of(reader)[node], as_cut_before(text))

    def test_a_name_within_the_bound_is_as_before_and_has_no_former_name(self) -> None:
        text = f"Payments API on {SENSITIVE['host']}"
        reader, nodes = read(text, text, [shape("s1", text)])
        for node in (DOC_NODE, PAGE_NODE, item_node("s1")):
            self.assertEqual(nodes[node].name, text)
        self.assertEqual(former_names_of(reader), {})
        # The tree's nodes never carry a former name.
        self.assertFalse([n for n in nodes.values() if FORMER_NAME_FIELD in n.extra_fields])

    def test_a_name_that_is_no_word_falls_back_to_one_of_its_ids(self) -> None:
        word = "x" * 300
        long_class = "C" * 300
        long_id = "i" * 250
        shapes = [shape("s1", word), shape("s2", shape_class=long_class), shape(long_id)]
        groups: List[Dict[str, Any]] = [{"id": long_id, "members": [], "customData": []}]
        reader, nodes = read(word, word, shapes, groups)
        self.assertEqual(nodes[DOC_NODE].name, DOC_A)
        self.assertEqual(nodes[PAGE_NODE].name, "Page 1")
        self.assertEqual(nodes[item_node("s1")].name, "ProcessBlock s1")
        # A class longer than a name is no class: the shape is a "Shape".
        self.assertEqual(nodes[item_node("s2")].name, "Shape s2")
        self.assertEqual(nodes[item_node("s2")].extra_fields["shape_class"], "")
        digest = hashlib.sha256(long_id.encode("utf-8")).hexdigest()[:32]
        self.assertEqual(nodes[item_node(long_id)].name, f"Shape {digest}")
        self.assertEqual(nodes[item_node(long_id, GROUP)].name, f"Group {digest}")
        self.assertEqual(
            former_names_of(reader),
            {
                DOC_NODE: word[:MAX_NAME_LENGTH],
                PAGE_NODE: word[:MAX_NAME_LENGTH],
                item_node("s1"): word[:MAX_NAME_LENGTH],
                item_node("s2"): long_class[:MAX_NAME_LENGTH],
                item_node(long_id): f"ProcessBlock {long_id}"[:MAX_NAME_LENGTH],
                item_node(long_id, GROUP): f"Group {long_id}"[:MAX_NAME_LENGTH],
            },
        )
        # The same on every read.
        _, again = read(word, word, shapes, groups)
        self.assertEqual(
            {node: again[node].name for node in nodes}, {node: n.name for node, n in nodes.items()}
        )

    def test_the_cut_of_an_earlier_release_is_reproduced_with_markup_and_spaces(self) -> None:
        host = SENSITIVE["host"]
        raw = "<b>" + "  ".join([host] * 12) + "</b>\u2028 end"
        self.assertEqual(
            name_cut_inside_a_word(raw, MAX_NAME_LENGTH),
            " ".join([host] * 12)[:MAX_NAME_LENGTH],
        )
        # Ten of them and the spaces between are 229 characters; eleven, 252.
        self.assertEqual(plain_text(raw, MAX_NAME_LENGTH), " ".join([host] * 10))
        self.assertEqual(name_cut_inside_a_word(None, MAX_NAME_LENGTH), "")

    def test_item_names_are_never_longer_than_a_name_and_stay_the_same(self) -> None:
        for kind in (SHAPE, GROUP):
            for item_id in ("s", "i" * 236, "i" * 237, "i" * 256):
                with self.subTest(kind=kind, length=len(item_id)):
                    name = item_name(kind, "", "ProcessBlock", item_id)
                    self.assertLessEqual(len(name), MAX_NAME_LENGTH)
                    self.assertEqual(name, item_name(kind, "", "ProcessBlock", item_id))
        self.assertEqual(item_name(SHAPE, "", "", "s1"), "Shape s1")
        self.assertEqual(item_name(SHAPE, "Web tier", "ProcessBlock", "s1"), "Web tier")

    def test_custom_data_is_cut_between_words_and_says_which_was_cut(self) -> None:
        host = SENSITIVE["host"]
        value = across(host, 6, MAX_TEXT_LENGTH)
        data, cut = lucidchart.custom_data_read(
            [{"name": "note", "value": value}, {"name": "owner", "value": "team"}]
        )
        self.assertEqual(data["note"], words(MAX_TEXT_LENGTH - 6).rstrip())
        self.assertEqual(cut, ["note"])
        # A later pair of the name that fits is whole again.
        data, cut = lucidchart.custom_data_read(
            [{"name": "note", "value": value}, {"name": "note", "value": "short"}]
        )
        self.assertEqual((data["note"], cut), ("short", []))
        # A key longer than its bound is left out, never cut.
        long_key = "k" * (MAX_CUSTOM_DATA_KEY_LENGTH + 1)
        self.assertEqual(lucidchart.custom_data([{"name": long_key, "value": "v"}]), {})
        listed = lucidchart.custom_attributes([{"name": "hosts", "value": [host] * 60}])["hosts"]
        self.assertLessEqual(len(listed), MAX_TEXT_LENGTH)
        head, _, count = listed.rpartition(" ... and ")
        self.assertEqual(set(head.split(",")), {host})
        self.assertEqual(count, f"{60 - len(head.split(','))} more")

    def test_a_design_takes_no_value_the_connector_cut(self) -> None:
        # Cut between words, the value is shorter than the design's bound for a
        # resource; it is still no whole value.
        for key in ("technology", "resource_id"):
            with self.subTest(key=key):
                data = {"c4_level": "Container", "provider": "aws", key: "x y " * 300}
                _, nodes = read(shapes=[shape("s1", "A", data=data)], designs=True)
                fields = nodes[item_node("s1")].extra_fields
                self.assertIn(f"{key} is too long", fields[design.ISSUES_FIELD])
                self.assertNotIn(design.TECHNOLOGY_FIELD, fields)
                self.assertNotIn(design.BINDING_RESOURCE_FIELD, fields)

    def test_a_link_too_long_is_left_out_and_a_tag_is_cut_between_words(self) -> None:
        tag = across(SENSITIVE["mail"], 8)
        _, nodes = read(
            viewUrl="https://lucid.app/" + "x" * MAX_TEXT_LENGTH, customTags=[tag, "architecture"]
        )
        fields = nodes[DOC_NODE].extra_fields
        self.assertNotIn("view_url", fields)
        self.assertIn("edit_url", fields)
        self.assertEqual(
            fields["custom_tags"], sorted(["architecture", words(MAX_NAME_LENGTH - 8).rstrip()])
        )


class TestEachReadSaysItsOwnFormerNames(ConfigSandbox):
    def test_a_second_read_forgets_the_former_names_of_the_first(self) -> None:
        fake = FakeLucid()
        reader = unpaced(LucidchartConnector("secret-key", BASE, session=fake.session))
        for text, expected in ((TEXTS["s0"], {item_node("s0"): OLD["s0"]}), ("Short", {})):
            fake.documents(document(DOC_A, "Designs"))
            fake.serve(DOC_A, contents(DOC_A, page("p1", "Page 1", shapes=[shape("s0", text)])))
            reader.fetch_resource_tree()
            self.assertEqual(former_names_of(reader), expected)


class TestTheFormerNamesOfAConnector(ConfigSandbox):
    def test_only_names_by_node_are_taken(self) -> None:
        reader = TreeStub([])
        self.assertEqual(former_names_of(reader), {})
        names: Any = {"n1": "old", "n2": "", 3: "x", "n4": 5}
        reader.report = ReadReport(former_names=names)
        self.assertEqual(former_names_of(reader), {"n1": "old"})


def held(owner: Optional[str], component_id: str, name: str) -> Dict[str, Any]:
    description = "By hand" if owner is None else f"Shape\n\nSource: {owner} | Type: Shape"
    return {"_id": component_id, "name": name, "description": description}


def carrying(node: str, name: str, former: str, source: str = SOURCE) -> ResourceNode:
    return make_node(
        node,
        name,
        depth=2,
        source=source,
        resource_type="LucidchartShape",
        extra_fields={FORMER_NAME_FIELD: former},
    )


class TestThePlan(ConfigSandbox):
    def plan(
        self, nodes: List[ResourceNode], components: List[Dict[str, Any]]
    ) -> Tuple[List[Rename], int]:
        return plan_cut_name_renames(nodes, components, owner_of)

    def test_the_one_component_under_the_former_name_is_renamed(self) -> None:
        renames, left = self.plan([carrying("n1", "new", "old")], [held(SOURCE, "c1", "old")])
        self.assertEqual(renames, [Rename("c1", "old", "new", personal=True)])
        self.assertEqual(left, 0)

    def test_two_components_under_the_former_name_are_left_and_each_counted(self) -> None:
        components = [held(SOURCE, "c1", "old"), held(SOURCE, "c2", "old")]
        self.assertEqual(self.plan([carrying("n1", "new", "old")], components), ([], 2))
        # One holder elsewhere is counted once, beside the two.
        components += [held(SOURCE, "c3", "other old"), held(SOURCE, "c4", "other new")]
        nodes = [carrying("n1", "new", "old"), carrying("n2", "other new", "other old")]
        self.assertEqual(self.plan(nodes, components), ([], 3))

    def test_a_new_name_another_component_holds_renames_nothing(self) -> None:
        for owner in (SOURCE, "Azure", None):
            with self.subTest(owner=owner):
                components = [held(SOURCE, "c1", "old"), held(owner, "c2", "new")]
                self.assertEqual(self.plan([carrying("n1", "new", "old")], components), ([], 1))

    def test_a_former_name_two_nodes_carry_renames_neither(self) -> None:
        nodes = [carrying("n1", "new 1", "old"), carrying("n2", "new 2", "old")]
        self.assertEqual(self.plan(nodes, [held(SOURCE, "c1", "old")]), ([], 1))
        components = [held(SOURCE, "c1", "old"), held(SOURCE, "c2", "old")]
        self.assertEqual(self.plan(nodes, components), ([], 2))

    def test_a_former_name_a_node_is_pushed_under_is_that_nodes(self) -> None:
        nodes = [carrying("n1", "new", "old"), make_node("n2", "old", 2, SOURCE)]
        self.assertEqual(self.plan(nodes, [held(SOURCE, "c1", "old")]), ([], 0))

    def test_a_component_of_another_source_or_of_none_is_not_the_nodes(self) -> None:
        components = [held("Azure", "c1", "old"), held(None, "c2", "old")]
        self.assertEqual(self.plan([carrying("n1", "new", "old")], components), ([], 0))

    def test_a_component_without_an_id_is_left(self) -> None:
        components = [{"name": "old", "description": "Shape\n\nSource: Lucidchart | Type: S"}]
        self.assertEqual(self.plan([carrying("n1", "new", "old")], components), ([], 1))

    def test_nodes_without_former_names_read_nothing(self) -> None:
        self.assertEqual(self.plan([make_node("n1", "new", 2, SOURCE)], []), ([], 0))

    def test_a_component_a_plan_by_key_renamed_is_passed_over(self) -> None:
        # A person is renamed by the key in its description (ADR 0056): its
        # component is no longer under the former name, and is not renamed twice.
        nodes = [carrying("n1", "new", "old"), carrying("n2", "other new", "other old")]
        components = [held(SOURCE, "c1", "old"), held(SOURCE, "c2", "other old")]
        renames, left = plan_cut_name_renames(nodes, components, owner_of, {"c1"})
        self.assertEqual(renames, [Rename("c2", "other old", "other new", personal=True)])
        self.assertEqual(left, 0)
        # Nor counted as a second holder of the name.
        twice = [held(SOURCE, "c1", "old"), held(SOURCE, "c3", "old")]
        renames, left = plan_cut_name_renames(nodes[:1], twice, owner_of, {"c1"})
        self.assertEqual(renames, [Rename("c3", "old", "new", personal=True)])
        self.assertEqual(left, 0)

    def test_a_second_look_is_under_the_name_as_stated(self) -> None:
        nodes = [
            make_node("p", "Page", 1, SOURCE),
            make_node("a", "new a", 2, SOURCE, parent_id="p"),
            make_node("b", "new b", 2, SOURCE, parent_id="p"),
            make_node("c", "new c", 2, SOURCE, parent_id="p"),
            make_node("d", "Lone", 2, SOURCE, parent_id="p"),
        ]
        former = {"a": "Twin", "b": "Twin", "c": "Twin", "d": "Lone"}
        before = former_pushed_names(nodes, former)
        self.assertNotIn("Twin", before.values())
        # "a" and "b" are under their components; "c" is under none.
        again = with_stated_former_names(nodes, former, before, {"Page", "new a", "new b", "Lone"})
        self.assertEqual(
            {n.id: n.extra_fields.get(FORMER_NAME_FIELD) for n in again},
            {"p": None, "a": None, "b": None, "c": "Twin", "d": None},
        )
        self.assertNotIn(FORMER_NAME_FIELD, nodes[3].extra_fields)
        self.assertEqual(
            plan_cut_name_renames(again, [held(SOURCE, "c9", "Twin")], owner_of),
            ([Rename("c9", "Twin", "new c", personal=True)], 0),
        )
        # A stated name that carries an orphan mark is a component an earlier
        # run gave up: it is not taken over.
        marked = with_stated_former_names(
            nodes, former, before, {"Page", "new a", "new b", "Lone"}, {"Twin": "2026-12-01"}
        )
        self.assertFalse(carries_former_names(marked))
        unmarked = with_stated_former_names(
            nodes, former, before, {"Page", "new a", "new b", "Lone"}, {"Other": "2026-12-01"}
        )
        self.assertTrue(carries_former_names(unmarked))
        # A node under its component is not looked for again.
        placed = with_stated_former_names(nodes, former, before, {"new a", "new b", "new c"})
        self.assertFalse(carries_former_names(placed))
        # Nor one whose stated name is the one the first look was under, or
        # its own, or that stated none.
        lone = [make_node("x", "new x", 2, SOURCE), make_node("y", "same", 2, SOURCE)]
        stated = {"x": "old x", "y": "same"}
        self.assertFalse(
            carries_former_names(
                with_stated_former_names(lone, stated, former_pushed_names(lone, stated), set())
            )
        )
        self.assertFalse(carries_former_names(with_stated_former_names(lone, {}, {}, set())))

    def second_look(self, second: Any) -> Tuple[MagicMock, Optional[Dict[str, str]]]:
        """An alignment whose second look has a rename to ask for: three
        namesakes, the third under no component but the name it states."""
        nodes = [
            make_node("p", "Page", 1, SOURCE),
            make_node("a", "new a", 2, SOURCE, parent_id="p"),
            make_node("b", "new b", 2, SOURCE, parent_id="p"),
            make_node("c", "new c", 2, SOURCE, parent_id="p"),
        ]
        ardoq = MagicMock()
        ardoq.fetch_components.return_value = [
            held(SOURCE, "c0", "Page"),
            held(SOURCE, "c1", "new a"),
            held(SOURCE, "c2", "new b"),
            held(SOURCE, "c9", "Twin"),
        ]
        ardoq.rename_calm_components.side_effect = [[], second]
        marks = ModelAligner(one_environment(ardoq)).align_workspace(
            WS, nodes, SOURCE, {"x": "y"}, NOW, former_names=dict.fromkeys("abc", "Twin")
        )
        self.assertEqual(ardoq.rename_calm_components.call_count, 2)
        return ardoq, marks

    def test_a_second_look_whose_rename_fails_pushes_nothing(self) -> None:
        with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            ardoq, marks = self.second_look(APIError("boom"))
        self.assertIn("aligner.calm_rename.failed", "".join(audit.output))
        ardoq.push_model_tree.assert_not_called()
        self.assertEqual(marks, {"x": "y"})
        # One that is made lets the tree be pushed.
        ardoq, _ = self.second_look([Rename("c9", "Twin", "new c", personal=True)])
        ardoq.push_model_tree.assert_called_once()

    def test_former_names_are_qualified_as_a_push_qualified_them(self) -> None:
        nodes = [
            make_node("p", "Page", 1, SOURCE),
            make_node("a", "new a", 2, SOURCE, parent_id="p"),
            make_node("b", "Twin", 2, SOURCE, parent_id="p"),
            make_node("c", "Lone", 2, SOURCE, parent_id="p"),
        ]
        # Before, "a" and "b" shared a name and were both qualified.
        before = former_pushed_names(nodes, {"a": "Twin"})
        self.assertNotEqual(before["a"], "Twin")
        self.assertNotEqual(before["b"], "Twin")
        self.assertNotEqual(before["a"], before["b"])
        self.assertEqual(before["c"], "Lone")
        self.assertEqual([n.name for n in nodes], ["Page", "new a", "Twin", "Lone"])
        renaming = with_former_names(nodes, before)
        self.assertEqual(
            {n.id: n.extra_fields.get(FORMER_NAME_FIELD) for n in renaming},
            {"p": None, "a": before["a"], "b": before["b"], "c": None},
        )
        self.assertNotIn(FORMER_NAME_FIELD, nodes[1].extra_fields)
        self.assertEqual(former_pushed_names(nodes, {}), {})
        both = {before["a"], before["b"]}
        self.assertEqual(kept_former_names(renaming, [], both), both)
        self.assertEqual(
            kept_former_names(renaming, [Rename("c1", before["a"], "new a", personal=True)], both),
            {before["b"]},
        )
        # A former name no component has is kept by no one.
        self.assertEqual(kept_former_names(renaming, [], {before["a"], "Lone"}), {before["a"]})

    def test_only_a_rename_from_a_cut_name_another_environment_missed_is_marked(self) -> None:
        nodes = [carrying("n1", "new", "old"), make_node("n2", "Lone", 2, SOURCE)]
        cut = Rename("c1", "old", "new", personal=True)
        # A person's rename (ADR 0054) stays one whatever the others did: its
        # former name is a person's and is never marked.
        person = Rename("c2", "Jane Doe", "Person 7f3a", personal=True)
        missed: List[List[Optional[List[Rename]]]] = [[None], [[]], [[cut], None]]
        for elsewhere in missed:
            with self.subTest(elsewhere=elsewhere):
                self.assertEqual(
                    marked_where_not_renamed([cut, person], nodes, elsewhere),
                    [dataclasses.replace(cut, personal=False), person],
                )
        made: List[List[Optional[List[Rename]]]] = [[], [[cut]], [[cut, person], [cut]]]
        for elsewhere in made:
            with self.subTest(elsewhere=elsewhere):
                self.assertEqual(
                    marked_where_not_renamed([cut, person], nodes, elsewhere), [cut, person]
                )
        # An environment that had no need of the rename missed nothing: it
        # shows the former name as it shows the name now. One whose rename
        # failed is still not known to hold nothing under the old name.
        self.assertEqual(
            marked_where_not_renamed([cut, person], nodes, [[]], [{"old"}]), [cut, person]
        )
        self.assertEqual(
            marked_where_not_renamed([cut, person], nodes, [[cut], []], [set(), {"old"}]),
            [cut, person],
        )
        for needless in ([{"other"}], [set[str]()]):
            self.assertEqual(
                marked_where_not_renamed([cut, person], nodes, [[]], needless),
                [dataclasses.replace(cut, personal=False), person],
            )
        self.assertEqual(
            marked_where_not_renamed([cut, person], nodes, [None], [{"old"}]),
            [dataclasses.replace(cut, personal=False), person],
        )


# Seven shapes whose text crosses the bound six characters into a value.
TEXTS = {f"s{n}": across(value, 6, lead=f"s{n} ") for n, value in enumerate(SENSITIVE.values())}
NEW = {node: plain_text(text, MAX_NAME_LENGTH) for node, text in TEXTS.items()}
OLD = {node: name_cut_inside_a_word(text, MAX_NAME_LENGTH) for node, text in TEXTS.items()}
PLAIN = {f"p{n}": f"Plain {n}" for n in range(3)}


def estate(names: Mapping[str, str]) -> List[ResourceNode]:
    """A design document whose shapes are ``names`` by node ID."""
    nodes = [
        make_node("doc", "Designs", 0, SOURCE, resource_type="LucidchartDocument"),
        make_node("page", "Page 1", 1, SOURCE, parent_id="doc", resource_type="LucidchartPage"),
    ]
    nodes.extend(
        make_node(node, name, 2, SOURCE, parent_id="page", resource_type="LucidchartShape")
        for node, name in names.items()
    )
    return nodes


def as_before() -> List[ResourceNode]:
    """The estate as an earlier release named it: seven shapes cut inside a
    value, more than the deletion breaker lets go at once."""
    return estate({**OLD, **PLAIN})


def as_now() -> List[ResourceNode]:
    return estate({**NEW, **PLAIN})


def audits(logs: Any, event: str) -> List[Dict[str, Any]]:
    return [
        json.loads(record.getMessage())
        for record in logs.records
        if record.name == AUDIT_LOG_NAME and f'"{event}"' in record.getMessage()
    ]


def name_updates(request: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The updates of ``request`` that set a component's name and nothing else,
    but, in a masked environment, the description that carries its mark."""
    components: Dict[str, Any] = request.get("components") or {}
    updates: List[Dict[str, Any]] = components.get("update") or []
    found: List[Dict[str, Any]] = []
    for entry in updates:
        body: Dict[str, Any] = entry.get("body") or {}
        if "name" in body and set(body) <= {"name", "description"}:
            found.append(entry)
    return found


def renames_sent(server: FakeArdoq) -> List[Dict[str, Any]]:
    """Every update of a component that sets its name (``name_updates``)."""
    return [entry for request in server.batch_requests for entry in name_updates(request)]


class Runs(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.server = FakeArdoq()
        self.ws = self.server.create_workspace("Designs")
        self.client = ArdoqClient(
            base_url_override=BASE_URL, token_override="t", session=fake_session(self.server)
        )

    def ids(self) -> Dict[str, str]:
        return {c["name"]: c["_id"] for c in self.server.components_in(self.ws)}

    def align(
        self,
        nodes: List[ResourceNode],
        marks: Dict[str, str],
        former: Optional[Dict[str, str]] = None,
        day: int = 0,
    ) -> Tuple[ModelAligner, Dict[str, str], Any]:
        """The aligner after a run that pushed its tree, the marks it returns
        and what it logged."""
        aligner = ModelAligner(self.client)
        with self.assertLogs(level=logging.DEBUG) as logs:
            logging.getLogger("test").debug("run")
            after = aligner.align_workspace(
                self.ws, nodes, SOURCE, marks, NOW + timedelta(days=day), former_names=former
            )
        self.assertTrue(aligner.last_push_succeeded)
        return aligner, after or {}, logs


class TestRenamedInPlace(Runs):
    def test_the_components_keep_their_ids_references_and_fields(self) -> None:
        _, marks, _ = self.align(as_before(), {})
        before = self.ids()
        first = before[OLD["s0"]]
        # What people added: a reference between two shapes and a field.
        self.server.references["r-hand"] = {
            "_id": "r-hand",
            "rootWorkspace": self.ws,
            "source": first,
            "target": before["Plain 0"],
            "type": 2,
        }
        self.server.components[first]["customFields"] = {"Owner_Note": "kept by hand"}
        self.server.batch_requests.clear()

        aligner, marks, logs = self.align(as_now(), marks, dict(OLD), day=1)
        logged = "\n".join(logs.output)
        after = self.ids()
        self.assertEqual(sorted(after.values()), sorted(before.values()))
        for node in TEXTS:
            self.assertEqual(after[NEW[node]], before[OLD[node]])
        self.assertEqual(
            self.server.components[first]["customFields"]["Owner_Note"], "kept by hand"
        )
        self.assertIn("r-hand", self.server.references)
        self.assertEqual(len(renames_sent(self.server)), len(TEXTS))
        # Nothing is marked, held back by the breaker or deleted.
        self.assertEqual(marks, {})
        self.assertEqual(aligner.last_withheld, [])
        self.assertNotIn("deletion_breaker", logged)
        self.assertNotIn("orphaned", logged)
        self.assertIn(f"renamed {len(TEXTS)} component(s) in place", logged)
        self.assertEqual(
            [(e["workspace_id"], e["count"]) for e in audits(logs, "ardoq.cut_names.renamed")],
            [(self.ws, str(len(TEXTS)))],
        )
        self.assertEqual(audits(logs, "ardoq.cut_names.kept"), [])
        # The names are not logged.
        for node in TEXTS:
            self.assertNotIn(OLD[node], logged)

        # A second run renames nothing and says nothing of it.
        self.server.batch_requests.clear()
        _, marks, logs = self.align(as_now(), marks, dict(OLD), day=2)
        self.assertEqual(renames_sent(self.server), [])
        self.assertNotIn("cut inside a word", "\n".join(logs.output))
        self.assertEqual(audits(logs, "ardoq.cut_names.renamed"), [])
        self.assertEqual(audits(logs, "ardoq.cut_names.kept"), [])
        self.assertEqual((self.ids(), marks), (after, {}))

    def test_the_renames_go_in_one_atomic_request_whatever_the_batch_size(self) -> None:
        Config.ARDOQ_BATCH_SIZE = 1
        Config.ARDOQ_BATCH_DELAY_MS = 0
        self.client = ArdoqClient(
            base_url_override=BASE_URL, token_override="t", session=fake_session(self.server)
        )
        _, marks, _ = self.align(as_before(), {})
        self.server.batch_requests.clear()
        self.align(as_now(), marks, dict(OLD), day=1)
        carrying = [request for request in self.server.batch_requests if name_updates(request)]
        self.assertEqual([len(name_updates(request)) for request in carrying], [len(TEXTS)])

    def test_without_former_names_the_components_would_be_orphaned(self) -> None:
        # What the rename prevents: a second component for each shape, and the
        # first held back by the deletion breaker, named in the log as it was cut.
        _, marks, _ = self.align(as_before(), {})
        aligner, marks, logs = self.align(as_now(), marks, None, day=1)
        self.assertEqual(sorted(aligner.last_withheld), sorted(OLD.values()))
        self.assertEqual(len(self.ids()), 2 + len(TEXTS) * 2 + len(PLAIN))
        self.assertIn(f"{len(TEXTS)} orphaned component(s) found", "\n".join(logs.output))

    def test_a_rename_that_fails_leaves_the_tree_for_the_next_run(self) -> None:
        _, marks, _ = self.align(as_before(), {})
        before = self.ids()
        apply = self.server._apply_batch  # pyright: ignore[reportPrivateUsage]

        def refuse_renames(request: Dict[str, Any]) -> None:
            if name_updates(request):
                raise ValueError("refused")
            apply(request)

        with patch.object(self.server, "_apply_batch", side_effect=refuse_renames):
            aligner = ModelAligner(self.client)
            after = aligner.align_workspace(
                self.ws, as_now(), SOURCE, marks, NOW, former_names=dict(OLD)
            )
        self.assertFalse(aligner.last_push_succeeded)
        self.assertEqual(after, marks)
        self.assertEqual(self.ids(), before)

        _, marks, _ = self.align(as_now(), marks, dict(OLD), day=1)
        for node in TEXTS:
            self.assertEqual(self.ids()[NEW[node]], before[OLD[node]])
        self.assertEqual((len(self.ids()), marks), (len(before), {}))

    def test_a_component_that_cannot_be_renamed_is_left_as_it_is_and_counted(self) -> None:
        # Another shape of the source holds the name s0 would take.
        _, marks, _ = self.align(estate({**OLD, "s9": NEW["s0"], **PLAIN}), {})
        before = self.ids()
        for day in (1, 400):
            with self.subTest(day=day):
                _, marks, logs = self.align(as_now(), marks, dict(OLD), day=day)
                logged = "\n".join(logs.output)
                self.assertEqual(self.ids()[OLD["s0"]], before[OLD["s0"]])
                self.assertNotIn(OLD["s0"], marks)
                # Not logged as an orphan either, where a name is cut to a part.
                self.assertNotIn("orphaned", logged)
                self.assertTrue(OLD["s0"].endswith(" web01."))
                self.assertNotIn("web01.", logged)
                self.assertIn(
                    f"Workspace '{self.ws}': 1 component(s) keep a name an earlier release "
                    "cut inside a word",
                    logged,
                )
                kept = audits(logs, "ardoq.cut_names.kept")
                self.assertEqual([(e["workspace_id"], e["count"]) for e in kept], [(self.ws, "1")])
        # The others were renamed in place on the first run.
        for node in TEXTS:
            if node != "s0":
                self.assertEqual(self.ids()[NEW[node]], before[OLD[node]])

    def test_a_shape_whose_text_changed_is_not_taken_for_one_that_was_cut(self) -> None:
        _, marks, _ = self.align(as_before(), {})
        before = self.ids()
        # s0's text changed: what the earlier release would have made of it is a
        # name no component holds, and its old component ages out as an orphan.
        changed = {**NEW, "s0": "Another text"}
        former = {**OLD, "s0": "Another t"}
        _, marks, _ = self.align(estate({**changed, **PLAIN}), marks, former, day=1)
        self.assertIn(OLD["s0"], marks)
        self.assertNotEqual(self.ids()["Another text"], before[OLD["s0"]])
        self.assertEqual(self.ids()[NEW["s1"]], before[OLD["s1"]])


class CutStub(TreeStub):
    """A source whose read says the names an earlier release gave its nodes."""

    def __init__(self, tree: List[ResourceNode], workspace: str, former: Dict[str, str]) -> None:
        super().__init__(tree, SOURCE, workspace=workspace)
        self._report = dataclasses.replace(self._report, former_names=former)


class TestTheTreeStageHandsOnTheFormerNames(Runs):
    def run_stage(self, nodes: List[ResourceNode], former: Dict[str, str]) -> None:
        manager = bare_manager(
            [CutStub(nodes, self.ws, former)],
            FakeFlags(**{FF_FEATURE_ALIGNER_ORPHAN_DELETION: True}),
        )
        manager.state.ardoq = self.client  # type: ignore[assignment]
        manager.state.ardoq = self.client  # type: ignore[assignment]
        manager.state.unread_kinds = {}
        manager.state.orphan_marks = self.marks
        manager.state.withheld = {}
        manager.state.canonical = MagicMock()
        manager.state.audit = MagicMock()
        manager.handoff.keep_canonical = MagicMock()  # type: ignore[method-assign]
        self.memory.attach(manager)
        with patch("ardoq_sync.sync.manager_trees.utc_now", return_value=NOW):
            manager.trees.push_model_trees()
        self.assertFalse(manager.state.push_failures)

    def test_the_connectors_former_names_reach_the_rename(self) -> None:
        self.memory = Memory()
        self.marks: Dict[str, Any] = {}
        self.run_stage(as_before(), {})
        before = self.ids()
        self.run_stage(as_now(), dict(OLD))
        for node in TEXTS:
            self.assertEqual(self.ids()[NEW[node]], before[OLD[node]])
        self.assertEqual(len(self.ids()), len(before))
        held = json.dumps(self.marks)
        for name in OLD.values():
            self.assertNotIn(name, held)
        # What is kept of the tree carries no former name.
        self.assertNotIn(FORMER_NAME_FIELD, json.dumps(self.memory.bronze))


# A host masking finds whole, before the value each masked shape is cut inside.
WHOLE = "db07.internal.example.net"
MASKED_TEXTS = {
    node: across(value, 6, lead=f"{node} {WHOLE} ")
    for node, value in zip(TEXTS, SENSITIVE.values(), strict=True)
}


class TestAMaskedEnvironment(Deployment):
    """A masked DEV that an earlier release sent names cut inside a value: the
    rename finds each component under its former name as DEV was sent it, and
    DEV holds nothing of the values afterwards."""

    def test_dev_is_renamed_in_place_and_holds_no_part_of_a_value(self) -> None:
        self.deploy(PROD, DEV)
        reader, read_now = read(shapes=[shape(n, text) for n, text in MASKED_TEXTS.items()])
        former = former_names_of(reader)
        self.assertEqual(sorted(former), sorted(item_node(node) for node in TEXTS))
        nodes = list(read_now.values())
        earlier = [dataclasses.replace(n, name=former.get(n.id, n.name)) for n in nodes]
        marks = self.run_once(MASKING_ON, earlier, {}, source=SOURCE)
        ids = self.ids(DEV)
        held = text_held(self.servers[DEV].components_in(WS))
        # DEV was sent each former name masked: the host in it is replaced, and
        # the part of the value cut inside is left as it stands.
        self.assertEqual(set(self.held(DEV)) & set(former.values()), set())
        self.assertEqual(parts_in(WHOLE, held), [])
        for value in SENSITIVE.values():
            self.assertTrue(parts_in(value, held), value)

        with self.assertLogs("ardoq_sync.sync.cut_name_rename", logging.INFO) as logs:
            marks = self.run_once(
                MASKING_ON, nodes, marks, days=1, source=SOURCE, former_names=former
            )
        logged = "\n".join(logs.output)
        self.assertEqual(logged.count(f"renamed {len(TEXTS)} component(s) in place"), 2)
        self.assertNotIn("keep a name", logged)
        self.assertEqual((self.ids(DEV), marks), (ids, {}))
        self.assertEqual(self.deletes(DEV), [])
        held = text_held(self.servers[DEV].components_in(WS))
        for kind, value in {**SENSITIVE, "whole": WHOLE}.items():
            with self.subTest(kind=kind):
                self.assertEqual(parts_in(value, held), [])
        self.assertLessEqual({node.name for node in nodes}, set(self.held(PROD)))


def cut_parts(components: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The components whose names hold a part of a sensitive value."""
    return [
        c
        for c in components
        if any(parts_in(value, str(c.get("name"))) for value in SENSITIVE.values())
    ]


class TestEachEnvironment(Deployment):
    """Production renames a component in place; DEV, a secondary, holds its own
    copy, which its own rename must reach or which must age out."""

    def first_runs(self) -> Tuple[Dict[str, str], List[ResourceNode], Dict[str, str]]:
        """The former names, the tree as read now and the marks after a run of
        an earlier release, which named the shapes by a cut inside a value."""
        self.deploy(PROD, DEV)
        reader, read_now = read(shapes=[shape(n, text) for n, text in MASKED_TEXTS.items()])
        former = former_names_of(reader)
        nodes = list(read_now.values())
        earlier = [dataclasses.replace(n, name=former.get(n.id, n.name)) for n in nodes]
        return former, nodes, self.run_once(MASKING_ON, earlier, {}, source=SOURCE)

    def assert_no_part_in_dev(self) -> None:
        held = text_held(self.servers[DEV].components_in(WS))
        for kind, value in {**SENSITIVE, "whole": WHOLE}.items():
            with self.subTest(kind=kind):
                self.assertEqual(parts_in(value, held), [])

    def test_dev_finds_by_its_mark_a_component_an_earlier_tree_masked_otherwise(self) -> None:
        former, nodes, marks = self.first_runs()
        ids = self.ids(DEV)
        # As an earlier tree may have masked them: under names this run does
        # not give, each still carrying the mark of its former name.
        cut = cut_parts(self.servers[DEV].components_in(WS))
        self.assertEqual(len(cut), len(TEXTS))
        for component in cut:
            component["name"] = f"{component['name']} x"
        marks = self.run_once(MASKING_ON, nodes, marks, days=1, source=SOURCE, former_names=former)
        self.assertEqual((self.ids(DEV), marks), (ids, {}))
        self.assertEqual(self.deletes(DEV), [])
        for component in cut:
            self.assertFalse(component["name"].endswith(" x"), component["name"][-20:])
        self.assert_no_part_in_dev()

    def test_a_dev_component_its_rename_cannot_tell_ages_out_as_an_orphan(self) -> None:
        former, nodes, marks = self.first_runs()
        # Two components of the source carry the mark of one former name, one
        # under the name this run gives it and one under another, so DEV's
        # rename cannot tell which is the node's.
        cut = sorted(cut_parts(self.servers[DEV].components_in(WS)), key=lambda c: c["_id"])[0]
        self.servers[DEV].components["twin"] = {**cut, "_id": "twin", "name": f"{cut['name']} y"}
        held = {cut["_id"], "twin"}

        with self.assertLogs("ardoq_sync.sync.cut_name_rename", logging.INFO) as logs:
            marks = self.run_once(
                MASKING_ON, nodes, marks, days=1, source=SOURCE, former_names=former
            )
        logged = "\n".join(logs.output)
        self.assertIn("2 component(s) keep a name an earlier release cut", logged)
        self.assertIn(f"renamed {len(TEXTS)} component(s) in place", logged)
        self.assertIn(f"renamed {len(TEXTS) - 1} component(s) in place", logged)
        # Production renamed the node's component; its former name is marked,
        # as one renamed away is, and DEV keeps both for the days of grace.
        self.assertEqual(len(marks), 1)
        self.assertIn(next(iter(marks)), set(former.values()))
        self.assertLessEqual(held, set(self.ids(DEV)))
        self.assertEqual(self.deletes(PROD), [])

        marks = self.run_once(
            MASKING_ON, nodes, marks, days=GC_STALE_DAYS_LIMIT, source=SOURCE, former_names=former
        )
        self.assertLessEqual(held, set(self.ids(DEV)))
        marks = self.run_once(
            MASKING_ON,
            nodes,
            marks,
            days=GC_STALE_DAYS_LIMIT + 1,
            source=SOURCE,
            former_names=former,
        )
        self.assertEqual(marks, {})
        self.assertEqual(held & set(self.ids(DEV)), set())
        self.assertEqual(self.deletes(PROD), [])
        self.assertLessEqual({node.name for node in nodes}, set(self.held(PROD)))
        self.assert_no_part_in_dev()

    def test_a_dev_whose_rename_batch_fails_is_renamed_by_the_next_run(self) -> None:
        former, nodes, marks = self.first_runs()
        ids = self.ids(DEV)
        server = self.servers[DEV]
        apply = server._apply_batch  # pyright: ignore[reportPrivateUsage]

        def refuse_renames(request: Dict[str, Any]) -> None:
            if name_updates(request):
                raise ValueError("refused")
            apply(request)

        with (
            patch.object(server, "_apply_batch", side_effect=refuse_renames),
            patch("ardoq_sync.sync.multi_client.time.sleep"),
            self.assertLogs("ardoq_sync", logging.WARNING) as logs,
        ):
            marks = self.run_once(
                MASKING_ON, nodes, marks, days=1, source=SOURCE, former_names=former
            )
        self.assertIn("DRIFT ALERT", "\n".join(logs.output))
        # Production renamed every one; DEV, drifted for the run, renamed none,
        # so each former name is marked and DEV still holds it.
        self.assertEqual(set(marks), set(former.values()))
        self.assertEqual(self.ids(DEV), ids)
        self.assertEqual(len(cut_parts(server.components_in(WS))), len(TEXTS))

        marks = self.run_once(MASKING_ON, nodes, marks, days=2, source=SOURCE, former_names=former)
        self.assertEqual(self.ids(DEV), ids)
        self.assert_no_part_in_dev()
        self.assertEqual(set(marks), set(former.values()))
        # Due, the former names go from no environment: none holds them.
        marks = self.run_once(
            MASKING_ON,
            nodes,
            marks,
            days=GC_STALE_DAYS_LIMIT + 1,
            source=SOURCE,
            former_names=former,
        )
        self.assertEqual(marks, {})
        self.assertEqual(self.ids(DEV), ids)
        self.assertEqual((self.deletes(PROD), self.deletes(DEV)), ([], []))

    def test_a_dev_whose_push_fails_after_its_rename_is_not_renamed_again(self) -> None:
        former, nodes, marks = self.first_runs()
        ids = self.ids(DEV)
        server = self.servers[DEV]
        apply = server._apply_batch  # pyright: ignore[reportPrivateUsage]

        def refuse_push(request: Dict[str, Any]) -> None:
            if not name_updates(request):
                raise ValueError("refused")
            apply(request)

        with (
            patch.object(server, "_apply_batch", side_effect=refuse_push),
            patch("ardoq_sync.sync.multi_client.time.sleep"),
            self.assertLogs("ardoq_sync", logging.WARNING),
        ):
            marks = self.run_once(
                MASKING_ON, nodes, marks, days=1, source=SOURCE, former_names=former
            )
        # DEV renamed each in place; the push that would rewrite their marks failed.
        self.assertEqual((self.ids(DEV), marks), (ids, {}))
        self.assertEqual(cut_parts(server.components_in(WS)), [])
        sent = len(renames_sent(server))

        # The next run finds each under the name its node is pushed under now.
        with self.assertLogs("ardoq_sync", logging.INFO) as logs:
            marks = self.run_once(
                MASKING_ON, nodes, marks, days=2, source=SOURCE, former_names=former
            )
        logged = "\n".join(logs.output)
        self.assertNotIn("in place from a name an earlier release cut", logged)
        self.assertNotIn("keep a name an earlier release cut", logged)
        self.assertEqual(len(renames_sent(server)), sent)
        self.assertEqual((self.ids(DEV), marks), (ids, {}))
        self.assertEqual((self.deletes(PROD), self.deletes(DEV)), ([], []))
        self.assert_no_part_in_dev()

    def test_a_masked_environment_the_run_reads_hands_back_the_models_names(self) -> None:
        self.deploy(DEV)
        reader, read_now = read(shapes=[shape(n, text) for n, text in MASKED_TEXTS.items()])
        former = former_names_of(reader)
        nodes = list(read_now.values())
        earlier = [dataclasses.replace(n, name=former.get(n.id, n.name)) for n in nodes]
        self.run_once(MASKING_ON, earlier, {}, source=SOURCE)
        ids = self.ids(DEV)
        # A shape that was missing once: its former name holds a mark, which
        # moves to the name it is renamed to and so clears.
        old = former[item_node("s0")]
        marks = self.run_once(
            MASKING_ON,
            nodes,
            {old: NOW.isoformat()},
            days=1,
            source=SOURCE,
            former_names=former,
        )
        self.assertEqual((self.ids(DEV), marks), (ids, {}))
        self.assertEqual(self.deletes(DEV), [])
        self.assertNotIn(old, json.dumps(marks))

    def test_a_masked_environment_the_run_reads_keeps_what_it_cannot_rename(self) -> None:
        self.deploy(DEV)
        reader, read_now = read(shapes=[shape(n, text) for n, text in MASKED_TEXTS.items()])
        former = former_names_of(reader)
        nodes = list(read_now.values())
        earlier = [dataclasses.replace(n, name=former.get(n.id, n.name)) for n in nodes]
        self.run_once(MASKING_ON, earlier, {}, source=SOURCE)
        # Two components of the source hold one former name as DEV holds it.
        cut = sorted(cut_parts(self.servers[DEV].components_in(WS)), key=lambda c: c["_id"])[0]
        self.servers[DEV].components["twin"] = {**cut, "_id": "twin"}
        held = {cut["_id"], "twin"}
        marks: Dict[str, str] = {}
        for day in (1, 400):
            with self.subTest(day=day):
                with self.assertLogs("ardoq_sync", logging.INFO) as logs:
                    marks = self.run_once(
                        MASKING_ON, nodes, marks, days=day, source=SOURCE, former_names=former
                    )
                logged = "\n".join(logs.output)
                self.assertIn("2 component(s) keep a name an earlier release cut", logged)
                renamed = f"renamed {len(TEXTS) - 1} component(s) in place"
                self.assertEqual(renamed in logged, day == 1)
                self.assertNotIn("orphaned", logged)
                self.assertEqual(marks, {})
                self.assertLessEqual(held, set(self.ids(DEV)))
                self.assertEqual(self.deletes(DEV), [])
