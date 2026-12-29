"""What the run keeps of the names a push gave its nodes, and the pieces the
rename in place of a node told apart from a namesake is made of (ADR 0069):
the digest a long name ends with, the record, the plan of two nodes that
hand a name on, the state that keeps the record and the stage that hands it
to the aligner."""

import dataclasses
import json
import logging
import os
import shutil
import tempfile
import unittest
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from unittest.mock import ANY, MagicMock, call, patch

from _fake_ardoq import BASE_URL, FakeArdoq, fake_session
from _testsupport import ConfigSandbox, FakeFlags, make_node
from test_cut_name_rename import NOW, held, renames_sent, words
from test_manager import TreeStub, bare_manager
from test_masked_text import MASKER
from test_unread_kinds import Memory

from ardoq_sync.config import Config
from ardoq_sync.connectors import vmware
from ardoq_sync.connectors.contract import ReadReport
from ardoq_sync.connectors.vmware import VMwareConnector
from ardoq_sync.masking.pseudonyms import KIND_NAME, KIND_TEXT
from ardoq_sync.models import (
    MAX_QUALIFIED_NAME_LENGTH,
    NAME_DIGEST_HEX,
    ResourceNode,
    digest_cut_inside_a_word,
    qualify_duplicate_names,
    with_digest,
)
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.state_file import redact_state
from ardoq_sync.sync import pushed_names
from ardoq_sync.sync.calm_identity import Rename
from ardoq_sync.sync.client import ArdoqClient, owner_of
from ardoq_sync.sync.cut_name_rename import (
    ARRIVED_FIELD,
    FORMER_NAME_FIELD,
    LAST_PUSHED_NAME_FIELD,
    BegunRenames,
    begin_renames_in_place,
    carries_former_names,
    former_field,
    former_name,
    former_pushed_names,
    held_mark,
    names_as_read_of,
    plan_cut_name_renames,
    rename_cut_names_in_place,
    settle_renames_begun,
    shown_former_names,
    under_former_names,
    with_former_names,
    without_namesake_names,
)
from ardoq_sync.sync.masked_client import MaskedEnvironmentClient
from ardoq_sync.sync.masked_forms import NameForms, with_tree_mark
from ardoq_sync.sync.pushed_name_steps import PushedNameSteps
from ardoq_sync.sync.pushed_names import (
    DROPPED_FOR_FORM,
    DROPPED_FOR_PLACES,
    MAX_RECORD_BYTES,
    MAX_RECORDS_BYTES,
    NAMES_KEY,
    PLACES_KEY,
    PUSHED_NAMES_STATE_KEY,
    RENAMED_FROM_KEY,
    RENAMING_KEY,
    SEEN_HEX,
    SEEN_KEY,
    PushedNames,
    drop_taken_away,
    forget_retired,
    keep_records,
    kept_records,
    push_under_earlier_names,
    record_weight,
    save_record_ahead,
    seen_mark,
)
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_FEATURE_MODEL_ALIGNER

SOURCE = "AWS"
KEY = "ws|AWS"
ROOM = MAX_QUALIFIED_NAME_LENGTH - NAME_DIGEST_HEX - 3
HOST = "web01.corp.example.com"


def digest_of(name: str) -> str:
    """The digest a name ends with, and the space before it."""
    return name[-(NAME_DIGEST_HEX + 3) :]


class TestTheDigestOfALongName(unittest.TestCase):
    def test_a_name_that_fits_is_followed_by_the_digest_as_it_always_was(self) -> None:
        for name in ("web", "a " * 119 + "b", " led by a space", "x" * ROOM):
            with self.subTest(length=len(name)):
                told = with_digest(name, "i-1")
                self.assertEqual(told, digest_cut_inside_a_word(name, "i-1"))
                self.assertEqual(told[: len(name)], name)
                self.assertRegex(told[len(name) :], r"^ \[[0-9a-f]{8}\]$")

    def test_a_longer_name_ends_at_the_last_space_within_the_room(self) -> None:
        name = f"{words(ROOM - 4)}{HOST} tail"
        told = with_digest(name, "i-1")
        self.assertEqual(told, f"{words(ROOM - 4).rstrip()}{digest_of(told)}")
        self.assertLessEqual(len(told), MAX_QUALIFIED_NAME_LENGTH)
        # The earlier cut kept the start of the host.
        before = digest_cut_inside_a_word(name, "i-1")
        self.assertEqual(before, f"{name[:ROOM]}{digest_of(told)}")
        self.assertIn(HOST[:4], before)
        self.assertNotIn(HOST[:4], told)
        self.assertEqual(len(before), MAX_QUALIFIED_NAME_LENGTH)

    def test_a_word_that_ends_on_the_room_is_kept_whole(self) -> None:
        name = f"{'a' * ROOM} tail"
        self.assertEqual(with_digest(name, "i-1"), digest_cut_inside_a_word(name, "i-1"))
        one_more = f"head {'a' * (ROOM - 4)} tail"
        self.assertNotEqual(with_digest(one_more, "i-1"), digest_cut_inside_a_word(one_more, "i-1"))
        self.assertEqual(with_digest(one_more, "i-1")[:5], "head ")

    def test_a_first_word_too_long_is_cut_itself_and_can_still_be_read(self) -> None:
        # No place between two words to cut at: the word is cut at the limit,
        # so that no environment shows a digest and nothing else.
        for name in ("x" * (ROOM + 1), f"{'x' * (ROOM + 1)} tail"):
            told = with_digest(name, "i-1")
            self.assertEqual(told, digest_cut_inside_a_word(name, "i-1"))
            self.assertEqual(told[:ROOM], "x" * ROOM)
            self.assertRegex(told[ROOM:], r"^ \[[0-9a-f]{8}\]$")
            self.assertEqual(len(told), 250)
            self.assertNotEqual(told, with_digest(name, "i-2"))

    def test_the_same_node_has_the_same_digest_under_either_cut(self) -> None:
        name = f"head {'x' * 300}"
        self.assertEqual(
            with_digest(name, "i-1"), f"head{digest_of(digest_cut_inside_a_word(name, 'i-1'))}"
        )

    def test_a_tree_is_told_apart_by_the_digest_it_is_handed(self) -> None:
        def twins() -> List[ResourceNode]:
            name = f"{words(ROOM - 4)}{HOST} tail"
            return [make_node(node, name, source=SOURCE) for node in ("a", "b")]

        now, before = twins(), twins()
        self.assertEqual(qualify_duplicate_names(now), 2)
        self.assertEqual(qualify_duplicate_names(before, digest_cut_inside_a_word), 2)
        for node in now:
            self.assertEqual(node.name, with_digest(twins()[0].name, node.id))
        for node in before:
            self.assertEqual(node.name, digest_cut_inside_a_word(twins()[0].name, node.id))

    def test_a_masked_environment_keys_the_digest_of_a_first_word_too_long(self) -> None:
        forms = NameForms(MASKER)
        long = with_digest("x" * (ROOM + 1), "i-1")
        shown = forms.masked_name(KIND_TEXT, long)
        self.assertRegex(shown, r"^x{%d} \[[0-9a-f]{8}\]$" % ROOM)
        self.assertNotEqual(shown, long)
        after = with_digest("web", "i-1")
        self.assertEqual(forms.masked_name(KIND_TEXT, after)[4:], shown[ROOM + 1 :])
        # A name that only ends like one, or is one and nothing else, is left as it is.
        for name in ("web[0a1b2c3d]", "[0a1b2c3d]"):
            self.assertEqual(forms.masked_name(KIND_TEXT, name), name)


def tree(*names: Tuple[str, str]) -> List[ResourceNode]:
    """A root and one child of it for each (node, name)."""
    return [
        make_node("root", "Estate", source=SOURCE),
        *(make_node(n, name, depth=1, source=SOURCE, parent_id="root") for n, name in names),
    ]


def pushed(record: object, nodes: List[ResourceNode], **stated: Any) -> PushedNames:
    """The record after a push of ``nodes`` that succeeded."""
    names = PushedNames(record, nodes, **stated)
    qualify_duplicate_names(nodes)
    names.before(nodes)
    names.pushed(nodes)
    return names


class TestTheRecord(unittest.TestCase):
    def test_a_first_push_knows_no_name_and_keeps_a_mark_for_each_node(self) -> None:
        nodes = tree(("a", "web"), ("b", "db"))
        names = PushedNames(None, nodes)
        self.assertEqual((names.before(nodes), names.last_pushed), ({}, frozenset()))
        self.assertIsNone(names.saved())
        names.pushed(nodes)
        record = names.saved()
        assert record is not None
        self.assertEqual(list(record), [SEEN_KEY])
        marks = sorted(seen_mark(node.id, node.name) for node in nodes)
        self.assertEqual(record[SEEN_KEY], "".join(marks))
        self.assertEqual(len(record[SEEN_KEY]), SEEN_HEX * 3)
        # Neither a name nor an ID can be read from it.
        self.assertNotIn("web", json.dumps(record))

    def test_a_mark_is_of_the_node_and_of_its_source_name_together(self) -> None:
        self.assertEqual(len(seen_mark("a", "web")), SEEN_HEX)
        self.assertEqual(seen_mark("a", "web"), seen_mark("a", "web"))
        different = {seen_mark("a", "web"), seen_mark("a", "db"), seen_mark("b", "web")}
        # Where the ID ends and the name starts is part of it.
        different |= {seen_mark("ab", "c"), seen_mark("a", "bc"), seen_mark("1:a", "")}
        self.assertEqual(len(different), 6)

    def test_only_a_node_pushed_under_another_name_than_its_own_is_named(self) -> None:
        record = pushed(None, tree(("a", "web"), ("b", "web"), ("c", "db"))).saved()
        assert record is not None
        self.assertEqual(
            record[NAMES_KEY],
            {"a": with_digest("web (Estate)", "a"), "b": with_digest("web (Estate)", "b")},
        )

    def test_the_next_push_knows_what_each_node_it_saw_was_pushed_under(self) -> None:
        record = pushed(None, tree(("a", "web"), ("c", "db"))).saved()
        nodes = tree(("a", "web"), ("b", "web"), ("c", "db"))
        names = PushedNames(record, nodes)
        qualify_duplicate_names(nodes)
        # The new one is told apart by a digest, so the tree is named once more
        # as an earlier release named it: that says nothing new of a name that fits.
        self.assertEqual(
            names.before(nodes), {"root": "Estate", "a": "web", "b": nodes[2].name, "c": "db"}
        )
        self.assertEqual(names.last_pushed, {"a"})
        renaming = with_former_names(nodes, names.before(nodes), names.last_pushed)
        carried = {node.id: former_field(node) for node in renaming}
        self.assertEqual(carried, {"root": None, "a": LAST_PUSHED_NAME_FIELD, "b": None, "c": None})
        self.assertEqual(former_name(renaming[1]), "web")
        # And back: the name it was told apart by is the one on record.
        names.pushed(nodes)
        alone = tree(("a", "web"), ("c", "db"))
        after = PushedNames(names.saved(), alone)
        self.assertEqual(after.before(alone)["a"], with_digest("web (Estate)", "a"))

    def test_a_node_its_source_renamed_is_one_no_push_has_seen(self) -> None:
        record = pushed(None, tree(("a", "web"))).saved()
        nodes = tree(("a", "www"))
        names = PushedNames(record, nodes)
        self.assertEqual(names.before(nodes), {"root": "Estate"})

    def test_a_connector_that_tells_apart_itself_says_the_names_as_read(self) -> None:
        told = tree(("a", "web (host-1)"), ("b", "web (host-2)"))
        as_read = {"a": "web", "b": "web"}
        record = pushed(None, told, as_read=as_read).saved()
        assert record is not None
        self.assertEqual(record[NAMES_KEY], {"a": "web (host-1)", "b": "web (host-2)"})
        self.assertIn(seen_mark("a", "web"), record[SEEN_KEY])
        # The namesake leaves, and the connector tells nothing apart any more.
        alone = tree(("a", "web"))
        self.assertEqual(PushedNames(record, alone).before(alone)["a"], "web (host-1)")
        # Without the names as read, the node would pass for one its source renamed.
        blind = pushed(None, tree(("a", "web (host-1)"))).saved()
        self.assertNotIn("a", PushedNames(blind, alone).before(alone))

    def test_what_is_no_record_is_none(self) -> None:
        nodes = tree(("a", "web"))
        mark = seen_mark("a", "web")
        for record in (
            "text",
            ["a"],
            {SEEN_KEY: 7},
            {SEEN_KEY: mark[:-1]},
            {SEEN_KEY: [mark]},
            {NAMES_KEY: {"a": "was"}},
        ):
            with self.subTest(record=record):
                self.assertEqual(PushedNames(record, nodes).before(nodes), {})
        for names in ("text", ["was"], {"a": 7}, {"a": ""}, {"a": None}):
            with self.subTest(names=names):
                held_record = {SEEN_KEY: mark, NAMES_KEY: names}
                # Not a part of it is read: no part says what the others mean.
                self.assertEqual(PushedNames(held_record, nodes).before(nodes), {})
        whole = {SEEN_KEY: mark, NAMES_KEY: {"a": "was"}}
        self.assertEqual(PushedNames(whole, nodes).before(nodes), {"a": "was"})

    def test_a_rename_that_was_made_is_kept_whatever_becomes_of_the_push(self) -> None:
        record = pushed(None, tree(("a", "web"), ("b", "db"))).saved()
        nodes = tree(("a", "web"), ("b", "db"), ("c", "web"))
        names = PushedNames(record, nodes)
        qualify_duplicate_names(nodes)
        renaming = with_former_names(nodes, names.before(nodes), names.last_pushed)
        new = with_digest("web (Estate)", "a")
        # Another's rename, one from another name and one to another say nothing.
        names.renamed(
            [Rename("c9", "db", "elsewhere"), Rename("c8", "was", new), Rename("c7", "web", "x")],
            renaming,
        )
        self.assertEqual(names.saved(), record)
        names.renamed([Rename("c1", "web", new, personal=True)], renaming)
        saved = names.saved()
        assert saved is not None and record is not None
        self.assertEqual(saved[NAMES_KEY], {"a": new})
        # The node that was not pushed is not on record.
        self.assertEqual(saved[SEEN_KEY], record[SEEN_KEY])

    def test_a_rename_back_to_the_source_name_takes_the_name_off_the_record(self) -> None:
        record = pushed(None, tree(("a", "web"), ("b", "web"))).saved()
        nodes = tree(("a", "web"))
        names = PushedNames(record, nodes)
        renaming = with_former_names(nodes, names.before(nodes), names.last_pushed)
        names.renamed([Rename("c1", with_digest("web (Estate)", "a"), "web")], renaming)
        saved = names.saved()
        assert saved is not None
        self.assertEqual(saved[NAMES_KEY], {"b": with_digest("web (Estate)", "b")})

    def test_a_whole_push_is_all_the_record_says_and_a_partial_one_adds_to_it(self) -> None:
        record = pushed(None, tree(("a", "web"), ("b", "web"), ("c", "db"))).saved()
        assert record is not None
        alone = tree(("a", "web"))
        whole = PushedNames(record, alone)
        whole.before(alone)
        whole.pushed(alone)
        self.assertEqual(
            whole.saved(),
            {SEEN_KEY: "".join(sorted([seen_mark("root", "Estate"), seen_mark("a", "web")]))},
        )
        partial = PushedNames(record, tree(("a", "web")))
        partial.pushed(tree(("a", "web")), whole=False)
        saved = partial.saved()
        assert saved is not None
        self.assertEqual(saved[SEEN_KEY], record[SEEN_KEY])
        # The node in the tree is under its own name now; the one it lacks keeps its own.
        self.assertEqual(saved[NAMES_KEY], {"b": with_digest("web (Estate)", "b")})

    def test_the_names_are_kept_in_the_order_of_their_nodes_whatever_the_trees(self) -> None:
        # The same push writes the same state, byte for byte.
        names = pushed(None, tree(("z", "web"), ("m", "web"), ("a", "web")))
        saved = names.saved()
        assert saved is not None
        self.assertEqual(list(saved[NAMES_KEY]), ["a", "m", "z"])

    def test_a_partial_push_keeps_every_node_it_lacks_whatever_their_number(self) -> None:
        # No count lets go of them: at ten thousand and one, all are kept.
        def record_of(count: int) -> Dict[str, Any]:
            marks = sorted(seen_mark(f"gone-{n}", "x") for n in range(count))
            return {SEEN_KEY: "".join(marks), NAMES_KEY: {"gone-0": "x (y)"}}

        nodes = tree(("a", "web"))
        many = PushedNames(record_of(10_001), nodes)
        many.pushed(nodes, whole=False)
        saved = many.saved()
        assert saved is not None
        self.assertEqual(len(saved[SEEN_KEY]), SEEN_HEX * (10_001 + 2))
        self.assertEqual(saved[NAMES_KEY], {"gone-0": "x (y)"})
        self.assertEqual((many.let_go, many.not_kept), (0, False))
        # And one of them that comes back is known still.
        back = [*tree(("a", "web")), make_node("gone-7", "x", source=SOURCE)]
        self.assertEqual(PushedNames(saved, back).arrived(back), frozenset())

    def test_a_record_too_heavy_lets_go_of_the_nodes_a_read_lacked_and_no_others(self) -> None:
        nodes = tree(("a", "web"), ("b", "web"))
        whole = pushed(None, nodes)
        record = whole.saved()
        assert record is not None
        weight = record_weight(record)
        self.assertEqual(MAX_RECORD_BYTES, 8 * 1024 * 1024)
        self.assertEqual(MAX_RECORDS_BYTES, 24 * 1024 * 1024)
        lacked: Dict[str, Any] = {
            SEEN_KEY: record[SEEN_KEY] + seen_mark("gone", "x"),
            NAMES_KEY: {**record[NAMES_KEY], "gone": "x (y)"},
        }

        def partial_push() -> PushedNames:
            read = tree(("a", "web"), ("b", "web"))
            names = PushedNames(lacked, read)
            qualify_duplicate_names(read)
            names.pushed(read, whole=False)
            return names

        with patch.object(pushed_names, "MAX_RECORD_BYTES", record_weight(lacked) - 1):
            partial = partial_push()
            self.assertEqual(partial.let_go, 1)
            saved = partial.saved()
            assert saved is not None
            self.assertEqual(saved, record)
        with patch.object(pushed_names, "MAX_RECORD_BYTES", record_weight(lacked)):
            partial = partial_push()
            self.assertEqual(partial.let_go, 0)
            self.assertEqual(
                partial.saved(),
                {
                    SEEN_KEY: "".join(sorted(pushed_names._marks(lacked[SEEN_KEY]))),
                    NAMES_KEY: dict(sorted(lacked[NAMES_KEY].items())),
                },
            )
        # A record too heavy by itself, or with the others, is not kept at all.
        for alone, together in ((weight - 1, weight * 9), (weight, weight + 11)):
            records: Dict[str, Any] = {"ws|Other": {SEEN_KEY: "0" * SEEN_HEX}, KEY: {"x": 1}}
            with (
                patch.object(pushed_names, "MAX_RECORD_BYTES", alone),
                patch.object(pushed_names, "MAX_RECORDS_BYTES", together),
            ):
                heavy = pushed(None, tree(("a", "web"), ("b", "web")))
                heavy.keep_in(records, KEY)
            self.assertTrue(heavy.not_kept)
            self.assertEqual(records, {"ws|Other": {SEEN_KEY: "0" * SEEN_HEX}})
        with (
            patch.object(pushed_names, "MAX_RECORD_BYTES", weight),
            patch.object(pushed_names, "MAX_RECORDS_BYTES", weight + 12),
        ):
            # The record it replaces weighs nothing against it.
            records = {"ws|Other": {SEEN_KEY: "0" * SEEN_HEX}, KEY: dict(record)}
            light = pushed(None, tree(("a", "web"), ("b", "web")))
            light.keep_in(records, KEY)
        self.assertFalse(light.not_kept)
        self.assertEqual(records[KEY], record)

    def test_a_record_weighs_about_what_the_state_writes_of_it(self) -> None:
        record: Dict[str, Any] = {
            SEEN_KEY: "0" * 24,
            NAMES_KEY: {"a": "web (x)", "b\u00e9": "caf\u00e9"},
            PLACES_KEY: ["host"],
            RENAMING_KEY: {
                "host": {"c-1": entry("b\u00e9", "c-1", "x", "y", "caf\u00e9", "caf\u00e9 (z)")}
            },
            RENAMED_FROM_KEY: {"n\u00e9": "web"},
        }
        self.assertEqual(
            record_weight(record),
            24
            + (1 + 7 + 8)
            + (2 + 5 + 4 + 5 + 8)
            + (2 + 5 + 3 + 8 + 16)
            + (4 + 16)
            + (4 + 24)
            + (3 + (2 + 5) + (8 + 5) + (4 + 5) + 108),
        )
        self.assertLessEqual(len(json.dumps(record[NAMES_KEY])), record_weight(record))
        # No less than what the renames written down add to the state.
        for part in (RENAMING_KEY, PLACES_KEY, RENAMED_FROM_KEY):
            without = {key: kept for key, kept in record.items() if key != part}
            added = [len(json.dumps(r, separators=(",", ":"))) for r in (record, without)]
            self.assertGreaterEqual(
                record_weight(record) - record_weight(without), added[0] - added[1]
            )
        two = {**record, PLACES_KEY: ["host", "h\u00e9"]}
        two[RENAMING_KEY] = {**record[RENAMING_KEY], "h\u00e9": record[RENAMING_KEY]["host"]}
        self.assertEqual(
            record_weight(two) - record_weight(record), (7 + 16) + (7 + 24) + (3 + 7 + 13 + 9 + 108)
        )
        # What ASCII holds is written as it is, its last character too.
        self.assertEqual(
            record_weight({SEEN_KEY: "0" * 24, NAMES_KEY: {"\x7f\u00e9": "x"}}),
            24 + (2 + 5 + 1 + 8),
        )
        # What is no record of this release weighs nothing, and is not read.
        others: Tuple[object, ...] = ("no record", {SEEN_KEY: 7}, {**record, "behind": {}})
        for other in others:
            self.assertEqual(record_weight(other), 0)

    def test_the_record_is_written_in_one_order_however_it_was_read(self) -> None:
        nodes = tree(("a", "web"), ("b", "db"))
        first = entry("a", "c1", "x", "y", "web")
        second = entry("b", "c2", "x", "y", "db")
        read = {
            **(pushed(None, nodes).saved() or {}),
            RENAMING_KEY: {"z": {"c2": second, "c1": first}, "h": {"c9": first}},
            PLACES_KEY: ["z", "h"],
            RENAMED_FROM_KEY: {"b": "db (q)", "a": "web (p)"},
        }
        saved = PushedNames(read, nodes, places=("z", "h")).saved() or {}
        kept = (RENAMING_KEY, PLACES_KEY, RENAMED_FROM_KEY)
        self.assertEqual(
            json.dumps({key: saved[key] for key in kept}),
            json.dumps(
                {
                    RENAMING_KEY: {"h": {"c9": first}, "z": {"c1": first, "c2": second}},
                    # The one the run reads first, whatever its name.
                    PLACES_KEY: ["z", "h"],
                    RENAMED_FROM_KEY: {"a": "web (p)", "b": "db (q)"},
                }
            ),
        )

    def test_the_record_is_put_in_the_state_or_taken_out_of_it(self) -> None:
        records: Dict[str, Any] = {"ws|Other": {SEEN_KEY: "0" * SEEN_HEX}}
        names = pushed(None, tree(("a", "web")))
        names.keep_in(records, "ws|AWS")
        self.assertEqual(records["ws|AWS"], names.saved())
        PushedNames(None, []).keep_in(records, "ws|AWS")
        self.assertEqual(list(records), ["ws|Other"])
        PushedNames(None, []).keep_in(records, "ws|Never")
        names.keep_in(None, "ws|AWS")
        self.assertEqual(list(records), ["ws|Other"])

    def test_the_state_keeps_the_records_under_one_key_or_none(self) -> None:
        self.assertEqual(kept_records({}), {})
        self.assertEqual(kept_records({PUSHED_NAMES_STATE_KEY: ["x"]}), {})
        held_records = {"ws|AWS": {SEEN_KEY: "0" * SEEN_HEX}}
        read = kept_records({PUSHED_NAMES_STATE_KEY: held_records})
        self.assertEqual(read, held_records)
        self.assertIsNot(read, held_records)
        state: Dict[str, Any] = {"other": 1}
        keep_records(state, read)
        self.assertEqual(state, {"other": 1, PUSHED_NAMES_STATE_KEY: held_records})
        keep_records(state, {})
        self.assertEqual(state, {"other": 1})
        keep_records(state, {})
        self.assertEqual(state, {"other": 1})

    def test_the_record_of_a_source_no_longer_read_is_forgotten(self) -> None:
        records: Dict[str, Any] = {"ws|AWS": 1, "ws|Gone": 2, "other|AWS": 3}
        self.assertEqual(forget_retired(records, {"ws|AWS"}), 2)
        self.assertEqual(records, {"ws|AWS": 1})
        self.assertEqual(forget_retired(records, {"ws|AWS"}), 0)


class TestAnEarlierReleasesNames(unittest.TestCase):
    def twins(self) -> List[ResourceNode]:
        name = f"{words(ROOM - 4)}{HOST} tail"
        return tree(("a", name), ("b", name), ("c", "db"))

    def test_a_tree_with_a_digest_is_named_once_more_as_that_release_named_it(self) -> None:
        nodes = self.twins()
        names = PushedNames(None, nodes)
        qualify_duplicate_names(nodes)
        before = names.before(nodes)
        earlier = self.twins()
        qualify_duplicate_names(earlier, digest_cut_inside_a_word)
        self.assertEqual(before, {node.id: node.name for node in earlier})
        self.assertEqual(names.last_pushed, frozenset())
        renaming = with_former_names(nodes, before, names.last_pushed)
        self.assertEqual(
            [former_field(node) for node in renaming],
            [None, FORMER_NAME_FIELD, FORMER_NAME_FIELD, None],
        )

    def test_a_tree_without_one_is_not_named_again(self) -> None:
        nodes = tree(("a", "web"), ("b", "web [x]"), ("c", "[0a1b2c3d] web"))
        with patch("ardoq_sync.sync.pushed_names.former_pushed_names") as replay:
            self.assertEqual(PushedNames(None, nodes).before(nodes), {})
        replay.assert_not_called()

    def test_the_record_is_what_a_node_was_pushed_under_where_that_is_not_its_name(self) -> None:
        # Pushed alone under its own long name; then a namesake comes.
        name = self.twins()[1].name
        record = pushed(None, tree(("a", name), ("c", "db"))).saved()
        nodes = self.twins()
        names = PushedNames(record, nodes)
        qualify_duplicate_names(nodes)
        before = names.before(nodes)
        self.assertEqual(before["a"], name)
        self.assertEqual(names.last_pushed, {"a"})
        self.assertEqual(before["b"], digest_cut_inside_a_word(f"{name} (Estate)", "b"))

    def test_a_node_pushed_under_its_name_may_stand_elsewhere_as_that_release_named_it(
        self,
    ) -> None:
        # The record says each is under the name it has now. An environment
        # that could not rename then still holds the earlier release's name.
        record = pushed(None, self.twins()).saved()
        nodes = self.twins()
        names = PushedNames(record, nodes)
        qualify_duplicate_names(nodes)
        earlier = self.twins()
        qualify_duplicate_names(earlier, digest_cut_inside_a_word)
        self.assertEqual(names.before(nodes), {node.id: node.name for node in earlier})
        self.assertEqual(names.last_pushed, frozenset())

    def test_a_connectors_former_names_are_told_apart_with_that_releases_digest(self) -> None:
        nodes = tree(("a", "cut"), ("b", "Twin"))
        former = {"a": "Twin"}
        names = PushedNames(None, nodes, former=former)
        qualify_duplicate_names(nodes)
        before = names.before(nodes)
        self.assertEqual(before["a"], digest_cut_inside_a_word("Twin (Estate)", "a"))
        self.assertEqual(before["b"], digest_cut_inside_a_word("Twin (Estate)", "b"))
        self.assertEqual(before, former_pushed_names(tree(("a", "cut"), ("b", "Twin")), former))

    def test_the_names_as_read_are_what_such_a_release_told_apart(self) -> None:
        name = f"{words(ROOM - 4)}{HOST} tail"
        nodes = tree(("a", with_digest(name, "a")), ("b", with_digest(name, "b")))
        names = PushedNames(None, nodes, as_read={"a": name, "b": name})
        before = names.before(nodes)
        self.assertEqual(before["a"], digest_cut_inside_a_word(f"{name} (Estate)", "a"))

    def test_former_names_alone_name_nothing_unless_asked_whatever_is_named(self) -> None:
        nodes = self.twins()
        self.assertEqual(former_pushed_names(nodes, {}), {})
        self.assertEqual(former_pushed_names(nodes, {"other": "x"}), {})
        named = former_pushed_names(nodes, {}, whatever_named=True)
        self.assertEqual(named["a"], digest_cut_inside_a_word(f"{nodes[1].name} (Estate)", "a"))
        self.assertEqual([node.name for node in nodes], [n.name for n in self.twins()])


def carrying(
    node: str, name: str, former: str, field: str = LAST_PUSHED_NAME_FIELD
) -> ResourceNode:
    return make_node(
        node, name, depth=2, source=SOURCE, resource_type="Shape", extra_fields={field: former}
    )


class TestNamesHandedOnInThePlan(ConfigSandbox):
    def plan(
        self, nodes: List[ResourceNode], components: List[Dict[str, Any]]
    ) -> Tuple[List[Rename], int]:
        return plan_cut_name_renames(nodes, components, owner_of)

    def test_a_name_handed_on_is_left_first_and_then_taken(self) -> None:
        nodes = [carrying("a", "two", "one"), carrying("b", "three", "two")]
        components = [held(SOURCE, "c1", "one"), held(SOURCE, "c2", "two")]
        renames, left = self.plan(nodes, components)
        self.assertEqual(
            renames,
            [
                Rename("c2", "two", "three", personal=True),
                Rename("c1", "one", "two", personal=True),
            ],
        )
        self.assertEqual(left, 0)

    def test_two_names_exchanged_are_both_renamed(self) -> None:
        nodes = [carrying("a", "two", "one"), carrying("b", "one", "two")]
        components = [held(SOURCE, "c1", "one"), held(SOURCE, "c2", "two")]
        renames, left = self.plan(nodes, components)
        self.assertEqual(
            sorted(renames, key=lambda rename: rename.component_id),
            [
                Rename("c1", "one", "two", personal=True),
                Rename("c2", "two", "one", personal=True),
            ],
        )
        self.assertEqual(left, 0)

    def test_a_name_a_node_that_did_not_move_is_pushed_under_is_that_nodes(self) -> None:
        # A name an earlier release cut: the component is the other node's.
        cut = carrying("a", "two", "one", FORMER_NAME_FIELD)
        nodes = [cut, make_node("b", "one", 2, SOURCE)]
        self.assertEqual(self.plan(nodes, [held(SOURCE, "c1", "one")]), ([], 0))
        # The record gives the name to one node and the tree to another that
        # has it still: no one can say whose the component is, and it is counted.
        nodes = [carrying("a", "two", "one"), make_node("b", "one", 2, SOURCE)]
        self.assertEqual(self.plan(nodes, [held(SOURCE, "c1", "one")]), ([], 1))

    def test_a_chain_already_made_is_not_made_again(self) -> None:
        # An earlier run renamed both and stopped before it kept its record.
        nodes = [carrying("a", "two", "one"), carrying("b", "three", "two")]
        components = [held(SOURCE, "c1", "two"), held(SOURCE, "c2", "three")]
        self.assertEqual(self.plan(nodes, components), ([], 1))

    def test_either_field_carries_a_former_name_and_keeps_its_own(self) -> None:
        cut = carrying("a", "new", "old", FORMER_NAME_FIELD)
        told = carrying("b", "web (x)", "web")
        same = carrying("c", "db", "db")
        self.assertEqual(
            [former_field(node) for node in (cut, told, same)],
            [FORMER_NAME_FIELD, LAST_PUSHED_NAME_FIELD, None],
        )
        self.assertEqual([former_name(node) for node in (cut, told, same)], ["old", "web", None])
        shown, names, renamed = shown_former_names(
            [cut, told, same],
            [
                dataclasses.replace(node, name=f"m-{node.name}", extra_fields={})
                for node in (cut, told, same)
            ],
            lambda node: f"m-{node.name}",
        )
        self.assertEqual(
            [node.extra_fields for node in shown],
            [{FORMER_NAME_FIELD: "m-old"}, {LAST_PUSHED_NAME_FIELD: "m-web"}, {}],
        )
        self.assertEqual(names, {"m-old": "old", "m-web": "web"})
        self.assertEqual(renamed, {"m-old": "m-new", "m-web": "m-web (x)"})


class TestTheTwoCausesAreToldApart(ConfigSandbox):
    """One run may rename for both causes: each is logged and audited by its
    own count."""

    NODES = (
        carrying("a", "new", "old", FORMER_NAME_FIELD),
        carrying("b", "cut", "cu", FORMER_NAME_FIELD),
        carrying("c", "web (x)", "web"),
        carrying("d", "db (x)", "db"),
        carrying("e", "app (x)", "app"),
    )
    HELD = (
        held(SOURCE, "c1", "old"),
        *(held(SOURCE, f"c2{n}", "cu") for n in range(3)),
        held(SOURCE, "c3", "web"),
        held(SOURCE, "c4", "db"),
        *(held(SOURCE, f"c5{n}", "app") for n in range(2)),
    )

    def test_each_is_counted_and_said_in_its_own_words(self) -> None:
        target = MagicMock(host="env.ardoq.test")
        with (
            patch("ardoq_sync.sync.cut_name_rename.AuditLogger") as audit,
            self.assertLogs("ardoq_sync.sync.cut_name_rename", logging.INFO) as logs,
        ):
            renames = rename_cut_names_in_place(
                target, "ws", list(self.NODES), owner_of, list(self.HELD)
            )
        self.assertEqual(
            sorted((rename.old_name, rename.new_name) for rename in renames),
            [("db", "db (x)"), ("old", "new"), ("web", "web (x)")],
        )
        self.assertEqual(
            [record.getMessage() for record in logs.records],
            [
                "Workspace 'ws': 3 component(s) keep a name an earlier release cut inside a "
                "word: another component of the source or another node has that name too, or "
                "the name it would take is held. None of them is renamed, marked or removed "
                "this run.",
                "Workspace 'ws': 2 component(s) keep the name the last push gave them, though "
                "a namesake came or went: another component of the source or another node has "
                "that name too, or the name it would take is held. None of them is renamed, "
                "marked or removed this run, and each node is pushed under the name its "
                "component has.",
                *(
                    f"Workspace 'ws' in env.ardoq.test: the components with the _id {twins} "
                    "are all the source's and all hold one name a node was pushed under. "
                    "None is renamed, and Ardoq refuses a push to that name, until all but "
                    "one are removed."
                    for twins in ("c50, c51", "c20, c21, c22")
                ),
                "Workspace 'ws': renamed 1 component(s) in place from a name an earlier "
                "release cut inside a word.",
                "Workspace 'ws': renamed 2 component(s) in place to the name each is told "
                "apart from a namesake by now.",
            ],
        )
        self.assertEqual(
            [(call.args[0], call.kwargs) for call in audit.return_value.log.call_args_list],
            [
                (event, {"environment": "env.ardoq.test", "workspace_id": "ws", "count": count})
                for event, count in (
                    ("ardoq.cut_names.kept", 3),
                    ("ardoq.duplicate_names.kept", 2),
                    ("ardoq.cut_names.renamed", 1),
                    ("ardoq.duplicate_names.renamed", 2),
                )
            ],
        )
        target.push_batch.assert_called_once()
        self.assertTrue(target.push_batch.call_args.kwargs["atomic"])


class StoreCase(unittest.TestCase):
    def setUp(self) -> None:
        self.base = tempfile.mkdtemp()
        self.store = DatabricksStore(self.base, os.path.join(self.base, "state.json"))
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)


class TestTheStateKeepsTheRecord(StoreCase):
    RECORD: Mapping[str, Any] = {
        "ws|AWS": {
            SEEN_KEY: "0a" * 6,
            NAMES_KEY: {"arn:aws:secretsmanager:eu:1:secret:db-password": "db (Vault)"},
        }
    }

    def test_a_node_id_that_ends_in_a_credentials_word_is_no_field_that_holds_one(self) -> None:
        kept = redact_state({PUSHED_NAMES_STATE_KEY: self.RECORD, "api_token": "t"})
        self.assertEqual(kept[PUSHED_NAMES_STATE_KEY], self.RECORD)
        self.assertNotEqual(kept["api_token"], "t")
        self.store.save_state({PUSHED_NAMES_STATE_KEY: dict(self.RECORD)})
        self.assertEqual(self.store.load_state()[PUSHED_NAMES_STATE_KEY], self.RECORD)

    def test_a_reset_keeps_it_as_ardoq_keeps_the_names(self) -> None:
        self.store.save_state(
            {PUSHED_NAMES_STATE_KEY: dict(self.RECORD), "pending_buffers": {"AWS": [{"id": "1"}]}}
        )
        self.store.reset_state()
        self.assertEqual(self.store.load_state(), {PUSHED_NAMES_STATE_KEY: self.RECORD})

    def test_a_restore_forgets_the_record_of_the_sources_it_resets_and_no_other(self) -> None:
        # The workspace holds the names of the backup again, not of the last push.
        other = {"ws|GCP": {SEEN_KEY: "0b" * 6}, "ws|NotAWS": {SEEN_KEY: "0c" * 6}}
        for kept in ({**self.RECORD, **other}, ["x"]):
            self.store.save_state({PUSHED_NAMES_STATE_KEY: kept, "tree_copies": {"ws|AWS": {}}})
            self.store.reset_sources({"AWS"})
            self.assertEqual(
                self.store.load_state(),
                {
                    PUSHED_NAMES_STATE_KEY: other if isinstance(kept, dict) else {},
                    "tree_copies": {},
                },
            )

    def test_a_restore_of_one_workspace_keeps_the_record_of_the_source_in_another(self) -> None:
        # The other workspace was not put back: it holds what the last push named.
        kept = {**self.RECORD, "ws-2|AWS": {SEEN_KEY: "0d" * 6}, "ws|GCP": {SEEN_KEY: "0b" * 6}}
        copies: Dict[str, Any] = {"ws|AWS": {}, "ws-2|AWS": {}}
        self.store.save_state({PUSHED_NAMES_STATE_KEY: kept, "tree_copies": copies})
        self.store.reset_sources({"AWS"}, workspace_ids={"ws"})
        self.assertEqual(
            self.store.load_state(),
            {
                PUSHED_NAMES_STATE_KEY: {
                    "ws-2|AWS": {SEEN_KEY: "0d" * 6},
                    "ws|GCP": {SEEN_KEY: "0b" * 6},
                },
                # No push is known to have left a copy of the source's trees, as before.
                "tree_copies": {},
            },
        )

    def test_a_restore_drops_the_record_under_each_id_the_workspace_goes_by(self) -> None:
        kept = {"ws|AWS": {SEEN_KEY: "0a" * 6}, "ws-2|AWS": {SEEN_KEY: "0d" * 6}}
        self.store.save_state({PUSHED_NAMES_STATE_KEY: kept})
        # Restored by the ID its environment knows it by; the record is the
        # configured one's.
        self.store.reset_sources({"AWS"}, workspace_ids={"live", "ws"})
        self.assertEqual(
            self.store.load_state()[PUSHED_NAMES_STATE_KEY], {"ws-2|AWS": {SEEN_KEY: "0d" * 6}}
        )
        self.store.reset_sources({"AWS"}, workspace_ids=set())
        self.assertEqual(
            self.store.load_state()[PUSHED_NAMES_STATE_KEY], {"ws-2|AWS": {SEEN_KEY: "0d" * 6}}
        )

    def test_what_is_no_map_of_records_is_read_as_none(self) -> None:
        with open(self.store.state_file, "w", encoding="utf-8") as handle:
            json.dump({PUSHED_NAMES_STATE_KEY: ["x"]}, handle)
        self.assertEqual(self.store.load_state()[PUSHED_NAMES_STATE_KEY], {})


class TestARecordWrittenAhead(StoreCase):
    """A tree's record is written into the saved state before the run ends,
    and nothing else of the run's with it."""

    RECORD: Dict[str, Any] = {SEEN_KEY: "0a" * 6, RENAMING_KEY: {"host": {"c-1": "a"}}}

    def test_the_record_is_written_beside_what_the_state_holds(self) -> None:
        self.store.save_state({"aligner_orphans": {"x": "t"}, PUSHED_NAMES_STATE_KEY: {"o|S": {}}})
        known: set[str] = {"o|S"}
        self.assertTrue(save_record_ahead(self.store, known, KEY, dict(self.RECORD)))
        self.assertEqual(
            self.store.load_state(),
            {
                "aligner_orphans": {"x": "t"},
                PUSHED_NAMES_STATE_KEY: {"o|S": {}, KEY: self.RECORD},
            },
        )
        self.assertEqual(known, {"o|S", KEY})
        # A record that holds nothing more takes its key away, and with the last, the map.
        self.assertTrue(save_record_ahead(self.store, known, KEY, None))
        self.assertTrue(save_record_ahead(self.store, known, "o|S", None))
        self.assertEqual(self.store.load_state(), {"aligner_orphans": {"x": "t"}})

    def test_a_record_a_restore_took_away_is_not_written_back(self) -> None:
        self.store.save_state({PUSHED_NAMES_STATE_KEY: {"o|S": {}}})
        # The run read one for the key; the saved state holds it no more.
        self.assertIs(save_record_ahead(self.store, {KEY}, KEY, dict(self.RECORD)), False)
        self.assertEqual(self.store.load_state(), {PUSHED_NAMES_STATE_KEY: {"o|S": {}}})
        # Nor is one the run never read taken for one a restore took away.
        self.assertTrue(save_record_ahead(self.store, set(), KEY, None))
        self.assertEqual(self.store.load_state(), {PUSHED_NAMES_STATE_KEY: {"o|S": {}}})

    def test_a_state_that_is_no_mapping_takes_no_record(self) -> None:
        store = MagicMock()
        store.load_state.return_value = ["x"]
        self.assertIs(save_record_ahead(store, set(), KEY, dict(self.RECORD)), False)
        store.save_state.assert_not_called()

    def test_the_runs_last_save_leaves_out_what_was_taken_away_meanwhile(self) -> None:
        records: Dict[str, Any] = {KEY: {"x": 1}, "o|S": {"x": 2}, "new|S": {"x": 3}}
        on_disk: Dict[str, Any] = {PUSHED_NAMES_STATE_KEY: {"o|S": {}}}
        self.assertEqual(drop_taken_away(records, {KEY, "o|S", "gone|S"}, on_disk), 1)
        self.assertEqual(records, {"o|S": {"x": 2}, "new|S": {"x": 3}})
        # A state that could not be read again takes nothing away.
        self.assertEqual(drop_taken_away(records, {"o|S"}, None), 0)
        self.assertEqual(len(records), 2)


def carrying_last(node: str, name: str, old: str) -> ResourceNode:
    return carrying(node, name, old, LAST_PUSHED_NAME_FIELD)


def marks_of(component: str, had: str, given: str) -> Tuple[str, str]:
    """The marks an entry keeps of the name a component had and the one it
    is given."""
    return held_mark(component, had), held_mark(component, given)


def entry(
    node: str,
    component: str,
    had: str,
    given: str,
    source_name: str,
    name: Optional[str] = None,
    was: Optional[str] = None,
) -> Dict[str, Any]:
    """A rename written down, as the state keeps it: ``name`` is what the
    node is pushed under and ``was`` what the record gave it then, its
    source name where none is said."""
    return {
        "node": node,
        "given": list(marks_of(component, had, given)),
        "seen": seen_mark(node, source_name),
        "name": source_name if name is None else name,
        "was": source_name if was is None else was,
    }


class TestTheJournalOfTheRenames(unittest.TestCase):
    """What a run writes down before it renames, in the environment it reads
    and in the primary, what the next run makes of it before anything else,
    and what is made of a record this release did not write for them."""

    def test_a_rename_is_written_before_it_is_sent_and_refused_when_it_cannot_be(self) -> None:
        self.assertEqual(held_mark("c-1", "web"), "65425278f130")
        # The component's ID is told from the name by its length.
        self.assertNotEqual(held_mark("c-1", "1web"), held_mark("c-11", "web"))
        self.assertNotEqual(held_mark("c-1", "web"), held_mark("c-2", "web"))
        written: List[Any] = []
        nodes = tree(("a", "web"), ("b", "db"))

        def write(record: Optional[Dict[str, Any]]) -> bool:
            written.append(json.loads(json.dumps(record)))
            return True

        names = PushedNames(None, nodes, write=write, places=("one", "two"))
        self.assertFalse(names.pending)
        told = [dataclasses.replace(nodes[1], name="web (x)"), nodes[2]]
        names.handed(told)
        names.begin(
            "one",
            {"c-1": "a", "c-2": "b", "c-4": "n"},
            {
                "c-1": marks_of("c-1", "web", "web (x)"),
                "c-2": marks_of("c-2", "db (y)", "db"),
                "c-4": marks_of("c-4", "x", "y"),
            },
        )
        names.begin("two", {"c-9": "a"}, {"c-9": marks_of("c-9", "m-1", "m-2")})
        self.assertEqual(
            written,
            [
                ANY,
                {
                    RENAMING_KEY: {
                        "one": {
                            # What the record keeps of the node once it is renamed.
                            "c-1": entry("a", "c-1", "web", "web (x)", "web", "web (x)"),
                            "c-2": entry("b", "c-2", "db (y)", "db", "db"),
                            # A node not handed to the rename is not written down.
                        },
                        # The marks are of the names as that environment holds them.
                        "two": {"c-9": entry("a", "c-9", "m-1", "m-2", "web", "web (x)")},
                    },
                    PLACES_KEY: ["one", "two"],
                },
            ],
        )
        self.assertNotIn("two", written[0][RENAMING_KEY])
        self.assertTrue(names.pending)
        # What was written is read as it stands by a run of the same places.
        again = PushedNames(written[-1], nodes, places=("one", "two"))
        self.assertEqual((again.saved(), again.dropped, again.pending), (written[-1], None, True))
        self.assertEqual(again.asked("one"), {"c-1", "c-2"})
        self.assertEqual(again.asked("three"), set())
        refused = PushedNames(None, nodes, write=lambda record: False)
        refused.handed(told)
        with self.assertRaisesRegex(APIError, "could not be written in the sync state"):
            refused.begin("one", {"c-1": "a"}, {"c-1": marks_of("c-1", "web", "web (x)")})
        # Without a store to write to, the record is the caller's to keep.
        kept = PushedNames(None, nodes)
        kept.handed(told)
        kept.begin("one", {"c-1": "a"}, {"c-1": marks_of("c-1", "web", "web (x)")})
        self.assertTrue(kept.pending)

    def carried(self, names: PushedNames, told: List[ResourceNode]) -> List[Optional[str]]:
        """The name each of ``told`` is handed to the rename with."""
        handed = with_former_names(told, names.before(told), names.last_pushed, names.arrived(told))
        return [former_name(node) for node in handed]

    def test_a_record_in_any_other_form_is_dropped_whole_and_nothing_is_raised(self) -> None:
        """Earlier builds of this change wrote other forms, which no release
        did: names an environment was behind with, flat or by place, and
        renames written down by the node's ID alone."""
        nodes = tree(("a", "web"), ("b", "web"))
        base = pushed(None, tree(("a", "web"), ("b", "web")), places=("one",)).saved()
        assert base is not None
        whole = entry("a", "c-0", "web", "web (x)", "web", "web (x)")
        written = {**base, RENAMING_KEY: {"one": {"c-0": whole}}}
        self.assertIsNone(PushedNames(written, nodes, places=("one",)).dropped)
        entries: List[object] = [
            "a",
            {"node": "a"},
            {k: v for k, v in whole.items() if k != "name"},
            {k: v for k, v in whole.items() if k != "was"},
            {**whole, "was": ""},
            {**whole, "was": 7},
            {**whole, "more": 1},
            {**whole, "given": whole["given"][:1]},
            {**whole, "given": [*whole["given"], "m"]},
            {**whole, "given": [whole["given"][0], 7]},
            {**whole, "given": [whole["given"][0], ""]},
            {**whole, "given": "m"},
            {**whole, "seen": whole["seen"][:-1]},
            {**whole, "seen": 7},
            {**whole, "name": ""},
            {**whole, "name": 7},
            {**whole, "node": ""},
            {**whole, "node": 7},
            ["a"],
            "",
        ]
        forms: List[object] = [
            7,
            "record",
            [base],
            {**base, "behind": {"a": "web"}},
            {**base, "behind": {"one": {"a": "web"}}},
            {**base, "behind_at": "one"},
            {**base, SEEN_KEY: 7},
            {**base, SEEN_KEY: base[SEEN_KEY][:-1]},
            {**base, NAMES_KEY: ["a"]},
            {**base, NAMES_KEY: {"a": 7}},
            {**base, NAMES_KEY: {"a": ""}},
            {**base, RENAMED_FROM_KEY: ["a"]},
            {**base, RENAMED_FROM_KEY: {"a": 7}},
            {**base, RENAMED_FROM_KEY: {"a": ""}},
            {**base, PLACES_KEY: "one"},
            {**base, PLACES_KEY: [7]},
            {**base, PLACES_KEY: [""]},
            {**base, RENAMING_KEY: ["c-0"]},
            {**base, RENAMING_KEY: {"one": {}}},
            {**base, RENAMING_KEY: {"one": ["c-0"]}},
            # Renames written down for a place the record is not of.
            {**base, RENAMING_KEY: {"other": {"c-0": whole}}},
            {**base, RENAMING_KEY: {"one": {"c-0": whole}, "other": {"c-1": whole}}},
            *({**base, RENAMING_KEY: {"one": {"c-0": whole, "c-1": bad}}} for bad in entries),
        ]
        for form in forms:
            with self.subTest(form=form):
                names = PushedNames(form, nodes, source=SOURCE, places=("one",))
                self.assertEqual(names.dropped, DROPPED_FOR_FORM)
                # As a tree no push has seen: nothing is renamed in place.
                self.assertIsNone(names.saved())
                self.assertEqual((names.arrived(nodes), names.pending), (frozenset(), False))
                self.assertEqual(names.asked("one"), set())
                told = tree(("a", "web"), ("b", "web"))
                qualify_duplicate_names(told)
                self.assertEqual(self.carried(names, told), [None, None, None])
                self.assertEqual(names.last_pushed, frozenset())
                # And the push writes it anew.
                names.pushed(told)
                self.assertEqual(names.saved(), base)
        # No record at all is not one that was dropped.
        self.assertIsNone(PushedNames(None, nodes).dropped)

    def test_a_record_written_for_other_environments_is_dropped_whole(self) -> None:
        nodes = tree(("a", "web"), ("b", "web"))
        record = pushed(None, tree(("a", "web"), ("b", "web")), places=("read", "primary")).saved()
        assert record is not None
        self.assertEqual(record[PLACES_KEY], ["read", "primary"])
        self.assertIsNone(PushedNames(record, nodes, places=("read", "primary")).dropped)
        alone = pushed(None, tree(("a", "web"), ("b", "web")), places=("read",)).saved()
        for kept, places in (
            (record, ("primary", "read")),
            (record, ("read",)),
            (record, ("read", "other")),
            (record, ("read", "primary", "third")),
            (record, ()),
            (alone, ("read", "primary")),
            (alone, ("other",)),
            # One written before the places were, by an earlier build.
            ({k: v for k, v in record.items() if k != PLACES_KEY}, ("read",)),
        ):
            with self.subTest(places=places):
                names = PushedNames(kept, nodes, places=places)
                self.assertEqual(names.dropped, DROPPED_FOR_PLACES)
                self.assertIsNone(names.saved())
                self.assertEqual(names.arrived(nodes), frozenset())
                told = tree(("a", "web"), ("b", "web"))
                qualify_duplicate_names(told)
                self.assertEqual(self.carried(names, told), [None, None, None])
                # The push writes the record for the places the run has, and
                # the run after reads it.
                names.pushed(told)
                anew = names.saved()
                assert anew is not None
                self.assertEqual(anew.get(PLACES_KEY, []), list(places))
                after = PushedNames(anew, nodes, places=places)
                self.assertEqual((after.dropped, after.saved()), (None, anew))

    def test_a_record_dropped_for_its_environments_still_says_what_was_renamed_from(self) -> None:
        """An environment pushed by name may hold a component under a name a
        stopped run renamed a node from, whichever environment the run reads
        now: those names are still marked, to age out."""
        nodes = tree(("a", "web"), ("b", "web"))
        record = pushed(None, tree(("a", "web"), ("b", "web")), places=("read", "primary")).saved()
        assert record is not None
        begun = entry("b", "c-1", "web (y)", "web (z)", "web", "web (z)", "web (y)")
        for kept, renamed_from in (
            # What an earlier run was found to have renamed.
            ({RENAMED_FROM_KEY: {"a": "web (w)"}}, {"web (w)"}),
            # What the last run wrote down and no run has read since.
            ({RENAMING_KEY: {"primary": {"c-1": begun}}}, {"web (y)"}),
            # Both, and of one node the name said first: the push gave that one.
            (
                {
                    RENAMED_FROM_KEY: {"a": "web (w)", "b": "web (v)"},
                    RENAMING_KEY: {"read": {"c-1": begun}},
                },
                {"web (w)", "web (v)"},
            ),
            ({}, set[str]()),
        ):
            with self.subTest(kept=sorted(kept)):
                names = PushedNames({**record, **kept}, nodes, places=("read",))
                self.assertEqual(names.dropped, DROPPED_FOR_PLACES)
                self.assertEqual(names.renamed_from, renamed_from)
                self.assertEqual(names.asked("read"), set())
                # One dropped for its form says nothing.
                unread = PushedNames({**record, **kept, "behind": {}}, nodes, places=("read",))
                self.assertEqual((unread.dropped, unread.renamed_from), (DROPPED_FOR_FORM, set()))

    def settling(
        self, held: Dict[str, Any], nodes: List[ResourceNode], *places: str
    ) -> Tuple[PushedNames, List[Any]]:
        """A record that holds ``held`` beside what a push of two namesakes
        left, in a deployment of ``places``, and what it writes ahead."""
        written: List[Any] = []

        def write(record: Optional[Dict[str, Any]]) -> bool:
            written.append(json.loads(json.dumps(record)))
            return True

        was = pushed(None, tree(("a", "web"), ("b", "web")), places=places).saved() or {}
        names = PushedNames({**was, **held}, nodes, write=write, source=SOURCE, places=places)
        self.assertIsNone(names.dropped)
        return names, written

    def test_the_record_is_made_what_the_environment_holds_of_a_rename_written_down(
        self,
    ) -> None:
        nodes = tree(("a", "web"), ("b", "web"))
        was = dict((self.settling({}, nodes, "host")[0].saved() or {})[NAMES_KEY])
        moved = entry("a", "c1", was["a"], "web (z)", "web", "web (z)", was["a"])
        plain = entry("a", "c1", was["a"], "web", "web", was=was["a"])
        for what, kept, held_as, names_now, let_go, made in (
            ("made", moved, (SOURCE, "web (z)"), {**was, "a": "web (z)"}, 0, True),
            ("made, to its source's name", plain, (SOURCE, "web"), {"b": was["b"]}, 0, True),
            ("not made", moved, (SOURCE, was["a"]), was, 0, False),
            ("renamed since", moved, (SOURCE, "web (by hand)"), was, 1, False),
            ("another source's", moved, ("Other", "web (z)"), was, 1, False),
            ("made by hand", moved, (None, "web (z)"), was, 1, False),
            ("gone", moved, None, was, 1, False),
        ):
            with self.subTest(what=what):
                names, written = self.settling(
                    {RENAMING_KEY: {"host": {"c1": kept}}}, nodes, "host"
                )
                self.assertEqual(names.asked("host"), {"c1"})
                self.assertEqual(names.asked("other"), set())
                held = {} if held_as is None else {"c1": held_as}
                self.assertEqual(names.found("host", held), let_go)
                self.assertIs(names.settle(), True)
                saved = names.saved()
                assert saved is not None
                # Written ahead as it stands: what was written down is gone.
                self.assertEqual(written, [saved])
                self.assertEqual(saved[NAMES_KEY], names_now)
                # The name a rename that was made took its node from is kept
                # until a push ends: the stopped run marked none.
                self.assertEqual(saved.get(RENAMED_FROM_KEY), {"a": was["a"]} if made else None)
                self.assertEqual(names.renamed_from, {was["a"]} if made else frozenset())
                self.assertEqual(set(saved) - {RENAMED_FROM_KEY}, {SEEN_KEY, NAMES_KEY, PLACES_KEY})
                self.assertFalse(names.pending)
                # The run after reads it, whatever is written down then.
                after = PushedNames(saved, nodes, source=SOURCE, places=("host",))
                self.assertEqual((after.dropped, after.saved()), (None, saved))
                # A push that succeeds takes it away, whole or not: its run
                # marks the name.
                for whole in (False, True):
                    after = PushedNames(saved, nodes, source=SOURCE, places=("host",))
                    told = tree(("a", "web"), ("b", "web"))
                    qualify_duplicate_names(told)
                    after.pushed(told, whole=whole)
                    self.assertEqual(after.renamed_from, frozenset())
                    self.assertNotIn(RENAMED_FROM_KEY, after.saved() or {})
        # A record that cannot be written is said.
        held_record = {RENAMING_KEY: {"host": {"c1": moved}}}
        names, _ = self.settling(held_record, nodes, "host")
        refusing = PushedNames(
            names.saved(), nodes, write=lambda record: False, source=SOURCE, places=("host",)
        )
        refusing.found("host", {"c1": (SOURCE, "web (z)")})
        self.assertIs(refusing.settle(), False)
        # A source no one named owns nothing.
        unnamed = PushedNames(names.saved(), nodes, places=("host",))
        self.assertEqual(unnamed.found("host", {"c1": (SOURCE, "web (z)")}), 1)

    def test_a_node_the_record_newly_knows_is_seen_under_the_name_it_was_renamed_for(
        self,
    ) -> None:
        nodes = tree(("a", "web"), ("b", "web"), ("n", "new"))
        kept = entry("n", "c9", "new", "new (z)", "new", "new (z)")
        names, _ = self.settling({RENAMING_KEY: {"host": {"c9": kept}}}, nodes, "host")
        self.assertIn("n", names.arrived(nodes))
        names.found("host", {"c9": (SOURCE, "new (z)")})
        names.settle()
        self.assertNotIn("n", names.arrived(nodes))
        self.assertEqual(names.before(nodes)["n"], "new (z)")

    def test_two_renames_written_down_for_one_node_are_read_in_one_order(self) -> None:
        nodes = tree(("a", "web"), ("b", "web"))
        was = dict((self.settling({}, nodes, "r")[0].saved() or {})[NAMES_KEY])
        made = entry("a", "c2", was["a"], "web (z)", "web", "web (z)")
        not_made = entry("a", "c1", was["a"], "web (q)", "web", "web (q)")
        holds = {"c1": (SOURCE, was["a"]), "c2": (SOURCE, "web (z)")}
        for renaming in ({"c2": made, "c1": not_made}, {"c1": not_made, "c2": made}):
            names, written = self.settling({RENAMING_KEY: {"r": renaming}}, nodes, "r")
            names.found("r", holds)
            self.assertIs(names.settle(), True)
            # The first by the component's ``_id``, whatever order the state
            # kept them in.
            self.assertEqual(written[-1][NAMES_KEY], was)

    def test_the_name_renamed_from_is_the_one_the_last_push_that_ended_gave(self) -> None:
        """Two runs in a row stopped after their renames: the second renamed
        the node from a name no push gave, and what an environment pushed by
        name holds is under the name the first renamed it from."""
        nodes = tree(("a", "web"), ("b", "web"))
        was = dict((self.settling({}, nodes, "r")[0].saved() or {})[NAMES_KEY])
        made = entry("a", "c1", was["a"], "web (z)", "web", "web (z)", was["a"])
        held = {RENAMED_FROM_KEY: {"a": "web (w)"}, RENAMING_KEY: {"r": {"c1": made}}}
        names, written = self.settling(held, nodes, "r")
        names.found("r", {"c1": (SOURCE, "web (z)")})
        self.assertIs(names.settle(), True)
        self.assertEqual(written[-1][RENAMED_FROM_KEY], {"a": "web (w)"})
        self.assertEqual(names.renamed_from, {"web (w)"})

    def test_only_the_environment_the_run_reads_says_what_the_record_holds(self) -> None:
        nodes = tree(("a", "web"), ("b", "web"))
        was = dict((self.settling({}, nodes, "r", "p")[0].saved() or {})[NAMES_KEY])
        renaming = {"p": {"c1": entry("a", "c1", "m (1)", "m (z)", "web", "web (z)")}}
        names, written = self.settling({RENAMING_KEY: renaming}, nodes, "r", "p")
        self.assertEqual(names.found("p", {"c1": (SOURCE, "m (z)")}), 0)
        self.assertEqual(names.found("r", {}), 0)
        self.assertIs(names.settle(), True)
        # The primary made a rename the one the run reads wrote nothing
        # down for: the record says what that one holds.
        self.assertEqual(written[-1][NAMES_KEY], was)
        self.assertNotIn(RENAMING_KEY, written[-1])

    def stopped_between(
        self, read: Tuple[str, str], primary: Tuple[str, str]
    ) -> Tuple[PushedNames, List[Any], Dict[str, str]]:
        """A run that reads ``r`` beside the primary ``p`` wrote one rename
        of ``a`` down for each, and each now holds its component under the
        name given here, with its source."""
        nodes = tree(("a", "web"), ("b", "web"))
        was = dict((self.settling({}, nodes, "r", "p")[0].saved() or {})[NAMES_KEY])
        renaming = {
            "r": {"c1": entry("a", "c1", was["a"], "web (z)", "web", "web (z)")},
            "p": {"k1": entry("a", "k1", "m (1)", "m (z)", "web", "web (z)")},
        }
        names, written = self.settling({RENAMING_KEY: renaming}, nodes, "r", "p")
        names.found("p", {"k1": primary})
        names.found("r", {"c1": read})
        return names, written, was

    def test_a_rename_the_primary_made_and_the_one_the_run_reads_did_not_is_made(self) -> None:
        names, written, was = self.stopped_between((SOURCE, "?"), (SOURCE, "m (z)"))
        self.assertEqual(names.unfinished("r"), {})
        names, written, was = self.stopped_between((SOURCE, ""), (SOURCE, "m (z)"))
        self.assertEqual(names.unfinished("r"), {})
        made = (SOURCE, "m (z)")
        for what, read, primary, unfinished in (
            ("stopped between the two", (SOURCE, "<was>"), made, {"c1": "web (z)"}),
            ("stopped before both", (SOURCE, "<was>"), (SOURCE, "m (1)"), {}),
            ("both made", (SOURCE, "web (z)"), made, {}),
            ("the primary's is not to be believed", (SOURCE, "<was>"), ("Other", "m (z)"), {}),
        ):
            with self.subTest(what=what):
                names, written, was = self.stopped_between(
                    (read[0], was["a"] if read[1] == "<was>" else read[1]), primary
                )
                self.assertEqual(names.unfinished("r"), unfinished)
                # Never in the primary, which may hold pseudonyms: the name
                # written down is a real one.
                self.assertEqual(names.unfinished("p"), {})
                self.assertEqual(names.unfinished("other"), {})
                if unfinished:
                    # Made for another component, the node's is as it was.
                    names.finished("r", ["c9"])
                    names.finished("other", ["c1"])
                    self.assertEqual(names.unfinished("r"), unfinished)
                    names.finished("r", ["c1"])
                    self.assertEqual(names.unfinished("r"), {})
                self.assertIs(names.settle(), True)
                read_made = bool(unfinished) or read[1] == "web (z)"
                self.assertEqual(
                    written[-1][NAMES_KEY], {**was, "a": "web (z)"} if read_made else was
                )
                self.assertNotIn(RENAMING_KEY, written[-1])
        # Not made after all, the record stays as the one the run reads holds.
        names, written, was = self.stopped_between((SOURCE, was["a"]), made)
        self.assertEqual(names.unfinished("r"), {"c1": "web (z)"})
        names.settle()
        self.assertEqual(written[-1][NAMES_KEY], was)

    def test_the_one_the_run_reads_is_the_only_one_made_where_the_other_did_not(self) -> None:
        # The other way about, which no run leaves: nothing is made in the
        # primary from a name written down.
        names, written, was = self.stopped_between((SOURCE, "web (z)"), (SOURCE, "m (1)"))
        self.assertEqual((names.unfinished("p"), names.unfinished("r")), ({}, {}))
        names.settle()
        self.assertEqual(written[-1][NAMES_KEY], {**was, "a": "web (z)"})

    def plan_with(
        self,
        nodes: List[ResourceNode],
        components: List[Dict[str, Any]],
        withheld: Tuple[str, ...] = (),
    ) -> Tuple[List[Rename], MagicMock, List[Tuple[str, Dict[str, Any]]]]:
        """The renames, the journal as it was told, and the audit events."""
        journal = MagicMock()
        journal.withheld.return_value = withheld
        journal.answered.return_value = False
        target = MagicMock(host="host", place="host#0a")
        with patch("ardoq_sync.sync.cut_name_rename.AuditLogger") as audit:
            renames = rename_cut_names_in_place(
                target, "ws", nodes, owner_of, components, journal=journal
            )
        events = [(call.args[0], call.kwargs) for call in audit.return_value.log.call_args_list]
        return renames, journal, events

    def kept_counts(self, events: List[Tuple[str, Dict[str, Any]]]) -> Dict[str, int]:
        return {name: said["count"] for name, said in events if name.endswith(".kept")}

    def test_each_rename_is_written_down_with_the_marks_of_its_names(self) -> None:
        nodes = [carrying_last("a", "web (x)", "web"), make_node("b", "db", source=SOURCE)]
        renames, journal, _ = self.plan_with(nodes, [held(SOURCE, "c1", "web")])
        self.assertEqual(renames, [Rename("c1", "web", "web (x)", personal=True)])
        journal.begin.assert_called_once_with(
            "host#0a", {"c1": "a"}, {"c1": marks_of("c1", "web", "web (x)")}
        )
        journal.settled.assert_called_once_with("host#0a", {"a"}, set())
        journal.answered.assert_called_once_with("host#0a")
        # Two environments configured at one place are one: the second
        # finds the first has answered, and reads and renames nothing.
        names = PushedNames(None, nodes)
        target = MagicMock(host="host", place="host#0a")
        components = [held(SOURCE, "c1", "web")]
        first = rename_cut_names_in_place(target, "ws", nodes, owner_of, components, journal=names)
        self.assertEqual(
            (len(first), names.answered("host#0a"), names.answered("host")), (1, True, False)
        )
        target.reset_mock()
        self.assertEqual(
            rename_cut_names_in_place(target, "ws", nodes, owner_of, None, journal=names), []
        )
        self.assertEqual(target.mock_calls, [])
        # A tree that carries no former name reads nothing and says nothing.
        target, journal = MagicMock(), MagicMock()
        self.assertEqual(
            rename_cut_names_in_place(target, "ws", nodes[1:], owner_of, None, journal=journal), []
        )
        self.assertEqual((target.mock_calls, journal.mock_calls), ([], []))

    def test_renames_are_planned_and_written_down_before_any_is_sent(self) -> None:
        nodes = [
            carrying_last("a", "web (x)", "web"),
            carrying("b", "new", "old", FORMER_NAME_FIELD),
        ]
        components = [held(SOURCE, "c1", "web"), held(SOURCE, "c2", "old")]
        journal = MagicMock()
        journal.withheld.return_value = ()
        journal.answered.return_value = False
        target = MagicMock(host="host", place="host#0a")
        begun = begin_renames_in_place(target, "ws", nodes, owner_of, components, journal=journal)
        self.assertEqual([call[0] for call in journal.method_calls][-2:], ["begin", "settled"])
        target.push_batch.assert_not_called()
        self.assertEqual(
            (begun.target, begun.workspace_id, set(begun.namesakes)), (target, "ws", {"c1"})
        )
        with (
            patch("ardoq_sync.sync.cut_name_rename.AuditLogger") as audit,
            self.assertLogs("ardoq_sync.sync.cut_name_rename", logging.INFO) as logs,
        ):
            sent = begun.send()
        self.assertEqual(sorted(rename.component_id for rename in sent), ["c1", "c2"])
        target.push_batch.assert_called_once_with(ANY, workspace_id="ws", atomic=True)
        # Each cause by its own count.
        self.assertEqual(
            [
                (call.args[0], call.kwargs["count"])
                for call in audit.return_value.log.call_args_list
            ],
            [("ardoq.cut_names.renamed", 1), ("ardoq.duplicate_names.renamed", 1)],
        )
        self.assertEqual(len(logs.output), 2)
        # Nothing planned, nothing sent, read or said.
        with self.assertNoLogs("ardoq_sync.sync.cut_name_rename", logging.INFO):
            self.assertEqual(BegunRenames().send(), [])
            self.assertEqual(BegunRenames(target, "ws").send(), [])
        target.push_batch.assert_called_once()

    def test_an_environment_says_what_it_holds_of_the_renames_written_down(self) -> None:
        journal = MagicMock()
        target = MagicMock(host="host", place="host#0a")
        target.fetch_components.return_value = [
            held(SOURCE, "c1", "web (x)"),
            held(None, "c2", "by hand"),
            held(SOURCE, "c3", "not asked"),
            {"_id": "c4"},
        ]
        journal.asked.return_value = {"c1", "c2", "c4", "c9"}
        journal.found.return_value = 0
        journal.unfinished.return_value = {}
        with self.assertNoLogs(level=logging.INFO):
            settle_renames_begun(target, "ws", owner_of, journal)
        journal.asked.assert_called_once_with("host#0a")
        journal.found.assert_called_once_with(
            "host#0a", {"c1": (SOURCE, "web (x)"), "c2": (None, "by hand")}
        )
        journal.unfinished.assert_called_once_with("host#0a")
        journal.finished.assert_not_called()
        target.push_batch.assert_not_called()
        # Let go, said by count.
        journal.found.return_value = 2
        with (
            patch("ardoq_sync.sync.cut_name_rename.AuditLogger") as audit,
            self.assertLogs("ardoq_sync.sync.cut_name_rename", logging.WARNING) as logs,
        ):
            settle_renames_begun(target, "ws", owner_of, journal)
        self.assertIn(
            "Workspace 'ws': 2 rename(s) an earlier run wrote down as begun are let go: the "
            "component is no more, or is not the source's, or was renamed since. Each such "
            "node is found by its name.",
            logs.output[0],
        )
        audit.assert_called_once_with("CutNameRename")
        audit.return_value.log.assert_called_once_with(
            "ardoq.duplicate_names.let_go", environment="host", workspace_id="ws", count=2
        )
        # Nothing written down for it: nothing is read.
        target, journal = MagicMock(host="host", place="host#0a"), MagicMock()
        journal.asked.return_value = set()
        journal.found.return_value = 0
        journal.unfinished.return_value = {}
        settle_renames_begun(target, "ws", owner_of, journal)
        target.fetch_components.assert_not_called()
        journal.found.assert_called_once_with("host#0a", {})

    def test_a_rename_left_between_two_environments_is_made_by_the_components_id(self) -> None:
        journal = MagicMock()
        target = MagicMock(host="host", place="host#0a")
        target.fetch_components.return_value = [
            held(SOURCE, "c1", "web"),
            held(SOURCE, "c2", "db"),
            held(SOURCE, "c3", "db (y)"),
            held(SOURCE, "c4", "app"),
        ]
        journal.asked.return_value = {"c1", "c2", "c4"}
        journal.found.return_value = 0
        # The name the second would take is held: it is left as it is. The
        # others are made in the order of their ``_id``.
        journal.unfinished.return_value = {"c4": "app (q)", "c2": "db (y)", "c1": "web (x)"}
        with (
            patch("ardoq_sync.sync.cut_name_rename.AuditLogger") as audit,
            self.assertLogs("ardoq_sync.sync.cut_name_rename", logging.INFO) as logs,
        ):
            settle_renames_begun(target, "ws", owner_of, journal)
        (sent,) = target.push_batch.call_args_list
        self.assertEqual(sent.kwargs, {"workspace_id": "ws", "atomic": True})
        self.assertEqual(
            [(op["match"]["where"]["_id"], op["data"]["name"]) for op in sent.args[0]],
            [("c1", "web (x)"), ("c4", "app (q)")],
        )
        journal.finished.assert_called_once_with("host#0a", ["c1", "c4"])
        # Said as what it is, by count.
        audit.return_value.log.assert_called_once_with(
            "ardoq.duplicate_names.renamed", environment="host", workspace_id="ws", count=2
        )
        self.assertIn("told apart from a namesake", logs.output[0])
        self.assertNotIn("web", logs.output[0])
        # A request that fails is raised, and nothing is said to be made.
        journal.reset_mock()
        target.push_batch.side_effect = APIError("refused")
        with self.assertRaises(APIError):
            settle_renames_begun(target, "ws", owner_of, journal)
        journal.finished.assert_not_called()

    def test_a_push_vouches_for_every_rename_written_down(self) -> None:
        nodes = tree(("a", "web"), ("b", "db"))
        first = entry("a", "c-1", "x", "y", "web")
        held_record = {
            RENAMING_KEY: {"one": {"c-1": first}, "two": {"c-9": first}},
            PLACES_KEY: ["one", "two"],
        }
        for whole in (True, False):
            names = PushedNames(held_record, nodes, places=("one", "two"))
            self.assertTrue(names.pending)
            names.pushed(nodes, whole=whole)
            saved = names.saved()
            assert saved is not None
            self.assertEqual(set(saved), {SEEN_KEY, PLACES_KEY})
            self.assertFalse(names.pending)

    def test_a_component_left_is_counted_by_what_named_its_former_name(self) -> None:
        # The record gives the name to one node and the tree to another.
        nodes = [carrying_last("a", "two", "one"), make_node("b", "one", 2, SOURCE)]
        with self.assertLogs(level=logging.WARNING):
            _, _, events = self.plan_with(nodes, [held(SOURCE, "c1", "one")])
        self.assertEqual(self.kept_counts(events), {"ardoq.duplicate_names.kept": 1})
        # Two nodes for one component, of which a namesake named one former
        # name and a cut inside a word the other: counted for the namesake.
        nodes = [
            carrying("a", "web (x)", "web", FORMER_NAME_FIELD),
            carrying_last("b", "web (y)", "web"),
        ]
        with self.assertLogs(level=logging.WARNING) as logs:
            _, _, events = self.plan_with(nodes, [held(SOURCE, "c1", "web")])
        self.assertEqual(self.kept_counts(events), {"ardoq.duplicate_names.kept": 1})
        # One component is no pair to name.
        self.assertNotIn("all hold one name", "\n".join(logs.output))

    def test_components_under_one_former_name_are_named_in_the_order_of_their_ids(self) -> None:
        nodes = [carrying_last("a", "web (x)", "web")]
        components = [held(SOURCE, "c-z", "web"), held(SOURCE, "c-a", "web")]
        with self.assertLogs(level=logging.WARNING) as logs:
            self.plan_with(nodes, components)
        (twins,) = [o for o in logs.output if "all hold one name" in o]
        self.assertIn("the components with the _id c-a, c-z are all", twins)

    def test_what_the_environment_the_run_reads_left_is_left_by_the_primary(self) -> None:
        nodes = [
            carrying_last("a", "web (x)", "web"),
            carrying("b", "new", "old", FORMER_NAME_FIELD),
        ]
        names = PushedNames(None, nodes, places=("reader", "primary"))
        self.assertEqual(names.withheld("primary"), frozenset())
        names.settled("primary", done=(), kept={"a"})
        # Only the one the run reads decides.
        self.assertEqual(names.held_back(nodes), {})
        names.settled("reader", done=(), kept={"a", "b"})
        self.assertEqual(names.withheld("primary"), {"a", "b"})
        self.assertEqual(names.withheld("reader"), frozenset())
        # A name an earlier release cut is not gone back to: its component
        # is left as it is, as ever.
        self.assertEqual(names.held_back(nodes), {"a": "web"})
        # With one environment, the one that answers is the one the run reads.
        alone = PushedNames(None, nodes, places=("only",))
        alone.settled("only", done=(), kept={"a"})
        self.assertEqual(alone.held_back(nodes), {"a": "web"})
        self.assertEqual(alone.withheld("only"), frozenset())

    def test_the_primary_leaves_a_withheld_node_whatever_it_holds(self) -> None:
        nodes = [carrying_last("a", "web (x)", "web"), carrying_last("b", "db (x)", "db")]
        components = [held(SOURCE, "c1", "web"), held(SOURCE, "c2", "db")]
        journal = MagicMock()
        journal.withheld.return_value = {"a"}
        journal.answered.return_value = False
        target = MagicMock(host="other", place="other")
        renames = rename_cut_names_in_place(
            target, "ws", nodes, owner_of, components, journal=journal
        )
        self.assertEqual(renames, [Rename("c2", "db", "db (x)", personal=True)])
        journal.withheld.assert_called_once_with("other")
        journal.begin.assert_called_once_with(
            "other", {"c2": "b"}, {"c2": marks_of("c2", "db", "db (x)")}
        )
        journal.settled.assert_called_once_with("other", {"b"}, set())

    def test_a_node_pushed_under_its_earlier_name_displaces_one_that_would_take_it(self) -> None:
        nodes = [make_node("a", "web (x)"), make_node("n", "web"), make_node("c", "db")]
        self.assertEqual(push_under_earlier_names(nodes, {}), 0)
        self.assertEqual(push_under_earlier_names(nodes, {"a": "web"}), 1)
        self.assertEqual([node.name for node in nodes], ["web", with_digest("web", "n"), "db"])

    def test_a_node_no_push_has_seen_says_so_once_there_is_a_record(self) -> None:
        nodes = tree(("a", "web"))
        self.assertEqual(PushedNames(None, nodes).arrived(nodes), frozenset())
        record = pushed(None, nodes).saved()
        now = [*tree(("a", "web"), ("n", "new")), make_node("r", "renamed", source=SOURCE)]
        names = PushedNames(record, now)
        self.assertEqual(names.arrived(now), {"n", "r"})
        carried = with_former_names(now, {}, arrived=names.arrived(now))
        self.assertEqual(
            [node.extra_fields.get(ARRIVED_FIELD) for node in carried], [None, None, True, True]
        )
        self.assertFalse(carries_former_names(carried))

    def test_an_environment_pushed_by_name_is_handed_no_name_of_the_last_push(self) -> None:
        plain = make_node("d", "db", source=SOURCE)
        told = carrying_last("a", "web (x)", "web")
        cut = carrying("b", "new", "old", FORMER_NAME_FIELD)
        new = make_node("n", "web (y)", source=SOURCE, extra_fields={ARRIVED_FIELD: True, "x": 1})
        handed = without_namesake_names([plain, told, cut, new])
        self.assertEqual(
            [node.extra_fields for node in handed], [{}, {}, {FORMER_NAME_FIELD: "old"}, {"x": 1}]
        )
        self.assertEqual([node.name for node in handed], ["db", "web (x)", "new", "web (y)"])
        # One that carries neither is the node itself, and the others are copies.
        self.assertEqual([handed[0] is plain, handed[2] is cut], [True, True])
        self.assertEqual(told.extra_fields, {LAST_PUSHED_NAME_FIELD: "web"})
        self.assertFalse(carries_former_names([handed[1], handed[3]]))


class TestTheStepsOfAPush(unittest.TestCase):
    """What the aligner's collaborator does with the record at each step of
    a push, and what it says through the aligner's own logger and audit."""

    def setUp(self) -> None:
        self.audit = MagicMock()
        self.written: List[Tuple[str, Optional[Dict[str, Any]]]] = []
        self.writes = True

    def write(self, key: str, record: Optional[Dict[str, Any]]) -> bool:
        self.written.append((key, record))
        return self.writes

    def steps(
        self,
        records: Optional[Dict[str, Any]],
        nodes: List[ResourceNode],
        source: Optional[str] = SOURCE,
        places: Tuple[str, ...] = (),
    ) -> PushedNameSteps:
        log = logging.getLogger("test.TheAligner")
        return PushedNameSteps(
            log, self.audit, records, self.write, "ws", source, nodes, None, None, places
        )

    def begin(self, steps: PushedNameSteps, nodes: List[ResourceNode]) -> Dict[str, Any]:
        """One rename of ``a`` written down, and the record that then holds it."""
        steps.names.handed(nodes)
        steps.names.begin("env", {"c-1": "a"}, {"c-1": marks_of("c-1", "x", "y")})
        return {RENAMING_KEY: {"env": {"c-1": entry("a", "c-1", "x", "y", "web")}}}

    def test_the_record_is_written_ahead_only_where_a_rename_was_begun(self) -> None:
        nodes = tree(("a", "web"))
        records: Dict[str, Any] = {}
        steps = self.steps(records, nodes)
        with self.assertNoLogs(level=logging.WARNING):
            steps.renamed([Rename("c-9", "one", "two", personal=True)], nodes)
        self.assertEqual((self.written, records), ([], {}))
        begun = self.begin(steps, nodes)
        self.assertEqual(self.written, [(KEY, begun)])
        with self.assertNoLogs(level=logging.WARNING):
            steps.renamed([], nodes)
        self.assertEqual(len(self.written), 2)
        self.assertEqual(records, {KEY: begun})
        # A write that fails is said, through the logger it was handed.
        self.writes = False
        with self.assertLogs("test.TheAligner", logging.WARNING) as logs:
            steps.renamed([], nodes)
        self.assertIn(
            "could not be written in the sync state ahead of the push; the renames begun are "
            "written there, and the next run reads those.",
            logs.output[0],
        )

    def test_the_record_is_settled_before_anything_is_made_of_the_tree(self) -> None:
        nodes = tree(("a", "web"))
        moved = entry("a", "c-1", "web", "web (z)", "web", "web (z)")
        held = {RENAMING_KEY: {"here": {"c-1": moved}}, PLACES_KEY: ["here"]}
        records: Dict[str, Any] = {KEY: json.loads(json.dumps(held))}
        ardoq = MagicMock()

        def said(workspace_id: str, journal: PushedNames) -> None:
            self.assertEqual(journal.asked("here"), {"c-1"})
            journal.found("here", {"c-1": (SOURCE, "web (z)")})

        ardoq.settle_renames.side_effect = said
        steps = self.steps(records, nodes, places=("here",))
        with self.assertNoLogs("test.TheAligner", logging.WARNING):
            self.assertIs(steps.settle(ardoq), True)
        ardoq.settle_renames.assert_called_once_with("ws", steps.names)
        # The names as the environment holds them, in the state and ahead.
        settled = {
            SEEN_KEY: seen_mark("a", "web"),
            NAMES_KEY: {"a": "web (z)"},
            RENAMED_FROM_KEY: {"a": "web"},
            PLACES_KEY: ["here"],
        }
        self.assertEqual((records, self.written), ({KEY: settled}, [(KEY, settled)]))
        self.assertEqual(self.audit.mock_calls, [])
        # Nothing written down: nothing is asked, said or written.
        ardoq.reset_mock()
        with self.assertNoLogs("test.TheAligner", logging.WARNING):
            self.assertIs(self.steps(records, nodes, places=("here",)).settle(ardoq), True)
        self.assertIs(self.steps({KEY: held}, nodes, None, ("here",)).settle(ardoq), True)
        self.assertEqual((ardoq.mock_calls, self.audit.mock_calls, len(self.written)), ([], [], 1))

    def test_a_record_that_is_not_read_is_said_once_and_the_tree_is_pushed(self) -> None:
        nodes = tree(("a", "web"))
        moved = entry("a", "c-1", "web", "web (z)", "web", "web (z)")
        written = {
            **(pushed(None, tree(("a", "web")), places=("read", "primary")).saved() or {}),
            RENAMING_KEY: {"read": {"c-1": moved}},
        }
        for cause, record, places, said in (
            (
                "places",
                written,
                ("read",),
                "Workspace 'ws': the record of the names the last push gave is not read (it "
                "was written for other Ardoq environments than this run reads and has as its "
                "primary). This run renames no component because a namesake came or went, "
                "and writes the record anew.",
            ),
            (
                "form",
                {**written, "behind": {"read": {"a": "web"}}},
                ("read", "primary"),
                "is not read (it is not in the form this release writes). This run",
            ),
        ):
            with self.subTest(cause=cause):
                self.audit.reset_mock()
                self.written.clear()
                records: Dict[str, Any] = {KEY: json.loads(json.dumps(record))}
                ardoq = MagicMock()
                steps = self.steps(records, nodes, places=places)
                with self.assertLogs("test.TheAligner", logging.WARNING) as logs:
                    self.assertIs(steps.settle(ardoq), True)
                self.assertEqual(len(logs.output), 1)
                self.assertIn(said, logs.output[0])
                self.audit.log.assert_called_once_with(
                    "aligner.pushed_names.dropped", workspace_id="ws", cause=cause, count=1
                )
                # What it had written down is not asked after, and nothing
                # is written before the push.
                self.assertEqual((ardoq.mock_calls, self.written), ([], []))
                self.assertEqual(steps.with_former_names(nodes, steps.names.before(nodes)), nodes)
                steps.pushed(nodes, True)
                anew = pushed(None, tree(("a", "web")), places=places).saved()
                self.assertEqual(records[KEY], anew)
                self.assertEqual(records[KEY][PLACES_KEY], list(places))
        # A record that is read says nothing.
        self.audit.reset_mock()
        records = {KEY: {SEEN_KEY: seen_mark("a", "web"), PLACES_KEY: ["read"]}}
        with self.assertNoLogs("test.TheAligner", logging.WARNING):
            self.assertIs(self.steps(records, nodes, places=("read",)).settle(MagicMock()), True)
        self.audit.log.assert_not_called()

    def test_a_tree_whose_record_cannot_be_settled_is_not_pushed(self) -> None:
        nodes = tree(("a", "web"))
        held = {
            PLACES_KEY: ["here"],
            RENAMING_KEY: {"here": {"c-1": entry("a", "c-1", "x", "y", "web")}},
        }
        # The environment the run reads does not answer.
        ardoq = MagicMock()
        ardoq.settle_renames.side_effect = APIError("no answer from https://ardoq.example")
        records: Dict[str, Any] = {KEY: json.loads(json.dumps(held))}
        with self.assertLogs("test.TheAligner", logging.ERROR) as logs:
            self.assertIs(self.steps(records, nodes, places=("here",)).settle(ardoq), False)
        self.assertIn(
            "Workspace 'ws': what an earlier run renamed could not be read; the tree is not "
            "pushed this run: no answer from",
            logs.output[0],
        )
        self.audit.log.assert_called_once_with("aligner.calm_rename.failed", workspace_id="ws")
        self.assertEqual((records, self.written), ({KEY: held}, []))
        # The settled record cannot be written ahead.
        self.writes = False
        ardoq = MagicMock()

        def nothing_held(workspace_id: str, journal: PushedNames) -> None:
            journal.found("here", {})

        ardoq.settle_renames.side_effect = nothing_held
        with self.assertLogs("test.TheAligner", logging.ERROR) as logs:
            self.assertIs(self.steps(records, nodes, places=("here",)).settle(ardoq), False)
        self.assertIn(
            "Workspace 'ws': the names an earlier run left could not be written in the sync "
            "state; the tree is not pushed this run.",
            logs.output[0],
        )
        self.assertEqual(self.written, [(KEY, None)])
        # Either failure sends the same event, and nothing else.
        self.assertEqual(
            self.audit.log.call_args_list,
            [call("aligner.calm_rename.failed", workspace_id="ws")] * 2,
        )

    def test_a_rename_that_did_not_answer_keeps_what_was_begun(self) -> None:
        nodes = tree(("a", "web"))
        records: Dict[str, Any] = {}
        steps = self.steps(records, nodes)
        begun = self.begin(steps, nodes)
        self.written.clear()
        steps.rename_failed()
        self.assertEqual(records, {KEY: begun})
        self.assertEqual(self.written, [])

    def test_a_tree_of_no_source_keeps_no_record(self) -> None:
        nodes = tree(("a", "web"))
        records: Dict[str, Any] = {"ws|None": {SEEN_KEY: "0a" * 6}}
        steps = self.steps(records, nodes, source=None)
        self.begin(steps, nodes)
        steps.rename_failed()
        steps.renamed([], nodes)
        steps.pushed(nodes, True)
        self.assertEqual((records, self.written), ({"ws|None": {SEEN_KEY: "0a" * 6}}, []))
        self.assertEqual(steps.keep_earlier_names(nodes, nodes), frozenset())

    def test_a_record_not_kept_whole_is_said_and_one_kept_is_not(self) -> None:
        was = tree(("a", "web"), ("b", "db"))
        records: Dict[str, Any] = {}
        first = self.steps(records, was)
        with self.assertNoLogs(level=logging.WARNING):
            first.pushed(was, True)
        self.audit.log.assert_not_called()
        self.assertIn(SEEN_KEY, records[KEY])
        # A read that lacks a node, and a record too heavy with what it lacked.
        now = tree(("a", "web"))
        weight = record_weight(pushed(None, tree(("a", "web"))).saved())
        steps = self.steps(records, now)
        with (
            patch.object(pushed_names, "MAX_RECORD_BYTES", weight),
            self.assertLogs("test.TheAligner", logging.WARNING) as logs,
        ):
            steps.pushed(now, False)
        self.assertIn(
            "too large to keep for the nodes this read lacked. A namesake that comes or goes "
            "makes a new component",
            logs.output[0],
        )
        self.audit.log.assert_called_once_with(
            "aligner.pushed_names.not_kept", workspace_id="ws", whole=False, count=1
        )
        self.assertIn(KEY, records)
        # Too heavy by itself: none of it is kept.
        self.audit.reset_mock()
        steps = self.steps(records, now)
        with (
            patch.object(pushed_names, "MAX_RECORD_BYTES", weight - 1),
            self.assertLogs("test.TheAligner", logging.WARNING) as logs,
        ):
            steps.pushed(now, True)
        self.assertIn("too large to keep at all", logs.output[0])
        self.audit.log.assert_called_once_with(
            "aligner.pushed_names.not_kept", workspace_id="ws", whole=True, count=0
        )
        self.assertEqual(records, {})

    def test_a_node_whose_component_kept_its_name_is_pushed_under_it_and_counted(self) -> None:
        nodes = [carrying_last("a", "web (x)", "web"), make_node("n", "web", source=SOURCE)]
        steps = self.steps({}, nodes, places=("env", "primary"))
        self.assertEqual(steps.keep_earlier_names(nodes, nodes), frozenset())
        # What the primary left says nothing: the one the run reads decides.
        steps.names.settled("primary", done=(), kept={"a"})
        self.assertEqual(steps.keep_earlier_names(nodes, nodes), frozenset())
        steps.names.settled("env", done=(), kept={"a"})
        with self.assertLogs("test.TheAligner", logging.WARNING) as logs:
            self.assertEqual(steps.keep_earlier_names(nodes, nodes), {"web"})
        self.assertEqual([node.name for node in nodes], ["web", with_digest("web", "n")])
        self.assertIn("1 node(s) are pushed under the name the last push gave them", logs.output[0])
        self.assertNotIn("web", logs.output[0])
        self.audit.log.assert_called_once_with(
            "aligner.duplicate_names.kept_earlier", workspace_id="ws", count=1, told_apart=1
        )

    def test_the_tree_is_handed_to_the_rename_with_what_the_record_says_of_it(self) -> None:
        was = tree(("a", "web"))
        records = {KEY: pushed(None, was).saved()}
        now = tree(("a", "web"), ("b", "web"))
        steps = self.steps(records, now)
        qualify_duplicate_names(now)
        renaming = steps.with_former_names(now, steps.names.before(now))
        self.assertEqual(renaming[1].extra_fields[LAST_PUSHED_NAME_FIELD], "web")
        self.assertIs(renaming[2].extra_fields[ARRIVED_FIELD], True)
        self.assertNotIn(ARRIVED_FIELD, renaming[1].extra_fields)


class TestWhatTellsOneEnvironmentFromAnother(ConfigSandbox):
    """The name an environment is written down under in the sync state."""

    def place(self, url: str, label: Optional[str] = None) -> str:
        client = ArdoqClient(
            base_url_override=url, token_override="t", org_override=label, session=MagicMock()
        )
        return client.place

    def test_the_host_alone_where_nothing_else_tells_it_apart(self) -> None:
        Config.ARDOQ_ORG_LABEL = None
        self.assertEqual(self.place("https://App.Ardoq.test"), "app.ardoq.test")
        self.assertEqual(self.place("https://app.ardoq.test/"), "app.ardoq.test")

    def test_one_environment_alone_keeps_the_record_for_its_own_place(self) -> None:
        Config.ARDOQ_ORG_LABEL = None
        client = ArdoqClient(
            base_url_override="https://app.ardoq.test:8443", token_override="t", session=MagicMock()
        )
        self.assertEqual(client.record_places(), ("app.ardoq.test:8443",))

    def test_an_address_whose_port_is_no_port_is_placed_without_one(self) -> None:
        Config.ARDOQ_ORG_LABEL = None
        client = ArdoqClient(
            base_url_override="https://app.ardoq.test", token_override="t", session=MagicMock()
        )
        client.base_url = "https://app.ardoq.test:99999/eu"
        self.assertEqual(client.place, "app.ardoq.test/eu")

    def test_a_port_a_path_and_a_label_each_tell_two_of_one_host_apart(self) -> None:
        Config.ARDOQ_ORG_LABEL = None
        self.assertEqual(self.place("https://app.ardoq.test:8443"), "app.ardoq.test:8443")
        self.assertEqual(self.place("https://app.ardoq.test/eu/"), "app.ardoq.test/eu")
        one = self.place("https://app.ardoq.test", "org-live")
        two = self.place("https://app.ardoq.test", "org-trial")
        self.assertNotEqual(one, two)
        self.assertRegex(one, r"^app\.ardoq\.test#[0-9a-f]{12}$")
        # Never the label, and the same from run to run.
        self.assertNotIn("org-live", one)
        self.assertEqual(one, self.place("https://app.ardoq.test", "org-live"))
        self.assertEqual(
            self.place("https://app.ardoq.test:8443/eu", "org-live"),
            "app.ardoq.test:8443/eu" + one[len("app.ardoq.test") :],
        )


class TestANameShownAsOneAComponentOfAnotherHolds(unittest.TestCase):
    """Which names a masked environment tells apart because a component that
    is no node's of the tree holds what they would be shown as."""

    def told_apart(self, kind: str, carried: str, former: Sequence[str] = ()) -> set[str]:
        def lowered(_kind: str, name: str, _within: object) -> str:
            return name.lower()

        def as_it_is(text: object) -> object:
            return text

        client = MaskedEnvironmentClient.__new__(MaskedEnvironmentClient)
        client._colliding = {}  # pyright: ignore[reportPrivateUsage]
        client._own_former_marks = {"ws": set(former)}  # pyright: ignore[reportPrivateUsage]
        forms = MagicMock()
        forms.masked_name.side_effect = lowered
        client._forms = forms  # pyright: ignore[reportPrivateUsage]
        node = make_node("a", "Web", source=SOURCE)
        components: List[Dict[str, Any]] = [{"_id": "c1", "name": "web", "description": carried}]
        with (
            patch.object(MaskedEnvironmentClient, "_kind", return_value=kind),
            patch.object(MaskedEnvironmentClient, "_model_marks", return_value={"own": "Web"}),
            patch("ardoq_sync.sync.masked_client.tree_mark", side_effect=as_it_is),
        ):
            client._held_by_other_names(  # pyright: ignore[reportPrivateUsage]
                "ws", [node], MagicMock(), components
            )
        return client._colliding.get("ws", set())  # pyright: ignore[reportPrivateUsage]

    def test_a_kept_name_shown_as_what_another_names_component_holds_is_told_apart(self) -> None:
        self.assertEqual(self.told_apart(KIND_TEXT, "other"), {"Web"})

    def test_a_component_of_the_trees_own_tells_nothing_apart(self) -> None:
        self.assertEqual(self.told_apart(KIND_TEXT, "own"), set())

    def test_a_former_name_shown_as_the_name_now_tells_nothing_apart(self) -> None:
        # The component carries the mark of the name its own node had, which
        # this environment shows as it shows the name now (ADR 0068).
        self.assertEqual(self.told_apart(KIND_TEXT, "was", ("was",)), set())
        self.assertEqual(self.told_apart(KIND_TEXT, "other", ("was",)), {"Web"})

    def test_a_name_that_is_replaced_is_never_told_apart_so(self) -> None:
        self.assertEqual(self.told_apart(KIND_NAME, "other"), set())

    def test_the_marks_of_former_names_shown_alike_are_kept_for_the_run(self) -> None:
        # A second look of the same run asks for other renames (ADR 0068):
        # what the first had no need of is still the node's own at the push.
        client = MaskedEnvironmentClient.__new__(MaskedEnvironmentClient)
        client._needless = {}  # pyright: ignore[reportPrivateUsage]
        client._own_former_marks = {}  # pyright: ignore[reportPrivateUsage]
        client._modelled = {"ws": {}}  # pyright: ignore[reportPrivateUsage]
        beneath, forms = MagicMock(), MagicMock()
        beneath.rename_calm_components.return_value = []

        def mark(name: str) -> str:
            return f"mark of {name!r}"

        forms.mark.side_effect = mark
        client._client, client._forms = beneath, forms  # pyright: ignore[reportPrivateUsage]
        node = make_node("a", "web", source=SOURCE)
        was = carrying("a", "web", "web ", FORMER_NAME_FIELD)
        other = carrying("b", "db (x)", "db", FORMER_NAME_FIELD)

        def shown(_self: object, given: ResourceNode, *_: object) -> ResourceNode:
            return dataclasses.replace(given, name=given.name.strip())

        with (
            patch.object(MaskedEnvironmentClient, "masked", False),
            patch.object(MaskedEnvironmentClient, "_tree"),
            patch.object(MaskedEnvironmentClient, "_shown", shown),
        ):
            client.rename_calm_components("ws", [was])
            self.assertEqual(client.needless_renames("ws"), {"web "})
            client.rename_calm_components("ws", [node, other])
        self.assertEqual(client.needless_renames("ws"), set())
        self.assertEqual(
            client._own_former_marks,  # pyright: ignore[reportPrivateUsage]
            {"ws": {"mark of 'web '"}},
        )

    def test_the_place_is_the_one_of_the_client_beneath(self) -> None:
        client = MaskedEnvironmentClient.__new__(MaskedEnvironmentClient)
        beneath = MagicMock(place="host:8443#0a")
        beneath.record_places.return_value = ("host:8443#0a",)
        client._client = beneath  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(client.place, "host:8443#0a")
        self.assertEqual(client.record_places(), ("host:8443#0a",))


class TestAComponentAPlanByKeyRenamed(unittest.TestCase):
    def test_the_rename_passes_over_it_and_sends_nothing(self) -> None:
        nodes = [carrying("a", "web (x)", "web", FORMER_NAME_FIELD)]
        components = [held(SOURCE, "c1", "web")]
        target = MagicMock(host="env", place="env")
        made = rename_cut_names_in_place(target, "ws", nodes, owner_of, components, {"c1"})
        self.assertEqual(made, [])
        target.push_batch.assert_not_called()
        made = rename_cut_names_in_place(target, "ws", nodes, owner_of, components, {"c2"})
        self.assertEqual(made, [Rename("c1", "web", "web (x)", personal=True)])


class TestANameANewcomerTakes(unittest.TestCase):
    def test_the_component_of_the_node_that_had_it_is_renamed_away_first(self) -> None:
        moved = carrying_last("a", "web [1]", "web")
        arrived = dataclasses.replace(
            make_node("n", "web", 2, SOURCE), extra_fields={ARRIVED_FIELD: True}
        )
        steady = make_node("n", "web", 2, SOURCE)
        components = [held(SOURCE, "c1", "web")]
        renames, left = plan_cut_name_renames([moved, arrived], components, owner_of)
        self.assertEqual((renames, left), ([Rename("c1", "web", "web [1]", personal=True)], 0))
        # One the record has seen under that name holds it still: counted, and left.
        self.assertEqual(plan_cut_name_renames([moved, steady], components, owner_of), ([], 1))


class TestTheMarkGoesWithTheName(unittest.TestCase):
    def test_a_description_takes_the_mark_and_keeps_all_else(self) -> None:
        first = f"masked-{'0a' * 12}"
        second = f"masked-{'0b' * 12}"
        text = f"Billing team\n\nMasking mark: {first}\n\nSource: AWS | Type: App"
        self.assertEqual(
            with_tree_mark(text, second),
            f"Billing team\n\nMasking mark: {second}\n\nSource: AWS | Type: App",
        )
        self.assertIsNone(with_tree_mark(text, first))
        self.assertIsNone(with_tree_mark(text, None))
        self.assertIsNone(with_tree_mark("Source: AWS | Type: App", second))
        self.assertIsNone(with_tree_mark(None, second))

    def test_only_a_component_that_is_given_a_description_is_sent_one(self) -> None:
        nodes = [carrying_last("a", "web (x)", "web"), carrying_last("b", "db (x)", "db")]
        components = [held(SOURCE, "c1", "web"), held(SOURCE, "c2", "db")]
        target = MagicMock(host="env")
        rename_cut_names_in_place(
            target,
            "ws",
            nodes,
            owner_of,
            components,
            remark=lambda component, node: "marked" if node.id == "a" else None,
        )
        (batch,) = [call.args[0] for call in target.push_batch.call_args_list]
        self.assertEqual(
            sorted((op["match"]["where"]["_id"], op["data"]) for op in batch),
            [("c1", {"name": "web (x)", "description": "marked"}), ("c2", {"name": "db (x)"})],
        )

    def test_a_former_name_shown_as_another_nodes_name_is_found_by_its_mark_alone(self) -> None:
        moved = carrying_last("a", "Mail A (x)", "Mail A")
        other = make_node("b", "Mail a", 2, SOURCE)
        shown = [
            dataclasses.replace(moved, name="Mail m (x)", extra_fields={}),
            dataclasses.replace(other, name="Mail m"),
        ]

        def show(node: ResourceNode) -> str:
            return "Mail m" if node.name in ("Mail A", "Mail a") else node.name

        marked, names, renamed = shown_former_names([moved, other], shown, show, lambda old: True)
        self.assertEqual(marked[0].extra_fields, {LAST_PUSHED_NAME_FIELD: "Mail m\x00a"})
        self.assertEqual(names, {"Mail m\x00a": "Mail A"})
        self.assertEqual(renamed, {"Mail m\x00a": "Mail m (x)"})
        # Its component is held under whatever the environment told it apart
        # by; the other node's keeps its name.
        held_there = [
            {"_id": "c1", "name": "Mail m ~1", "description": "Masking mark: one"},
            {"_id": "c2", "name": "Mail m", "description": "Masking mark: two"},
        ]
        served = under_former_names(
            held_there,
            {"one": "Mail m\x00a"},
            renamed,
            lambda text: str(text).rsplit(" ", 1)[-1],
        )
        self.assertEqual([c["name"] for c in served], ["Mail m\x00a", "Mail m"])
        # Where no component carries the mark, the name is all there is to go by.
        plain, names, _ = shown_former_names([moved, other], shown, show, lambda old: False)
        self.assertEqual(plain[0].extra_fields, {LAST_PUSHED_NAME_FIELD: "Mail m"})
        self.assertEqual(names, {"Mail m": "Mail A"})
        # Which is so unless the environment says a component carries it.
        _, names, _ = shown_former_names([moved, other], shown, show)
        self.assertEqual(names, {"Mail m": "Mail A"})
        # Nor is a name told apart from the one its own node is shown under.
        same = carrying_last("a", "Mail a", "Mail A")
        _, names, _ = shown_former_names(
            [same],
            [dataclasses.replace(same, name="Mail m", extra_fields={})],
            show,
            lambda old: True,
        )
        self.assertEqual(names, {"Mail m": "Mail A"})
        # A former name no other node is shown as is the node's own, marked or not.
        _, names, _ = shown_former_names([moved], shown[:1], show, lambda old: True)
        self.assertEqual(names, {"Mail m": "Mail A"})


def twins(*nodes: str) -> List[ResourceNode]:
    return [
        make_node("root", "Estate", source=SOURCE, resource_type="Account"),
        *(
            make_node(
                node, "web", depth=1, source=SOURCE, parent_id="root", resource_type="Instance"
            )
            for node in nodes
        ),
        *(
            make_node(
                f"h{n}", f"host-{n}", depth=1, source=SOURCE, parent_id="root", resource_type="Disk"
            )
            for n in range(8)
        ),
    ]


class AsReadStub(TreeStub):
    """A source whose connector told its namesakes apart itself."""

    def __init__(self, nodes: List[ResourceNode], workspace: str, as_read: Dict[str, str]) -> None:
        super().__init__(nodes, SOURCE, workspace=workspace)
        self._report = dataclasses.replace(self._report, names_as_read=as_read)


class TestTheTreeStageKeepsTheRecord(ConfigSandbox):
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
        self.ws = self.server.create_workspace("Estate")
        self.client = ArdoqClient(
            base_url_override=BASE_URL, token_override="t", session=fake_session(self.server)
        )
        self.memory = Memory()
        self.marks: Dict[str, Any] = {}
        self.records: Dict[str, Any] = {}

    def ids(self) -> Dict[str, str]:
        return {c["name"]: c["_id"] for c in self.server.components_in(self.ws)}

    def run_stage(
        self,
        nodes: List[ResourceNode],
        aligner: bool = True,
        as_read: Optional[Dict[str, str]] = None,
        others: Tuple[str, ...] = (),
    ) -> None:
        connectors: List[Any] = [AsReadStub(nodes, self.ws, as_read or {})]
        connectors += [TreeStub([], other, workspace=self.ws) for other in others]
        manager = bare_manager(connectors, FakeFlags(**{FF_FEATURE_MODEL_ALIGNER: aligner}))
        manager.state.ardoq = self.client  # type: ignore[assignment]
        manager.state.unread_kinds = {}
        manager.state.orphan_marks = self.marks
        manager.state.pushed_names = self.records
        manager.state.withheld = {}
        manager.state.canonical = MagicMock()
        manager.state.audit = MagicMock()
        manager.handoff.keep_canonical = MagicMock()  # type: ignore[method-assign]
        self.memory.attach(manager)
        with patch("ardoq_sync.sync.manager_trees.utc_now", return_value=NOW):
            manager.trees.push_model_trees()
        self.assertFalse(manager.state.push_failures)
        state: Dict[str, Any] = {}
        manager._keep_tree_copies(state)  # pyright: ignore[reportPrivateUsage]
        self.records = kept_records(json.loads(json.dumps(state)))

    def test_the_states_record_reaches_the_aligner_and_is_kept_for_the_next_run(self) -> None:
        self.run_stage(twins("a"))
        first = self.ids()["web"]
        key = f"{self.ws}|{SOURCE}"
        self.assertEqual(list(self.records), [key])
        self.run_stage(twins("a", "b"))
        told = with_digest("web (Estate)", "a")
        self.assertEqual(self.ids()[told], first)
        self.assertNotIn("web", self.ids())
        self.assertEqual(self.records[key][NAMES_KEY]["a"], told)
        self.assertEqual(self.marks, {})
        # What is kept of the tree carries no name of an earlier push.
        self.assertNotIn(LAST_PUSHED_NAME_FIELD, json.dumps(self.memory.bronze))

    def test_a_record_the_store_cannot_write_ahead_is_said_and_not_taken_for_written(
        self,
    ) -> None:
        manager = bare_manager([TreeStub([], SOURCE)], FakeFlags())
        manager.state.store = MagicMock()
        manager.state.store.load_state.side_effect = APIError("volume full")
        manager.state.log = logging.getLogger("ardoq_sync.test.ahead")
        with self.assertLogs("ardoq_sync.test.ahead", logging.ERROR) as logs:
            written = manager.trees._save_names_ahead(  # pyright: ignore[reportPrivateUsage]
                "ws|S", {SEEN_KEY: "0" * SEEN_HEX}
            )
        self.assertIs(written, False)
        self.assertIn(
            "could not be written in the sync state ahead of the run's end: volume full",
            logs.output[0],
        )

    def test_with_the_aligner_off_a_component_keeps_its_identity_as_with_it_on(self) -> None:
        self.run_stage(twins("a"), aligner=False)
        first = self.ids()["web"]
        self.run_stage(twins("a", "b"), aligner=False)
        told = with_digest("web (Estate)", "a")
        self.assertEqual(self.ids()[told], first)
        self.assertNotIn("web", self.ids())
        self.assertEqual(self.records[f"{self.ws}|{SOURCE}"][NAMES_KEY]["a"], told)

    def test_the_names_a_connector_read_reach_the_record(self) -> None:
        told = twins("a")
        told[1].name = "web (host-1)"
        self.run_stage(told, as_read={"a": "web"})
        first = self.ids()["web (host-1)"]
        self.run_stage(twins("a"))
        self.assertEqual(self.ids()["web"], first)
        self.assertEqual(len(renames_sent(self.server)), 1)

    def test_the_record_of_a_source_no_longer_read_is_dropped_at_the_start_of_a_run(self) -> None:
        self.run_stage(twins("a"))
        self.records["ws-gone|Retired"] = {SEEN_KEY: "0" * SEEN_HEX}
        self.run_stage(twins("a"))
        self.assertEqual(list(self.records), [f"{self.ws}|{SOURCE}"])

    def test_the_unread_kinds_of_a_retired_source_are_dropped_with_no_record_kept(self) -> None:
        manager = bare_manager([TreeStub([], SOURCE, workspace=self.ws)], FakeFlags())
        manager.state.unread_kinds = {"ws-gone|Retired": {"kinds": {}}}
        manager.state.tree_copies = {}
        manager.state.pushed_names = {}
        manager.state.store = MagicMock()
        manager.trees.copy.forget_unread()
        self.assertEqual(manager.state.unread_kinds, {})

    def test_names_as_read_are_only_names_by_node(self) -> None:
        stub = AsReadStub([], self.ws, {"a": "web"})
        self.assertEqual(names_as_read_of(stub), {"a": "web"})
        stub._report = ReadReport(names_as_read={"a": "", 7: "x", "b": 3})  # type: ignore[dict-item]
        self.assertEqual(names_as_read_of(stub), {})
        self.assertEqual(names_as_read_of(TreeStub([], SOURCE)), {})


class TestVMwareSaysTheNamesItToldApart(unittest.TestCase):
    def test_the_names_as_read_are_those_of_the_nodes_it_renamed(self) -> None:
        def machine(key: str, name: str) -> ResourceNode:
            return make_node(vmware.node_id(vmware.VM, key), name, source="VMware")

        nodes = [machine("uuid-1", "web"), machine("uuid-2", "web"), machine("uuid-3", "db")]
        data = [
            {"kind": vmware.VM, "key": f"uuid-{n}", "id": f"vm-{n}", "name": "x"} for n in (1, 2, 3)
        ]
        keep = VMwareConnector._keep_names  # pyright: ignore[reportPrivateUsage]
        as_read = keep(nodes, data)
        self.assertEqual(as_read, {nodes[0].id: "web", nodes[1].id: "web"})
        self.assertEqual(nodes[2].name, "db")
        # Told apart by vCenter's own ID, as before the machines were keyed otherwise.
        self.assertEqual(nodes[0].name, with_digest("web", vmware.node_id(vmware.VM, "vm-1")))
        # With vCenter's own IDs as the keys nothing is renamed, and nothing said.
        same = [{"kind": vmware.VM, "key": "1", "id": "1"}]
        self.assertEqual(keep([machine("1", "web")], same), {})

    def test_each_read_states_the_names_it_told_apart_and_no_others(self) -> None:
        connector = VMwareConnector(MagicMock(), "https://vcenter.example.com", token="t")
        with patch.object(VMwareConnector, "_keep_names", return_value={"n": "web"}):
            connector.resource_tree_from([])
        self.assertEqual(connector.read_report().names_as_read, {"n": "web"})
        connector.resource_tree_from([])
        self.assertEqual(connector.read_report().names_as_read, {})


if __name__ == "__main__":
    unittest.main()
