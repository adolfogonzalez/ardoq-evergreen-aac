"""A kind of component a source could not list this run (ADR 0056): what was read
is published; the last whole read of the kind, of any size, is carried forward
whole and says since when it was not read; a kind whose last read is lost is
spared and marked in Ardoq and kept in Bronze and the canonical model; and the
run's state and summary say which kinds are unread, since when and what became
of them."""

import dataclasses
import importlib
import json
import logging
import re
import shutil
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Set, cast
from unittest.mock import MagicMock, patch

import test_connector_entra as entra
from _ardoq_doubles import calls_of, one_environment
from _fake_ardoq import BASE_URL, FakeArdoq, fake_session
from _testsupport import ConfigSandbox, FakeFlags, as_mock
from test_manager import TreeStub, bare_manager

from ardoq_sync.config import Config
from ardoq_sync.connectors.contract import ReadReport, UntoldTypes
from ardoq_sync.models import FOUND_GONE_FIELD, ResourceNode, is_found_gone
from ardoq_sync.store import raw_files, state_file
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.state_file import StateFile, redact_state
from ardoq_sync.sync.aligner import ModelAligner, with_untold
from ardoq_sync.sync.client import ArdoqClient, owner_of, resource_type_of
from ardoq_sync.sync.manager_tree_gaps import TREE_COPY_STATE_KEY, TreeGaps
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.sync.tree_alignment import align_tree
from ardoq_sync.sync.tree_step import Phase, TreeRun, TreeStep
from ardoq_sync.sync.tree_steps import TREE_STEPS
from ardoq_sync.sync.unread_kinds import (
    LISTED_GONE,
    NOT_READ_SINCE_FIELD,
    UNREAD_STATE_KEY,
    Carry,
    FoundGone,
    carry_forward,
    causes_of,
    copy_digest,
    file_name,
    forget,
    forget_gone,
    found_gone_names,
    held_back_kinds,
    held_only,
    in_scope,
    is_carried,
    kept_nodes,
    kinds_by_root,
    kinds_of,
    listed_whole,
    lost_records,
    marked_description,
    named_roots,
    not_read_line,
    record_outcome,
    remember,
    remember_gone,
    settle,
    state_of,
    stated_roots,
    stated_unread,
    take_first_days,
    unread_day,
    unread_rows,
    unread_summary,
)
from ardoq_sync.utils import identity_names
from ardoq_sync.utils.dog_tag import (
    DOG_TAG_APM_ALL_FIELD,
    DOG_TAG_APM_FIELD,
    DOG_TAG_TRMP_ALL_FIELD,
    DOG_TAG_TRMP_FIELD,
)
from ardoq_sync.utils.exceptions import APIError, IntegrationError
from ardoq_sync.utils.flag_keys import FF_FEATURE_IDENTITY_HIDE_NAMES
from ardoq_sync.utils.security import REDACTED, redact_sensitive_fields
from ardoq_sync.utils.tree_roots import root_of

SOURCE = "CloudIdentity"
WS = "ws-identity"
KEY = f"{WS}|{SOURCE}"
POLICY, APP, USER = "Policy", "App", "User"
DAY1 = datetime(2026, 12, 1, 8, tzinfo=timezone.utc)
DAY2 = DAY1 + timedelta(days=1)
DAY9 = DAY1 + timedelta(days=8)
UNKNOWN_LINE = not_read_line("")


def node(node_id: str, kind: str, parent: str = "root", **fields: Any) -> ResourceNode:
    return ResourceNode(
        id=node_id,
        name=node_id.upper(),
        depth=1,
        source=SOURCE,
        parent_id=parent,
        description=f"A {kind}.",
        resource_type=kind,
        extra_fields=dict(fields),
    )


def root(**fields: Any) -> ResourceNode:
    return ResourceNode(
        id="root",
        name="Tenant",
        depth=0,
        source=SOURCE,
        resource_type="Tenant",
        extra_fields=dict(fields),
    )


def whole() -> List[ResourceNode]:
    return [root(), node("app", APP), node("p1", POLICY, state="on"), node("p2", POLICY)]


class Memory:
    """The store's part in this: the last read of each kind, and Bronze as it is
    written, with every credential-named value replaced."""

    def __init__(self) -> None:
        self.kinds: Dict[str, str] = {}
        self.bronze: Dict[str, List[Any]] = {}
        self.bronze_writes = 0

    def save_carried_kind(self, name: str, text: str) -> None:
        self.kinds[name] = text

    def load_carried_kind(self, name: str) -> Optional[str]:
        return self.kinds.get(name)

    def delete_carried_kind(self, name: str) -> None:
        self.kinds.pop(name, None)

    def write_source_raw(self, name: str, records: Any) -> None:
        self.bronze_writes += 1
        self.bronze[name] = json.loads(json.dumps(redact_sensitive_fields(records), default=str))

    def read_source_raw(self, name: str) -> Optional[List[Any]]:
        return self.bronze.get(name)

    def attach(self, mgr: Any) -> None:
        store = mgr.state.store
        for method in (
            "save_carried_kind",
            "load_carried_kind",
            "delete_carried_kind",
            "write_source_raw",
            "read_source_raw",
        ):
            as_mock(getattr(store, method)).side_effect = getattr(self, method)


class TestCarryForward(unittest.TestCase):
    def setUp(self) -> None:
        self.memory = Memory()
        self.entry: Dict[str, Any] = {}

    def keep(self, nodes: Sequence[ResourceNode], kinds: Set[str], now: datetime = DAY1) -> None:
        self.assertEqual(remember(self.entry, KEY, nodes, kinds, now, self.memory), [])

    def carry(self, nodes: Sequence[ResourceNode], kinds: Set[str], now: datetime = DAY2) -> Carry:
        return carry_forward(self.entry, KEY, nodes, kinds, now, self.memory)

    def test_the_last_read_of_an_unread_kind_is_carried_and_says_since_when(self) -> None:
        self.keep(whole(), {POLICY})
        read = [root(), node("app", APP)]
        carry = self.carry(read, {POLICY})
        self.assertEqual(([n.id for n in carry.nodes], carry.lost), (["p1", "p2"], {}))
        for kept in carry.nodes:
            self.assertTrue(is_carried(kept))
            self.assertEqual(kept.extra_fields[NOT_READ_SINCE_FIELD], "2026-12-01")
            self.assertTrue(kept.description.endswith(not_read_line("2026-12-01")))
            self.assertIn("A Policy.", kept.description)
        self.assertEqual(carry.nodes[0].extra_fields["state"], "on")
        self.assertEqual(unread_summary(self.entry), {POLICY: DAY2.isoformat()})
        state = self.entry["kinds"][POLICY]
        self.assertEqual((state["state"], state["count"]), ("carried", 2))
        # A week on it is still unread since the first day, and the note is not doubled.
        again = self.carry(read, {POLICY}, DAY9).nodes
        self.assertEqual(unread_summary(self.entry), {POLICY: DAY2.isoformat()})
        self.assertEqual(again[0].description.count("Not read since"), 1)
        self.assertEqual(again[0].extra_fields[NOT_READ_SINCE_FIELD], "2026-12-01")
        # The nodes are not in the run's state: only their digest is.
        self.assertNotIn("P1", json.dumps(self.entry))
        self.assertRegex(state["digest"], r"^[0-9a-f]{64}$")

    def test_a_read_that_returns_forgets_the_kind_was_unread(self) -> None:
        self.keep(whole(), {POLICY})
        self.carry([root()], {POLICY})
        self.keep([root(), node("p3", POLICY)], {POLICY}, DAY9)
        self.assertEqual(unread_summary(self.entry), {})
        state = self.entry["kinds"][POLICY]
        self.assertEqual(state["last_read"], DAY9.isoformat())
        self.assertEqual(sorted(state), ["digest", "kept", "last_read"])
        kept = json.loads(self.memory.kinds[file_name(KEY, POLICY)])
        self.assertEqual([r["id"] for r in kept], ["p3"])

    def test_a_kind_never_read_is_lost_with_no_day_and_carries_nothing(self) -> None:
        carry = self.carry([root()], {POLICY})
        self.assertEqual((carry.nodes, carry.lost), ([], {POLICY: ""}))
        self.assertEqual(unread_summary(self.entry), {POLICY: DAY2.isoformat()})
        self.assertEqual(self.entry["kinds"][POLICY]["state"], "absent")

    def test_a_carried_node_is_never_kept_as_a_read(self) -> None:
        self.keep(whole(), {POLICY})
        carried = self.carry([root()], {POLICY}).nodes
        self.keep([root(), *carried], {POLICY}, DAY9)
        self.assertEqual(json.loads(self.memory.kinds[file_name(KEY, POLICY)]), [])

    def test_what_the_tree_holds_or_cannot_hold_is_not_carried(self) -> None:
        linked = node("p1", POLICY)
        linked.connections = ["app", "gone"]
        linked.relationships = [("app", 7), ("gone", 7)]
        orphan = node("p2", POLICY, parent="old-parent")
        self.keep([root(), node("app", APP), linked, orphan], {POLICY})
        # One's parent is gone, and with it the peers that are.
        read = [root(), node("app", APP)]
        carried = self.carry(read, {POLICY}).nodes
        self.assertEqual([n.id for n in carried], ["p1"])
        self.assertEqual(carried[0].connections, ["app"])
        self.assertEqual(carried[0].relationships, [("app", 7)])
        # The tree already holds a node of that id.
        self.assertEqual(self.carry([*read, node("p1", APP)], {POLICY}).nodes, [])

    def test_every_field_of_a_node_comes_back(self) -> None:
        full = ResourceNode(
            id="p1",
            name="P1",
            depth=1,
            source=SOURCE,
            parent_id="root",
            description="A Policy.",
            resource_type=POLICY,
            c4_level="Container",
            extra_fields={"state": "on", "n": 3, "list": ["a", "b"], "flag": True, "none": None},
            connections=["app"],
            relationships=[("app", 12), ("root", "Owns")],
            technologies=[{"name": "nginx", "version": "1.27"}],
            known_vulnerabilities=["CVE-2026-0001"],
            nfr_requirements={"rto": 30},
            security_interfaces=[{"port": 443}],
            pattern_id="pattern-1",
            pattern_role="edge",
            pattern_conformance="Compliant",
            pattern_resiliency_score=4,
            pattern_rto_minutes=30,
            technology_catalog_status="approved",
            policy_violations=["high rule: text"],
        )
        named = {item.name for item in dataclasses.fields(ResourceNode)}
        given = dataclasses.asdict(full)
        self.assertEqual({name for name in named if given[name] in (None, "", [], {})}, set())
        self.keep([root(), node("app", APP), full], {POLICY})
        (carried,) = self.carry([root(), node("app", APP)], {POLICY}).nodes
        back = dataclasses.asdict(carried)
        del back["extra_fields"][NOT_READ_SINCE_FIELD]
        back["description"] = back["description"].split("\n")[0]
        self.assertEqual(back, given)

    def test_a_child_is_carried_after_its_parent_whatever_their_order_or_kinds(self) -> None:
        # "A-child" sorts before "Z-parent", and each child is kept before its parent.
        nodes = [
            root(),
            node("leaf", "A-child", parent="branch"),
            node("twig", "Z-parent", parent="branch"),
            node("branch", "Z-parent", parent="trunk"),
            node("trunk", "Z-parent"),
            node("lost", "A-child", parent="nowhere"),
        ]
        kinds = {"A-child", "Z-parent"}
        self.keep(nodes, kinds)
        carried = self.carry([root()], kinds).nodes
        order = [n.id for n in carried]
        self.assertEqual(sorted(order), ["branch", "leaf", "trunk", "twig"])
        for child, parent in (("leaf", "branch"), ("twig", "branch"), ("branch", "trunk")):
            self.assertLess(order.index(parent), order.index(child))
        counts = {kind: self.entry["kinds"][kind]["count"] for kind in kinds}
        self.assertEqual(counts, {"A-child": 1, "Z-parent": 3})

    def test_a_kind_of_any_size_is_carried(self) -> None:
        for size in (501, 5000):
            with self.subTest(size=size):
                self.entry = {}
                many = [root(), *(node(f"p{i}", POLICY, text="x" * 500) for i in range(size))]
                self.keep(many, {POLICY})
                carry = self.carry([root()], {POLICY})
                self.assertEqual((len(carry.nodes), carry.lost), (size, {}))
                self.assertEqual(self.entry["kinds"][POLICY]["count"], size)
                # The run's state holds none of them.
                self.assertLess(len(json.dumps(self.entry)), 400)

    def test_a_file_that_is_not_what_was_kept_loses_the_kind_and_pushes_nothing(self) -> None:
        name = file_name(KEY, POLICY)
        good = dataclasses.asdict(node("p1", POLICY))
        texts: Dict[str, Optional[str]] = {
            "gone": None,
            "one value replaced": "",
            "not JSON": "{",
            "not a list": json.dumps({"id": "p1"}),
            "not a node": json.dumps([3]),
            "another kind": json.dumps([{**good, "resource_type": APP}]),
            "a depth that is a text": json.dumps([{**good, "depth": "1"}]),
            "a field the node never had": json.dumps([{**good, "invented": 1}]),
        }
        for case, text in texts.items():
            with self.subTest(case=case):
                self.entry = {}
                self.keep(whole(), {POLICY})
                kept = self.memory.kinds[name]
                if case == "one value replaced":
                    text = kept.replace('"on"', f'"{REDACTED}"')
                    self.assertNotEqual(text, kept)
                if text is None:
                    del self.memory.kinds[name]
                else:
                    self.memory.kinds[name] = text
                    if case not in ("one value replaced",):
                        # Even with the digest the state expects.
                        self.entry["kinds"][POLICY]["digest"] = _sha(text)
                carry = self.carry([root()], {POLICY})
                self.assertEqual((carry.nodes, carry.lost), ([], {POLICY: "2026-12-01"}))
                self.assertEqual(self.entry["kinds"][POLICY]["state"], "absent")

    def test_a_store_that_fails_loses_the_kind_and_never_raises(self) -> None:
        broken = MagicMock()
        broken.save_carried_kind.side_effect = IntegrationError("full")
        broken.load_carried_kind.side_effect = IntegrationError("unreadable")
        broken.delete_carried_kind.side_effect = OSError("busy")
        self.assertEqual(remember(self.entry, KEY, whole(), {POLICY}, DAY1, broken), [POLICY])
        self.assertNotIn("digest", self.entry["kinds"][POLICY])
        carry = carry_forward(self.entry, KEY, [root()], {POLICY}, DAY2, broken)
        self.assertEqual((carry.nodes, carry.lost), ([], {POLICY: "2026-12-01"}))
        self.keep(whole(), {POLICY})
        self.entry["kinds"][POLICY]["digest"] = self.entry["kinds"][POLICY]["digest"]
        carry = carry_forward(self.entry, KEY, [root()], {POLICY}, DAY2, broken)
        self.assertEqual(carry.lost, {POLICY: "2026-12-01"})
        settle(self.entry, KEY, set(), set(), broken)
        self.assertEqual(self.entry["kinds"], {})

    def test_a_state_that_is_not_what_was_written_carries_nothing(self) -> None:
        unusable: List[Dict[str, Any]] = [
            {"kinds": "x"},
            {"kinds": {POLICY: "x"}},
            {"kinds": {POLICY: {"digest": 3, "last_read": DAY1.isoformat()}}},
            {"kinds": {POLICY: {"digest": "abc"}}},
        ]
        for broken in unusable:
            with self.subTest(entry=broken):
                self.entry = json.loads(json.dumps(broken))
                self.assertEqual(self.carry([root()], {POLICY}).nodes, [])
        self.assertEqual(unread_summary({"kinds": "x"}), {})
        self.assertEqual(unread_summary({"kinds": {POLICY: {"unread_since": 3}}}), {})
        self.assertEqual(unread_rows({KEY: "x", "k": {"kinds": {POLICY: "x"}}}), [])
        self.assertEqual(kinds_of("Policy"), frozenset())
        self.assertEqual(kinds_of([POLICY, "", 3]), frozenset({POLICY}))


def _sha(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class TestForgetting(unittest.TestCase):
    """What was unread once is not said to be unread for ever."""

    def setUp(self) -> None:
        self.memory = Memory()
        self.entry: Dict[str, Any] = {}

    def run_once(self, optional: Set[str], unread: Set[str], nodes: Sequence[ResourceNode]) -> None:
        carry_forward(self.entry, KEY, nodes, unread, DAY2, self.memory)
        remember(self.entry, KEY, nodes, optional - unread, DAY2, self.memory)
        settle(self.entry, KEY, optional, unread, self.memory)

    def test_a_kind_unread_once_without_being_optional_is_forgotten_when_listed(self) -> None:
        self.run_once({POLICY}, {POLICY, APP}, [root()])
        self.assertEqual(sorted(unread_summary(self.entry)), [APP, POLICY])
        # Listed again: the kind that is not optional is dropped whole.
        self.run_once({POLICY}, set(), whole())
        self.assertEqual(unread_summary(self.entry), {})
        self.assertEqual(sorted(self.entry["kinds"]), [POLICY])

    def test_a_kind_no_longer_optional_is_dropped_with_its_file(self) -> None:
        self.run_once({POLICY, APP}, set(), whole())
        self.assertEqual(sorted(self.memory.kinds), [file_name(KEY, APP), file_name(KEY, POLICY)])
        self.run_once({POLICY}, set(), whole())
        self.assertEqual(sorted(self.entry["kinds"]), [POLICY])
        self.assertEqual(sorted(self.memory.kinds), [file_name(KEY, POLICY)])
        # While it is still unread it is kept, optional or not.
        self.run_once(set(), {POLICY}, [root()])
        self.assertEqual(sorted(unread_summary(self.entry)), [POLICY])
        self.assertEqual(self.entry["kinds"][POLICY]["count"], 2)

    def test_an_optional_kind_listed_again_keeps_no_trace_of_the_refusal(self) -> None:
        self.run_once({POLICY}, set(), whole())
        self.run_once({POLICY}, {POLICY}, [root()])
        self.assertIn("unread_since", self.entry["kinds"][POLICY])
        # settle alone, as when the read could not be kept again.
        settle(self.entry, KEY, {POLICY}, set(), self.memory)
        self.assertEqual(sorted(self.entry["kinds"][POLICY]), ["digest", "kept", "last_read"])

    def test_a_kind_named_in_another_case_is_the_kind_kept(self) -> None:
        self.run_once({POLICY}, set(), whole())
        # A source that names its types in no set case names it unread in
        # another case: what was kept of it is carried, and its state stays
        # under the case it was kept in.
        unread = {"policy", "POLICY"}
        carry = carry_forward(self.entry, KEY, [root()], unread, DAY2, self.memory, fold=True)
        self.assertEqual(([n.id for n in carry.nodes], carry.lost), (["p1", "p2"], {}))
        settle(self.entry, KEY, {POLICY}, {"policy"}, self.memory, fold=True)
        self.assertEqual(list(self.entry["kinds"]), [POLICY])
        self.assertEqual(self.entry["kinds"][POLICY]["state"], "carried")
        record_outcome(self.entry, "policy", "spared", 3, fold=True)
        self.assertEqual(self.entry["kinds"][POLICY]["count"], 3)
        self.assertEqual(state_of(self.entry, "POLICY", fold=True), self.entry["kinds"][POLICY])
        self.assertIsNone(state_of(self.entry, "POLICY"))
        self.assertIsNone(state_of(self.entry, APP, fold=True))
        self.assertIsNone(state_of({"kinds": "x"}, POLICY, fold=True))
        # Since when it is unread is kept while the case it is named in changes.
        since = self.entry["kinds"][POLICY]["unread_since"]
        carry_forward(self.entry, KEY, [root()], {POLICY}, DAY9, self.memory, fold=True)
        settle(self.entry, KEY, {POLICY}, {POLICY}, self.memory, fold=True)
        self.assertEqual(self.entry["kinds"][POLICY]["unread_since"], since)
        # A kind lost in two cases is lost once, under the one that stands for both.
        both = {"Disk", "disk"}
        lost = carry_forward({}, KEY, [root()], both, DAY2, self.memory, fold=True).lost
        self.assertEqual(lost, {"disk": ""})

    def test_two_kinds_that_differ_in_case_alone_are_two_kinds(self) -> None:
        # Any source but one that says it names its types in no set case.
        upper, lower = "Policy", "policy"
        read = [root(), node("u1", upper), node("l1", lower), node("l2", lower)]
        self.assertEqual(remember(self.entry, KEY, read, {upper, lower}, DAY1, self.memory), [])
        self.assertEqual(sorted(self.entry["kinds"]), [upper, lower])
        carry = carry_forward(self.entry, KEY, [root()], {upper, lower}, DAY2, self.memory)
        self.assertEqual(
            sorted((n.id, n.resource_type) for n in carry.nodes),
            [("l1", lower), ("l2", lower), ("u1", upper)],
        )
        self.assertEqual(carry.lost, {})
        self.assertEqual(
            (self.entry["kinds"][upper]["count"], self.entry["kinds"][lower]["count"]), (1, 2)
        )
        record_outcome(self.entry, lower, "spared", 5)
        self.assertEqual(self.entry["kinds"][upper]["count"], 1)
        # One of the two listed again: the other stays unread, apart.
        settle(self.entry, KEY, {upper, lower}, {lower}, self.memory)
        self.assertNotIn("unread_since", self.entry["kinds"][upper])
        self.assertIn("unread_since", self.entry["kinds"][lower])
        # Neither optional nor unread: dropped, and the other kept.
        settle(self.entry, KEY, {lower}, {lower}, self.memory)
        self.assertEqual(list(self.entry["kinds"]), [lower])
        # Lost in two cases: lost twice, each under its own.
        lost = carry_forward({}, KEY, [root()], {upper, lower}, DAY2, self.memory).lost
        self.assertEqual(lost, {upper: "", lower: ""})

    def test_a_source_that_is_gone_is_forgotten_with_its_files(self) -> None:
        self.run_once({POLICY}, {POLICY}, [root()])
        remember(self.entry, KEY, whole(), {APP}, DAY1, self.memory)
        state: Dict[str, Any] = {
            KEY: self.entry,
            "ws-other|Other": {"kinds": {APP: {}}},
            "odd": "x",
        }
        self.memory.kinds[file_name("ws-other|Other", APP)] = "[]"
        self.assertEqual(forget(state, {KEY}, self.memory), ["odd", "ws-other|Other"])
        self.assertEqual(list(state), [KEY])
        self.assertEqual(list(self.memory.kinds), [file_name(KEY, APP)])
        self.assertEqual(forget(state, {KEY}, self.memory), [])


class TestNames(unittest.TestCase):
    """A carried person is named as a person read this run would be."""

    KIND = "Cloud user"

    def person(self, hidden: bool) -> ResourceNode:
        flags = FakeFlags(**{FF_FEATURE_IDENTITY_HIDE_NAMES: hidden})
        return ResourceNode(
            id="u1",
            name=identity_names.person_name(flags, self.KIND, "ada.lovelace@example.com", "id-1"),
            depth=1,
            source=SOURCE,
            parent_id="root",
            description=identity_names.keyed_description(self.KIND, "id-1"),
            resource_type=USER,
        )

    def test_the_flag_switched_on_while_a_kind_is_carried_hides_the_name_at_once(self) -> None:
        memory = Memory()
        entry: Dict[str, Any] = {}
        label = identity_names.stable_label(self.KIND, "id-1")
        remember(entry, KEY, [root(), self.person(False), node("p1", USER)], {USER}, DAY1, memory)
        name = file_name(KEY, USER)
        self.assertIn("ada.lovelace", memory.kinds[name])

        (shown, _) = carry_forward(entry, KEY, [root()], {USER}, DAY2, memory).nodes
        self.assertEqual(shown.name, "ada.lovelace")
        self.assertIn("ada.lovelace", memory.kinds[name])

        carried = carry_forward(entry, KEY, [root()], {USER}, DAY2, memory, hidden=True).nodes
        self.assertEqual([n.name for n in carried], [label, "P1"])
        # The name is no longer at rest either, and the file is still the one the state knows.
        self.assertNotIn("lovelace", memory.kinds[name])
        self.assertNotIn("lovelace", json.dumps(entry))
        again = carry_forward(entry, KEY, [root()], {USER}, DAY9, memory, hidden=True)
        self.assertEqual(([n.name for n in again.nodes], again.lost), ([label, "P1"], {}))
        # Switched back, nothing knows the name any more: the label stays until a read.
        back = carry_forward(entry, KEY, [root()], {USER}, DAY9, memory).nodes
        self.assertEqual(back[0].name, label)

    def test_with_names_hidden_the_label_is_what_is_kept(self) -> None:
        memory = Memory()
        entry: Dict[str, Any] = {}
        remember(entry, KEY, [root(), self.person(True)], {USER}, DAY1, memory)
        self.assertNotIn("lovelace", memory.kinds[file_name(KEY, USER)])
        (carried,) = carry_forward(entry, KEY, [root()], {USER}, DAY2, memory, hidden=True).nodes
        self.assertEqual(carried.name, identity_names.stable_label(self.KIND, "id-1"))
        # The key is still where the rename in place reads it.
        self.assertEqual(
            identity_names.description_key(carried.description),
            identity_names.identity_key("id-1"),
        )

    def test_a_label_that_cannot_be_kept_carries_nobody_under_a_name(self) -> None:
        memory = Memory()
        entry: Dict[str, Any] = {}
        remember(entry, KEY, [root(), self.person(False)], {USER}, DAY1, memory)
        with patch.object(memory, "save_carried_kind", side_effect=IntegrationError("full")):
            carry = carry_forward(entry, KEY, [root()], {USER}, DAY2, memory, hidden=True)
        self.assertEqual((carry.nodes, carry.lost), ([], {USER: "2026-12-01"}))


def identity_fields() -> List[str]:
    """Every field name an identity source's attribute module states, of every
    source this checkout has."""
    pattern = re.compile(r"^(identity|aws_iam|entra|oci_identity)_[a-z0-9_]+$")
    found: Set[str] = set()

    def walk(value: object) -> None:
        if isinstance(value, str):
            if pattern.match(value):
                found.add(value)
        elif isinstance(value, dict):
            for key, item in cast(Dict[object, object], value).items():
                walk(key)
                walk(item)
        elif isinstance(value, (list, tuple, set, frozenset)):
            for item in cast(Collection[object], value):
                walk(item)

    for module in ("identity", "aws_iam", "entra", "oci_identity"):
        try:
            loaded = importlib.import_module(f"ardoq_sync.{module}_attributes")
        except ImportError:
            continue
        for name, value in vars(loaded).items():
            if not name.startswith("__"):
                walk(value)
    return sorted(found)


class TestFaithfulStore(unittest.TestCase):
    """Through the real store: a field named for a credential holds metadata, and
    comes back as it was kept, while the run's state is still redacted."""

    def setUp(self) -> None:
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, True)
        self.store = DatabricksStore(self.base, f"{self.base}/state.json")

    def test_every_identity_field_of_every_source_comes_back_as_it_was_kept(self) -> None:
        fields = identity_fields()
        named = (
            "identity_credentials",
            "identity_expired_credentials",
            "aws_iam_unused_credentials",
        )
        for name in named:
            self.assertIn(name, fields)
        self.assertGreater(len(fields), 30)
        values: Dict[str, Any] = {}
        for index, name in enumerate(fields):
            values[name] = [
                f"key {index}: created 2026-01-0{index % 9 + 1}",
                {"secret": f"kind {index}", "password": index},
            ]
        # The redaction the state and Bronze go through does replace some of them.
        redacted = redact_sensitive_fields({"extra_fields": dict(values)})["extra_fields"]
        replaced = sorted(name for name in fields if redacted[name] != values[name])
        for name in named:
            self.assertIn(name, replaced)

        entry: Dict[str, Any] = {}
        kept = node("p1", POLICY, **values)
        self.assertEqual(remember(entry, KEY, [root(), kept], {POLICY}, DAY1, self.store), [])
        self.store.save_state({UNREAD_STATE_KEY: {KEY: entry}})
        loaded = self.store.load_state()[UNREAD_STATE_KEY][KEY]
        carry = carry_forward(loaded, KEY, [root()], {POLICY}, DAY2, self.store)
        self.assertEqual(carry.lost, {})
        (carried,) = carry.nodes
        for name in fields:
            with self.subTest(field=name):
                self.assertEqual(carried.extra_fields[name], values[name])
        self.assertNotIn(REDACTED, json.dumps(dataclasses.asdict(carried)))

    def test_a_kind_is_kept_in_a_file_of_its_own_and_removed_with_it(self) -> None:
        name = file_name(KEY, POLICY)
        self.assertIsNone(self.store.load_carried_kind(name))
        self.store.save_carried_kind(name, "[1]")
        self.assertEqual(self.store.load_carried_kind(name), "[1]")
        self.assertNotEqual(
            self.store._raw.carried_kind_path(name), self.store._raw.carried_kind_path(name.lower())
        )
        self.store.delete_carried_kind(name)
        self.store.delete_carried_kind(name)
        self.assertIsNone(self.store.load_carried_kind(name))
        with patch.object(raw_files, "MAX_RAW_SOURCE_BYTES", 8):
            with self.assertRaises(IntegrationError):
                self.store.save_carried_kind(name, "x" * 9)
            self.store.save_carried_kind(name, "x" * 8)
        with patch.object(raw_files, "MAX_RAW_SOURCE_BYTES", 4):
            with self.assertRaises(IntegrationError):
                self.store.load_carried_kind(name)

    def test_bronze_is_read_back_as_it_is_held(self) -> None:
        self.assertIsNone(self.store.read_source_raw("X_tree"))
        self.store.write_source_raw("X_tree", [{"id": "a", "identity_credentials": "2 keys"}])
        self.assertEqual(
            self.store.read_source_raw("X_tree"), [{"id": "a", "identity_credentials": REDACTED}]
        )
        self.store.write_source_raw("Y_tree", {"not": "a list"})
        self.assertIsNone(self.store.read_source_raw("Y_tree"))
        with open(f"{self.base}/z_tree_raw.json", "w", encoding="utf-8") as handle:
            handle.write("{")
        with self.assertRaises(IntegrationError):
            self.store.read_source_raw("Z_tree")

    def test_the_copy_read_back_has_the_digest_of_the_one_written(self) -> None:
        # The store replaces values on writing; none of them is one the
        # digest reads, or no copy would ever be told for the last one.
        records: List[Any] = [
            {"id": "east", "parent_id": None, "name": "East", "resource_type": "Tenant"},
            {
                "id": "pe",
                "parent_id": "east",
                "name": "PE",
                "resource_type": POLICY,
                "identity_credentials": "2 keys",
                "extra_fields": {NOT_READ_SINCE_FIELD: "2026-11-30", "password": "x"},
            },
        ]
        self.store.write_source_raw("X_tree", records)
        held = self.store.read_source_raw("X_tree")
        self.assertNotEqual(held, records)
        self.assertEqual(copy_digest(held), copy_digest(records))
        # And the digest itself comes back from the run's state as it was kept.
        digest = copy_digest(records)
        self.store.save_state({TREE_COPY_STATE_KEY: {KEY: digest}})
        self.assertEqual(self.store.load_state()[TREE_COPY_STATE_KEY], {KEY: digest})


class TestScopes(unittest.TestCase):
    """A kind a source could not list under some of its trees' roots alone."""

    def test_what_a_connector_states_by_root_is_read_and_anything_else_is_nothing(self) -> None:
        stated = {"east": frozenset({POLICY}), "west": [APP, 3, ""], "": {POLICY}, 4: {POLICY}}
        self.assertEqual(
            kinds_by_root(stated), {"east": frozenset({POLICY}), "west": frozenset({APP})}
        )
        nothings: List[Any] = [None, (), [("east", {POLICY})], "east", {"east": POLICY}]
        for nothing in nothings:
            self.assertEqual(kinds_by_root(nothing), {})

    def test_a_kind_named_for_the_whole_source_is_unread_everywhere(self) -> None:
        by_root = {"east": {POLICY, USER}, "west": {USER}}
        self.assertEqual(stated_unread((), ()), (frozenset(), {}))
        self.assertEqual(stated_unread({APP}, None), (frozenset({APP}), {}))
        kinds, scopes = stated_unread({POLICY}, by_root)
        self.assertEqual(kinds, {POLICY, USER})
        self.assertEqual(scopes, {USER: {"east", "west"}})

    def test_the_root_above_a_node_is_found_or_is_not_known(self) -> None:
        parents = {"root": None, "a": "root", "b": "a", "lost": "gone", "x": "y", "y": "x"}
        self.assertEqual([root_of(i, parents) for i in ("root", "b")], ["root", "root"])
        for unknown in ("lost", "x", "missing", None, 3):
            self.assertIsNone(root_of(unknown, parents))

    def test_a_kind_is_unread_under_the_roots_named_and_wherever_nothing_says(self) -> None:
        scopes = {POLICY: {"east"}}
        self.assertTrue(in_scope(POLICY, "east", scopes))
        self.assertFalse(in_scope(POLICY, "west", scopes))
        self.assertTrue(in_scope(POLICY, None, scopes))
        self.assertTrue(in_scope(APP, "west", scopes))
        self.assertTrue(in_scope(POLICY, "west", None))
        # A root this run did not read was not listed whole, whatever is named.
        self.assertFalse(in_scope(POLICY, "west", scopes, {"east", "west"}))
        self.assertTrue(in_scope(POLICY, "west", scopes, {"east"}))
        self.assertTrue(in_scope(POLICY, "east", scopes, {"east", "west"}))

    BRONZE: List[Any] = [
        {"id": "east", "parent_id": None, "name": "East", "resource_type": "Tenant"},
        {"id": "west", "parent_id": None, "name": "West", "resource_type": "Tenant"},
        {"id": "south", "parent_id": None, "name": "South", "resource_type": "Tenant"},
        {"id": "pe", "parent_id": "east", "name": "PE", "resource_type": POLICY},
        {"id": "pw", "parent_id": "west", "name": "PW", "resource_type": POLICY},
        {"id": "ps", "parent_id": "south", "name": "PS", "resource_type": POLICY},
        # One name under two roots, one of them unread: which one Ardoq holds
        # under that name cannot be told.
        {"id": "se", "parent_id": "east", "name": "Shared", "resource_type": POLICY},
        {"id": "sw", "parent_id": "west", "name": "Shared", "resource_type": POLICY},
        {"id": "adrift", "parent_id": "gone", "name": "Adrift", "resource_type": POLICY},
        {"id": "aw", "parent_id": "west", "name": "AW", "resource_type": APP},
        {"id": "odd", "parent_id": "west", "name": 3, "resource_type": POLICY},
        "text",
    ]

    def test_only_what_the_last_copy_places_under_a_root_listed_whole_may_go(self) -> None:
        scopes = {POLICY: {"east"}}
        # The south was not read this run: nothing says its policies were listed.
        listed = listed_whole(self.BRONZE, scopes, {"east", "west"})
        # A name an unread root shares is spared under every root: which of
        # the two Ardoq holds under it cannot be told.
        self.assertEqual(listed, {POLICY: {"PW": "west"}})
        self.assertEqual(
            listed_whole(self.BRONZE, scopes, {"east", "west", "south"})[POLICY],
            {"PW": "west", "PS": "south"},
        )
        # A record kept as found gone stood where it says, as one read did.
        found = {"extra_fields": {FOUND_GONE_FIELD: "2026-11-30"}}
        moved = [{**r, **found} if r.get("id") == "pw" else r for r in self.BRONZE[:-1]]
        self.assertEqual(listed_whole(moved, scopes, {"east", "west"}), listed)
        nothings: List[Any] = [None, "x", [], [{"id": "pw"}], {"id": "pw"}]
        for nothing in nothings:
            self.assertEqual(listed_whole(nothing, scopes, {"east", "west"}), {POLICY: {}})

    def test_what_a_run_found_gone_is_remembered_while_its_root_lists_whole(self) -> None:
        scopes = {POLICY: {"east"}}
        entry: Dict[str, Any] = {"kinds": {POLICY: {}}}
        listed = listed_whole(self.BRONZE, scopes, {"east", "west"}, entry)
        remember_gone(entry, listed, {POLICY: ["PW", "Unknown"], APP: ["AW"]})
        self.assertEqual(entry["kinds"][POLICY][LISTED_GONE], {"PW": "west"})
        # The next copy holds it no longer; the state still places it.
        after = [record for record in self.BRONZE[:3]]
        self.assertEqual(listed_whole(after, scopes, {"east", "west"}), {POLICY: {}})
        self.assertEqual(
            listed_whole(after, scopes, {"east", "west"}, entry), {POLICY: {"PW": "west"}}
        )
        # Not once its root is unread too, was not read, or a component of the
        # name stands under an unread root.
        self.assertEqual(
            listed_whole(after, {POLICY: {"east", "west"}}, {"east", "west"}, entry), {POLICY: {}}
        )
        self.assertEqual(listed_whole(after, scopes, {"east"}, entry), {POLICY: {}})
        again = [*after, {"id": "x", "parent_id": "east", "name": "PW", "resource_type": POLICY}]
        self.assertEqual(listed_whole(again, scopes, {"east", "west"}, entry), {POLICY: {}})
        # Back in the tree or deleted, it is found no more and is forgotten;
        # and a kind that is read everywhere again keeps nothing of it.
        remember_gone(entry, listed, {})
        self.assertNotIn(LISTED_GONE, entry["kinds"][POLICY])
        remember_gone(entry, listed, {POLICY: ["PW"]})
        settle(entry, KEY, {POLICY}, set(), Memory())
        self.assertNotIn(LISTED_GONE, entry["kinds"][POLICY])

    def two_roots(self) -> List[ResourceNode]:
        east, west = root(), root()
        east.id, west.id = "east", "west"
        return [east, west, node("pe", POLICY, "east"), node("pw", POLICY, "west")]

    def test_a_kind_is_carried_but_for_what_may_be_taken_for_gone(self) -> None:
        memory, entry = Memory(), dict[str, Any]()
        tree = self.two_roots()
        self.assertEqual(remember(entry, KEY, tree, {POLICY}, DAY1, memory), [])
        read = tree[:2]
        gone = {POLICY: {tree[3].name: "west"}}
        carried = carry_forward(entry, KEY, read, {POLICY}, DAY2, memory, False, gone)
        self.assertEqual([n.id for n in carried.nodes], ["pe"])
        self.assertEqual(entry["kinds"][POLICY]["count"], 1)
        everywhere = carry_forward(entry, KEY, read, {POLICY}, DAY2, memory)
        self.assertEqual([n.id for n in everywhere.nodes], ["pe", "pw"])
        # Nothing may be taken for gone: every node is carried, as with a
        # last copy that is not to be trusted.
        spared = carry_forward(entry, KEY, read, {POLICY}, DAY2, memory, False, {POLICY: {}})
        self.assertEqual([n.id for n in spared.nodes], ["pe", "pw"])

    def test_bronze_keeps_exactly_what_ardoq_spares(self) -> None:
        # Ardoq spares every component whose name is not among those that may
        # be taken for gone; Bronze must keep the same, or the two disagree.
        scopes = {POLICY: {"east"}}
        every = {"PE", "PW", "PS", "Shared", "Adrift", 3}
        for roots in ({"east"}, {"east", "west"}, {"east", "west", "south"}):
            gone = listed_whole(self.BRONZE, scopes, roots)
            kept, altered = lost_records(self.BRONZE, {POLICY: ""}, gone)
            self.assertEqual({r["name"] for r in kept}, every - set(gone[POLICY]), roots)
            self.assertEqual(altered, set())
            # Kept as found gone, what Ardoq marks stays too, and says so.
            kept, _ = lost_records(self.BRONZE, {POLICY: ""}, gone, FoundGone("2026-12-02"))
            self.assertEqual({r["name"] for r in kept}, every, roots)
            self.assertEqual(
                {r["name"] for r in kept if is_found_gone(r)}, set(gone[POLICY]), roots
            )
        gone = listed_whole(self.BRONZE, scopes, {"east", "west"})
        kept, _ = lost_records(self.BRONZE, {POLICY: ""}, gone)
        # Both of a name shared with an unread root stay, and the one whose
        # root is not known.
        self.assertEqual([r["id"] for r in kept], ["pe", "ps", "se", "sw", "adrift", "odd"])
        # A copy that is not to be trusted names nothing, and all is kept.
        kept, _ = lost_records(self.BRONZE, {POLICY: ""}, listed_whole(None, scopes, {"east"}))
        self.assertEqual({r["name"] for r in kept}, every)
        kept, _ = lost_records(self.BRONZE, {POLICY: ""})
        self.assertEqual({r["name"] for r in kept}, every)

    def test_a_record_found_gone_stays_while_the_sync_vouches_for_it(self) -> None:
        scopes = {POLICY: {"east"}}
        lost = {POLICY: "2026-11-01"}
        gone = listed_whole(self.BRONZE, scopes, {"east", "west"})
        kept, _ = lost_records(self.BRONZE, lost, gone, FoundGone("2026-12-02"))
        found = next(r for r in kept if r["id"] == "pw")
        # Found gone this run: kept as it was read, saying since when.
        self.assertEqual(found["extra_fields"], {FOUND_GONE_FIELD: "2026-12-02"})
        self.assertNotIn("description", found)
        self.assertEqual(found_gone_names(kept), {POLICY: ["PW"]})
        self.assertEqual(found_gone_names([found, "text", {**found, "name": 3}]), {POLICY: ["PW"]})
        later: List[Any] = [*self.BRONZE[:3], found]
        vouched = FoundGone("2026-12-05", kept={POLICY: {"PW"}})
        # The west unread this time: nothing is placed, and the record stays
        # as it was found, while the sync vouches for it; placed again, too.
        choices: List[Optional[Mapping[str, Collection[str]]]] = [
            {POLICY: {}},
            {POLICY: {"PW": "west"}},
            None,
        ]
        for placed in choices:
            self.assertEqual(lost_records(later, lost, placed, vouched), ([found], set()))
        # A run that may delete nothing keeps none anew: the record goes, as
        # it did before records were kept so; one vouched for stays.
        quiet, _ = lost_records(self.BRONZE, lost, gone, FoundGone("2026-12-02", anew=False))
        self.assertEqual(quiet, [r for r in kept if r["id"] != "pw"])
        still = FoundGone("2026-12-05", kept={POLICY: {"PW"}}, anew=False)
        self.assertEqual(lost_records(later, lost, gone, still), ([found], set()))
        # Not vouched for, it is kept as not read, as any other record is.
        for nobody in (FoundGone("2026-12-05"), None):
            again, _ = lost_records(later, lost, {POLICY: {}}, nobody)
            self.assertEqual([is_found_gone(r) for r in again], [False])
            self.assertEqual(again[0]["extra_fields"], {NOT_READ_SINCE_FIELD: "2026-11-01"})
            self.assertEqual(again[0]["description"], not_read_line("2026-11-01"))
        # A tree that states its name again under its root, or an Ardoq
        # that holds it no more, takes it; the name under another root or of
        # another kind takes nothing.
        taken = [
            FoundGone("2026-12-05", stated={POLICY: {"PW": {"west"}}}, kept={POLICY: {"PW"}}),
            FoundGone("2026-12-05", kept={POLICY: {"PW"}}, deleted={POLICY: {"PW"}}),
        ]
        for done in taken:
            self.assertEqual(lost_records(later, lost, {POLICY: {}}, done), ([], set()))
        others = [
            FoundGone("2026-12-05", stated={APP: {"PW": {"west"}}}, kept={POLICY: {"PW"}}),
            FoundGone("2026-12-05", stated={POLICY: {"PW": {"east"}}}, kept={POLICY: {"PW"}}),
            # A component of another kind deleted under the name takes nothing.
            FoundGone("2026-12-05", kept={POLICY: {"PW"}}, deleted={APP: {"PW"}}),
        ]
        for other in others:
            self.assertEqual(lost_records(later, lost, {POLICY: {}}, other), ([found], set()))
        # Where a record's root cannot be told, its name anywhere takes it.
        adrift: List[Any] = [{**found, "parent_id": "gone"}]
        back = FoundGone("2026-12-05", stated={POLICY: {"PW": {"east"}}}, kept={POLICY: {"PW"}})
        self.assertEqual(lost_records(adrift, lost, {POLICY: {}}, back), ([], set()))
        self.assertEqual(
            stated_roots([*self.BRONZE, {"id": "x", "parent_id": "gone", "name": "X"}]),
            {
                "Tenant": {"East": {"east"}, "West": {"west"}, "South": {"south"}},
                POLICY: {
                    "PE": {"east"},
                    "PW": {"west"},
                    "PS": {"south"},
                    "Shared": {"east", "west"},
                },
                APP: {"AW": {"west"}},
            },
        )
        # Without a word on what was found gone, a placed record goes, as
        # it always did.
        self.assertNotIn("pw", [r["id"] for r in lost_records(self.BRONZE, lost, gone)[0]])

    def test_a_replaced_value_holds_back_only_what_the_canonical_model_reads(self) -> None:
        record = {"id": "pw", "parent_id": "west", "name": "PW", "resource_type": POLICY}
        held: List[Any] = [*self.BRONZE[:3], {**record, "token": REDACTED}]
        gone = {POLICY: {"PW": "west"}}
        # A record kept as found gone is read by nothing downstream.
        kept, altered = lost_records(held, {POLICY: ""}, gone, FoundGone("2026-12-02"))
        self.assertEqual(([r["id"] for r in kept], altered), (["pw"], set()))
        self.assertEqual(lost_records(held, {POLICY: ""}, gone), ([], set()))
        # Kept as not read, it would reach the canonical model: held back.
        later: List[Any] = [*self.BRONZE[:3], kept[0]]
        self.assertEqual(
            lost_records(later, {POLICY: ""}, {POLICY: {}}, FoundGone("d")), ([], {POLICY})
        )

    def test_the_roots_a_connector_names_whatever_it_read_under_them(self) -> None:
        named: Dict[object, Collection[str]] = {
            "east": frozenset(),
            "west": {POLICY},
            "": {POLICY},
            3: {POLICY},
        }
        self.assertEqual(named_roots(named), {"east", "west"})
        nothings: List[Any] = [None, (), ["east"], "east"]
        for nothing in nothings:
            self.assertEqual(named_roots(nothing), frozenset())

    def test_a_record_kept_from_an_earlier_read_places_nothing(self) -> None:
        scopes = {POLICY: {"east"}}
        kept_before = {
            "id": "old",
            "parent_id": "west",
            "name": "Old",
            "resource_type": POLICY,
            "extra_fields": {NOT_READ_SINCE_FIELD: "2026-11-30"},
        }
        listed = listed_whole([*self.BRONZE, kept_before], scopes, {"east", "west"})
        self.assertEqual(listed, {POLICY: {"PW": "west"}})
        # And a name it shares is spared with it.
        shared = dict(kept_before, id="old2", name="PW")
        listed = listed_whole([*self.BRONZE, shared], scopes, {"east", "west"})
        self.assertEqual(listed, {POLICY: {}})

    def test_the_digest_of_a_copy_tells_one_copy_from_another(self) -> None:
        records: List[Dict[str, Any]] = [
            cast(Dict[str, Any], r) for r in self.BRONZE if isinstance(r, dict)
        ]
        digest = copy_digest(records)
        self.assertEqual(copy_digest(list(reversed(records))), digest)
        self.assertEqual(copy_digest(json.loads(json.dumps(records))), digest)
        moved: List[Dict[str, Any]] = [
            dict(r, parent_id="east") if r["id"] == "pw" else r for r in records
        ]
        renamed: List[Dict[str, Any]] = [
            dict(r, name="Other") if r["id"] == "pw" else r for r in records
        ]
        said: List[Dict[str, Any]] = [
            dict(r, extra_fields={NOT_READ_SINCE_FIELD: "unknown"}) if r["id"] == "pw" else r
            for r in records
        ]
        others: List[Any] = [moved, renamed, said, records[1:], [], None, "x"]
        digests = {copy_digest(other) for other in others}
        self.assertNotIn(digest, digests)
        self.assertEqual(len(digest or ""), 64)

    def test_the_digest_reads_no_two_values_alike(self) -> None:
        base: Dict[str, Any] = {"id": "a", "parent_id": "r", "name": "A", "resource_type": "K"}
        pairs: List[Any] = [
            # A missing parent and one named for it; a number and its digits.
            ({"parent_id": None}, {"parent_id": "None"}),
            ({"id": 5}, {"id": "5"}),
            ({"name": True}, {"name": "True"}),
            # Where one value ends and the next begins.
            ({"id": 'a","b', "parent_id": "c"}, {"id": "a", "parent_id": 'b","c'}),
            ({"extra_fields": {NOT_READ_SINCE_FIELD: "x"}}, {"extra_fields": {}}),
            ({"extra_fields": {FOUND_GONE_FIELD: "x"}}, {"extra_fields": {}}),
        ]
        for one, other in pairs:
            with self.subTest(one=one):
                self.assertNotEqual(
                    copy_digest([{**base, **one}]), copy_digest([{**base, **other}])
                )
        # What places nothing does not count.
        self.assertEqual(
            copy_digest([{**base, "description": "x", "extra_fields": {"y": 1}}]),
            copy_digest([base]),
        )

    def test_a_copy_that_cannot_say_where_its_records_stand_has_no_digest(self) -> None:
        root: Dict[str, Any] = {"id": "r", "parent_id": None, "name": "R", "resource_type": "Root"}
        here: Dict[str, Any] = {"id": "a", "parent_id": "r", "name": "A", "resource_type": "K"}
        there = {**here, "parent_id": "x"}
        # An id twice: which record is meant would depend on their order.
        self.assertIsNone(copy_digest([root, here, there]))
        self.assertIsNone(copy_digest([root, there, here]))
        self.assertIsNone(copy_digest([root, here, here]))
        # Something that is not a record.
        self.assertIsNone(copy_digest([root, "text"]))
        self.assertIsNotNone(copy_digest([root, here]))
        self.assertEqual(copy_digest(None), copy_digest([]))

    def test_what_earlier_runs_found_gone_can_be_dropped(self) -> None:
        entry: Dict[str, Any] = {"kinds": {POLICY: {LISTED_GONE: {"PW": "west"}}, APP: {}}}
        forget_gone(entry)
        self.assertEqual(entry, {"kinds": {POLICY: {}, APP: {}}})
        forget_gone({})
        forget_gone({"kinds": "odd"})


class TestLostRecords(unittest.TestCase):
    def test_what_bronze_last_held_of_a_lost_kind_is_kept_and_says_so(self) -> None:
        marked: Dict[str, Any] = {
            "id": "p2",
            "resource_type": POLICY,
            "description": f"A Policy.\n{not_read_line('2026-11-30')}",
            "extra_fields": {NOT_READ_SINCE_FIELD: "2026-11-30"},
        }
        unmarked: Dict[str, Any] = {
            "id": "p1",
            "resource_type": POLICY,
            "description": "A Policy.",
            "extra_fields": {},
        }
        previous: List[Any] = [
            {"id": "app", "resource_type": APP, "description": "An App.", "extra_fields": {}},
            unmarked,
            marked,
            "text",
            {"id": "odd", "resource_type": 3},
        ]
        kept, altered = lost_records(previous, {POLICY: ""})
        self.assertEqual(([r["id"] for r in kept], altered), (["p1", "p2"], set()))
        self.assertEqual(kept[0]["extra_fields"][NOT_READ_SINCE_FIELD], "unknown")
        self.assertEqual(kept[0]["description"], f"A Policy.\n{UNKNOWN_LINE}")
        # One that already says since when goes on saying it, once.
        self.assertEqual(kept[1]["extra_fields"][NOT_READ_SINCE_FIELD], "2026-11-30")
        self.assertEqual(kept[1]["description"], marked["description"])
        self.assertNotIn(NOT_READ_SINCE_FIELD, unmarked["extra_fields"])
        known, _ = lost_records(previous, {POLICY: "2026-12-01"})
        self.assertEqual(known[0]["extra_fields"][NOT_READ_SINCE_FIELD], "2026-12-01")
        nothings: List[Any] = [None, "x", {"id": "p1"}, []]
        for nothing in nothings:
            self.assertEqual(lost_records(nothing, {POLICY: ""}), ([], set()))

    def test_a_record_bronze_replaced_a_value_of_is_not_kept_as_the_source_s(self) -> None:
        previous: List[Any] = [
            {"id": "p1", "resource_type": POLICY, "extra_fields": {}},
            {
                "id": "p2",
                "resource_type": POLICY,
                "extra_fields": {"identity_credentials": REDACTED},
            },
            {"id": "a1", "resource_type": APP, "extra_fields": {}},
        ]
        kept, altered = lost_records(previous, {POLICY: "", APP: ""})
        self.assertEqual(([r["id"] for r in kept], altered), (["a1"], {POLICY}))

    def test_a_record_this_run_read_again_is_of_no_account(self) -> None:
        previous: List[Any] = [
            {"id": "p1", "resource_type": POLICY, "extra_fields": {}},
            {
                "id": "p2",
                "resource_type": POLICY,
                "extra_fields": {"identity_credentials": REDACTED},
            },
            {"id": ["not", "an", "id"], "resource_type": POLICY, "extra_fields": {}},
        ]
        # p2 was read again, so the value Bronze replaced in its last record holds
        # nothing back, and that record is not kept beside this run's.
        kept, altered = lost_records(previous, {POLICY: ""}, read={"p2"})
        self.assertEqual(([r["id"] for r in kept], altered), (["p1", ["not", "an", "id"]], set()))
        kept, altered = lost_records(previous, {POLICY: ""}, read={"p1", "p2"})
        self.assertEqual(len(kept), 1)

    def test_a_record_of_a_lost_kind_in_another_case_is_kept(self) -> None:
        previous: List[Any] = [
            {"id": "d1", "resource_type": "microsoft.compute/disks", "extra_fields": {}},
            {"id": "d2", "resource_type": "MICROSOFT.COMPUTE/DISKS", "extra_fields": {}},
            {"id": "v1", "resource_type": "microsoft.compute/virtualmachines"},
        ]
        lost = {"Microsoft.Compute/Disks": "2026-11-30"}
        kept, altered = lost_records(previous, lost, fold=True)
        self.assertEqual(([r["id"] for r in kept], altered), (["d1", "d2"], set()))
        self.assertEqual(kept[0]["extra_fields"][NOT_READ_SINCE_FIELD], "2026-11-30")
        # For any other source, a type in another case is another type.
        self.assertEqual(lost_records(previous, lost), ([], set()))
        # A replaced value holds back the kind as the source names it.
        previous[1]["extra_fields"] = {"identity_credentials": REDACTED}
        kept, altered = lost_records(previous, {"Microsoft.Compute/Disks": ""}, fold=True)
        self.assertEqual((kept, altered), ([], {"Microsoft.Compute/Disks"}))

    def test_records_of_two_kinds_that_differ_in_case_alone_are_apart(self) -> None:
        previous: List[Any] = [
            {"id": "u1", "name": "u1", "resource_type": "Policy"},
            {"id": "l1", "name": "l1", "resource_type": "policy"},
            {"id": "l2", "name": "l2", "resource_type": "policy", "extra_fields": {"k": REDACTED}},
        ]
        kept, altered = lost_records(previous, {"Policy": ""})
        self.assertEqual(([r["id"] for r in kept], altered), (["u1"], set()))
        # A value Bronze replaced in one holds back that kind alone.
        kept, altered = lost_records(previous, {"Policy": "", "policy": ""})
        self.assertEqual(([r["id"] for r in kept], altered), (["u1"], {"policy"}))

    def test_the_line_goes_before_the_provenance_and_is_written_once(self) -> None:
        key_line = f"{identity_names.KEY_LABEL}: {identity_names.identity_key('id-1')}"
        held = f"Cloud user\n{key_line}\n\nSource: {SOURCE} | Type: {USER}"
        marked = marked_description(held, UNKNOWN_LINE)
        self.assertEqual(
            marked, f"Cloud user\n{key_line}\n{UNKNOWN_LINE}\n\nSource: {SOURCE} | Type: {USER}"
        )
        self.assertEqual((owner_of(marked), resource_type_of(marked)), (SOURCE, USER))
        self.assertEqual(
            identity_names.description_key(marked), identity_names.identity_key("id-1")
        )
        self.assertEqual(marked_description(marked, UNKNOWN_LINE), marked)
        # A day that becomes known replaces the line.
        dated = marked_description(marked, not_read_line("2026-12-01"))
        self.assertEqual(dated.count("Not read since"), 1)
        self.assertIn("Not read since 2026-12-01", dated)
        self.assertEqual(marked_description(None, UNKNOWN_LINE), UNKNOWN_LINE)
        self.assertIn("an unknown date", not_read_line("unknown"))


class TestKeptNodes(unittest.TestCase):
    """The kept records that something in another workspace, or a look-up, hangs on."""

    def record(self, node_id: str, **changes: Any) -> Dict[str, Any]:
        return {**dataclasses.asdict(node(node_id, APP)), **changes}

    def test_what_names_software_a_weakness_a_resource_or_an_owner_is_kept(self) -> None:
        naming: Dict[str, Dict[str, Any]] = {
            "software": {"technologies": [{"name": "nginx"}]},
            "weakness": {"known_vulnerabilities": ["CVE-2026-0001"]},
            "resource": {"extra_fields": {"runtime_bindings": ["aws|i-1"]}},
            "serial": {"extra_fields": {"serial_number": "S1"}},
            "application": {"extra_fields": {DOG_TAG_APM_FIELD: "APM00001"}},
            "applications": {"extra_fields": {DOG_TAG_APM_ALL_FIELD: ["APM00001"]}},
            "product": {"extra_fields": {DOG_TAG_TRMP_FIELD: "TRMP00001"}},
            "products": {"extra_fields": {DOG_TAG_TRMP_ALL_FIELD: ["TRMP00001"]}},
        }
        records = [self.record(name, **changes) for name, changes in naming.items()]
        self.assertEqual([n.id for n in kept_nodes(records)], list(naming))
        self.assertEqual(kept_nodes([self.record("none"), "no record"]), [])

    def test_one_found_gone_is_not_kept(self) -> None:
        fields = {"serial_number": "S1", FOUND_GONE_FIELD: "2026-12-01"}
        self.assertEqual(kept_nodes([self.record("gone", extra_fields=fields)]), [])


class OptionalStub(TreeStub):
    """A source with a kind it lists only where it is allowed to."""

    def __init__(
        self,
        tree: List[ResourceNode],
        unread: Sequence[str] = (),
        fold: bool = False,
        optional: Sequence[str] = (POLICY,),
    ) -> None:
        super().__init__(tree, SOURCE, workspace=WS)
        self._report = dataclasses.replace(
            self._report, optional_resource_types=frozenset(optional)
        )
        self._report = dataclasses.replace(
            self._report, unread_resource_types=frozenset(unread), case_insensitive_types=fold
        )


class TestEveryTypeUnread(unittest.TestCase):
    """A read that holds something of no type: the run takes every type the
    source holds for unread."""

    def setUp(self) -> None:
        self.state = MagicMock(orphan_marks={}, flags=FakeFlags(), unread_kinds={})
        self.state.store.read_source_raw.return_value = [
            {"resource_type": "Disk"},
            {"resource_type": ""},
            {"resource_type": 7},
            "not a record",
        ]
        self.gaps = TreeGaps(self.state)
        self.connector = TreeStub([], SOURCE, workspace=WS)
        owned: Any = ("Peers",)
        self.connector.report = ReadReport(
            unread_resource_types=frozenset({APP}),
            unread_resource_types_by_root={"root": frozenset({POLICY})},
            owned_reference_types=owned,
            untyped_resources=2,
        )

    def report(self, **changes: Any) -> None:
        """Changes what the connector reports of its read."""
        self.connector.report = dataclasses.replace(self.connector.report, **changes)

    def test_every_type_of_the_tree_and_of_its_last_copy_is_unread_everywhere(self) -> None:
        self.gaps.hold_every_type(
            self.connector, [root(), node("p1", POLICY), node("x", ""), node("d", "DISK")], DAY1
        )
        self.assertTrue(self.gaps.holds_every_type(SOURCE))
        self.assertEqual(
            self.gaps.stated(self.connector), ({APP, POLICY, "Tenant", "Disk", "DISK"}, {})
        )
        self.state.store.read_source_raw.assert_called_once_with(f"{SOURCE}_tree")
        # The state says so once, naming the kinds unread for that alone.
        held = self.state.unread_kinds[KEY]["held"]
        self.assertEqual(
            held,
            {
                "since": DAY1.isoformat(),
                "untyped": 2,
                "kinds": ["DISK", "Disk", "Tenant"],
                "folded": False,
                "count": 0,
            },
        )
        entry = self.state.unread_kinds[KEY]
        self.assertEqual([held_only(entry, k) for k in ("Disk", "disk", APP)], [True, False, False])
        # A source that names its types in no set case: a kind it names itself
        # in another case is not held for the hold alone, and the rest are in any case.
        self.report(case_insensitive_types=True)
        self.gaps.hold_every_type(
            self.connector, [root(), node("a", "app"), node("d", "DISK")], DAY1
        )
        self.assertEqual(
            (entry["held"]["kinds"], entry["held"]["folded"]), (["DISK", "Disk", "Tenant"], True)
        )
        self.assertEqual(
            [held_only(entry, k) for k in ("disk", "TENANT", "APP")], [True, True, False]
        )
        self.report(case_insensitive_types=False)
        # Since when is kept while reads go on holding something of no type.
        self.report(untyped_resources=1)
        self.gaps.hold_every_type(self.connector, [root()], DAY2)
        self.assertEqual(self.state.unread_kinds[KEY]["held"]["since"], DAY1.isoformat())
        self.assertEqual(self.state.unread_kinds[KEY]["held"]["untyped"], 1)
        # The next read that names every type clears it, and the state with it.
        for nothing in (0, -1, True, "1", None):
            self.report(untyped_resources=nothing)
            self.gaps.hold_every_type(self.connector, [root()], DAY2)
            self.assertFalse(self.gaps.holds_every_type(SOURCE))
        self.assertEqual(self.gaps.stated(self.connector), ({APP, POLICY}, {POLICY: {"root"}}))
        self.assertEqual(self.state.unread_kinds, {})
        # A state that holds more of the source keeps it.
        self.state.unread_kinds[KEY] = {"held": {}, "kinds": {APP: {}}}
        self.gaps.hold_every_type(self.connector, [root()], DAY2)
        self.assertEqual(self.state.unread_kinds, {KEY: {"kinds": {APP: {}}}})
        # Nor does a new run start with it held.
        self.report(untyped_resources=1)
        self.gaps.hold_every_type(self.connector, [root()], DAY2)
        self.gaps.start_run()
        self.assertFalse(self.gaps.holds_every_type(SOURCE))

    def test_a_last_copy_that_cannot_be_read_leaves_the_types_of_the_tree(self) -> None:
        self.state.store.read_source_raw.side_effect = IntegrationError("down\nforged")
        self.gaps.hold_every_type(self.connector, [root()], DAY1)
        self.assertEqual(self.gaps.stated(self.connector)[0], {APP, POLICY, "Tenant"})
        (call,) = self.state.log.error.call_args_list
        self.assertEqual(call.args[1:], (SOURCE, "downforged"))

    def test_no_reference_is_removed(self) -> None:
        self.gaps.hold_every_type(self.connector, [root()], DAY1)
        self.gaps.remove_unstated_references(self.connector, WS, [root()], "2026-12-01")
        self.state.ardoq.reconcile_tree_references.assert_not_called()
        self.report(untyped_resources=0)
        self.gaps.hold_every_type(self.connector, [root()], DAY1)
        self.gaps.remove_unstated_references(self.connector, WS, [root()], "2026-12-01")
        self.state.ardoq.reconcile_tree_references.assert_called_once()


def in_ardoq(*names: str, kind: str = POLICY) -> List[Dict[str, Any]]:
    return [
        {
            "_id": f"c-{name}",
            "name": name,
            "description": f"A {kind}.\n\nSource: {SOURCE} | Type: {kind}",
        }
        for name in names
    ]


class RunnerCase(unittest.TestCase):
    def setUp(self) -> None:
        self.memory = Memory()
        self.state: Dict[str, Any] = {}

    def run_with(self, stub: Any, held: Sequence[Dict[str, Any]] = (), flags: Any = None):
        mgr = bare_manager([stub], flags or FakeFlags())
        mgr.state.unread_kinds = self.state
        mgr.state.canonical = MagicMock()
        mgr.handoff.keep_canonical = MagicMock()
        self.memory.attach(mgr)
        as_mock(mgr.state.ardoq.fetch_components).return_value = list(held)
        with self.assertLogs(level=logging.INFO) as logs:
            logging.getLogger("test").info("run")
            mgr.trees.push_model_trees()
        return mgr, "\n".join(logs.output)

    def pushed(self, mgr: Any) -> Dict[str, ResourceNode]:
        self.assertIn(SOURCE, mgr.state.pushed_trees)
        return {n.id: n for n in mgr.state.pushed_trees[SOURCE]}

    def sent(self, mgr: Any) -> Dict[str, Dict[str, Any]]:
        """The tree Ardoq was pushed, by node id."""
        nodes = as_mock(mgr.state.ardoq.push_model_tree).call_args.args[0]
        return {n.id: dataclasses.asdict(n) for n in nodes}

    def bronze(self) -> Dict[str, Dict[str, Any]]:
        """Bronze as it is held, by node id."""
        return {record["id"]: record for record in self.memory.bronze[f"{SOURCE}_tree"]}

    def canonical(self, mgr: Any) -> Dict[str, Dict[str, Any]]:
        """The records handed to the canonical model, by node id."""
        source, records = as_mock(mgr.handoff.keep_canonical).call_args.args
        self.assertEqual(source, SOURCE)
        return {record["id"]: record for record in records}

    def events(self, mgr: Any) -> List[Dict[str, Any]]:
        return [
            dict(call.kwargs)
            for call in as_mock(mgr.state.audit.log).call_args_list
            if call.args == ("sync.kind.unread",)
        ]


class TestSteadyRefusal(RunnerCase):
    """Through the tree runner: a kind refused on every run hides nothing else."""

    def test_a_kind_refused_in_another_case_is_carried_run_after_run(self) -> None:
        self.run_with(OptionalStub(whole()))
        last_read = self.state[KEY]["kinds"][POLICY]["last_read"]
        for named in ("policy", "POLICY"):
            mgr, _ = self.run_with(OptionalStub([root(), node("app", APP)], [named], fold=True))
            self.assertEqual(sorted(self.pushed(mgr)), ["app", "p1", "p2", "root"])
            # What was kept of it is not overwritten by a read that lacked it.
            self.assertEqual(list(self.state[KEY]["kinds"]), [POLICY])
            self.assertEqual(self.state[KEY]["kinds"][POLICY]["last_read"], last_read)
            (row,) = unread_rows(self.state)
            self.assertEqual((row["kind"], row["state"], row["count"]), (POLICY, "carried", 2))

    def test_two_kinds_refused_that_differ_in_case_alone_are_carried_apart(self) -> None:
        kinds = (POLICY, "policy")
        read = [root(), node("app", APP), node("u1", POLICY), node("l1", "policy")]
        self.run_with(OptionalStub([*read, node("l2", "policy")], optional=kinds))
        mgr, _ = self.run_with(OptionalStub([root(), node("app", APP)], kinds, optional=kinds))
        self.assertEqual(sorted(self.pushed(mgr)), ["app", "l1", "l2", "root", "u1"])
        rows = sorted((row["kind"], row["state"], row["count"]) for row in unread_rows(self.state))
        self.assertEqual(rows, [(POLICY, "carried", 1), ("policy", "carried", 2)])

    def test_a_kind_refused_run_after_run_is_carried_and_the_rest_is_published(self) -> None:
        mgr, logged = self.run_with(OptionalStub(whole()))
        self.assertNotIn("could not be listed", logged)
        self.assertEqual((unread_summary(self.state[KEY]), self.events(mgr)), ({}, []))
        last_read = self.state[KEY]["kinds"][POLICY]["last_read"][:10]

        since = ""
        for run in range(3):
            # What was read goes on changing while the kind stays refused.
            read = [root(), node("app", APP, version=run), node(f"new{run}", APP)]
            mgr, logged = self.run_with(OptionalStub(read, [POLICY]))
            nodes = self.pushed(mgr)
            self.assertEqual(sorted(nodes), sorted(["root", "app", f"new{run}", "p1", "p2"]))
            self.assertEqual(nodes["app"].extra_fields["version"], run)
            self.assertNotIn(NOT_READ_SINCE_FIELD, nodes["app"].extra_fields)
            # Ardoq, Bronze and the canonical model are all given the note with the node.
            for held in (self.sent(mgr), self.bronze(), self.canonical(mgr)):
                self.assertEqual(sorted(held), sorted(nodes))
                for carried_id in ("p1", "p2"):
                    self.assertIn(f"Not read since {last_read}", held[carried_id]["description"])
                    self.assertEqual(
                        held[carried_id]["extra_fields"][NOT_READ_SINCE_FIELD], last_read
                    )
                self.assertNotIn("Not read since", held["app"]["description"])
            # Nothing downstream is held back, and nothing is taken for an orphan.
            self.assertNotIn(SOURCE, mgr.state.withheld_this_run)
            self.assertEqual(mgr.state.failed_sources, set())
            as_mock(mgr.state.ardoq.delete_owned_components).assert_not_called()
            # The state and the run's summary say which kind, since when, what
            # became of it and how many.
            summary = unread_summary(self.state[KEY])
            since = since or summary[POLICY]
            self.assertEqual(summary, {POLICY: since})
            row = {
                "workspace_id": WS,
                "source": SOURCE,
                "kind": POLICY,
                "since": since,
                "last_read": last_read,
                "state": "carried",
                "count": 2,
            }
            self.assertEqual(unread_rows(self.state), [row])
            self.assertEqual(self.events(mgr), [row])
            self.assertRegex(
                logged,
                rf"WARNING:.*\[{SOURCE}\] Components of the kind '{POLICY}' could not be "
                rf"listed, and have not been since {re.escape(since)} \(last read: "
                rf"{last_read}\); 2 component\(s\) from the last read are kept in the tree",
            )

        # The read returns: one policy is gone, and nothing says unread any more.
        back = [root(), node("app", APP), node("p1", POLICY)]
        mgr, logged = self.run_with(OptionalStub(back))
        nodes = self.pushed(mgr)
        self.assertEqual(sorted(nodes), ["app", "p1", "root"])
        self.assertNotIn(NOT_READ_SINCE_FIELD, nodes["p1"].extra_fields)
        self.assertNotIn("Not read since", self.sent(mgr)["p1"]["description"])
        self.assertEqual((unread_rows(self.state), self.events(mgr)), ([], []))
        self.assertNotIn("could not be listed", logged)

    def test_a_kind_of_501_components_reaches_ardoq_bronze_and_the_canonical_model(self) -> None:
        many = [root(), node("app", APP), *(node(f"p{i}", POLICY) for i in range(501))]
        self.run_with(OptionalStub(many))
        mgr, _ = self.run_with(OptionalStub([root(), node("app", APP)], [POLICY]))
        for held in (self.sent(mgr), self.bronze(), self.canonical(mgr)):
            marked = [r for r in held.values() if NOT_READ_SINCE_FIELD in r["extra_fields"]]
            self.assertEqual((len(held), len(marked)), (503, 501))
        self.assertEqual(self.state[KEY]["kinds"][POLICY]["count"], 501)
        self.assertNotIn(SOURCE, mgr.state.withheld_this_run)
        # No component of the kind had to be spared.
        self.assertNotIn(
            "unread_lines", str(as_mock(mgr.state.ardoq.mark_unread_components).mock_calls)
        )
        as_mock(mgr.state.ardoq.mark_unread_components).assert_not_called()

    def test_carried_nodes_are_stamped_with_the_rest_of_the_tree(self) -> None:
        self.run_with(OptionalStub(whole()))
        seen: List[List[str]] = []
        stub = OptionalStub([root(), node("app", APP)], [POLICY])
        mgr = bare_manager([stub], FakeFlags())
        mgr.state.unread_kinds = self.state
        self.memory.attach(mgr)
        as_mock(mgr.state.ardoq.fetch_components).return_value = []
        stamps = [step for step in TREE_STEPS if step.phase is Phase.READ]
        self.assertGreaterEqual(len(stamps), 6)

        class Seeing(TreeStep):
            """Stands where a stamp stands, and says what it was given."""

            def applies(self, source: str, run: TreeRun) -> bool:
                return True

            def stamp(self, run: TreeRun, connector: Any, nodes: List[ResourceNode]) -> None:
                seen.append(sorted(n.id for n in nodes))

        with (
            patch("ardoq_sync.sync.manager_trees.TREE_STEPS", [Seeing() for _ in stamps]),
            self.assertLogs(level=logging.INFO),
        ):
            mgr.trees.push_model_trees()
        self.assertEqual(len(seen), len(stamps))
        for ids in seen:
            self.assertEqual(ids, ["app", "p1", "p2", "root"])

    def test_a_read_the_breaker_holds_back_carries_nothing(self) -> None:
        self.run_with(OptionalStub(whole()))
        stub = OptionalStub([root(), node("app", APP)], [POLICY])
        mgr = bare_manager([stub], FakeFlags())
        mgr.state.unread_kinds = self.state
        self.memory.attach(mgr)
        as_mock(mgr.state.ardoq.fetch_components).return_value = []
        writes = self.memory.bronze_writes
        tripped = MagicMock(tripped_sources=frozenset({SOURCE}))
        with patch.object(mgr.state, "lifecycle", tripped), self.assertLogs(level=logging.INFO):
            mgr.trees.push_model_trees()
        self.assertEqual(sorted(self.sent(mgr)), ["app", "root"])
        self.assertEqual(self.memory.bronze_writes, writes)
        self.assertEqual(unread_summary(self.state[KEY]), {})

    def test_a_kind_never_read_holds_nothing_back(self) -> None:
        read = [root(), node("app", APP)]
        mgr, logged = self.run_with(OptionalStub(read, [POLICY]))
        self.assertEqual(sorted(self.pushed(mgr)), ["app", "root"])
        self.assertNotIn(SOURCE, mgr.state.withheld_this_run)
        self.assertEqual(sorted(self.bronze()), ["app", "root"])
        (row,) = unread_rows(self.state)
        self.assertEqual((row["state"], row["count"], row["last_read"]), ("absent", 0, "unknown"))
        self.assertIn("nothing is held of this kind", logged)

    def test_a_source_with_no_optional_kind_keeps_no_state(self) -> None:
        self.state[KEY] = {"kinds": {POLICY: {"last_read": DAY1.isoformat()}}}
        self.memory.kinds[file_name(KEY, POLICY)] = "[]"
        self.run_with(TreeStub(whole(), SOURCE, workspace=WS))
        self.assertEqual((self.state, self.memory.kinds), ({}, {}))

    def test_a_source_that_names_no_kind_any_more_forgets_its_own_and_no_other_s(self) -> None:
        other_key = "ws-other|Other"

        def other(unread: Sequence[str] = ()) -> TreeStub:
            node = ResourceNode(id="o", name="O", depth=0, source="Other")
            kept = ResourceNode(
                id="o/p", name="P", depth=1, source="Other", parent_id="o", resource_type=POLICY
            )
            stub = TreeStub([node] if unread else [node, kept], "Other", workspace="ws-other")
            stub._report = dataclasses.replace(
                stub._report, optional_resource_types=frozenset({POLICY})
            )
            stub._report = dataclasses.replace(
                stub._report, unread_resource_types=frozenset(unread)
            )
            return stub

        def run(connectors: List[Any]) -> Any:
            mgr = bare_manager(connectors, FakeFlags())
            mgr.state.unread_kinds = self.state
            self.memory.attach(mgr)
            as_mock(mgr.state.ardoq.fetch_components).return_value = []
            mgr.trees.push_model_trees()
            return mgr

        for first in ("the source that names none", "the other"):
            with self.subTest(first=first):
                self.state.clear()
                self.memory.kinds.clear()
                # Both sources keep a whole read of their kind.
                run([OptionalStub(whole()), other()])
                self.assertEqual(set(self.state), {KEY, other_key})
                kept = self.memory.kinds[file_name(other_key, POLICY)]
                # One names no kind any more; the other is refused its kind.
                plain = TreeStub(whole(), SOURCE, workspace=WS)
                refused = other([POLICY])
                order = [plain, refused] if first.startswith("the source") else [refused, plain]
                mgr = run(order)
                self.assertEqual(set(self.state), {other_key})
                self.assertEqual(self.memory.kinds, {file_name(other_key, POLICY): kept})
                carried = {n.id: n for n in mgr.state.pushed_trees["Other"]}
                self.assertIn(NOT_READ_SINCE_FIELD, carried["o/p"].extra_fields)
                row = self.state[other_key]["kinds"][POLICY]
                self.assertEqual((row["state"], row["count"]), ("carried", 1))

    def test_a_source_switched_off_is_forgotten_and_one_left_out_of_a_run_is_not(self) -> None:
        self.run_with(OptionalStub(whole()))
        self.run_with(OptionalStub([root()], [POLICY]))
        kept = json.loads(json.dumps(self.state))
        other = TreeStub([ResourceNode(id="x", name="X", depth=0, source="Other")], "Other")

        # Left out of a run by its filter, or with a connector that could not be built.
        for case in ("excluded", "discovery failed"):
            with self.subTest(case=case):
                mgr = bare_manager([other], FakeFlags())
                mgr.state.unread_kinds = self.state
                self.memory.attach(mgr)
                if case == "excluded":
                    mgr.state.excluded = [OptionalStub([])]
                else:
                    mgr.state.discovery_failures = {SOURCE}
                as_mock(mgr.state.ardoq.fetch_components).return_value = []
                mgr.trees.push_model_trees()
                self.assertEqual(self.state, kept)
                self.assertIn(file_name(KEY, POLICY), self.memory.kinds)

        # Switched off: no connector of the run names it.
        mgr, logged = self.run_with(other)
        self.assertEqual((self.state, self.memory.kinds), ({}, {}))
        self.assertIn("Forgot the unread kinds of 1 source(s)", logged)
        self.assertEqual(self.events(mgr), [])

    def test_a_source_switched_off_loses_its_copy_record_and_one_left_out_does_not(self) -> None:
        record: Dict[str, Any] = {"copy": "0" * 64, "trusted": True, "gone": {}, "deleted": {}}
        other = TreeStub([ResourceNode(id="x", name="X", depth=0, source="Other")], "Other")
        copies: Dict[str, Any] = {}

        def run(case: str) -> str:
            copies.clear()
            copies[KEY] = dict(record)
            mgr = bare_manager([other], FakeFlags())
            mgr.state.unread_kinds = {}
            mgr.state.tree_copies = copies
            self.memory.attach(mgr)
            if case == "excluded":
                mgr.state.excluded = [OptionalStub([])]
            elif case == "discovery failed":
                mgr.state.discovery_failures = {SOURCE}
            as_mock(mgr.state.ardoq.fetch_components).return_value = []
            with self.assertLogs(level=logging.INFO) as logs:
                logging.getLogger("test").info("run")
                mgr.trees.push_model_trees()
            return "\n".join(logs.output)

        for case in ("excluded", "discovery failed"):
            with self.subTest(case=case):
                run(case)
                self.assertEqual(copies, {KEY: record})
        logged = run("switched off")
        self.assertEqual(copies, {})
        self.assertIn("Forgot the Bronze copy records of 1 source(s)", logged)


class TestEmptyTree(RunnerCase):
    """Through the tree runner: a source whose tree is empty because a kind it
    could not list was all it held."""

    def test_the_kind_it_could_not_list_is_spared_and_the_rest_is_judged(self) -> None:
        policies = [f"P{i}" for i in range(9)]
        held = [*in_ardoq(*policies), *in_ardoq("APP", kind=APP)]
        mgr = bare_manager([OptionalStub([], [POLICY])], FakeFlags())
        mgr.state.unread_kinds = self.state
        mgr.state.orphan_marks = {}
        mgr.state.canonical = MagicMock()
        self.memory.attach(mgr)
        ardoq = calls_of(mgr.state.ardoq)
        ardoq.fetch_components.return_value = held
        with self.assertLogs(level=logging.INFO):
            mgr.trees.push_model_trees()
        mark = ardoq.mark_unread_components.call_args.args
        self.assertEqual((mark[0], mark[1], mark[2]), (WS, policies, SOURCE))
        self.assertEqual(set(mark[3]), {POLICY})
        self.assertEqual(set(mgr.state.orphan_marks[KEY]), {"APP"})
        ardoq.delete_owned_components.assert_not_called()
        # Nothing was read to stand for the source: what it had stays held back.
        self.assertIn(SOURCE, mgr.state.withheld_this_run)

    def test_an_empty_tree_the_breaker_holds_back_records_nothing(self) -> None:
        self.run_with(OptionalStub(whole()))
        before = json.loads(json.dumps(self.state))
        mgr = bare_manager([OptionalStub([], [POLICY])], FakeFlags())
        mgr.state.unread_kinds = self.state
        mgr.state.canonical = MagicMock()
        self.memory.attach(mgr)
        as_mock(mgr.state.ardoq.fetch_components).return_value = in_ardoq("P1", "P2")
        tripped = MagicMock(tripped_sources=frozenset({SOURCE}))
        with (
            patch("ardoq_sync.sync.manager_trees.utc_now", return_value=DAY2),
            patch.object(mgr.state, "lifecycle", tripped),
            self.assertLogs(level=logging.INFO) as logs,
        ):
            logging.getLogger("test").info("run")
            mgr.trees.push_model_trees()
        self.assertNotIn("could not be listed", "\n".join(logs.output))
        # A read held back stands for nothing: no kind is said unread from it,
        # and the source stays held back.
        self.assertEqual(self.state, before)
        self.assertEqual(self.events(mgr), [])
        self.assertIn(SOURCE, mgr.state.withheld_this_run)

    def refused(self, tree: List[ResourceNode], held: Sequence[Dict[str, Any]]) -> Any:
        """The first run that is refused the policies, on the second day, after a
        run that read every kind; returns the manager, what it logged, and the
        line the policies Ardoq holds were given, if any."""
        self.setUp()
        self.run_with(OptionalStub(whole()))
        with patch("ardoq_sync.sync.manager_trees.utc_now", return_value=DAY2):
            mgr, logged = self.run_with(OptionalStub(tree, [POLICY]), held)
        marked = as_mock(mgr.state.ardoq.mark_unread_components).call_args
        return mgr, logged, (marked.args[3] if marked else None)

    def test_a_first_refusal_is_recorded_and_reported_as_for_a_tree(self) -> None:
        held = in_ardoq("P1", "P2")
        _, logged, _ = self.refused([root(), node("app", APP)], held)
        last_read = self.state[KEY]["kinds"][POLICY]["last_read"][:10]
        (tree_row,) = unread_rows(self.state)
        mgr, empty_logged, lines = self.refused([], held)
        # The same kind, since the same day, last read the same day: one event
        # and one warning each. Nothing is carried into an empty tree, so Ardoq
        # keeps the two it spared and Bronze what it had of the whole source.
        (row,) = unread_rows(self.state)
        self.assertEqual(self.events(mgr), [row])
        same = ("workspace_id", "source", "kind", "since", "last_read")
        self.assertEqual({k: row[k] for k in same}, {k: tree_row[k] for k in same})
        self.assertEqual((row["since"], row["last_read"]), (DAY2.isoformat(), last_read))
        self.assertEqual((row["state"], row["count"]), ("withheld", 2))
        for text in (logged, empty_logged):
            self.assertEqual(text.count("could not be listed"), 1)
        self.assertRegex(
            empty_logged,
            rf"WARNING:.*\[{SOURCE}\] Components of the kind '{POLICY}' could not be "
            rf"listed, and have not been since {re.escape(row['since'])} \(last read: "
            rf"{last_read}\); 2 component\(s\) are kept in Ardoq, marked as not read, and "
            r"Bronze and the canonical model keep what they had of the whole source",
        )
        # The spared policies say the day they were last read.
        self.assertEqual(lines, {POLICY: not_read_line(last_read)})
        self.assertIn(f"Not read since {last_read}", lines[POLICY])
        self.assertIn(SOURCE, mgr.state.withheld_this_run)
        # A later empty run goes on from the same day; one with nothing in
        # Ardoq holds nothing of the kind, and its empty read stands.
        with patch("ardoq_sync.sync.manager_trees.utc_now", return_value=DAY9):
            mgr, _ = self.run_with(OptionalStub([], [POLICY]), held)
        self.assertEqual(unread_rows(self.state)[0]["since"], DAY2.isoformat())
        mgr, logged = self.run_with(OptionalStub([], [POLICY]))
        (row,) = unread_rows(self.state)
        self.assertEqual(
            (row["state"], row["count"], row["since"]), ("absent", 0, DAY2.isoformat())
        )
        self.assertEqual(self.events(mgr), [row])
        self.assertIn("nothing is held of this kind", logged)
        self.assertNotIn(SOURCE, mgr.state.withheld_this_run)
        self.assertEqual(self.bronze(), {})
        # Listed again, though empty, the kind is unread no more, and its last
        # read is not replaced by the empty one.
        self.run_with(OptionalStub([]), held)
        self.assertEqual(unread_rows(self.state), [])
        self.assertEqual(self.state[KEY]["kinds"][POLICY]["last_read"][:10], last_read)


class TestUnreadCause(RunnerCase):
    """A kind a source names unread because another reading was not made: its
    components and the run's summary name that reading, and a kind the source
    could not list itself is said as ever."""

    CAUSE = "Red Hat's cluster manager was not read"

    def stub(self, causes: Any) -> TreeStub:
        stub = TreeStub([root(), node("app", APP)], SOURCE, workspace=WS)
        stub._report = dataclasses.replace(
            stub._report, unread_resource_types=frozenset({"Cluster", POLICY})
        )
        # Whatever a connector holds there, as the run reads it.
        stub._report = dataclasses.replace(stub._report, unread_causes=causes)
        return stub

    def test_the_line_and_the_summary_name_what_was_not_read(self) -> None:
        held = [*in_ardoq("P1"), *in_ardoq("gone-cluster", kind="Cluster")]
        for _ in range(2):
            mgr, logged = self.run_with(self.stub({"Cluster": self.CAUSE}), held)
            line = not_read_line("", self.CAUSE)
            self.assertEqual(
                line,
                "Not read since an unknown date: Red Hat's cluster manager was not read, "
                "and this is what was last read.",
            )
            (call,) = as_mock(mgr.state.ardoq.mark_unread_components).call_args_list
            self.assertEqual(sorted(call.args[1]), ["P1", "gone-cluster"])
            self.assertEqual(call.args[3], {"Cluster": line, POLICY: UNKNOWN_LINE})
            self.assertIn(
                f"[{SOURCE}] Components of the kind 'Cluster' could not be confirmed because "
                "Red Hat's cluster manager was not read, and have not been since ",
                logged,
            )
            self.assertNotIn("kind 'Cluster' could not be listed", logged)
            self.assertIn(
                f"[{SOURCE}] Components of the kind '{POLICY}' could not be listed", logged
            )
            events = {event["kind"]: event for event in self.events(mgr)}
            self.assertEqual(events["Cluster"]["cause"], self.CAUSE)
            self.assertNotIn("cause", events[POLICY])

    def test_an_empty_tree_names_what_was_not_read_too(self) -> None:
        # A source that reads Red Hat's cluster manager alone, during an outage.
        stub = TreeStub([], SOURCE, workspace=WS)
        stub._report = dataclasses.replace(
            stub._report, unread_resource_types=frozenset({"Cluster"})
        )
        stub._report = dataclasses.replace(stub._report, unread_causes={"Cluster": self.CAUSE})
        mgr, logged = self.run_with(stub, in_ardoq("gone-cluster", kind="Cluster"))
        call = as_mock(mgr.state.ardoq.mark_unread_components).call_args
        self.assertEqual(call.args[3], {"Cluster": not_read_line("", self.CAUSE)})
        self.assertIn(
            "Components of the kind 'Cluster' could not be confirmed because "
            "Red Hat's cluster manager was not read",
            logged,
        )
        (event,) = self.events(mgr)
        self.assertEqual(event["cause"], self.CAUSE)
        as_mock(mgr.state.ardoq.delete_owned_components).assert_not_called()

    def test_a_cause_that_is_not_a_text_is_not_said(self) -> None:
        for causes in (None, ["Cluster"], {"Cluster": ""}, {"Cluster": 7}, {"": self.CAUSE}):
            with self.subTest(causes=causes):
                self.setUp()
                mgr, logged = self.run_with(
                    self.stub(causes), in_ardoq("gone-cluster", kind="Cluster")
                )
                call = as_mock(mgr.state.ardoq.mark_unread_components).call_args
                self.assertEqual(call.args[3]["Cluster"], UNKNOWN_LINE)
                self.assertIn("kind 'Cluster' could not be listed", logged)
        self.assertEqual(causes_of({"Cluster": self.CAUSE, 3: "x"}), {"Cluster": self.CAUSE})
        self.assertEqual(causes_of({"Cluster": "", "": self.CAUSE, POLICY: None}), {})


class TestHeldBack(RunnerCase):
    """A source that held records back and counted them (ADR 0085)."""

    CAUSE = "not every row was given"

    def held(self, tree: List[ResourceNode], unread: Sequence[str] = (POLICY,)) -> OptionalStub:
        stub = OptionalStub(tree, unread, optional=())
        stub._state(held_back=True)
        return stub

    def untold(self) -> TreeStub:
        stub = self.held([root(), node("app", APP)], ())
        stub._state(untold_types=UntoldTypes(frozenset({APP, "Tenant"}), self.CAUSE))
        return stub

    def line(self, mgr: Any, kind: str = POLICY) -> str:
        return str(as_mock(mgr.state.ardoq.mark_unread_components).call_args.args[3][kind])

    def run_on(self, day: datetime, stub: Any, held: Sequence[Dict[str, Any]] = ()) -> Any:
        with (
            patch("ardoq_sync.sync.manager_trees.utc_now", return_value=day),
            patch("ardoq_sync.sync.unread_kinds.date", wraps=date),
        ):
            return self.run_with(stub, held)[0]

    def test_the_first_such_day_is_said_until_a_whole_read_and_then_forgotten(self) -> None:
        in_tree, held = [root(), node("app", APP)], in_ardoq("P1")
        for day in (DAY1, DAY2):
            mgr = self.run_on(day, self.held(in_tree), held)
            self.assertIn("Not read since 2026-12-01", self.line(mgr))
        self.run_on(DAY2, OptionalStub(in_tree, optional=(POLICY,)), held)
        # A later refusal says the day of that read, not of the hold before it.
        mgr = self.run_on(DAY9, OptionalStub(in_tree, [POLICY]), held)
        self.assertIn("Not read since 2026-12-02", self.line(mgr))
        (state,) = self.state.values()
        self.assertNotIn("held_back", state["kinds"][POLICY])

    def test_an_empty_tree_says_the_first_such_day_too(self) -> None:
        for day in (DAY1, DAY2):
            mgr = self.run_on(day, self.held([]), in_ardoq("P1"))
            self.assertIn("Not read since 2026-12-01", self.line(mgr))

    def test_with_the_state_lost_ardoq_and_bronze_say_the_day_bronze_kept(self) -> None:
        self.run_on(DAY1, OptionalStub(whole(), optional=()))
        self.run_on(DAY1, self.held([root(), node("app", APP)]))
        self.assertEqual(
            self.bronze()["p1"]["extra_fields"][NOT_READ_SINCE_FIELD], DAY1.date().isoformat()
        )
        self.state.clear()
        for day in (DAY2, DAY9):
            mgr = self.run_on(day, self.held([root(), node("app", APP)]), in_ardoq("P1", "P2"))
            self.assertIn("Not read since 2026-12-01", self.line(mgr))
            for name in ("p1", "p2"):
                self.assertEqual(
                    self.bronze()[name]["extra_fields"][NOT_READ_SINCE_FIELD], "2026-12-01"
                )
            (row,) = unread_rows(self.state)
            self.assertEqual(row["since"][:10], "2026-12-01")

    def test_a_day_bronze_says_badly_or_later_changes_nothing(self) -> None:
        for said in ("unknown", "not a day", "1 day ago", 7, None, "2026-12-30"):
            entry = {"unread_since": DAY2.isoformat(), "held_back": True}
            lost = {POLICY: "2026-12-02"}
            record = {"resource_type": POLICY, "extra_fields": {NOT_READ_SINCE_FIELD: said}}
            with self.subTest(said=said):
                take_first_days({"kinds": {POLICY: entry}}, lost, [record, "no record"])
                self.assertEqual(lost, {POLICY: "2026-12-02"})
        # A kind with a last read says that day, and one not held back says none.
        early = {"resource_type": POLICY, "extra_fields": {NOT_READ_SINCE_FIELD: "2026-11-01"}}
        others: List[Dict[str, Any]] = [
            {"unread_since": DAY2.isoformat(), "held_back": True, "last_read": DAY1.isoformat()},
            {"unread_since": DAY2.isoformat()},
        ]
        for entry in others:
            lost = {POLICY: "2026-12-02"}
            take_first_days({"kinds": {POLICY: entry}}, lost, [early])
            self.assertEqual(lost, {POLICY: "2026-12-02"})

    def test_of_several_days_bronze_says_the_first_is_taken(self) -> None:
        entry = {"kinds": {POLICY: {"unread_since": DAY2.isoformat(), "held_back": True}}}
        records = [
            {"resource_type": POLICY, "extra_fields": {NOT_READ_SINCE_FIELD: day}}
            for day in ("2026-11-20", "2026-11-10", "2026-11-15")
        ]
        lost = {POLICY: "2026-12-02"}
        take_first_days(entry, lost, records)
        self.assertEqual(lost, {POLICY: "2026-11-10"})
        self.assertEqual(unread_day(entry["kinds"][POLICY]), "2026-11-10")

    def test_the_day_of_a_last_read_goes_before_that_of_the_hold(self) -> None:
        since = {"unread_since": "2026-12-05T06:00:00+00:00"}
        read = {"last_read": "2026-12-01T06:00:00+00:00"}
        for state, day in (
            ({**since, **read, "held_back": True}, "2026-12-01"),
            ({**since, "held_back": True}, "2026-12-05"),
            (since, ""),
            ({**since, **read}, "2026-12-01"),
        ):
            with self.subTest(state=state):
                self.assertEqual(unread_day(state), day)

    def test_an_optional_kind_that_is_listed_again_was_not_held_back(self) -> None:
        held = {"unread_since": DAY1.isoformat(), "held_back": True, "count": 1}
        entry = {"kinds": {POLICY: {**held, "last_read": DAY1.isoformat()}}}
        self.assertEqual(held_back_kinds(entry), {POLICY})
        settle(entry, KEY, {POLICY}, set(), Memory())
        self.assertEqual(entry, {"kinds": {POLICY: {"last_read": DAY1.isoformat()}}})

    def test_a_kind_is_held_back_only_while_something_of_it_is_kept(self) -> None:
        held = {"unread_since": DAY1.isoformat(), "held_back": True, "count": 1}
        for changed in (
            {"count": 0},
            {"count": "1"},
            {"held_back": False},
            {"held_back": "yes"},
            {"unread_since": None},
        ):
            with self.subTest(changed=changed):
                self.assertEqual(held_back_kinds({"kinds": {POLICY: {**held, **changed}}}), set())

    def test_only_the_types_of_the_sources_own_components_are_added(self) -> None:
        other = {"description": "x\n\nSource: Other | Type: Rack"}
        untold = UntoldTypes(frozenset({APP}), self.CAUSE)
        types, lines = with_untold(
            [*in_ardoq("P1"), *in_ardoq("a", kind=APP), other], SOURCE, {"Seen"}, {}, untold
        )
        self.assertEqual((set(types), set(lines)), ({"Seen", POLICY}, {POLICY}))

    def test_what_the_state_says_of_a_kind_is_not_replaced_by_what_ardoq_keeps(self) -> None:
        mgr = bare_manager([], FakeFlags())
        carried = {"state": "carried", "count": 3, "last_read": DAY1.isoformat()}
        entry = {"kinds": {POLICY: dict(carried)}}
        mgr.state.unread_kinds = {KEY: entry}
        workspace = KEY.split("|")[0]
        stub = self.untold()
        stub.get_ardoq_workspace_id = lambda: workspace  # type: ignore[method-assign]
        mgr.trees.copy.note_causes(workspace, stub)
        spared: Dict[str, Any] = {POLICY: 1, "None": 0, "Text": "2"}
        mgr.trees.copy._record_untold(KEY, spared, False)
        self.assertEqual(entry, {"kinds": {POLICY: carried}})
        mgr.trees.copy._record_untold(KEY, {"New": 2}, False)
        self.assertEqual(set(entry["kinds"]), {POLICY, "New"})
        # A read that tells every type it lacks leaves nothing untold.
        stub._state(untold_types=None)
        mgr.trees.copy.note_causes(workspace, stub)
        mgr.trees.copy._record_untold(KEY, {"Newer": 2}, False)
        self.assertEqual(set(entry["kinds"]), {POLICY, "New"})

    def test_an_empty_tree_whose_kind_ardoq_lacks_says_the_copies_keep_what_they_had(self) -> None:
        self.run_on(DAY1, self.held([]), in_ardoq("a", kind=APP))
        (row,) = unread_rows(self.state)
        self.assertEqual((row["kind"], row["state"], row["count"]), (POLICY, "withheld", 0))

    def test_what_is_kept_for_a_run_is_not_kept_for_the_next(self) -> None:
        kept = [node("p1", POLICY)]
        mgr = self.run_on(DAY1, OptionalStub(whole(), optional=()))
        mgr.state.kept_nodes = {SOURCE: kept}
        mgr.trees.copy.start_run()
        self.assertEqual(mgr.state.kept_nodes, {})
        mgr.state.kept_nodes = {SOURCE: kept}
        mgr._release_run_data()
        self.assertEqual(mgr.state.kept_nodes, {})

    def test_a_push_that_failed_says_nothing_of_what_ardoq_keeps(self) -> None:
        for pushed, said in ((True, ("spared", 1)), (False, ("absent", 0))):
            self.setUp()

            def align(*args: Any, pushed: bool = pushed) -> bool:
                align_tree(*args)
                return pushed

            with (
                self.subTest(pushed=pushed),
                patch("ardoq_sync.sync.manager_trees.align_tree", side_effect=align),
            ):
                self.run_on(DAY1, self.held([root(), node("app", APP)]), in_ardoq("P1"))
                (state,) = self.state.values()
                kind = state["kinds"][POLICY]
                self.assertEqual((kind.get("state"), kind["count"]), said)

    def test_a_kind_ardoq_alone_names_is_in_the_summary_and_stays_there(self) -> None:
        for day in (DAY1, DAY2, DAY9):
            mgr = self.run_on(day, self.untold(), in_ardoq("P1", "P2"))
            (row,) = unread_rows(self.state)
            self.assertEqual(
                (row["kind"], row["since"], row["state"], row["count"]),
                (POLICY, DAY1.isoformat(), "spared", 2),
            )
            self.assertEqual(self.events(mgr), [{**row, "cause": self.CAUSE}])
        self.assertIn("Not read since 2026-12-01", self.line(mgr))
        # With none left in Ardoq it is named no more.
        self.run_on(DAY9, self.untold())
        self.run_on(DAY9, self.untold())
        self.assertEqual(unread_rows(self.state), [])

    def test_an_empty_tree_says_so_of_a_kind_ardoq_alone_names_too(self) -> None:
        stub = self.held([], ())
        stub._state(untold_types=UntoldTypes(frozenset({APP, "Tenant"}), self.CAUSE))
        self.run_on(DAY1, stub, in_ardoq("P1"))
        (row,) = unread_rows(self.state)
        self.assertEqual((row["kind"], row["count"]), (POLICY, 1))

    def test_a_type_ruled_out_is_not_held_from_the_state(self) -> None:
        self.run_on(DAY1, self.untold(), in_ardoq("P1"))
        whole_now = self.untold()
        whole_now._state(untold_types=UntoldTypes(frozenset({APP, "Tenant", POLICY}), self.CAUSE))
        self.run_on(DAY2, whole_now, in_ardoq("P1"))
        self.assertEqual(unread_rows(self.state), [])


class TestStateLost(RunnerCase):
    """The last read of a kind cannot be used: nothing is deleted, the kind stays
    in Bronze and the canonical model, and Ardoq says it was not read."""

    def lose(self, how: str) -> None:
        if how == "the state":
            self.state.clear()
            self.memory.kinds.clear()
        elif how == "the file":
            self.memory.kinds.clear()
        else:
            name = file_name(KEY, POLICY)
            self.memory.kinds[name] = self.memory.kinds[name].replace('"on"', f'"{REDACTED}"')

    def test_the_kind_is_kept_downstream_and_marked_in_ardoq(self) -> None:
        for how in ("the state", "the file", "a replaced value"):
            with self.subTest(lost=how):
                self.setUp()
                self.run_with(OptionalStub(whole()))
                last_read = self.state[KEY]["kinds"][POLICY]["last_read"][:10]
                self.lose(how)
                day = "unknown" if how == "the state" else last_read
                line = not_read_line("" if how == "the state" else last_read)
                for run in range(2):
                    read = [root(), node("app", APP, version=run)]
                    mgr, logged = self.run_with(OptionalStub(read, [POLICY]), in_ardoq("P1", "P2"))
                    # Ardoq is not pushed a node nobody can vouch for, and deletes none.
                    self.assertEqual(sorted(self.sent(mgr)), ["app", "root"])
                    as_mock(mgr.state.ardoq.delete_owned_components).assert_not_called()
                    # Its components there are made to say they were not read.
                    as_mock(mgr.state.ardoq.mark_unread_components).assert_called_once_with(
                        WS, ["P1", "P2"], SOURCE, {POLICY: line}
                    )
                    # Bronze and the canonical model keep the kind, marked, once.
                    for held in (self.bronze(), self.canonical(mgr)):
                        self.assertEqual(sorted(held), ["app", "p1", "p2", "root"])
                        self.assertEqual(held["app"]["extra_fields"]["version"], run)
                        for kept in ("p1", "p2"):
                            self.assertEqual(held[kept]["extra_fields"][NOT_READ_SINCE_FIELD], day)
                            self.assertEqual(held[kept]["description"].count("Not read since"), 1)
                            self.assertTrue(held[kept]["description"].endswith(line))
                        self.assertEqual(held["p1"]["extra_fields"]["state"], "on")
                    self.assertNotIn(SOURCE, mgr.state.withheld_this_run)
                    (row,) = unread_rows(self.state)
                    self.assertEqual(
                        (row["state"], row["count"], row["last_read"]), ("spared", 2, day)
                    )
                    self.assertEqual(self.events(mgr), [row])
                    self.assertIn("2 component(s) are kept as Ardoq and Bronze last held", logged)

                # The listing returns and everything is as a read leaves it.
                mgr, _ = self.run_with(OptionalStub(whole()))
                self.assertEqual(unread_rows(self.state), [])
                self.assertNotIn(NOT_READ_SINCE_FIELD, self.bronze()["p1"]["extra_fields"])

    def test_bronze_alone_keeping_the_kind_is_said_too(self) -> None:
        self.run_with(OptionalStub(whole()))
        self.lose("the state")
        mgr, _ = self.run_with(OptionalStub([root()], [POLICY]))
        self.assertEqual(sorted(self.bronze()), ["p1", "p2", "root"])
        (row,) = unread_rows(self.state)
        self.assertEqual((row["state"], row["count"]), ("spared", 2))
        as_mock(mgr.state.ardoq.mark_unread_components).assert_not_called()

    def test_a_kind_named_in_another_case_is_the_kind_last_read(self) -> None:
        self.run_with(OptionalStub(whole()))
        last_read = self.state[KEY]["kinds"][POLICY]["last_read"][:10]
        self.lose("the file")
        line = not_read_line(last_read)
        stub = OptionalStub([root(), node("app", APP)], ["policy"], fold=True)
        mgr, _ = self.run_with(stub, in_ardoq("P1"))
        # Ardoq, Bronze and the state all say the day it was last read.
        as_mock(mgr.state.ardoq.mark_unread_components).assert_called_once_with(
            WS, ["P1"], SOURCE, {"policy": line, POLICY: line}
        )
        for kept in ("p1", "p2"):
            self.assertEqual(self.bronze()[kept]["extra_fields"][NOT_READ_SINCE_FIELD], last_read)
        (row,) = unread_rows(self.state)
        self.assertEqual(
            (row["kind"], row["state"], row["count"], row["last_read"]),
            (POLICY, "spared", 1, last_read),
        )
        # Ardoq no longer holds it: Bronze alone keeps the kind, and says so.
        mgr, _ = self.run_with(OptionalStub([root(), node("app", APP)], ["POLICY"], fold=True))
        (row,) = unread_rows(self.state)
        self.assertEqual((row["kind"], row["state"], row["count"]), (POLICY, "spared", 2))

    def test_a_kind_named_in_another_case_is_said_held_back_or_kept(self) -> None:
        # Held back: Bronze replaced a value in the kind's last record.
        secretive = [root(), node("app", APP), node("p1", POLICY, identity_credentials="2 keys")]
        self.run_with(OptionalStub(secretive, fold=True))
        self.lose("the file")
        read = [root(), node("app", APP)]
        self.run_with(OptionalStub(read, ["policy"], fold=True), in_ardoq("P1"))
        (row,) = unread_rows(self.state)
        self.assertEqual((row["kind"], row["state"], row["count"]), (POLICY, "withheld", 1))
        # Kept by Bronze with the aligner off.
        self.setUp()
        self.run_with(OptionalStub(whole(), fold=True))
        self.lose("the file")
        off = FakeFlags(**{"feature.model_aligner.enabled": False})
        self.run_with(OptionalStub(read, ["policy"], fold=True), flags=off)
        (row,) = unread_rows(self.state)
        self.assertEqual((row["kind"], row["state"], row["count"]), (POLICY, "spared", 2))

    def test_two_kinds_that_differ_in_case_alone_are_kept_apart(self) -> None:
        kinds = (POLICY, "policy")
        read = [root(), node("app", APP), node("u1", POLICY), node("l1", "policy")]
        self.run_with(OptionalStub(read, optional=kinds))
        self.lose("the file")
        # Only "Policy" is refused: Ardoq and Bronze keep it, and "policy",
        # listed whole and absent from the read, is gone.
        held = [*in_ardoq("U1"), *in_ardoq("L1", kind="policy")]
        mgr, _ = self.run_with(
            OptionalStub([root(), node("app", APP)], [POLICY], optional=kinds), held
        )
        as_mock(mgr.state.ardoq.mark_unread_components).assert_called_once()
        self.assertEqual(as_mock(mgr.state.ardoq.mark_unread_components).call_args.args[1], ["U1"])
        self.assertEqual(sorted(self.bronze()), ["app", "root", "u1"])
        self.assertEqual(sorted(self.canonical(mgr)), ["app", "root", "u1"])
        (row,) = unread_rows(self.state)
        self.assertEqual((row["kind"], row["state"], row["count"]), (POLICY, "spared", 1))

    def test_records_bronze_altered_hold_the_source_back_downstream(self) -> None:
        secretive = [root(), node("app", APP), node("p1", POLICY, identity_credentials="2 keys")]
        self.run_with(OptionalStub(secretive))
        before = json.loads(json.dumps(self.memory.bronze))
        self.assertEqual(self.bronze()["p1"]["extra_fields"]["identity_credentials"], REDACTED)
        self.lose("the state")
        writes = self.memory.bronze_writes
        for _ in range(2):
            read = [root(), node("app", APP, version=2)]
            mgr, logged = self.run_with(OptionalStub(read, [POLICY]), in_ardoq("P1"))
            # The tree is pushed, and nothing downstream loses or alters the kind.
            self.assertEqual(sorted(self.sent(mgr)), ["app", "root"])
            self.assertEqual((self.memory.bronze, self.memory.bronze_writes), (before, writes))
            as_mock(mgr.handoff.keep_canonical).assert_not_called()
            self.assertIn(SOURCE, mgr.state.withheld_this_run)
            self.assertNotIn(SOURCE, mgr.state.pushed_trees)
            as_mock(mgr.state.ardoq.delete_owned_components).assert_not_called()
            as_mock(mgr.state.ardoq.mark_unread_components).assert_called_once_with(
                WS, ["P1"], SOURCE, {POLICY: UNKNOWN_LINE}
            )
            (row,) = unread_rows(self.state)
            self.assertEqual((row["state"], row["count"]), ("withheld", 1))
            self.assertIn("Bronze, the canonical model and its links keep what they had", logged)
            self.assertIn("keep what they had of the whole source", logged)

    def test_a_bronze_copy_that_cannot_be_read_holds_the_source_back(self) -> None:
        self.run_with(OptionalStub(whole()))
        self.lose("the state")
        with patch.object(self.memory, "read_source_raw", side_effect=IntegrationError("corrupt")):
            mgr, logged = self.run_with(OptionalStub([root()], [POLICY]), in_ardoq("P1", "P2"))
        self.assertIn(SOURCE, mgr.state.withheld_this_run)
        self.assertEqual(sorted(self.bronze()), ["app", "p1", "p2", "root"])
        self.assertIn("The last Bronze copy could not be read", logged)
        self.assertEqual(unread_rows(self.state)[0]["state"], "withheld")


class TestSparedInArdoq(ConfigSandbox):
    """Through the fake Ardoq: a spared component says it was not read, once."""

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
        self.ws = self.server.create_workspace("Identity")
        self.client = ArdoqClient(
            base_url_override=BASE_URL, token_override="t", session=fake_session(self.server)
        )

    def held(self) -> Dict[str, Dict[str, Any]]:
        return {c["name"]: c for c in self.server.components_in(self.ws)}

    def test_spared_components_are_marked_and_nothing_else_is(self) -> None:
        aligner = ModelAligner(self.client)
        other = ResourceNode(
            id="o", name="Theirs", depth=0, source="Other", resource_type=POLICY, description="x"
        )
        self.client.push_model_tree([other], self.ws)
        aligner.align_workspace(self.ws, whole(), SOURCE, {}, DAY1)
        before = self.held()
        self.server.batch_requests.clear()

        read = [root(), node("app", APP)]
        lines = {POLICY: UNKNOWN_LINE}
        for run in range(2):
            marks = aligner.align_workspace(
                self.ws, read, SOURCE, {}, DAY2 + timedelta(days=30 * run), (), (), {POLICY}, lines
            )
            now = self.held()
            self.assertEqual((marks, aligner.last_spared), ({}, ["P1", "P2"]))
            self.assertEqual(aligner.last_spared_kinds, {POLICY: 2})
            self.assertTrue(aligner.last_spared_marked)
            for name in ("P1", "P2"):
                self.assertEqual(now[name]["_id"], before[name]["_id"])
                self.assertEqual(
                    now[name]["description"],
                    f"A Policy.\n{UNKNOWN_LINE}\n\nSource: {SOURCE} | Type: {POLICY}",
                )
            for name in ("APP", "Tenant", "Theirs"):
                self.assertNotIn("Not read since", now[name]["description"])
        updates = [
            op
            for request in self.server.batch_requests
            for op in request.get("components", {}).get("update", [])
            if "Not read since" in json.dumps(op)
        ]
        # Written once for each, on the first run only.
        self.assertEqual(len(updates), 2)
        # A day that becomes known replaces the line, and a read removes it.
        dated = {POLICY: not_read_line("2026-12-01")}
        aligner.align_workspace(self.ws, read, SOURCE, {}, DAY9, (), (), {POLICY}, dated)
        self.assertEqual(self.held()["P1"]["description"].count("Not read since"), 1)
        self.assertIn("Not read since 2026-12-01", self.held()["P1"]["description"])
        aligner.align_workspace(self.ws, whole(), SOURCE, {}, DAY9)
        self.assertNotIn("Not read since", self.held()["P1"]["description"])

    def test_a_mark_that_fails_is_said_and_tried_again(self) -> None:
        target = MagicMock()
        target.fetch_components.return_value = in_ardoq("P1")
        target.rename_calm_components.return_value = []
        target.mark_unread_components.side_effect = APIError("down")
        aligner = ModelAligner(one_environment(target))
        with self.assertLogs(level=logging.ERROR) as logs:
            aligner.align_workspace(
                "ws", [root()], SOURCE, {}, DAY2, (), (), {POLICY}, {POLICY: UNKNOWN_LINE}
            )
        self.assertFalse(aligner.last_spared_marked)
        self.assertIn("could not be marked as not read", "\n".join(logs.output))
        target.delete_owned_components.assert_not_called()

    def test_every_environment_marks_its_own(self) -> None:
        prod, uat = MagicMock(), MagicMock()
        prod.mark_unread_components.return_value = 2
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": "https://prod.ardoq.test", "token": "t", "org_label": None},
            3: {"url": "https://uat.ardoq.test", "token": "t", "org_label": None},
        }
        with patch("ardoq_sync.sync.multi_client.ArdoqClient", side_effect=[prod, uat]):
            multi = ArdoqMultiClient(FakeFlags())
        lines = {POLICY: UNKNOWN_LINE}
        self.assertEqual(multi.mark_unread_components("ws", ["P1"], SOURCE, lines), 2)
        for environment in (prod, uat):
            environment.mark_unread_components.assert_called_once_with("ws", ["P1"], SOURCE, lines)


class TestEntraConditionalAccess(RunnerCase):
    """A tenant whose reader is refused Conditional Access on every run."""

    CA = "EntraConditionalAccessPolicy"
    REFUSED = "/v1.0/identity/conditionalAccess/policies"
    ENTRA_KEY = f"{WS}|EntraID"

    def run_tenant(self, held: Dict[str, Any]) -> Any:
        source = entra.connector(entra.FakeSession(held))
        with patch.object(source, "get_ardoq_workspace_id", return_value=WS):
            mgr, _ = self.run_with(source)
        return mgr

    def records(self) -> Dict[str, Dict[str, Any]]:
        return {record["id"]: record for record in self.memory.bronze["EntraID_tree"]}

    def test_refused_run_after_run_the_tenant_is_published_and_the_policies_marked(self) -> None:
        self.run_tenant(entra.estate())
        first = self.records()
        policies = sorted(i for i, r in first.items() if r["resource_type"] == self.CA)
        self.assertTrue(policies)
        self.assertEqual(unread_summary(self.state[self.ENTRA_KEY]), {})
        last_read = self.state[self.ENTRA_KEY]["kinds"][self.CA]["last_read"][:10]

        since = ""
        for run in range(2):
            held = entra.estate()
            held[self.REFUSED] = 403
            # The tenant goes on changing while the listing stays refused.
            held["/v1.0/applications"] = [
                {**application, "displayName": f"{application['displayName']} v{run}"}
                for application in held["/v1.0/applications"]
            ]
            mgr = self.run_tenant(held)
            records = self.records()
            self.assertEqual(sorted(records), sorted(first))
            self.assertNotIn("EntraID", mgr.state.withheld_this_run)
            self.assertIn("EntraID", mgr.state.pushed_trees)
            renamed = [r["name"] for r in records.values() if r["name"].endswith(f" v{run}")]
            self.assertTrue(renamed)
            for policy in policies:
                self.assertEqual(records[policy]["extra_fields"][NOT_READ_SINCE_FIELD], last_read)
                self.assertIn(f"Not read since {last_read}", records[policy]["description"])
                # Whole: what the policy said when it was read is all still there.
                was = {k: v for k, v in first[policy].items() if k != "description"}
                now = json.loads(json.dumps(records[policy]))
                del now["description"]
                del now["extra_fields"][NOT_READ_SINCE_FIELD]
                self.assertEqual(now, was)
            unread = [i for i, r in records.items() if NOT_READ_SINCE_FIELD in r["extra_fields"]]
            self.assertEqual(sorted(unread), policies)
            summary = unread_summary(self.state[self.ENTRA_KEY])
            since = since or summary[self.CA]
            self.assertEqual(summary, {self.CA: since})
            as_mock(mgr.state.ardoq.delete_owned_components).assert_not_called()

        self.run_tenant(entra.estate())
        self.assertEqual(self.records(), first)
        self.assertEqual(unread_summary(self.state[self.ENTRA_KEY]), {})

    def test_a_tenant_never_allowed_the_listing_holds_nothing_back(self) -> None:
        held = entra.estate()
        held[self.REFUSED] = 403
        mgr = self.run_tenant(held)
        records = self.records()
        self.assertFalse([r for r in records.values() if r["resource_type"] == self.CA])
        self.assertTrue(records)
        self.assertNotIn("EntraID", mgr.state.withheld_this_run)
        self.assertIn("EntraID", mgr.state.pushed_trees)
        self.assertEqual(list(unread_summary(self.state[self.ENTRA_KEY])), [self.CA])


class TestState(unittest.TestCase):
    def test_the_state_is_kept_across_a_reset_and_must_be_a_mapping(self) -> None:
        self.assertIn(UNREAD_STATE_KEY, state_file._RESET_KEEPS)
        kept: Dict[str, Any] = {UNREAD_STATE_KEY: {KEY: {"kinds": {}}}}
        self.assertEqual(
            StateFile._validate_state_shape(dict(kept))[UNREAD_STATE_KEY],
            kept[UNREAD_STATE_KEY],
        )
        broken = StateFile._validate_state_shape({UNREAD_STATE_KEY: ["not", "a", "mapping"]})
        self.assertEqual(broken[UNREAD_STATE_KEY], {})

    def test_the_digests_do_not_outlive_a_reset_and_must_be_a_mapping(self) -> None:
        # After a reset no push is known to have left the copy: all is spared.
        self.assertNotIn(TREE_COPY_STATE_KEY, state_file._RESET_KEEPS)
        broken = StateFile._validate_state_shape({TREE_COPY_STATE_KEY: ["x"]})
        self.assertEqual(broken[TREE_COPY_STATE_KEY], {})

    def test_a_name_the_estate_gives_is_not_read_as_the_name_of_a_field(self) -> None:
        # A component or a kind may be named for a credential; what the state
        # holds under that name is a date, a root or a count, and is kept.
        kind = "AWS-SecretsManager-Secret"
        state: Dict[str, Any] = {
            "aligner_orphans": {KEY: {"edge-token": "2026-12-01T08:00:00+00:00", "db-secret": "d"}},
            UNREAD_STATE_KEY: {
                KEY: {
                    "kinds": {
                        kind: {
                            "count": 2,
                            LISTED_GONE: {"edge-token": "aws-us-west-1", "api-keys": "r"},
                            # A field named for a credential is still one.
                            "password": "hunter2",
                        }
                    },
                    "token": "t0p",
                }
            },
            "pending_buffers": {"Stub": [{"name": "x", "api_token": "t0p", "edge-token": "v"}]},
            TREE_COPY_STATE_KEY: {
                KEY: {
                    "copy": "d",
                    "trusted": True,
                    "gone": {kind: ["db-secret"]},
                    "deleted": {kind: ["db-secret"]},
                }
            },
            "client_secret": "s3cret",
        }
        kept = redact_state(state)
        self.assertEqual(kept["aligner_orphans"], state["aligner_orphans"])
        self.assertEqual(kept[TREE_COPY_STATE_KEY], state[TREE_COPY_STATE_KEY])
        held = kept[UNREAD_STATE_KEY][KEY]["kinds"][kind]
        self.assertEqual(held[LISTED_GONE], {"edge-token": "aws-us-west-1", "api-keys": "r"})
        self.assertEqual((held["count"], held["password"]), (2, REDACTED))
        self.assertEqual(kept[UNREAD_STATE_KEY][KEY]["token"], REDACTED)
        self.assertEqual(kept["client_secret"], REDACTED)
        self.assertEqual(
            kept["pending_buffers"]["Stub"],
            [{"name": "x", "api_token": REDACTED, "edge-token": REDACTED}],
        )
        self.assertNotIn("hunter2", json.dumps(kept))
        self.assertNotIn("t0p", json.dumps(kept))
        # The caller's state is as it was, and a state of another shape is
        # redacted as it always was.
        self.assertEqual(state["client_secret"], "s3cret")
        odd: Dict[str, Any] = {"aligner_orphans": ["x"], UNREAD_STATE_KEY: {KEY: {"kinds": 3}}}
        self.assertEqual(redact_state(odd), odd)
        # Through the store: the mark and the place come back as they were.
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        store = DatabricksStore(base, f"{base}/state.json")
        store.save_state(state)
        back = store.load_state()
        self.assertEqual(back["aligner_orphans"], state["aligner_orphans"])
        self.assertEqual(
            back[UNREAD_STATE_KEY][KEY]["kinds"][kind][LISTED_GONE]["edge-token"], "aws-us-west-1"
        )
        self.assertEqual(back["client_secret"], REDACTED)


if __name__ == "__main__":
    unittest.main()
