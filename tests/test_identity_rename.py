"""A person's Ardoq component is found by a key, not by its name (ADR 0056): when
the name it is shown under changes, the same component is renamed in place, so
nothing is deleted, no deletion breaker trips and the old name is neither kept
nor logged. Through the fake Ardoq and the aligner, for any identity source."""

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest.mock import patch

import requests
from _fake_ardoq import BASE_URL, FakeArdoq, FakeArdoqAdapter, fake_session
from _testsupport import ConfigSandbox, FakeFlags, make_node

from ardoq_sync.config import Config
from ardoq_sync.models import ResourceNode, qualify_duplicate_names
from ardoq_sync.sync.aligner import ModelAligner, moved_marks
from ardoq_sync.sync.calm_identity import Rename
from ardoq_sync.sync.client import ArdoqClient, owner_of, resource_type_of
from ardoq_sync.sync.identity_rename import (
    carries_identities,
    carry_keys,
    conflicting_holders,
    hides_names,
    person_types,
    plan_identity_renames,
    unconfirmed,
)
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.utils import identity_names
from ardoq_sync.utils.feature_flags import FF_FEATURE_IDENTITY_HIDE_NAMES

SOURCE = "CloudIdentity"
OTHER = "OtherIdentity"
PROD_URL, UAT_URL = "https://prod.ardoq.test", "https://uat.ardoq.test"
KIND = "Cloud user"
TYPE_ID = "ct-general"
NOW = datetime(2026, 12, 19, tzinfo=timezone.utc)
HIDDEN = FakeFlags(**{FF_FEATURE_IDENTITY_HIDE_NAMES: True})
PEOPLE = {
    "id-0001": "ada.lovelace@example.com",
    "id-0002": "grace.hopper@example.com",
    "id-0003": "alan.turing@example.com",
    "id-0004": "edsger.dijkstra@example.com",
    "id-0005": "barbara.liskov@example.com",
}
NAMES = [address.split("@")[0] for address in PEOPLE.values()]


def person(identifier: str, name: str, flags: Any = None, source: str = SOURCE) -> ResourceNode:
    return make_node(
        identifier,
        identity_names.person_name(flags, KIND, name, identifier),
        depth=1,
        source=source,
        parent_id="tenant" if source == SOURCE else f"tenant-{source}",
        resource_type="User",
        description=identity_names.keyed_description(KIND, identifier),
    )


def estate(
    flags: Any = None, people: Optional[Dict[str, str]] = None, source: str = SOURCE
) -> List[ResourceNode]:
    root = make_node(
        "tenant" if source == SOURCE else f"tenant-{source}",
        "Tenant" if source == SOURCE else f"Tenant of {source}",
        source=source,
        resource_type="Tenant",
        extra_fields={
            identity_names.NAMES_HIDDEN_FIELD: identity_names.names_hidden(flags),
            identity_names.PERSON_TYPES_FIELD: ["User"],
        },
    )
    held = PEOPLE if people is None else people
    return [root, *(person(identifier, name, flags, source) for identifier, name in held.items())]


def team(name: str) -> ResourceNode:
    """A node of the source that is no person and carries no key."""
    return make_node(
        f"team-{name}",
        name,
        depth=1,
        source=SOURCE,
        parent_id="tenant",
        resource_type="Team",
        description="Cloud team",
    )


def label(identifier: str) -> str:
    return identity_names.stable_label(KIND, identifier)


def held(component_id: str, name: str, identifier: Optional[str], source: Optional[str] = SOURCE):
    """A component as Ardoq holds it, carrying the key of ``identifier``."""
    body = identity_names.keyed_description(KIND, identifier or "")
    provenance = f"\n\nSource: {source} | Type: User" if source else ""
    return {"_id": component_id, "name": name, "description": f"{body}{provenance}"}


def planned(nodes: List[ResourceNode], components: List[Dict[str, Any]]) -> List[Tuple[str, str]]:
    return [
        (rename.component_id, rename.new_name)
        for rename in plan_identity_renames(nodes, components, owner_of, resource_type_of)
    ]


def _label(identifier: str) -> str:
    return identity_names.stable_label(KIND, identifier)


def _description(identifier: str) -> str:
    return identity_names.keyed_description(KIND, identifier)


def _hidden_name(identifier: str) -> str:
    return identity_names.person_name(HIDDEN, KIND, "ada", identifier)


# Every way a connector turns an identifier into a key or a label.
_BUILDERS: List[Callable[[str], str]] = [
    identity_names.identity_key,
    _label,
    _description,
    _hidden_name,
]


class KeyTest(ConfigSandbox):
    def test_the_key_names_nobody_and_is_read_back_off_a_description(self) -> None:
        key = identity_names.identity_key("id-0001")
        self.assertRegex(key, r"^[0-9a-f]{20}$")
        self.assertEqual(key, identity_names.identity_key("id-0001"))
        self.assertNotEqual(key, identity_names.identity_key("id-0002"))
        description = identity_names.keyed_description(KIND, "id-0001")
        self.assertNotIn("id-0001", description)
        self.assertEqual(identity_names.description_key(description), key)
        self.assertEqual(
            identity_names.description_key(f"{description}\n\nSource: X | Type: User"), key
        )
        # Twelve characters of the key: 48 bits, so two of 50,000 people share a
        # label about once in 225,000 estates, where eight characters did once in four.
        self.assertEqual(identity_names.LABEL_TAIL, 12)
        self.assertEqual(identity_names.label_of(description), f"{KIND} {key[:12]}")
        self.assertEqual(identity_names.label_of(description), label("id-0001"))

    def test_an_identifier_that_is_or_holds_an_address_is_refused(self) -> None:
        for identifier in (
            "ada.lovelace@example.com",
            "user/ada.lovelace@example.com",
            "ocid1.user.oc1..aaaa ada@example.com",
            "@",
        ):
            with self.subTest(identifier=identifier):
                for build in _BUILDERS:
                    with self.assertRaises(identity_names.PersonalIdentifierError) as raised:
                        build(identifier)
                    # What is refused is not repeated: the message names nobody.
                    self.assertNotIn("ada", str(raised.exception))
        # A cloud's own identifier is taken as it is.
        for identifier in ("AIDAEXAMPLE0000000001", "ocid1.user.oc1..aaaaexample", "id-0001"):
            self.assertRegex(identity_names.identity_key(identifier), r"^[0-9a-f]{20}$")

    def test_two_people_whose_labels_meet_are_told_apart_by_the_last_resort(self) -> None:
        # Forced: the same label on two nodes, as a collision of the digest would give.
        same = label("id-0001")
        nodes = [
            make_node("tenant", "Tenant", source=SOURCE),
            make_node("id-0001", same, depth=1, source=SOURCE, parent_id="tenant"),
            make_node("id-0002", same, depth=1, source=SOURCE, parent_id="tenant"),
        ]
        qualify_duplicate_names(nodes)
        names = [node.name for node in nodes[1:]]
        self.assertEqual(len(set(names)), 2)
        for name in names:
            self.assertRegex(name, rf"^{same} \(Tenant\) \[[0-9a-f]+\]$|^{same} \(Tenant\)$")

    def test_a_description_with_no_key_or_two_carries_none(self) -> None:
        line = f"{identity_names.KEY_LABEL}: {identity_names.identity_key('a')}"
        other = f"{identity_names.KEY_LABEL}: {identity_names.identity_key('b')}"
        for description in (
            None,
            "",
            KIND,
            f"{KIND}\n{line}\n{other}",
            f"{KIND}\n{line}\nsomething\n{other}",
            f"{KIND} {line}",
            f"{KIND}\n{line}0",
            f"{KIND}\n{identity_names.KEY_LABEL}: XYZ",
        ):
            with self.subTest(description=description):
                self.assertIsNone(identity_names.description_key(description))
                self.assertIsNone(identity_names.label_of(description))
        # An identity with no identifier is given no key and is found by its name.
        self.assertEqual(identity_names.keyed_description(KIND, ""), KIND)
        self.assertEqual(identity_names.stable_label(KIND, ""), KIND)


class PlanTest(ConfigSandbox):
    def test_the_component_with_the_node_s_key_takes_the_node_s_name(self) -> None:
        nodes = estate(HIDDEN, {"id-0001": "ada@example.com"})
        self.assertEqual(planned(nodes, [held("c1", "ada", "id-0001")]), [("c1", label("id-0001"))])
        # Already under its name: nothing to do.
        self.assertEqual(planned(nodes, [held("c1", label("id-0001"), "id-0001")]), [])
        self.assertTrue(all(r.personal for r in plan_identity_renames(nodes, [], owner_of)))

    def test_a_key_that_names_no_one_component_renames_none(self) -> None:
        nodes = estate(None, {"id-0001": "ada.l@example.com"})
        cases: Dict[str, List[Dict[str, Any]]] = {
            "two components carry the key": [
                held("c1", "ada", "id-0001"),
                held("c2", "ada-2", "id-0001"),
            ],
            "the carrier is another source's": [held("c1", "ada", "id-0001", "OtherIdentity")],
            "the carrier was made by hand": [held("c1", "ada", "id-0001", None)],
            "the carrier has no _id": [{**held("c1", "ada", "id-0001"), "_id": ""}],
            "the new name is held by a component that stays": [
                held("c1", "ada", "id-0001"),
                {"_id": "c9", "name": "ada.l", "description": "Made by hand."},
            ],
        }
        for case, components in cases.items():
            with self.subTest(case=case):
                self.assertEqual(planned(nodes, components), [])
        twice = [*nodes, person("id-0001", "other@example.com")]
        self.assertEqual(planned(twice, [held("c1", "ada", "id-0001")]), [])

    def test_two_people_who_exchange_names_are_both_renamed(self) -> None:
        nodes = estate(None, {"id-0001": "b@example.com", "id-0002": "a@example.com"})
        components = [held("c1", "a", "id-0001"), held("c2", "b", "id-0002")]
        self.assertEqual(sorted(planned(nodes, components)), [("c1", "b"), ("c2", "a")])

    def test_only_with_names_hidden_is_a_departed_person_relabelled(self) -> None:
        gone = held("c2", "grace.hopper", "id-0002")
        one = {"id-0001": "ada@example.com"}
        self.assertEqual(planned(estate(None, one), [gone]), [])
        self.assertEqual(planned(estate(HIDDEN, one), [gone]), [("c2", label("id-0002"))])
        # One of another source, or with no key, is left as it is.
        self.assertEqual(
            planned(estate(HIDDEN, one), [held("c2", "grace", "id-0002", "OtherIdentity")]), []
        )
        self.assertEqual(planned(estate(HIDDEN, one), [held("c2", "grace", None)]), [])

    def test_a_key_line_added_by_hand_invents_no_label(self) -> None:
        nodes = estate(HIDDEN, {"id-0001": "ada@example.com"})
        key = identity_names.identity_key("id-0002")
        line = f"{identity_names.KEY_LABEL}: {key}"
        provenance = f"\n\nSource: {SOURCE} | Type: "
        cases = {
            "a component of the source that is no person": f"{KIND}\n{line}{provenance}Team",
            "a type the mapper did not write": f"{KIND}\n{line}",
            "the line is not where the sync writes it": f"{KIND}\nNote\n{line}{provenance}User",
            "the line stands first": f"{line}{provenance}User",
            "a kind was put on the key's line": f"{KIND} {line}{provenance}User",
        }
        for case, description in cases.items():
            with self.subTest(case=case):
                component = {"_id": "c2", "name": "grace.hopper", "description": description}
                self.assertEqual(planned(nodes, [component]), [])
        # The same component as the sync wrote it is the person who left.
        written = {
            "_id": "c2",
            "name": "grace.hopper",
            "description": f"{KIND}\n{line}{provenance}User",
        }
        self.assertEqual(planned(nodes, [written]), [("c2", label("id-0002"))])
        # A root that names no person type, or a caller that cannot read types, relabels nobody.
        nodes[0].extra_fields[identity_names.PERSON_TYPES_FIELD] = []
        self.assertEqual(planned(nodes, [written]), [])
        self.assertEqual(person_types(estate(HIDDEN)), {SOURCE: {"User"}})
        self.assertEqual(plan_identity_renames(estate(HIDDEN, {}), [written], owner_of), [])

    def test_the_components_that_share_a_key_are_named_for_the_aligner_only(self) -> None:
        nodes = estate(HIDDEN, {"id-0001": "ada@example.com"})
        twice = [held("c1", "ada", "id-0001"), held("c2", "ada-2", "id-0001")]
        once = held("c3", "grace", "id-0002")
        self.assertEqual(conflicting_holders(nodes, [*twice, once], owner_of), ["ada", "ada-2"])
        # Another source's, and a key held once, are no conflict.
        theirs = [held("c4", "x", "id-0001", OTHER), held("c5", "y", "id-0001", OTHER)]
        self.assertEqual(conflicting_holders(nodes, [once, *theirs], owner_of), [])
        self.assertEqual(
            conflicting_holders([make_node("a", "A", source=SOURCE)], twice, owner_of), []
        )

    def test_a_tree_with_no_key_and_names_shown_is_not_planned_for(self) -> None:
        plain = [make_node("a", "A", source=SOURCE)]
        self.assertFalse(carries_identities(plain))
        self.assertEqual(planned(plain, [held("c1", "ada", "id-0001")]), [])
        self.assertEqual(hides_names(estate(HIDDEN)), [SOURCE])
        self.assertEqual(hides_names(estate()), [])
        # Only True says so: a text is not a switch.
        loose = make_node("t", "T", source=SOURCE)
        loose.extra_fields[identity_names.NAMES_HIDDEN_FIELD] = "true"
        self.assertEqual(hides_names([loose]), [])

    def test_a_person_s_mark_moves_to_the_new_name(self) -> None:
        marks = {"ada": "2026-12-02", "kept": "2026-12-01", "x": "2026-12-05"}
        renames = [
            Rename("c1", "ada", "Cloud user 1234", personal=True),
            Rename("c2", "x", "kept", personal=True),
            Rename("c3", "kept-calm", "other"),
        ]
        self.assertEqual(
            moved_marks(marks, renames), {"Cloud user 1234": "2026-12-02", "kept": "2026-12-01"}
        )
        self.assertEqual(marks["ada"], "2026-12-02")
        unmoved = {"kept": "2026-12-01"}
        self.assertIs(moved_marks(unmoved, [Rename("c1", "ada", "b", personal=True)]), unmoved)
        self.assertIsNone(moved_marks(None, renames))


class UnconfirmedTest(ConfigSandbox):
    """A new root that may be a component its source already holds as another
    resource type is held back, with what is beneath it, until a run can say."""

    LISTED = "Listed cluster"

    def tree(self, marked: bool = True) -> List[ResourceNode]:
        root = make_node("root", "shop", source=SOURCE, resource_type="Cluster")
        if marked:
            root.extra_fields[identity_names.MAY_BE_TYPE_FIELD] = self.LISTED
        child = make_node("child", "team-a", 1, SOURCE, parent_id="root")
        leaf = make_node("leaf", "web", 2, SOURCE, parent_id="child")
        other = make_node("other", "plain", source=SOURCE)
        return [root, child, leaf, other]

    @staticmethod
    def component(name: str, kind: str, source: str = SOURCE) -> Dict[str, Any]:
        return {"_id": f"c-{name}", "name": name, "description": f"Source: {source} | Type: {kind}"}

    def held_back(self, nodes: List[ResourceNode], *components: Dict[str, Any]) -> set[str]:
        return unconfirmed(nodes, list(components), owner_of, resource_type_of)

    def test_a_root_that_may_be_a_held_component_is_held_back_with_its_subtree(self) -> None:
        listed = self.component("shop (listed)", self.LISTED)
        self.assertEqual(self.held_back(self.tree(), listed), {"root", "child", "leaf"})

    def test_a_root_the_source_already_holds_by_name_is_pushed(self) -> None:
        listed = self.component("shop (listed)", self.LISTED)
        own = self.component("shop", "Cluster")
        self.assertEqual(self.held_back(self.tree(), listed, own), set())

    def test_nothing_is_held_back_where_the_source_holds_nothing_of_that_type(self) -> None:
        self.assertEqual(self.held_back(self.tree()), set())
        self.assertEqual(self.held_back(self.tree(), self.component("x", "Cluster")), set())

    def test_another_source_s_component_holds_nothing_back(self) -> None:
        listed = self.component("shop (listed)", self.LISTED, OTHER)
        self.assertEqual(self.held_back(self.tree(), listed), set())

    def test_a_root_without_the_marker_is_pushed(self) -> None:
        listed = self.component("shop (listed)", self.LISTED)
        self.assertEqual(self.held_back(self.tree(marked=False), listed), set())

    def test_a_marker_that_is_no_text_or_not_on_a_root_holds_nothing_back(self) -> None:
        listed = self.component("shop (listed)", self.LISTED)
        nodes = self.tree(marked=False)
        nodes[0].extra_fields[identity_names.MAY_BE_TYPE_FIELD] = 7
        nodes[1].extra_fields[identity_names.MAY_BE_TYPE_FIELD] = self.LISTED
        self.assertEqual(self.held_back(nodes, listed), set())

    def keyed(self, name: str, kind: str = "Cluster", source: str = SOURCE) -> Dict[str, Any]:
        held = self.component(name, kind, source)
        held["description"] = (
            f"{identity_names.keyed_description('Cluster', 'record-1')}\n\n{held['description']}"
        )
        return held

    def test_a_root_beside_a_keyed_component_of_its_type_the_tree_lacks_is_held_back(
        self,
    ) -> None:
        # The keyed component may be the root under a name given while its key
        # could not be read: pushed, the root would be a second component.
        self.assertEqual(
            self.held_back(self.tree(), self.keyed("old-shop")), {"root", "child", "leaf"}
        )

    def test_a_keyed_component_the_tree_holds_or_of_another_kind_holds_nothing_back(
        self,
    ) -> None:
        nodes = self.tree()
        nodes[3].resource_type = "Cluster"
        for held in (
            self.keyed("plain"),
            self.keyed("old-shop", kind="Namespace"),
            self.keyed("old-shop", source=OTHER),
            self.component("old-shop", "Cluster"),
        ):
            with self.subTest(held=held["description"][-40:], name=held["name"]):
                self.assertEqual(self.held_back(nodes, held), set())
        # The root itself held by its name is pushed, beside any keyed component.
        self.assertEqual(
            self.held_back(nodes, self.keyed("old-shop"), self.component("shop", "Cluster")), set()
        )
        self.assertEqual(self.held_back(self.tree(marked=False), self.keyed("old-shop")), set())


class CarryKeysTest(ConfigSandbox):
    """A root whose reading was not made says no key: it is given the one its
    component carries, so that the component keeps it."""

    KEY = identity_names.identity_key("record-1")

    def root(self, marked: bool = True, description: str = "Cluster") -> ResourceNode:
        node = make_node("root", "shop", source=SOURCE, resource_type="Cluster")
        node.description = description
        if marked:
            node.extra_fields[identity_names.MAY_BE_TYPE_FIELD] = UnconfirmedTest.LISTED
        return node

    def component(
        self, kind: str = "Cluster", source: str = SOURCE, name: str = "shop"
    ) -> Dict[str, Any]:
        body = f"Cluster\n{identity_names.KEY_LABEL}: {self.KEY}"
        return {
            "_id": "c-1",
            "name": name,
            "description": f"{body}\n\nSource: {source} | Type: {kind}",
        }

    def carried(self, node: ResourceNode, *components: Dict[str, Any]) -> int:
        return carry_keys([node], list(components), owner_of, resource_type_of)

    def test_the_root_takes_the_key_its_component_carries(self) -> None:
        node = self.root()
        self.assertEqual(self.carried(node, self.component()), 1)
        self.assertEqual(identity_names.description_key(node.description), self.KEY)
        self.assertTrue(node.description.startswith("Cluster\n"))

    def test_only_a_marked_root_without_a_key_of_its_own_takes_one(self) -> None:
        child = make_node("child", "shop", 1, SOURCE, parent_id="root", resource_type="Cluster")
        child.extra_fields[identity_names.MAY_BE_TYPE_FIELD] = UnconfirmedTest.LISTED
        child.description = "Cluster"
        for node in (
            self.root(marked=False),
            self.root(description=identity_names.keyed_description("Cluster", "record-2")),
            child,
        ):
            before = node.description
            with self.subTest(node=node.id, description=before[:12]):
                self.assertEqual(self.carried(node, self.component()), 0)
                self.assertEqual(node.description, before)

    def test_a_component_of_another_source_type_or_name_gives_no_key(self) -> None:
        for component in (
            self.component(source=OTHER),
            self.component(kind=UnconfirmedTest.LISTED),
            self.component(name="shop (ROSA)"),
            {"_id": "c-1", "name": "shop", "description": "Source: CloudIdentity | Type: Cluster"},
        ):
            node = self.root()
            with self.subTest(component=component["description"][-40:]):
                self.assertEqual(self.carried(node, component), 0)
                self.assertIsNone(identity_names.description_key(node.description))

    def test_what_is_not_shaped_as_a_key_is_never_written(self) -> None:
        self.assertEqual(identity_names.with_key("Cluster", "not-a-key"), "Cluster")
        self.assertEqual(identity_names.with_key("Cluster", self.KEY.upper()), "Cluster")
        self.assertEqual(
            identity_names.with_key("Cluster", self.KEY),
            f"Cluster\n{identity_names.KEY_LABEL}: {self.KEY}",
        )


class SwitchTest(ConfigSandbox):
    """Through the fake Ardoq: the switch renames every person and deletes nobody."""

    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        Config.ARDOQ_COMPONENT_TYPE_ID = TYPE_ID
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = TYPE_ID
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.server = FakeArdoq()
        self.ws = self.server.create_workspace("Identity")
        self.client = ArdoqClient(
            base_url_override=BASE_URL, token_override="t", session=fake_session(self.server)
        )

    def ids(self) -> Dict[str, str]:
        return {c["name"]: c["_id"] for c in self.server.components_in(self.ws)}

    def align(
        self,
        nodes: List[ResourceNode],
        marks: Dict[str, str],
        now: datetime = NOW,
        source: str = SOURCE,
    ) -> Tuple[ModelAligner, Optional[Dict[str, str]], str]:
        """The aligner after a run, the marks it returns and everything it logged."""
        aligner = ModelAligner(self.client)
        with self.assertLogs(level=logging.DEBUG) as logs:
            logging.getLogger("test").debug("run")
            after = aligner.align_workspace(self.ws, nodes, source, marks, now)
        self.assertTrue(aligner.last_push_succeeded)
        return aligner, after, "\n".join(logs.output)

    def deletes(self) -> List[Any]:
        return [
            entry
            for request in self.server.batch_requests
            for entry in request.get("components", {}).get("delete", [])
        ]

    def assert_names_nobody(self, *texts: object) -> None:
        text = json.dumps(texts, default=str)
        for name in NAMES:
            self.assertNotIn(name, text)
            self.assertNotIn(name.split(".")[1], text)

    def test_switching_names_off_renames_every_person_in_place(self) -> None:
        _, marks, _ = self.align(estate(), {})
        before = self.ids()
        self.assertEqual(sorted(before), sorted(["Tenant", *NAMES]))
        self.server.batch_requests.clear()

        # Every person changes name at once: five of six, far past the breaker.
        aligner, after, logged = self.align(estate(HIDDEN), marks or {})
        now = self.ids()
        self.assertEqual(sorted(now), sorted(["Tenant", *(label(i) for i in PEOPLE)]))
        for identifier, address in PEOPLE.items():
            self.assertEqual(now[label(identifier)], before[address.split("@")[0]])
        self.assertEqual(self.deletes(), [])
        self.assertEqual(aligner.last_withheld, [])
        self.assertNotIn("deletion_breaker", logged)
        self.assertNotIn("orphaned", logged)
        self.assertIn("renamed 5 identity component(s) in place", logged)
        self.assertIn("ardoq.identity.renamed", logged)
        self.assert_names_nobody(logged, after, aligner.last_withheld, aligner.last_spared)

        # Long after the grace period nothing is left to delete, and nothing to rename.
        self.server.batch_requests.clear()
        later = NOW + timedelta(days=400)
        aligner, after, logged = self.align(estate(HIDDEN), after or {}, later)
        self.assertEqual(self.ids(), now)
        self.assertEqual(self.deletes(), [])
        self.assertNotIn("renamed", logged)
        self.assertEqual(after, {})

    def test_switching_names_back_on_renames_the_same_components(self) -> None:
        self.align(estate(HIDDEN), {})
        before = self.ids()
        _, after, _ = self.align(estate(), {})
        now = self.ids()
        for identifier, address in PEOPLE.items():
            self.assertEqual(now[address.split("@")[0]], before[label(identifier)])
        self.assertEqual((len(now), self.deletes(), after), (6, [], {}))

    def test_a_person_renamed_in_the_cloud_keeps_the_component(self) -> None:
        self.align(estate(), {})
        before = self.ids()
        renamed = {**PEOPLE, "id-0001": "ada.king@example.com"}
        aligner, after, logged = self.align(estate(None, renamed), {})
        now = self.ids()
        self.assertEqual(now["ada.king"], before["ada.lovelace"])
        self.assertNotIn("ada.lovelace", now)
        self.assertEqual((self.deletes(), after), ([], {}))
        # The old name is not kept as a mark for another environment, nor logged.
        self.assertNotIn("lovelace", json.dumps([logged, after, aligner.last_withheld]))

    def test_with_names_hidden_a_person_who_left_is_relabelled_before_ageing_out(self) -> None:
        _, marks, _ = self.align(estate(), {})
        before = self.ids()
        # One person left while names were shown, and is marked under the name.
        stayed = {i: a for i, a in PEOPLE.items() if i != "id-0002"}
        _, marks, shown = self.align(estate(None, stayed), marks or {})
        self.assertEqual(sorted(marks or {}), ["grace.hopper"])
        self.assertIn("grace.hopper", shown)
        first_marked = (marks or {})["grace.hopper"]

        # The switch, and a second person gone in the same run.
        fewer = {i: a for i, a in stayed.items() if i != "id-0003"}
        self.server.batch_requests.clear()
        day = NOW + timedelta(days=1)
        aligner, after, logged = self.align(estate(HIDDEN, fewer), marks or {}, day)
        now = self.ids()
        self.assertEqual(now[label("id-0002")], before["grace.hopper"])
        self.assertEqual(now[label("id-0003")], before["alan.turing"])
        self.assertEqual(self.deletes(), [])
        self.assert_names_nobody(logged, after, aligner.last_withheld)
        # The mark went with the component, and kept its time.
        self.assertEqual(sorted(after or {}), sorted([label("id-0002"), label("id-0003")]))
        self.assertEqual((after or {})[label("id-0002")], first_marked)

        # After the grace period each goes, under its label.
        late = NOW + timedelta(days=400)
        aligner, after, logged = self.align(estate(HIDDEN, fewer), after or {}, late)
        self.assertEqual(sorted(self.ids()), sorted(["Tenant", *(label(i) for i in fewer)]))
        self.assert_names_nobody(logged, after)

    def test_another_source_s_people_in_the_workspace_are_never_logged(self) -> None:
        # Two identity sources share one workspace; the other's people stay named.
        theirs = {"id-9001": "katherine.johnson@example.com", "id-9002": "mary.jackson@example.com"}
        self.align(estate(None, theirs, OTHER), {}, source=OTHER)
        for flags in (None, HIDDEN):
            with self.subTest(hidden=flags is not None):
                aligner, after, logged = self.align(estate(flags), {})
                for name in ("katherine", "johnson", "mary", "jackson", "Tenant of"):
                    self.assertNotIn(name, json.dumps([logged, after, aligner.last_withheld]))
                self.assertNotIn("orphaned", logged)
        # They are still there, under their names, and nothing of theirs was deleted.
        self.assertIn("katherine.johnson", self.ids())
        self.assertEqual(self.deletes(), [])

    def test_with_names_hidden_the_source_s_own_orphans_are_counted_not_named(self) -> None:
        # Six teams and two people: one team of nine goes, well under the breaker.
        teams = [team(f"Team {n}") for n in range(5)]
        named = team("Payments admins of jane.roe")
        self.align([*estate(), *teams, named], {})
        _, after, shown = self.align([*estate(), *teams], {})
        self.assertIn("jane.roe", shown)
        self.assertRegex(shown, r"1 orphaned component\(s\) found. Orphans: ")
        _, _, logged = self.align([*estate(HIDDEN), *teams], after or {})
        self.assertRegex(logged, r"1 orphaned component\(s\) found\.(\n|$)")
        self.assertNotIn("jane.roe", logged)
        self.assertNotIn("Orphans:", logged)

    def test_with_names_hidden_a_foreign_name_met_is_counted_not_named(self) -> None:
        by_hand = make_node("h", "Team of jane.roe", source="Hand")
        self.client.push_model_tree([by_hand], self.ws)
        clash = team("Team of jane.roe")
        _, _, logged = self.align([*estate(HIDDEN), clash], {})
        self.assertIn("1 name(s) belong to a component of another source", logged)
        self.assertNotIn("jane.roe", logged)
        _, _, shown = self.align([*estate(), team("Team of jane.roe")], {})
        self.assertIn("jane.roe", shown)

    def test_a_held_read_drops_the_mark_of_a_name_a_key_two_components_carry(self) -> None:
        self.align(estate(), {})
        self.client.push_model_tree(
            [estate()[0], person("id-0001", "ada.copy@example.com")], self.ws
        )
        month_ago = (NOW - timedelta(days=30)).isoformat()
        aligner = ModelAligner(self.client)
        # A read of something of no type: as in any other run, neither holder of
        # the key is missing, so a mark of one goes; one of a name nobody holds stays.
        after = aligner.align_workspace(
            self.ws,
            estate(HIDDEN),
            SOURCE,
            {"ada.copy": month_ago, "gone": month_ago},
            NOW,
            every_type_unread=True,
        )
        self.assertEqual(after, {"gone": month_ago})
        self.assertEqual(self.deletes(), [])

    def test_a_key_two_components_carry_renames_marks_and_logs_neither(self) -> None:
        _, marks, _ = self.align(estate(), {})
        # A second component with ada's key, as a restore or a hand copy leaves one.
        self.client.push_model_tree(
            [estate()[0], person("id-0001", "ada.copy@example.com")], self.ws
        )
        before = self.ids()
        self.assertIn("ada.copy", before)
        self.server.batch_requests.clear()

        # The node is pushed under its own name, which makes a third holder.
        for day, holders in ((1, 2), (400, 3)):
            with self.subTest(day=day):
                aligner, after, logged = self.align(
                    estate(HIDDEN), marks or {}, NOW + timedelta(days=day)
                )
                now = self.ids()
                # Neither holder is renamed, marked, held back or deleted.
                self.assertEqual(now["ada.lovelace"], before["ada.lovelace"])
                self.assertEqual(now["ada.copy"], before["ada.copy"])
                self.assertEqual(self.deletes(), [])
                self.assertEqual((after, aligner.last_withheld), ({}, []))
                # One warning and one audit event, with counts and no name.
                self.assertEqual(logged.count("identity key(s) are each carried"), 1)
                self.assertIn("1 identity key(s) are each carried by more than one", logged)
                self.assertIn(f"({holders} in all)", logged)
                self.assertEqual(logged.count("ardoq.identity.key_conflict"), 1)
                self.assertNotIn("orphaned", logged)
                for name in ("ada", "lovelace", "copy"):
                    self.assertNotIn(name, logged.replace("carried", ""))
                marks = after
        # The other four were renamed in place all the same.
        for identifier in ("id-0002", "id-0003", "id-0004", "id-0005"):
            self.assertEqual(now[label(identifier)], before[PEOPLE[identifier].split("@")[0]])

        # Once one component carries the key again it is renamed like any other.
        self.server.batch_requests.clear()
        del self.server.components[before["ada.copy"]]
        del self.server.components[now[label("id-0001")]]
        self.align(estate(HIDDEN), marks or {}, NOW + timedelta(days=401))
        self.assertEqual(self.ids()[label("id-0001")], before["ada.lovelace"])
        self.assertEqual(self.deletes(), [])


class _Line(FakeArdoqAdapter):
    """The way to one environment, which can be cut."""

    down = False

    def send(
        self, request: requests.PreparedRequest, *args: Any, **kwargs: Any
    ) -> requests.Response:
        if self.down:
            raise requests.ConnectionError("the environment is not reachable")
        return super().send(request, *args, **kwargs)


class SecondaryEnvironmentTest(ConfigSandbox):
    """An environment that missed a person's rename catches up by renaming its
    own component in place: nothing is deleted there and no name is made again."""

    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        Config.ARDOQ_COMPONENT_TYPE_ID = TYPE_ID
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = TYPE_ID
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": PROD_URL, "token": "t", "org_label": None},
            3: {"url": UAT_URL, "token": "t", "org_label": None},
        }
        self.prod, self.uat = FakeArdoq(), FakeArdoq()
        for server in (self.prod, self.uat):
            server.workspaces["ws"] = {"_id": "ws", "name": "identity", "componentModel": "m"}
        self.line = _Line(self.uat)
        self.session = requests.Session()
        self.session.mount(PROD_URL, FakeArdoqAdapter(self.prod))
        self.session.mount(UAT_URL, self.line)
        for target in (
            "ardoq_sync.sync.client.time.sleep",
            "ardoq_sync.sync.multi_client.time.sleep",
        ):
            patcher = patch(target)
            patcher.start()
            self.addCleanup(patcher.stop)

    @staticmethod
    def ids(server: FakeArdoq) -> Dict[str, str]:
        return {c["name"]: c["_id"] for c in server.components_in("ws")}

    @staticmethod
    def deletes(server: FakeArdoq) -> List[Any]:
        return [
            entry
            for request in server.batch_requests
            for entry in request.get("components", {}).get("delete", [])
        ]

    def run_once(
        self, nodes: List[ResourceNode], marks: Dict[str, str], day: int, carried: bool = False
    ) -> Tuple[ArdoqMultiClient, Dict[str, str], str]:
        multi = ArdoqMultiClient(FakeFlags(), session=self.session)
        if carried:
            multi.carry_drift([3])
        with self.assertLogs(level=logging.DEBUG) as logs:
            after = ModelAligner(multi).align_workspace(
                "ws", nodes, SOURCE, marks, NOW + timedelta(days=day)
            )
        return multi, after or {}, "\n".join(logs.output)

    def test_a_drifted_secondary_renames_in_place_when_it_catches_up(self) -> None:
        _, marks, _ = self.run_once(estate(), {}, 0)
        before = self.ids(self.uat)
        self.assertEqual(sorted(before), sorted(["Tenant", *NAMES]))

        # The switch, with one person gone, while the secondary cannot be reached.
        fewer = {i: a for i, a in PEOPLE.items() if i != "id-0002"}
        self.line.down = True
        run1, marks, _ = self.run_once(estate(HIDDEN, fewer), marks, 1)
        self.assertEqual(run1.drifted_environments(full_run=True), [3])
        self.assertIn(label("id-0001"), self.ids(self.prod))
        self.assertEqual(self.ids(self.uat), before)
        # A person's rename stays one where an environment missed it: no
        # person's name reaches the marks the sync state keeps.
        kept = json.dumps(marks)
        for name in NAMES:
            self.assertNotIn(name, kept)

        # Reached again, long after the grace period of anything it holds.
        self.line.down = False
        self.uat.batch_requests.clear()
        for day in (2, 30):
            run2, marks, logged = self.run_once(estate(HIDDEN, fewer), marks, day, carried=True)
            self.assertEqual(run2.drifted_environments(full_run=True), [])
            for name in NAMES:
                self.assertNotIn(name, logged)
                self.assertNotIn(name.split(".")[1], logged)
        now = self.ids(self.uat)
        for identifier in fewer:
            self.assertEqual(now[label(identifier)], before[PEOPLE[identifier].split("@")[0]])
        # Nobody was made again under a name, and the one who left went under the label.
        self.assertEqual(sorted(now), sorted(["Tenant", *(label(i) for i in fewer)]))
        gone = [str(entry) for entry in self.deletes(self.uat)]
        self.assertEqual(len(gone), 1)
        self.assertNotIn(
            "grace", json.dumps(self.uat.batch_requests[1:]).replace("grace period", "")
        )
