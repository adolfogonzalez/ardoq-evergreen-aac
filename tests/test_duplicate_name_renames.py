"""A component keeps its identity when the name its node is pushed under
changes because a namesake came or went (ADR 0069): runs against the fake
Ardoq, through the real clients, in an environment of real names, a masked
primary and a masked secondary. Every name is a seeded fake."""

import logging
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from unittest.mock import patch

from _testsupport import make_node
from test_cut_name_rename import audits, name_updates, parts_in, renames_sent, text_held, words
from test_masked_client import DEV, MASKING_ON, PROD, WS, Deployment

from ardoq_sync.catalog_identity import GC_STALE_DAYS_LIMIT
from ardoq_sync.models import (
    MAX_QUALIFIED_NAME_LENGTH,
    ResourceNode,
    digest_cut_inside_a_word,
    qualify_duplicate_names,
    with_digest,
)
from ardoq_sync.sync.aligner import ModelAligner
from ardoq_sync.sync.pushed_names import (
    NAMES_KEY,
    PUSHED_NAMES_STATE_KEY,
    RENAMED_FROM_KEY,
    SEEN_KEY,
)
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.identity_names import MAY_BE_TYPE_FIELD, NAMES_HIDDEN_FIELD

SOURCE = "AWS"
KEY = f"{WS}|{SOURCE}"
HOST = "web01.corp.example.com"
RENAMED = "to the name each is told apart from a namesake by now"
KEPT = "keep the name the last push gave them"


def domain(node: str, name: str) -> ResourceNode:
    return make_node(node, name, depth=1, source=SOURCE, parent_id="acct", resource_type="Domain")


def payments(node: str, parent: str, kind: str = "Application") -> ResourceNode:
    """A node named ``Payments`` under ``parent``, with a field no environment
    masks that tells which node a component was last written from."""
    return make_node(
        node,
        "Payments",
        depth=2,
        source=SOURCE,
        parent_id=parent,
        resource_type=kind,
        extra_fields={"active_state": f"node-{node}"},
    )


def estate(*named: ResourceNode) -> List[ResourceNode]:
    """An account, three domains, eight hosts and ``named``: enough that one
    component going missing is far from what trips the deletion breaker."""
    nodes = [make_node("acct", "Estate", source=SOURCE, resource_type="Account")]
    nodes += [domain("d1", "Retail"), domain("d2", "Wholesale"), domain("d3", "Corporate")]
    nodes += [
        make_node(
            f"h{number}",
            f"vm-prod-{number:02d}",
            depth=1,
            source=SOURCE,
            parent_id="acct",
            resource_type="Instance",
        )
        for number in range(1, 9)
    ]
    return [*nodes, *named]


def alone() -> List[ResourceNode]:
    """A push names its nodes in place, so each run takes nodes of its own."""
    return [payments("a", "d1")]


def with_a_namesake() -> List[ResourceNode]:
    return [payments("a", "d1"), payments("b", "d2", "Service")]


def in_place_of(flags: Optional[Mapping[str, bool]], priorities: Sequence[int]) -> Tuple[int, ...]:
    """The environments a namesake's coming or going renames in place: the
    one the run reads, which is the primary unless that is masked and
    production holds real names, and the primary."""
    primary = max(priorities)
    reader = PROD if flags and PROD in priorities else primary
    return tuple(dict.fromkeys((reader, primary)))


class Runs(Deployment):
    """Runs that share one sync state, as the runs of a deployment do."""

    def setUp(self) -> None:
        super().setUp()
        self.state: Dict[str, Any] = {}
        self.marks: Dict[str, str] = {}
        self.day = 0
        self.flags: Optional[Mapping[str, bool]] = None
        self.priorities: Tuple[int, ...] = ()

    def start(self, flags: Optional[Mapping[str, bool]], *priorities: int) -> None:
        self.flags, self.priorities = flags, priorities
        self.deploy(*priorities)

    def run_day(self, *named: ResourceNode, **unread: Any) -> None:
        """One run of the next day over the estate with ``named`` in it."""
        for priority in self.priorities:
            self.servers[priority].batch_requests.clear()
            self.servers[priority].request_log.clear()
        self.marks = self.run_once(
            self.flags, estate(*named), self.marks, self.state, days=self.day, **unread
        )
        self.day += 1

    def in_place(self) -> Tuple[int, ...]:
        return in_place_of(self.flags, self.priorities)

    def by_name(self) -> Tuple[int, ...]:
        """Every other environment: pushed by name, and asked no rename."""
        return tuple(p for p in self.priorities if p not in self.in_place())

    def by_node(self, priority: int) -> Dict[str, str]:
        """Node -> ``_id`` of the component last written from it, whatever the
        component is called there."""
        written: Dict[str, str] = {}
        for component in self.servers[priority].components_in(WS):
            fields: Dict[str, Any] = component.get("customFields") or {}
            if fields.get("Active_State"):
                written[str(fields["Active_State"])[len("node-") :]] = str(component["_id"])
        return written

    def by_hand(self, priority: int) -> None:
        """A reference and a field people added to every component."""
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

    def assert_kept(self, priority: int, ids: Sequence[str], renames: int) -> None:
        """Every component of ``ids`` is still there with what people added,
        nothing was deleted and ``renames`` names were changed in place."""
        server = self.servers[priority]
        self.assertLessEqual(set(ids), set(self.ids(priority)))
        self.assertEqual(self.deletes(priority), [])
        self.assertEqual(len(renames_sent(server)), renames)
        self.assertIn(f"r-hand-{priority}", server.references)
        for component in server.components_in(WS):
            if component["_id"] in ids:
                self.assertEqual(component["customFields"]["Owner_Note"], "kept by hand")


class TestANamesakeComesAndGoes(Runs):
    """Day 1 one ``Payments``; day 2 a second of another type; day 3 it is
    gone again. The first component is the same one throughout, in the
    environment the run reads and in the primary. Any other environment is
    pushed by name: the node makes a component under its new name, the one
    under the earlier name is marked, and the node is written onto it again
    when it takes that name back."""

    def comes_and_goes(self, flags: Optional[Mapping[str, bool]], *priorities: int) -> None:
        self.start(flags, *priorities)
        self.run_day(*alone())
        first = {priority: self.by_node(priority)["a"] for priority in priorities}
        ids = {priority: self.ids(priority) for priority in priorities}
        for priority in priorities:
            self.by_hand(priority)

        with self.assertLogs("ardoq_sync", logging.INFO) as logs:
            self.run_day(*with_a_namesake())
        # What an environment pushed by name still holds under the earlier
        # name is marked, to age out there.
        self.assertEqual(list(self.marks), ["Payments"] if self.by_name() else [])
        self.assertEqual(
            [int(event["count"]) for event in audits(logs, "ardoq.duplicate_names.renamed")],
            [1] * len(self.in_place()),
        )
        self.assertEqual(audits(logs, "ardoq.cut_names.renamed"), [])
        self.assertNotIn("Payments", "\n".join(o for o in logs.output if RENAMED in o))
        for priority in self.by_name():
            with self.subTest(day=2, by_name=priority):
                self.assert_kept(priority, ids[priority], 0)
                self.assertNotIn(self.by_node(priority)["a"], ids[priority])
        for priority in self.in_place():
            with self.subTest(day=2, environment=priority):
                self.assert_kept(priority, ids[priority], 1)
                written = self.by_node(priority)
                self.assertEqual(written["a"], first[priority])
                self.assertNotIn(written["b"], ids[priority])
                self.assertEqual(len(self.ids(priority)), len(ids[priority]) + 1)
        if PROD in priorities:
            held = self.held(PROD)
            self.assertEqual(held["Payments (Retail)"]["_id"], first[PROD])
            self.assertNotIn("Payments", held)
            self.assertIn("Payments (Wholesale)", held)
        second = {priority: self.by_node(priority)["b"] for priority in priorities}

        # A steady run renames nothing and asks what the run after it asks.
        sent: Dict[int, Any] = {}
        for _ in range(2):
            self.run_day(*with_a_namesake())
            for priority in priorities:
                server = self.servers[priority]
                with self.subTest(steady=self.day, environment=priority):
                    self.assert_kept(priority, ids[priority], 0)
                    now = (list(server.request_log), list(server.batch_requests))
                    self.assertEqual(sent.setdefault(priority, now), now)

        # The namesake leaves: the first is called as it was, and is the same.
        self.run_day(*alone())
        for priority in priorities:
            with self.subTest(day=3, environment=priority):
                self.assert_kept(priority, ids[priority], int(priority in self.in_place()))
                if priority in self.in_place():
                    self.assertEqual(self.by_node(priority)["a"], first[priority])
                # The one that left is an orphan like any other: marked, not deleted.
                self.assertIn(second[priority], self.ids(priority))
        # And so is, where an environment is pushed by name, what it holds
        # under the name the first had meanwhile.
        left = ["Payments (Retail)"] if self.by_name() else []
        self.assertEqual(len(self.marks), 1 + len(left))
        if PROD in priorities:
            self.assertEqual(self.held(PROD)["Payments"]["_id"], first[PROD])
            self.assertEqual(sorted(self.marks), [*left, "Payments (Wholesale)"])

    def test_in_a_primary_that_holds_real_names(self) -> None:
        self.comes_and_goes(None, PROD)

    def test_in_a_masked_primary(self) -> None:
        self.comes_and_goes(MASKING_ON, DEV)

    def test_in_a_primary_beside_a_masked_secondary_pushed_by_name(self) -> None:
        self.comes_and_goes(MASKING_ON, PROD, DEV)

    def test_in_a_masked_primary_and_the_environment_the_run_reads_beside_it(self) -> None:
        self.comes_and_goes(MASKING_ON, 5, PROD)

    def test_in_those_two_beside_a_third_pushed_by_name(self) -> None:
        self.comes_and_goes(MASKING_ON, 5, PROD, DEV)

    def test_without_the_record_the_component_is_made_anew_and_the_first_orphaned(self) -> None:
        # What every run did before, and what a run without a state still does.
        self.start(None, PROD)
        self.run_day(*alone())
        first = self.by_node(PROD)["a"]
        self.state.clear()
        self.run_day(*with_a_namesake())
        self.assertNotEqual(self.by_node(PROD)["a"], first)
        self.assertEqual(list(self.marks), ["Payments"])
        self.assertEqual(renames_sent(self.servers[PROD]), [])


HANDED_ON_IN: Tuple[Tuple[Optional[Mapping[str, bool]], Tuple[int, ...]], ...] = (
    (None, (PROD,)),
    (MASKING_ON, (DEV,)),
    (MASKING_ON, (PROD, DEV)),
    (MASKING_ON, (5, PROD)),
)


class TestNamesHandedOn(Runs):
    """Two namesakes that move in one run: one takes the name the other had,
    or each takes the other's. Each component stays its node's, in the
    environment the run reads and in the primary; any other is asked no
    rename."""

    def moved(
        self,
        flags: Optional[Mapping[str, bool]],
        priorities: Sequence[int],
        first_to: str,
        second_to: str,
    ) -> None:
        self.start(flags, *priorities)
        self.run_day(payments("a", "d1"), payments("b", "d2"))
        written = {priority: self.by_node(priority) for priority in priorities}
        ids = {priority: self.ids(priority) for priority in priorities}
        for priority in priorities:
            self.by_hand(priority)
        self.run_day(payments("a", first_to), payments("b", second_to))
        if not self.by_name():
            self.assertEqual(self.marks, {})
        for priority in self.by_name():
            self.assert_kept(priority, ids[priority], 0)
        for priority in self.in_place():
            with self.subTest(environment=priority):
                self.assert_kept(priority, ids[priority], 2)
                self.assertEqual(self.ids(priority), ids[priority])
                self.assertEqual(self.by_node(priority), written[priority])
                # Both names changed in one request, which Ardoq takes whole or not at all.
                (request,) = [r for r in self.servers[priority].batch_requests if name_updates(r)]
                self.assertEqual(len(name_updates(request)), 2)
        self.run_day(payments("a", first_to), payments("b", second_to))
        for priority in priorities:
            self.assertEqual(renames_sent(self.servers[priority]), [])
        for priority in self.in_place():
            self.assertEqual(self.by_node(priority), written[priority])

    def test_one_takes_the_name_the_other_had(self) -> None:
        for flags, priorities in HANDED_ON_IN:
            with self.subTest(priorities=priorities):
                self.setUp()
                self.moved(flags, priorities, "d2", "d3")
        held = self.held(PROD)
        self.assertEqual(
            (held["Payments (Wholesale)"]["_id"], held["Payments (Corporate)"]["_id"]),
            (self.by_node(PROD)["a"], self.by_node(PROD)["b"]),
        )

    def test_two_exchange_their_names(self) -> None:
        for flags, priorities in HANDED_ON_IN:
            with self.subTest(priorities=priorities):
                self.setUp()
                self.moved(flags, priorities, "d2", "d1")
        held = self.held(PROD)
        self.assertEqual(
            (held["Payments (Wholesale)"]["_id"], held["Payments (Retail)"]["_id"]),
            (self.by_node(PROD)["a"], self.by_node(PROD)["b"]),
        )


class TestARunThatFails(Runs):
    def refusing(self, priority: int, renames: bool) -> Any:
        """The server of ``priority`` refusing every rename, or everything else."""
        server = self.servers[priority]
        apply = server._apply_batch  # pyright: ignore[reportPrivateUsage]

        def refuse(request: Dict[str, Any]) -> None:
            if bool(name_updates(request)) == renames:
                raise ValueError("refused")
            apply(request)

        return patch.object(server, "_apply_batch", side_effect=refuse)

    def test_a_rename_that_fails_pushes_nothing_and_the_next_run_renames(self) -> None:
        self.start(None, PROD)
        self.run_day(*alone())
        first, ids, record = self.by_node(PROD)["a"], self.ids(PROD), dict(self.state)
        with self.refusing(PROD, renames=True), self.assertLogs("ardoq_sync", logging.ERROR):
            marks = self.run_once(None, estate(*with_a_namesake()), self.marks, self.state, days=1)
        self.assertFalse(self.aligner.last_push_succeeded)
        # Nothing was pushed, nothing marked, and the record says what it said.
        self.assertEqual((marks, self.ids(PROD)), ({}, ids))
        self.assertEqual(self.state[PUSHED_NAMES_STATE_KEY], record[PUSHED_NAMES_STATE_KEY])
        self.day = 2
        self.run_day(*with_a_namesake())
        self.assertEqual(self.by_node(PROD)["a"], first)
        self.assertEqual((self.deletes(PROD), self.marks), ([], {}))
        self.assertEqual(len(renames_sent(self.servers[PROD])), 1)

    def test_a_push_that_fails_after_the_rename_is_not_renamed_again(self) -> None:
        self.start(None, PROD)
        self.run_day(*alone())
        first, ids = self.by_node(PROD)["a"], self.ids(PROD)
        with self.refusing(PROD, renames=False), self.assertLogs("ardoq_sync", logging.ERROR):
            self.run_once(None, estate(*with_a_namesake()), self.marks, self.state, days=1)
        self.assertFalse(self.aligner.last_push_succeeded)
        self.assertEqual(self.ids(PROD), ids)
        self.assertEqual(self.held(PROD)["Payments (Retail)"]["_id"], first)
        # The record says what Ardoq holds: the one that was renamed, and no more.
        self.assertEqual(
            self.state[PUSHED_NAMES_STATE_KEY][KEY][NAMES_KEY], {"a": "Payments (Retail)"}
        )
        self.day = 2
        self.run_day(*with_a_namesake())
        self.assertEqual(renames_sent(self.servers[PROD]), [])
        self.assertEqual(self.by_node(PROD)["a"], first)
        # The name it was renamed from is marked by the run that ends, as the
        # one that failed would have marked it: an environment pushed by name
        # holds a component under it still.
        self.assertEqual((self.deletes(PROD), sorted(self.marks)), ([], ["Payments"]))
        self.assertEqual(len(self.ids(PROD)), len(ids) + 1)
        self.assertNotIn(RENAMED_FROM_KEY, self.state[PUSHED_NAMES_STATE_KEY][KEY])

    def test_a_namesake_that_left_again_before_the_failed_rename_was_made(self) -> None:
        # The run that would rename fails, and the next tree is as the first:
        # the record still says the first name, and nothing is renamed.
        self.start(None, PROD)
        self.run_day(*alone())
        first = self.by_node(PROD)["a"]
        with self.refusing(PROD, renames=True), self.assertLogs("ardoq_sync", logging.ERROR):
            self.run_once(None, estate(*with_a_namesake()), self.marks, self.state, days=1)
        self.day = 2
        self.run_day(*alone())
        self.assertEqual(self.held(PROD)["Payments"]["_id"], first)
        self.assertEqual((renames_sent(self.servers[PROD]), self.deletes(PROD)), ([], []))

    def test_an_environment_pushed_by_name_is_asked_no_rename_and_refuses_none(self) -> None:
        self.start(MASKING_ON, PROD, DEV)
        self.run_day(*alone())
        first = {priority: self.by_node(priority)["a"] for priority in (PROD, DEV)}
        with (
            self.refusing(DEV, renames=True),
            self.assertLogs("ardoq_sync", logging.WARNING) as logs,
        ):
            self.run_day(*with_a_namesake())
        self.assertNotIn("DRIFT ALERT", "\n".join(logs.output))
        self.assertEqual(self.held(PROD)["Payments (Retail)"]["_id"], first[PROD])
        self.assertEqual(renames_sent(self.servers[DEV]), [])
        # The name the secondary still holds is marked, and ages out there.
        self.assertEqual(list(self.marks), ["Payments"])
        self.assertIn(first[DEV], self.ids(DEV))
        for _ in range(GC_STALE_DAYS_LIMIT + 2):
            self.run_day(*with_a_namesake())
        self.assertNotIn(first[DEV], self.ids(DEV))
        self.assertEqual(self.by_node(PROD)["a"], first[PROD])
        self.assertEqual(self.deletes(PROD), [])


class TestWhatIsNotRenamed(Runs):
    def test_a_node_its_source_renamed_is_pushed_as_a_renamed_resource_always_was(self) -> None:
        self.start(None, PROD)
        self.run_day(payments("a", "d1"))
        first = self.by_node(PROD)["a"]
        renamed = payments("a", "d1")
        renamed.name = "Billing"
        self.run_day(renamed)
        self.assertEqual(renames_sent(self.servers[PROD]), [])
        self.assertNotEqual(self.by_node(PROD)["a"], first)
        self.assertEqual(list(self.marks), ["Payments"])

    def test_a_node_renamed_by_its_source_and_told_apart_in_one_run_is_not_renamed(self) -> None:
        self.start(None, PROD)
        self.run_day(payments("a", "d1"))
        first = self.by_node(PROD)["a"]
        renamed, twin = payments("a", "d1"), payments("b", "d2")
        renamed.name = twin.name = "Billing"
        self.run_day(renamed, twin)
        self.assertEqual(renames_sent(self.servers[PROD]), [])
        self.assertEqual(self.held(PROD)["Payments"]["_id"], first)
        self.assertEqual(list(self.marks), ["Payments"])

    def test_two_new_namesakes_take_no_component_another_node_left(self) -> None:
        # "Payments" was c's. It left, and two new nodes share the name: no push
        # has seen either, so neither is given c's component.
        self.start(None, PROD)
        self.run_day(payments("c", "d3"))
        old = self.by_node(PROD)["c"]
        self.run_day(payments("a", "d1"), payments("b", "d2"))
        self.assertEqual(renames_sent(self.servers[PROD]), [])
        self.assertEqual(self.held(PROD)["Payments"]["_id"], old)
        self.assertEqual(list(self.marks), ["Payments"])

    def test_the_first_namesake_is_renamed_and_the_new_one_made(self) -> None:
        # Two children of one parent, of one type: only the record tells which
        # of them the component under the plain name is.
        self.start(None, PROD)
        self.run_day(payments("a", "d1"))
        first = self.by_node(PROD)["a"]
        self.run_day(payments("a", "d1"), payments("b", "d1"))
        self.assertEqual(self.by_node(PROD)["a"], first)
        self.assertEqual(self.held(PROD)[with_digest("Payments (Retail)", "a")]["_id"], first)
        self.assertEqual((self.marks, self.deletes(PROD)), ({}, []))


class TestNamesOthersHold(Runs):
    def held_by_another(self, description: str) -> None:
        """The name the first would be told apart by is held by a component
        that is not the tree's: the node takes a name of its own, as always,
        and its component is renamed to that."""
        self.start(None, PROD)
        self.run_day(*alone())
        first = self.by_node(PROD)["a"]
        self.servers[PROD].components["c-other"] = {
            "_id": "c-other",
            "rootWorkspace": WS,
            "name": "Payments (Retail)",
            "description": description,
        }
        self.run_day(*with_a_namesake())
        by_id = {c["_id"]: c["name"] for c in self.servers[PROD].components_in(WS)}
        self.assertEqual(by_id["c-other"], "Payments (Retail)")
        self.assertEqual(by_id[first], f"Payments (Retail) ({SOURCE})")
        self.assertEqual(self.by_node(PROD)["a"], first)
        self.assertEqual((self.marks, self.deletes(PROD)), ({}, []))
        # It leaves again: the node takes its plain name back, in place.
        del self.servers[PROD].components["c-other"]
        self.run_day(*with_a_namesake())
        self.assertEqual(self.held(PROD)["Payments (Retail)"]["_id"], first)
        self.assertEqual((self.marks, self.deletes(PROD)), ({}, []))

    def test_a_second_reading_that_fails_pushes_nothing_and_keeps_the_marks(self) -> None:
        self.start(None, PROD)
        self.run_day(*alone())
        first = self.by_node(PROD)["a"]
        self.servers[PROD].components["c-twin"] = {
            "_id": "c-twin",
            "rootWorkspace": WS,
            "name": "Payments",
            "description": f"Source: {SOURCE} | Type: Application",
        }
        read = ModelAligner._held  # pyright: ignore[reportPrivateUsage]
        readings: List[int] = []

        def held(aligner: ModelAligner, workspace_id: str, nodes: Any) -> Any:
            # The names changed after the first reading, so a second is made.
            readings.append(1)
            if len(readings) == 2:
                raise APIError("down")
            return read(aligner, workspace_id, nodes)

        with (
            patch.object(ModelAligner, "_held", held),
            self.assertLogs("ardoq_sync", logging.INFO) as logs,
        ):
            self.run_day(*with_a_namesake())
        self.assertEqual(len(readings), 2)
        self.assertIn("cannot fetch existing components", "\n".join(logs.output))
        self.assertEqual(self.marks, {})
        self.assertEqual(self.by_node(PROD), {"a": first})

    def test_a_name_a_component_made_by_hand_holds(self) -> None:
        self.held_by_another("Made by hand")

    def test_a_name_another_sources_component_holds(self) -> None:
        self.held_by_another("Source: VMware | Type: VirtualMachine")

    def test_two_components_of_the_source_under_the_former_name_and_what_an_operator_does(
        self,
    ) -> None:
        self.start(None, PROD)
        self.run_day(*alone())
        first = self.by_node(PROD)["a"]
        self.by_hand(PROD)
        self.servers[PROD].components["c-twin"] = {
            "_id": "c-twin",
            "rootWorkspace": WS,
            "name": "Payments",
            "description": f"Source: {SOURCE} | Type: Application",
        }
        for _ in range(2):
            with self.assertLogs("ardoq_sync", logging.INFO) as logs:
                self.run_day(*with_a_namesake())
            logged = "\n".join(logs.output)
            self.assertIn(f"2 component(s) {KEPT}", logged)
            self.assertNotIn("Payments", "\n".join(o for o in logs.output if KEPT in o))
            self.assertEqual(
                [int(e["count"]) for e in audits(logs, "ardoq.duplicate_names.kept")], [2]
            )
            # Which two, for the operator: by ``_id``, never by a name.
            (twins,) = [o for o in logs.output if "all hold one name" in o]
            self.assertIn(f"the components with the _id {first}, c-twin are all", twins)
            self.assertIn("in prod.ardoq.test", twins)
            self.assertNotIn("Payments", twins)
            self.assertEqual(audits(logs, "ardoq.cut_names.kept"), [])
            self.assertEqual(
                [
                    (int(e["count"]), int(e["told_apart"]))
                    for e in audits(logs, "aligner.duplicate_names.kept_earlier")
                ],
                [(1, 0)],
            )
            # Neither is renamed, marked or deleted in a run that cannot tell
            # them apart, and no third component is made for the node: it is
            # pushed under the name the last push gave it, and Ardoq refuses a
            # push by a name two components hold, as it did before the
            # namesake came. The tree waits for the operator.
            self.assertIn("push failed for workspace", logged)
            self.assertEqual((renames_sent(self.servers[PROD]), self.marks), ([], {}))
            self.assertEqual(self.deletes(PROD), [])
            names = sorted(c["name"] for c in self.servers[PROD].components_in(WS))
            self.assertEqual(names.count("Payments"), 2)
            self.assertEqual([n for n in names if n.startswith("Payments (")], [])
            # The record keeps the earlier name: the source's own, so none is kept apart.
            self.assertNotIn("a", self.state[PUSHED_NAMES_STATE_KEY][KEY].get(NAMES_KEY, {}))
        # The operator removes the one of the two that is not the node's
        # (Runbook 17), and the next run renames what is left in place.
        self.assertEqual(self.by_node(PROD)["a"], first)
        del self.servers[PROD].components["c-twin"]
        with self.assertLogs("ardoq_sync", logging.INFO) as logs:
            self.run_day(*with_a_namesake())
        self.assertEqual(audits(logs, "ardoq.duplicate_names.kept"), [])
        self.assertEqual(
            [int(e["count"]) for e in audits(logs, "ardoq.duplicate_names.renamed")], [1]
        )
        self.assertEqual(self.by_node(PROD)["a"], first)
        self.assertEqual(self.servers[PROD].components[first]["name"], "Payments (Retail)")
        self.assertEqual(
            self.servers[PROD].components[first]["customFields"]["Owner_Note"], "kept by hand"
        )
        self.assertEqual((self.marks, self.deletes(PROD)), ({}, []))
        self.assertEqual(
            self.state[PUSHED_NAMES_STATE_KEY][KEY][NAMES_KEY]["a"], "Payments (Retail)"
        )
        self.assertEqual(self.held(PROD)["Payments (Wholesale)"]["_id"], self.by_node(PROD)["b"])


class TestTheDeletionBreakerAndTheMarks(Runs):
    def test_a_renamed_component_is_no_orphan_and_counts_for_no_breaker(self) -> None:
        # Every host is told apart at once: half the tree changes its name.
        self.start(None, PROD)
        hosts = [payments(f"p{n}", "d1") for n in range(1)]
        self.run_day(*hosts)
        ids = self.ids(PROD)
        twins = [payments(f"p{n}", "d1") for n in range(1)] + [
            payments(f"q{n}", f"d{n}") for n in (2, 3)
        ]
        self.run_day(*twins)
        self.assertEqual(self.aligner.last_withheld, [])
        self.assertEqual((self.marks, self.deletes(PROD)), ({}, []))
        self.assertLessEqual(set(ids), set(self.ids(PROD)))

    def test_a_mark_the_new_name_held_is_cleared_and_the_old_name_gets_none(self) -> None:
        self.start(None, PROD)
        self.run_day(*with_a_namesake())
        first = self.by_node(PROD)["a"]
        # A mark left for the plain name by a run long ago.
        self.marks = {"Payments": (self.NOW).isoformat()}
        self.day = GC_STALE_DAYS_LIMIT + 1
        self.run_day(*alone())
        self.assertEqual(self.held(PROD)["Payments"]["_id"], first)
        self.assertEqual(list(self.marks), ["Payments (Wholesale)"])
        self.assertEqual(self.deletes(PROD), [])


class TestAReadThatLacksAPart(Runs):
    def test_the_record_keeps_what_it_says_of_the_nodes_a_partial_read_lacks(self) -> None:
        self.start(None, PROD)
        self.run_day(*with_a_namesake())
        second = self.by_node(PROD)["b"]
        # Services could not be listed: the first is alone in the tree.
        self.run_day(*alone(), unread_types={"Service"})
        self.assertEqual(
            self.state[PUSHED_NAMES_STATE_KEY][KEY][NAMES_KEY]["b"], "Payments (Wholesale)"
        )
        self.assertEqual((self.marks, self.deletes(PROD)), ({}, []))
        self.run_day(*with_a_namesake())
        self.assertEqual(self.by_node(PROD)["b"], second)
        self.assertEqual((self.marks, self.deletes(PROD)), ({}, []))

    def test_a_read_that_lists_no_kind_at_all_keeps_them_too(self) -> None:
        self.start(None, PROD)
        self.run_day(*with_a_namesake())
        self.run_day(*alone(), every_type_unread=True)
        self.assertEqual(
            self.state[PUSHED_NAMES_STATE_KEY][KEY][NAMES_KEY]["b"], "Payments (Wholesale)"
        )

    def test_a_tree_with_a_root_held_back_keeps_them_too(self) -> None:
        self.start(None, PROD)
        self.run_day(*with_a_namesake())
        # A root that may be a component the workspace holds as another type
        # is not pushed, and what is beneath it was not compared.
        root = make_node(
            "r2",
            "Second Estate",
            source=SOURCE,
            resource_type="Account",
            extra_fields={MAY_BE_TYPE_FIELD: "Service"},
        )
        with self.assertLogs("ardoq_sync", logging.WARNING) as logs:
            self.run_day(*alone(), root)
        self.assertIn("are not pushed this run", "\n".join(logs.output))
        self.assertEqual(
            self.state[PUSHED_NAMES_STATE_KEY][KEY][NAMES_KEY]["b"], "Payments (Wholesale)"
        )

    def test_a_tree_that_hides_its_names_keeps_none_of_a_node_it_lacks(self) -> None:
        # The names may be people's: one that left the tree is kept nowhere,
        # whatever the read lacked.
        self.start(None, PROD)
        self.run_day(*with_a_namesake())
        hidden = alone()
        hidden[0].extra_fields[NAMES_HIDDEN_FIELD] = True
        self.run_day(*hidden, unread_types={"Service"})
        record = self.state[PUSHED_NAMES_STATE_KEY][KEY]
        self.assertNotIn(NAMES_KEY, record)
        self.assertNotIn("Wholesale", str(record))
        self.assertEqual(len(record[SEEN_KEY]), 12 * len(estate(*alone())))

    def test_a_whole_read_forgets_the_nodes_it_lacks(self) -> None:
        self.start(None, PROD)
        self.run_day(*with_a_namesake())
        seen = self.state[PUSHED_NAMES_STATE_KEY][KEY][SEEN_KEY]
        self.run_day(*alone())
        record = self.state[PUSHED_NAMES_STATE_KEY][KEY]
        self.assertNotIn(NAMES_KEY, record)
        self.assertEqual(len(seen) - len(record[SEEN_KEY]), 12)


def long_twins(value: str = HOST) -> List[ResourceNode]:
    """Two namesakes of one parent whose name, told apart, is longer than a
    name may be, with ``value`` across the place an earlier release cut it."""
    room = MAX_QUALIFIED_NAME_LENGTH - 11
    name = f"{words(room - 4)}{value} tail"
    return [
        make_node(
            node,
            name,
            depth=2,
            source=SOURCE,
            parent_id="d1",
            resource_type="Application",
            extra_fields={"active_state": f"node-{node}"},
        )
        for node in ("a", "b")
    ]


class TestADigestCutInsideAWord(Runs):
    """Two namesakes an earlier release told apart by a digest after a name
    cut inside a word: the next run renames each in place to the name cut
    between two words, with no record of that release to go by."""

    def as_earlier(self) -> List[ResourceNode]:
        nodes = estate(*long_twins())
        qualify_duplicate_names(nodes, digest_cut_inside_a_word)
        return nodes

    def renamed_in_place(self, flags: Optional[Mapping[str, bool]], *priorities: int) -> None:
        self.start(flags, *priorities)
        earlier = self.as_earlier()
        cut = [node.name for node in earlier if node.id in ("a", "b")]
        self.assertTrue(all(parts_in(HOST, name) and HOST not in name for name in cut))
        # A release that kept no record of what it pushed.
        self.marks = self.run_once(flags, earlier, {}, {}, days=0)
        self.day = 1
        written = {priority: self.by_node(priority) for priority in priorities}
        ids = {priority: self.ids(priority) for priority in priorities}
        for priority in priorities:
            self.by_hand(priority)
        with self.assertLogs("ardoq_sync", logging.INFO) as logs:
            self.run_day(*long_twins())
        self.assertEqual(self.marks, {})
        self.assertEqual(
            [int(e["count"]) for e in audits(logs, "ardoq.cut_names.renamed")],
            [2] * len(priorities),
        )
        self.assertEqual(audits(logs, "ardoq.duplicate_names.renamed"), [])
        for priority in priorities:
            with self.subTest(environment=priority):
                self.assert_kept(priority, ids[priority], 2)
                self.assertEqual(self.ids(priority), ids[priority])
                self.assertEqual(self.by_node(priority), written[priority])
                names = [
                    str(c["name"])
                    for c in self.servers[priority].components_in(WS)
                    if c["_id"] in (written[priority]["a"], written[priority]["b"])
                ]
                for name in names:
                    self.assertEqual(parts_in(HOST, name), [])
                    self.assertLessEqual(len(name), MAX_QUALIFIED_NAME_LENGTH)
        self.run_day(*long_twins())
        for priority in priorities:
            self.assertEqual(renames_sent(self.servers[priority]), [])
            self.assertEqual(self.ids(priority), ids[priority])
        self.assertEqual(self.marks, {})

    def test_in_a_primary_that_holds_real_names(self) -> None:
        self.renamed_in_place(None, PROD)
        self.assertIn(with_digest(f"{long_twins()[0].name} (Retail)", "a"), self.held(PROD))

    def test_in_a_masked_primary(self) -> None:
        self.renamed_in_place(MASKING_ON, DEV)
        self.assertEqual(parts_in(HOST, text_held(self.servers[DEV].components_in(WS))), [])

    def test_in_a_masked_secondary_beside_its_primary(self) -> None:
        self.renamed_in_place(MASKING_ON, PROD, DEV)
        self.assertEqual(parts_in(HOST, text_held(self.servers[DEV].components_in(WS))), [])

    def test_a_secondary_that_could_not_rename_is_renamed_by_the_next_run(self) -> None:
        self.start(MASKING_ON, PROD, DEV)
        self.marks = self.run_once(MASKING_ON, self.as_earlier(), {}, {}, days=0)
        self.day = 1
        written, ids = self.by_node(DEV), self.ids(DEV)
        server = self.servers[DEV]
        apply = server._apply_batch  # pyright: ignore[reportPrivateUsage]

        def refuse_renames(request: Dict[str, Any]) -> None:
            if name_updates(request):
                raise ValueError("refused")
            apply(request)

        with (
            patch.object(server, "_apply_batch", side_effect=refuse_renames),
            patch("ardoq_sync.sync.multi_client.time.sleep"),
            self.assertLogs("ardoq_sync", logging.WARNING),
        ):
            self.run_day(*long_twins())
        self.assertEqual(self.ids(DEV), ids)
        self.assertEqual(len(self.marks), 2)
        # The record says production holds the new names; the earlier names
        # are still given, and DEV is renamed where it stands.
        self.run_day(*long_twins())
        self.assertEqual((self.ids(DEV), self.by_node(DEV)), (ids, written))
        self.assertEqual(len(renames_sent(server)), 2)
        self.assertEqual((self.deletes(PROD), self.deletes(DEV)), ([], []))
        self.assertEqual(parts_in(HOST, text_held(server.components_in(WS))), [])

    def test_a_name_that_fits_is_told_apart_as_it_always_was(self) -> None:
        self.start(None, PROD)
        nodes = estate(payments("a", "d1"), payments("b", "d1"))
        qualify_duplicate_names(nodes, digest_cut_inside_a_word)
        self.marks = self.run_once(None, nodes, {}, {}, days=0)
        self.day = 1
        ids = self.ids(PROD)
        self.run_day(payments("a", "d1"), payments("b", "d1"))
        self.assertEqual((renames_sent(self.servers[PROD]), self.ids(PROD)), ([], ids))


if __name__ == "__main__":
    import unittest

    unittest.main()
