"""What a rename for a namesake that came or went does when a run does not
go to its end, when a name is not free, when an environment does not answer
and when the environments a run reads and has as its primary change
(ADR 0069): runs against the fake Ardoq, through the real clients, in an
environment of real names, a masked primary, a masked primary beside the
environment the run reads, and beside environments pushed by name. Every
name is a seeded fake."""

import contextlib
import functools
import json
import logging
import random
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from unittest.mock import patch

import requests
from _fake_ardoq import FakeArdoq, FakeArdoqAdapter
from test_cut_name_rename import audits, name_updates, renames_sent
from test_duplicate_name_renames import KEY, Runs, estate, in_place_of, payments
from test_masked_client import DEV, KIND_TEXT, MASKING_ON, PROD, QA, UAT, URLS_OF, WS, Stopped

from ardoq_sync.catalog_identity import GC_STALE_DAYS_LIMIT
from ardoq_sync.config import Config
from ardoq_sync.masking.classification import Classification
from ardoq_sync.models import ResourceNode, digest_cut_inside_a_word, with_digest
from ardoq_sync.sync.cut_name_rename import held_mark
from ardoq_sync.sync.pushed_names import (
    NAMES_KEY,
    PLACES_KEY,
    PUSHED_NAMES_STATE_KEY,
    RENAMING_KEY,
    SEEN_KEY,
    seen_mark,
)

# What a run that ends leaves none of in the record.
NOT_LEFT = (RENAMING_KEY,)
# One environment of real names; one masked; a masked primary beside the
# environment the run reads; and a primary beside one pushed by name.
SETUPS: Tuple[Tuple[Optional[Mapping[str, bool]], Tuple[int, ...]], ...] = (
    (None, (PROD,)),
    (MASKING_ON, (DEV,)),
    (MASKING_ON, (5, PROD)),
    (MASKING_ON, (PROD, DEV)),
)
# What stops a run between the renames of the primary and those of the
# environment the run reads, where they are two.
BETWEEN = ("between", 0)


def named(node: str, parent: str, name: str = "Payments") -> ResourceNode:
    """A node under ``parent`` that a component says it was last written from."""
    made = payments(node, parent)
    made.name = name
    return made


Day = Callable[[], List[ResourceNode]]
# By what happens: the tree before, and the tree after.
MOVES: Dict[str, Tuple[Day, Day]] = {
    "a namesake arrives": (
        lambda: [named("a", "d1")],
        lambda: [named("a", "d1"), named("b", "d2")],
    ),
    "a namesake leaves": (
        lambda: [named("a", "d1"), named("b", "d2")],
        lambda: [named("a", "d1")],
    ),
    "one takes the name the other had": (
        lambda: [named("a", "d1"), named("b", "d2")],
        lambda: [named("a", "d2"), named("b", "d3")],
    ),
    "two exchange their names": (
        lambda: [named("a", "d1"), named("b", "d2")],
        lambda: [named("a", "d2"), named("b", "d1")],
    ),
    "three pass their names round": (
        lambda: [named("a", "d1"), named("b", "d2"), named("c", "d3")],
        lambda: [named("a", "d2"), named("b", "d3"), named("c", "d1")],
    ),
}


class Recovery(Runs):
    def stopped_day(self, *nodes: ResourceNode) -> None:
        """A run that is stopped where the test says, and saves nothing more."""
        with self.assertRaises(Stopped):
            self.run_day(*nodes)
        self.stop_before_ahead = self.stop_after_ahead = self.written_ahead = 0

    def record(self) -> Dict[str, Any]:
        held: Dict[str, Any] = self.state[PUSHED_NAMES_STATE_KEY].get(KEY, {})
        return held

    def names_by_node(self, priority: int) -> Dict[str, str]:
        components = self.servers[priority].components
        return {node: components[held]["name"] for node, held in self.by_node(priority).items()}

    def killed_at_its_renames(self, priority: int) -> Any:
        """The run is stopped as it sends ``priority`` its first rename: what
        was renamed before stays renamed, and nothing after is done."""
        server = self.servers[priority]
        apply = server._apply_batch  # pyright: ignore[reportPrivateUsage]

        def kill(request: Dict[str, Any]) -> None:
            if name_updates(request):
                raise Stopped
            apply(request)

        return patch.object(server, "_apply_batch", side_effect=kill)

    def refusing_renames(self, priority: int) -> Any:
        """The server of ``priority`` refusing every rename."""
        server = self.servers[priority]
        apply = server._apply_batch  # pyright: ignore[reportPrivateUsage]

        def refuse(request: Dict[str, Any]) -> None:
            if name_updates(request):
                raise ValueError("refused")
            apply(request)

        return patch.object(server, "_apply_batch", side_effect=refuse)

    def stopped_run(self, stop: Optional[Tuple[str, int]], *nodes: ResourceNode) -> bool:
        """One run, stopped at ``stop`` where it comes to it: a write ahead,
        or the first rename of the environment the run reads, which is sent
        after those of a primary that is another. Whether it was stopped."""
        self.written_ahead = 0
        try:
            if stop == BETWEEN:
                with self.killed_at_its_renames(self.in_place()[0]):
                    self.run_day(*nodes)
            else:
                if stop is not None:
                    setattr(self, stop[0], stop[1])
                self.run_day(*nodes)
        except Stopped:
            return True
        finally:
            self.stop_before_ahead = self.stop_after_ahead = self.written_ahead = 0
        return False

    def assert_pushed_by_name(self) -> None:
        """No environment but the one the run reads and the primary was
        asked a rename, and none deleted anything."""
        for priority in self.by_name():
            self.assertEqual(renames_sent(self.servers[priority]), [], priority)
            self.assertEqual(self.deletes(priority), [], priority)


class Recovery2(Recovery):
    """What holds once a run was stopped anywhere and the runs after it read
    the tree as it was before, as when a namesake is there for one run."""

    def stop_then_go_back(
        self, stop: str, at: int, priorities: Sequence[int], before: Day, after: Day
    ) -> None:
        self.run_day(*before())
        written = {p: self.by_node(p) for p in self.in_place()}
        self.stopped_run((stop, at), *after())
        for _ in range(2):
            self.run_day(*before())
            self.assert_pushed_by_name()
            for priority in self.in_place():
                now = self.by_node(priority)
                self.assertEqual(
                    {n: now.get(n) for n in written[priority]}, written[priority], priority
                )
                self.assertEqual(len(set(now.values())), len(now), "one component each")
                self.assertEqual(self.deletes(priority), [])
        # Steady: the names are those of the first day, and nothing is begun.
        for priority in priorities:
            self.assertEqual(renames_sent(self.servers[priority]), [])
        self.assertNotIn(RENAMING_KEY, self.record())


# Trees of up to three namesakes, each node under the parent that tells it
# apart: two, the two exchanged, three, a chain of two with the third gone,
# the three passed round, and one alone.
TREES: Mapping[int, Mapping[str, str]] = {
    1: {"a": "d1", "b": "d2"},
    2: {"a": "d2", "b": "d1"},
    3: {"a": "d1", "b": "d2", "c": "d3"},
    4: {"a": "d2", "b": "d3"},
    5: {"a": "d3", "b": "d1", "c": "d2"},
    6: {"a": "d1"},
}
# Each point a run can be stopped at: before and after each write ahead.
STOPS: Tuple[Optional[Tuple[str, int]], ...] = (
    None,
    *(("stop_before_ahead", at) for at in (1, 2, 3)),
    *(("stop_after_ahead", at) for at in (1, 2, 3)),
)
AGAIN: Tuple[Optional[Tuple[str, int]], ...] = (
    None,
    ("stop_before_ahead", 2),
    ("stop_after_ahead", 1),
)
# The third tree, by the first: one that lacks a node of the group, has one
# more, or moves them again.
THIRDS: Mapping[int, Tuple[int, ...]] = {1: (3, 5, 6), 3: (1, 2, 4, 6)}
# Deployments beside ``SETUPS``: a masked primary over the one of real names
# the run reads, with a masked third pushed by name; two masked ones, the
# primary read; and two of real names, the primary read.
OTHER_DEPLOYMENTS: Tuple[Tuple[Optional[Mapping[str, bool]], Tuple[int, ...]], ...] = (
    (MASKING_ON, (5, PROD, DEV)),
    (MASKING_ON, (5, DEV)),
    (None, (PROD, UAT)),
)
# The deployments in which the run reads another environment than the primary.
READ_BESIDE_PRIMARY: Tuple[Tuple[int, ...], ...] = ((5, PROD), (5, PROD, DEV))
# The second run stopped late, at the write ahead of the last environment
# or of the record, and the third stopped there too.
LATE: Tuple[Tuple[str, int], ...] = (
    *(("stop_before_ahead", at) for at in (2, 3)),
    *(("stop_after_ahead", at) for at in (2, 3)),
)
LATE_AGAIN: Tuple[Tuple[str, int], ...] = (("stop_before_ahead", 3), ("stop_after_ahead", 3))
LATE_THIRDS: Mapping[int, Tuple[int, ...]] = {1: (3, 5), 3: (1, 2, 4)}


PAIR: Mapping[str, str] = {"a": "d1", "b": "d2"}
THREE: Mapping[str, str] = {"a": "d1", "b": "d2", "c": "d3"}
# Trees in which a third arrives, leaves or takes the name of another.
LAG_MOVES: Tuple[Mapping[str, str], ...] = (
    PAIR,
    {"a": "d2", "b": "d1"},
    THREE,
    {"a": "d2", "b": "d3"},
    {"a": "d3", "b": "d1", "c": "d2"},
    {"a": "d2", "b": "d1", "c": "d3"},
    {"a": "d2", "b": "d3", "c": "d1"},
    {"a": "d1"},
)


def pair() -> List[ResourceNode]:
    return [named("a", "d1"), named("b", "d2")]


def exchanged() -> List[ResourceNode]:
    return [named("a", "d2"), named("b", "d1")]


# How many cases of a matrix a test runs, and what draws them.
SAMPLE = 90
SEED = 69


def some_of[Case](cases: Sequence[Case], count: int) -> List[Case]:
    """``count`` of ``cases``, the same ones in every run."""
    drawn = random.Random(SEED)  # noqa: S311 - a fixed seed for a repeatable sample
    return drawn.sample(cases, min(count, len(cases)))


def third_key(tree: Mapping[str, str]) -> Tuple[Tuple[str, str], ...]:
    """``tree`` as something a set or a mapping's key can hold."""
    return tuple(tree.items())


class Recovery3(Recovery):
    """What holds after a run stopped anywhere, a second tree whose run may
    be stopped too, and a third: in the environment the run reads and in the
    primary every node that never left is on the component it had, nothing
    was deleted anywhere, and the run after renames nothing and leaves
    nothing written down."""

    def stopped_at(self, stop: Optional[Tuple[str, int]], tree: int) -> bool:
        return self.stopped_run(
            stop, *(payments(node, parent) for node, parent in TREES[tree].items())
        )

    def wrong_after(
        self,
        begin: Callable[[], Sequence[int]],
        first: int,
        second: int,
        third: int,
        last: int,
        stop: Optional[Tuple[str, int]],
        again: Optional[Tuple[str, int]],
    ) -> List[Any]:
        """What is wrong after the five runs, begun in a deployment of its own."""
        priorities = begin()
        self.stopped_at(None, first)
        written = {priority: self.by_node(priority) for priority in self.in_place()}
        self.stopped_at(stop, second)
        self.stopped_at(again, third)
        self.stopped_at(None, last)
        self.stopped_at(None, last)
        stayed = set(TREES[first]) & set(TREES[second]) & set(TREES[third]) & set(TREES[last])
        wrong: List[Any] = []
        for priority in priorities:
            now = self.by_node(priority)
            wrong += [
                (priority, node, held, now.get(node))
                for node, held in written.get(priority, {}).items()
                if node in stayed and now.get(node) != held
            ]
            if self.deletes(priority):
                wrong.append((priority, "deleted", len(self.deletes(priority))))
            if renames_sent(self.servers[priority]):
                wrong.append((priority, "not steady"))
        left = {key: held for key, held in self.record().items() if key in NOT_LEFT}
        return [*wrong, left] if left else wrong

    def all_wrong(
        self,
        begin: Callable[[], Sequence[int]],
        thirds: Mapping[int, Sequence[int]] = THIRDS,
        stops: Sequence[Optional[Tuple[str, int]]] = STOPS,
        agains: Sequence[Optional[Tuple[str, int]]] = AGAIN,
        seconds: Sequence[int] = tuple(TREES),
        sample: int = SAMPLE,
    ) -> List[Any]:
        """Each case that ends wrong, of ``sample`` of the trees and stops
        there are, drawn the same way in every run. The whole matrix is too
        slow for the suite; ``docs/testing.md`` says how it was run."""
        cases = [
            (first, second, third, last, stop, again)
            for first, then in thirds.items()
            for second in (tree for tree in seconds if tree != first)
            for third in then
            for stop in stops
            for again in (agains if stop is not None else (None,))
            # After two runs stopped, the first tree again; otherwise a tree
            # that is neither.
            for last in ((first,) if again is not None else (third % 5 + 1, first))
        ]
        drawn = some_of(cases, sample)
        wrong: List[Any] = []
        for first, second, third, last, stop, again in drawn:
            found = self.wrong_after(begin, first, second, third, last, stop, again)
            if found:
                wrong.append(((first, second, third, last), stop, again, found))
            self.tearDown()
        return wrong


class TestTwoRunsStoppedAndThreeTrees(Recovery3):
    """A run stopped at each point, then a tree in which a node of the group
    is gone and the rest moved, or any other, its run stopped too or not,
    then another: in an environment of real names, a masked primary, a
    masked primary beside the environment the run reads, and a primary
    beside an environment pushed by name."""

    def begun(self, flags: Optional[Mapping[str, bool]], *priorities: int) -> Sequence[int]:
        self.setUp()
        self.start(flags, *priorities)
        return priorities

    def test_every_node_that_stayed_is_on_its_own_component(self) -> None:
        for flags, priorities in SETUPS:
            with self.subTest(priorities=priorities, masked=bool(flags)):
                begin = functools.partial(self.begun, flags, *priorities)
                self.assertEqual(self.all_wrong(begin), [])

    def test_two_runs_stopped_late_whichever_environment_the_run_reads(self) -> None:
        # An environment the second stopped run never reached holds the
        # names of the first tree, another those of the second: each is
        # written down with what it holds, a node that left included.
        for flags, priorities in (*SETUPS, *OTHER_DEPLOYMENTS):
            with self.subTest(priorities=priorities, masked=bool(flags)):
                begin = functools.partial(self.begun, flags, *priorities)
                wrong = self.all_wrong(begin, LATE_THIRDS, LATE, LATE_AGAIN, (2, 4, 5, 6), 50)
                self.assertEqual(wrong, [])

    def test_three_namesakes_passed_round_and_one_gone_after_the_stop(self) -> None:
        # The record still held the names of before the renames: the node
        # whose rename is blocked by what the third left was pushed under
        # one of them, onto another node's component.
        for flags, priorities in SETUPS:
            for second, third, last in ((5, 1, 2), (2, 4, 1)):
                with self.subTest(priorities=priorities, second=second):
                    stop = ("stop_before_ahead", len(in_place_of(flags, priorities)) + 1)
                    begin = functools.partial(self.begun, flags, *priorities)
                    wrong = self.wrong_after(begin, 3, second, third, last, stop, None)
                    self.assertEqual(wrong, [])
                    self.tearDown()

    def test_a_mark_an_earlier_name_carried_goes_when_a_node_is_pushed_under_it(self) -> None:
        """A namesake leaves, returns with a third in a run that is stopped,
        and the two then move on: the second is pushed under its earlier
        name once more, which was marked while it was away. The name is held
        by that push like any other, so its mark goes; a name kept for
        another cause is spared and keeps its mark."""
        self.begun(MASKING_ON, PROD, DEV)
        self.stopped_at(None, 1)
        self.stopped_at(None, 6)
        self.stopped_at(("stop_after_ahead", 2), 3)
        self.stopped_at(None, 4)
        self.stopped_at(None, 4)
        self.assertEqual(sorted(self.marks), ["Payments", "Payments (Wholesale)"])
        self.assertEqual(self.by_node(PROD)["a"], "c-13")
        self.tearDown()

    def test_a_record_that_cannot_be_settled_leaves_the_tree_as_it_is(self) -> None:
        # The tree of the stopped run, which needs no rename once the record
        # is settled, and another.
        for flags, priorities in SETUPS:
            for third in (5, 1):
                with self.subTest(priorities=priorities, third=third):
                    self.begun(flags, *priorities)
                    self.stopped_at(None, 3)
                    self.stopped_at(("stop_before_ahead", len(self.in_place()) + 1), 5)
                    held = {p: self.names_by_node(p) for p in priorities}
                    self.ahead_fails = True
                    with self.assertLogs("ardoq_sync.sync.aligner", logging.ERROR) as logs:
                        self.stopped_at(None, third)
                    self.ahead_fails = False
                    self.assertIn(
                        "could not be written in the sync state; the tree is not", logs.output[0]
                    )
                    # Nothing was renamed or pushed.
                    self.assertEqual({p: self.names_by_node(p) for p in priorities}, held)
                    for priority in priorities:
                        self.assertEqual(self.servers[priority].batch_requests, [])
                    self.stopped_at(None, third)
                    self.stopped_at(None, third)
                    for priority in priorities:
                        now = self.by_node(priority)
                        self.assertEqual(len(set(now.values())), len(now))
                        self.assertEqual(self.deletes(priority), [])
                    self.assertEqual({key for key in self.record() if key in NOT_LEFT}, set())
                    self.tearDown()

    def test_stopped_between_the_primary_and_the_environment_the_run_reads(self) -> None:
        """The primary's renames are made and the run is killed as it sends
        those of the environment it reads. The next run makes them there
        from what was written down, whatever its own tree, and whether it
        is stopped too: at a write ahead, or between the two once more."""
        agains = (None, BETWEEN, *AGAIN[1:], ("stop_after_ahead", 3))
        for priorities in READ_BESIDE_PRIMARY:
            with self.subTest(priorities=priorities):
                begin = functools.partial(self.begun, MASKING_ON, *priorities)
                wrong = self.all_wrong(begin, LATE_THIRDS, (BETWEEN,), agains, (2, 4, 5, 6))
                self.assertEqual(wrong, [])


class TestARunStoppedAfterItsRenames(Recovery2):
    """The run is stopped once its renames are made: before it writes its
    record ahead, or after that and before its end. The run that follows
    leaves each node on its own component, whatever the names passed on."""

    def replayed(self, stop: str, at_once: int) -> None:
        for what, (before, after) in MOVES.items():
            for flags, priorities in SETUPS:
                with self.subTest(what=what, stop=stop, priorities=priorities):
                    self.setUp()
                    self.start(flags, *priorities)
                    self.run_day(*before())
                    written = {p: self.by_node(p) for p in self.in_place()}
                    for priority in priorities:
                        self.by_hand(priority)
                    # One write for each environment that is renamed, before
                    # its renames, and one of the record once all are made.
                    setattr(self, stop, len(self.in_place()) + at_once)
                    self.stopped_day(*after())
                    for priority in self.in_place():
                        self.assertNotEqual(renames_sent(self.servers[priority]), [])
                    self.assertTrue(self.record().get(RENAMING_KEY))
                    for _ in range(2):
                        self.run_day(*after())
                        self.assert_pushed_by_name()
                        for priority in self.in_place():
                            now = self.by_node(priority)
                            self.assertEqual(
                                {node: now[node] for node in written[priority]}, written[priority]
                            )
                            self.assertEqual(renames_sent(self.servers[priority]), [])
                            self.assertEqual(self.deletes(priority), [])
                            self.assertEqual(
                                self.servers[priority].components[now["a"]]["customFields"][
                                    "Owner_Note"
                                ],
                                "kept by hand",
                            )
                        if len(after()) >= len(before()) and not self.by_name():
                            # No node left, so nothing is an orphan: marked are
                            # the names the stopped run renamed nodes from,
                            # which it did not mark, and no others.
                            was = {n.id: n.name for n in self.aligner_tree(before())}
                            now = {n.id: n.name for n in self.aligner_tree(after())}
                            moved = {name for node, name in was.items() if now[node] != name}
                            self.assertEqual(set(self.marks), moved - set(now.values()))
                        # The push vouches for the renames: nothing is left begun.
                        self.assertNotIn(RENAMING_KEY, self.record())
                    if PROD in priorities:
                        pushed = {node.id: node.name for node in self.aligner_tree(after())}
                        names = self.names_by_node(PROD)
                        self.assertEqual(
                            {n: names[n] for n in written[PROD] if n in pushed},
                            {n: name for n, name in pushed.items() if n in written[PROD]},
                        )

    def test_a_run_after_it_that_reads_the_tree_as_it_was_before(self) -> None:
        """Stopped at each point, the renames made or not, and the namesake
        that caused them gone again: the record still holds the earlier
        names, so no node carries a former name, and each component is known
        by what was written down of the name the rename gave it."""
        for what, (before, after) in MOVES.items():
            for flags, priorities in SETUPS:
                for stop in ("stop_before_ahead", "stop_after_ahead"):
                    for at in range(1, len(priorities) + 3):
                        with self.subTest(what=what, priorities=priorities, stop=stop, at=at):
                            self.setUp()
                            self.start(flags, *priorities)
                            self.stop_then_go_back(stop, at, priorities, before, after)

    def aligner_tree(self, nodes: List[ResourceNode]) -> List[ResourceNode]:
        """``nodes`` as a push names them, for those of the test."""
        from test_duplicate_name_renames import estate

        from ardoq_sync.models import qualify_duplicate_names

        tree = estate(*nodes)
        qualify_duplicate_names(tree)
        return [node for node in tree if node.id in {made.id for made in nodes}]

    def test_before_the_record_is_written_ahead(self) -> None:
        self.replayed("stop_before_ahead", 1)

    def test_after_the_record_is_written_ahead_and_before_the_run_ends(self) -> None:
        self.replayed("stop_after_ahead", 1)

    def test_between_the_renames_of_two_environments(self) -> None:
        """The primary is renamed and the environment the run reads was
        about to be: the next run renames it by what was written down,
        whether its tree is that of the stopped run or the one before it."""
        for what, (before, after) in MOVES.items():
            for priorities in READ_BESIDE_PRIMARY:
                for back in (False, True):
                    with self.subTest(what=what, priorities=priorities, back=back):
                        self.setUp()
                        self.start(MASKING_ON, *priorities)
                        self.run_day(*before())
                        written = {p: self.by_node(p) for p in (5, PROD)}
                        names = self.names_by_node(PROD)
                        with self.killed_at_its_renames(PROD):
                            self.stopped_day(*after())
                        self.assertNotEqual(renames_sent(self.servers[5]), [])
                        self.assertEqual(self.names_by_node(PROD), names)
                        self.assertEqual(sorted(self.record()[RENAMING_KEY]), self.places())
                        then = before if back else after
                        with self.assertLogs("ardoq_sync", logging.INFO) as logs:
                            self.run_day(*then())
                        # Made where it was not, said for that environment.
                        made = audits(logs, "ardoq.duplicate_names.renamed")
                        self.assertEqual(made[0]["environment"], "prod.ardoq.test")
                        self.assertEqual(len(made), 3 if back else 1)
                        self.run_day(*then())
                        for priority in (5, PROD):
                            now = self.by_node(priority)
                            self.assertEqual(
                                {n: now[n] for n in written[priority] if n in now},
                                {n: c for n, c in written[priority].items() if n in now},
                            )
                            self.assertEqual(renames_sent(self.servers[priority]), [])
                            self.assertEqual(self.deletes(priority), [])
                        pushed = {node.id: node.name for node in self.aligner_tree(then())}
                        held = self.names_by_node(PROD)
                        self.assertEqual({n: held[n] for n in pushed}, pushed)
                        self.assertNotIn(RENAMING_KEY, self.record())
                        self.assert_pushed_by_name()

    def places(self) -> List[str]:
        """The places the record is kept for, in the order of their names."""
        return sorted(self.record()[PLACES_KEY])

    def test_renames_written_down_and_never_sent_are_made_by_the_next_run(self) -> None:
        # Stopped after the write and before the request: the entry names the
        # component, which still has its earlier name.
        for what, (before, after) in MOVES.items():
            with self.subTest(what=what):
                self.setUp()
                self.start(None, PROD)
                self.run_day(*before())
                written = self.by_node(PROD)
                self.stop_after_ahead = 1
                self.stopped_day(*after())
                self.assertEqual(renames_sent(self.servers[PROD]), [])
                self.run_day(*after())
                now = self.by_node(PROD)
                self.assertEqual({node: now[node] for node in written}, written)
                self.assertEqual(self.deletes(PROD), [])
                self.assertNotEqual(renames_sent(self.servers[PROD]), [])

    def test_a_rename_that_cannot_be_written_down_is_not_sent(self) -> None:
        self.start(None, PROD)
        self.run_day(named("a", "d1"))
        first = self.by_node(PROD)["a"]
        self.ahead_fails = True
        with self.assertLogs("ardoq_sync", logging.ERROR) as logs:
            self.run_day(named("a", "d1"), named("b", "d2"))
        self.assertIn("the tree is not pushed this run", "\n".join(logs.output))
        self.assertEqual(renames_sent(self.servers[PROD]), [])
        self.assertEqual(self.names_by_node(PROD), {"a": "Payments"})
        self.ahead_fails = False
        self.run_day(named("a", "d1"), named("b", "d2"))
        self.assertEqual(self.by_node(PROD)["a"], first)
        self.assertEqual(self.names_by_node(PROD)["a"], "Payments (Retail)")
        self.assertEqual(self.deletes(PROD), [])

    def test_an_entry_whose_component_or_node_is_gone_is_let_go(self) -> None:
        self.start(None, PROD)
        self.run_day(named("a", "d1"), named("b", "d2"))
        (host,) = self.record()[PLACES_KEY]
        self.assertEqual(host, "prod.ardoq.test")
        theirs = self.by_node(PROD)["b"]
        self.record()[RENAMING_KEY] = {
            host: {
                "c-gone": entry("a", "c-gone", "Payments", "Payments (Retail)"),
                theirs: entry("left", theirs, "Payments", "Payments (x)"),
            },
        }
        ids = self.ids(PROD)
        with self.assertLogs("ardoq_sync", logging.INFO) as logs:
            self.run_day(named("a", "d1"), named("b", "d2"))
        self.assertEqual((self.ids(PROD), renames_sent(self.servers[PROD])), (ids, []))
        self.assertNotIn(RENAMING_KEY, self.record())
        self.assertEqual(
            [int(e["count"]) for e in audits(logs, "ardoq.duplicate_names.let_go")], [2]
        )
        self.assertEqual(audits(logs, "aligner.pushed_names.dropped"), [])


def entry(node: str, component: str, had: str, given: str) -> Dict[str, Any]:
    """A rename of a ``Payments`` written down, as the state keeps it."""
    return {
        "node": node,
        "given": [held_mark(component, had), held_mark(component, given)],
        "seen": seen_mark(node, "Payments"),
        "name": given,
        "was": had,
    }


class ByOrganisation(FakeArdoqAdapter):
    """One address that serves several organisations, each named by the label
    a request carries, as one Ardoq host does."""

    def __init__(self, servers: Mapping[str, FakeArdoq]) -> None:
        self.servers = dict(servers)
        super().__init__(next(iter(servers.values())))

    def send(
        self,
        request: requests.PreparedRequest,
        stream: bool = False,
        timeout: Any = None,
        verify: Any = True,
        cert: Any = None,
        proxies: Any = None,
    ) -> requests.Response:
        return self.servers[str(request.headers["X-org"])].handle(request)


SHARED = "https://shared.ardoq.test"
LABELS = {5: "org-trial", PROD: "org-live"}
BOTH = (5, PROD)
THREE_IN_A_ROW: Tuple[Day, Day] = (
    lambda: [named("a", "d1"), named("b", "d2"), named("c", "d3")],
    lambda: [named("a", "d2"), named("b", "d3"), named("c", "d4")],
)


class TestTwoEnvironmentsOfOneHost(Recovery2, Recovery3):
    """The environment the run reads and a masked primary at one host name,
    told apart by a port or by the label of their organisation. What a run
    writes down of the one is never read as the other's, wherever the run is
    stopped."""

    def setUp(self) -> None:
        super().setUp()
        self.by_label = False
        self.addCleanup(self.restore_urls, dict(URLS_OF))

    def restore_urls(self, urls: Mapping[int, str]) -> None:
        # Undone last to first: the first call's are those of the module.
        URLS_OF.clear()
        URLS_OF.update(urls)

    def deploy(self, *priorities: int) -> None:
        super().deploy(*priorities)
        if self.by_label:
            servers = {LABELS[priority]: self.servers[priority] for priority in priorities}
            self.session.mount(SHARED, ByOrganisation(servers))
        for priority in priorities:
            url = SHARED if self.by_label else f"{SHARED}:{8440 + priority}"
            if not self.by_label:
                self.session.mount(url, FakeArdoqAdapter(self.servers[priority]))
            URLS_OF[priority] = url
        Config.ARDOQ_ENVIRONMENTS = {
            priority: {
                "url": URLS_OF[priority],
                "token": "t",
                "org_label": LABELS[priority] if self.by_label else None,
            }
            for priority in priorities
        }

    def begin(self, by_label: bool) -> Sequence[int]:
        self.setUp()
        self.by_label = by_label
        self.start(MASKING_ON, *BOTH)
        # Two organisations do not number their components alike.
        for _ in range(1000):
            self.servers[5]._next_id("c")  # pyright: ignore[reportPrivateUsage]
        return BOTH

    def relabel(self, label: str) -> None:
        """The primary's organisation is named otherwise from here on."""
        servers = {LABELS[PROD]: self.servers[PROD], label: self.servers[5]}
        self.session.mount(SHARED, ByOrganisation(servers))
        Config.ARDOQ_ENVIRONMENTS = {
            **Config.ARDOQ_ENVIRONMENTS,
            5: {**Config.ARDOQ_ENVIRONMENTS[5], "org_label": label},
        }

    def test_each_is_written_down_under_a_name_of_its_own(self) -> None:
        for by_label in (False, True):
            with self.subTest(by_label=by_label):
                self.begin(by_label)
                self.run_day(named("a", "d1"), named("b", "d2"))
                self.stop_after_ahead = 2
                self.stopped_day(named("a", "d2"), named("b", "d1"))
                record = self.record()
                # The one the run reads first.
                read, primary = record[PLACES_KEY]
                self.assertEqual(sorted(record[RENAMING_KEY]), sorted((read, primary)))
                self.assertNotEqual(read, primary)
                self.assertTrue(all(p.startswith("shared.ardoq.test") for p in (read, primary)))
                # Never the label itself.
                self.assertFalse(any(label in str(record) for label in LABELS.values()))
                self.assertEqual(
                    [sorted(record[RENAMING_KEY][place]) for place in (read, primary)],
                    [sorted(self.by_node(p).values()) for p in (PROD, 5)],
                )

    def test_a_stopped_run_leaves_every_node_on_its_component_in_both(self) -> None:
        moves = {**MOVES, "three move along": THREE_IN_A_ROW}
        stops = (BETWEEN, *STOPS[1:])
        for by_label in (False, True):
            for what, (before, after) in moves.items():
                for stop in stops:
                    with self.subTest(by_label=by_label, what=what, stop=stop):
                        self.begin(by_label)
                        self.run_day(*before())
                        written = {p: self.by_node(p) for p in BOTH}
                        self.stopped_run(stop, *after())
                        for _ in range(2):
                            self.run_day(*after())
                        for priority in BOTH:
                            now = self.by_node(priority)
                            self.assertEqual(
                                {n: now.get(n) for n in written[priority] if n in now},
                                {n: c for n, c in written[priority].items() if n in now},
                            )
                            self.assertEqual(len(set(now.values())), len(now), "one component each")
                            self.assertEqual(self.deletes(priority), [])
                        self.assertNotIn(RENAMING_KEY, self.record())

    def test_a_run_after_a_stopped_one_that_reads_the_tree_as_it_was_before(self) -> None:
        for by_label in (False, True):
            for what, (before, after) in MOVES.items():
                for stop in ("stop_before_ahead", "stop_after_ahead"):
                    for at in (1, 2, 3):
                        with self.subTest(by_label=by_label, what=what, stop=stop, at=at):
                            self.begin(by_label)
                            self.stop_then_go_back(stop, at, BOTH, before, after)

    def test_two_runs_stopped_and_three_trees(self) -> None:
        # The matrix of ``TestTwoRunsStoppedAndThreeTrees``, from three
        # namesakes, with a third tree that lacks one, or two, or none.
        for by_label in (False, True):
            with self.subTest(by_label=by_label):
                begin = functools.partial(self.begin, by_label)
                self.assertEqual(Recovery3.all_wrong(self, begin, {3: (1, 6)}), [])

    def test_a_primary_named_otherwise_drops_the_record_and_nothing_is_raised(self) -> None:
        """The label of the primary's organisation changes, between a run
        that was stopped and the next or between two that ended: the record
        was written for a place the run no longer has. It is dropped whole
        and said once, the run renames nothing in place and deletes
        nothing, and the run after renames in place again."""
        for stop in (None, BETWEEN, *STOPS[1:]):
            with self.subTest(stop=stop):
                self.begin(True)
                self.run_day(*pair())
                self.stopped_run(stop, *exchanged())
                was = list(self.record()[PLACES_KEY])
                self.relabel("org-renamed")
                with self.assertLogs("ardoq_sync", logging.INFO) as logs:
                    self.run_day(*pair())
                dropped = audits(logs, "aligner.pushed_names.dropped")
                self.assertEqual([(e["cause"], int(e["count"])) for e in dropped], [("places", 1)])
                self.assertEqual(audits(logs, "ardoq.duplicate_names.renamed"), [])
                self.assertEqual(audits(logs, "ardoq.duplicate_names.let_go"), [])
                for priority in BOTH:
                    self.assertEqual(renames_sent(self.servers[priority]), [])
                    self.assertEqual(self.deletes(priority), [])
                now = self.record()
                self.assertEqual((now[PLACES_KEY][0], len(now[PLACES_KEY])), (was[0], 2))
                self.assertNotEqual(now[PLACES_KEY][1], was[1])
                self.assertNotIn(RENAMING_KEY, now)
                # The record written for the places the run has is read by
                # the next run, which renames in place.
                written = {p: self.by_node(p) for p in BOTH}
                with self.assertLogs("ardoq_sync", logging.INFO) as logs:
                    self.run_day(*exchanged())
                self.assertEqual(audits(logs, "aligner.pushed_names.dropped"), [])
                for priority in BOTH:
                    self.assertEqual(len(renames_sent(self.servers[priority])), 2)
                    self.assertEqual(self.by_node(priority), written[priority])
                    self.assertEqual(self.deletes(priority), [])

    def test_a_record_an_earlier_build_wrote_is_dropped_and_nothing_is_raised(self) -> None:
        """Builds of this change before its release, and no release, kept
        the names an environment was behind with, and wrote a rename down by
        the ID of its node alone, or under the host alone of two environments
        that share one. Such a record is not read."""
        forms_written = ("behind", "behind by place", "behind_at", "node alone", "host alone")
        for form in (*forms_written, "unknown"):
            with self.subTest(form=form):
                self.begin(False)
                self.run_day(named("a", "d1"), named("b", "d2"), named("c", "d3"))
                written = {p: self.by_node(p) for p in BOTH}
                self.stop_before_ahead = 3
                self.stopped_day(named("a", "d2"), named("b", "d3"), named("c", "d1"))
                record = self.record()
                read = record[PLACES_KEY][0]
                if form == "node alone":
                    record[RENAMING_KEY] = {
                        place: {component: held["node"] for component, held in moves.items()}
                        for place, moves in record[RENAMING_KEY].items()
                    }
                elif form == "host alone":
                    record[RENAMING_KEY] = {
                        place.split(":")[0].split("#")[0]: moves
                        for place, moves in record[RENAMING_KEY].items()
                    }
                else:
                    forms: Dict[str, Dict[str, Any]] = {
                        "behind": {"behind": {"a": "Payments (Retail)"}},
                        "behind by place": {"behind": {read: {"a": "Payments (Retail)"}}},
                        "behind_at": {"behind_at": read},
                        "unknown": {"later": 1},
                    }
                    record.update(forms[form])
                with self.assertLogs("ardoq_sync", logging.INFO) as logs:
                    self.run_day(named("a", "d2"), named("b", "d3"), named("c", "d1"))
                dropped = audits(logs, "aligner.pushed_names.dropped")
                self.assertEqual([(e["cause"], int(e["count"])) for e in dropped], [("form", 1)])
                self.assertEqual(set(self.record()), {SEEN_KEY, NAMES_KEY, PLACES_KEY})
                for priority in BOTH:
                    self.assertEqual(renames_sent(self.servers[priority]), [])
                    self.assertEqual(self.deletes(priority), [])
                # The stopped run had renamed the primary; the run reads the
                # other, whose names are those of the first tree still.
                self.assertEqual(self.by_node(5), written[5])
                held = self.by_node(PROD)
                self.run_day(named("a", "d1"), named("b", "d2"), named("c", "d3"))
                for priority in BOTH:
                    self.assertEqual(len(renames_sent(self.servers[priority])), 3)
                self.assertEqual(self.by_node(PROD), held)


class TestANewcomerUnderANameANodeHeld(Recovery):
    """A node no push has seen arrives under the very name another was told
    apart by: that one is renamed away first, and the newcomer gets a
    component of its own."""

    def test_the_incumbent_keeps_its_component_and_the_newcomer_gets_its_own(self) -> None:
        for flags, priorities in SETUPS:
            with self.subTest(priorities=priorities):
                self.setUp()
                self.start(flags, *priorities)
                self.run_day(named("a", "d1"), named("b", "d2"))
                written = {p: self.by_node(p) for p in priorities}
                ids = {p: self.ids(p) for p in priorities}
                for priority in priorities:
                    self.by_hand(priority)
                arrived = named("n", "d3", "Payments (Retail)")
                with self.assertLogs("ardoq_sync", logging.INFO) as logs:
                    self.run_day(named("a", "d1"), named("b", "d2"), arrived)
                self.assertEqual(audits(logs, "ardoq.duplicate_names.kept"), [])
                self.assertEqual(
                    [int(e["count"]) for e in audits(logs, "ardoq.duplicate_names.renamed")],
                    [1] * len(self.in_place()),
                )
                self.assert_pushed_by_name()
                for priority in self.in_place():
                    now = self.by_node(priority)
                    self.assertEqual(
                        (now["a"], now["b"]), (written[priority]["a"], written[priority]["b"])
                    )
                    self.assertNotIn(now["n"], ids[priority])
                    self.assert_kept(priority, ids[priority], 1)
                if not self.by_name():
                    self.assertEqual(self.marks, {})
                if PROD in priorities:
                    names = self.names_by_node(PROD)
                    self.assertEqual(names["n"], "Payments (Retail)")
                    self.assertEqual(names["a"], with_digest("Payments (Retail)", "a"))
                # The newcomer leaves: the first is renamed back, in place, and
                # what the newcomer left is an orphan like any other.
                self.run_day(named("a", "d1"), named("b", "d2"))
                for priority in self.in_place():
                    self.assertEqual(self.by_node(priority)["a"], written[priority]["a"])
                for priority in priorities:
                    self.assertEqual(self.deletes(priority), [])


class TestTheHolderOfTheNameIsRenamedByItsSource(Recovery):
    """The node would take a name back whose holder its source renamed in the
    same run. That holder's component is an orphan under the name until it
    ages out, so the rename is not made: the node is pushed under the name it
    has, on its own component, and renamed once the name is free. The one
    tree is pushed to every environment, so the node keeps that name in
    those pushed by name too, until the run that renames it where the run
    reads: there it then makes a component under its new name."""

    def test_the_node_stays_on_its_component_until_the_name_is_free(self) -> None:
        for flags, priorities in SETUPS:
            with self.subTest(priorities=priorities):
                self.setUp()
                self.start(flags, *priorities)
                holder = named("h", "d3", "Payments (Retail)")
                self.run_day(named("a", "d1"), named("b", "d2"), holder)
                written = {p: self.by_node(p) for p in priorities}
                for priority in priorities:
                    self.by_hand(priority)
                moved = named("h", "d3", "Billing")
                with self.assertLogs("ardoq_sync", logging.INFO) as logs:
                    self.run_day(named("a", "d1"), named("b", "d2"), moved)
                self.assertEqual(
                    [int(e["count"]) for e in audits(logs, "ardoq.duplicate_names.kept")],
                    [1],
                )
                self.assertEqual(
                    [int(e["count"]) for e in audits(logs, "aligner.duplicate_names.kept_earlier")],
                    [1],
                )
                for priority in priorities:
                    now = self.by_node(priority)
                    self.assertEqual(now["a"], written[priority]["a"])
                    # The source's rename makes a component, as it always did.
                    self.assertNotEqual(now["h"], written[priority]["h"])
                    self.assertEqual(self.deletes(priority), [])
                    self.assertEqual(renames_sent(self.servers[priority]), [])
                if PROD in priorities:
                    self.assertEqual(
                        self.names_by_node(PROD)["a"], with_digest("Payments (Retail)", "a")
                    )
                    self.assertEqual(self.record()[NAMES_KEY]["a"], self.names_by_node(PROD)["a"])
                # What the holder left ages out; the run after renames in place.
                for _ in range(GC_STALE_DAYS_LIMIT + 2):
                    self.run_day(named("a", "d1"), named("b", "d2"), named("h", "d3", "Billing"))
                for priority in self.in_place():
                    self.assertEqual(self.by_node(priority)["a"], written[priority]["a"])
                for priority in priorities:
                    self.assertNotIn(written[priority]["h"], self.ids(priority))
                    self.assertEqual(len(self.deletes(priority)), 0)
                if PROD in priorities:
                    self.assertEqual(self.names_by_node(PROD)["a"], "Payments (Retail)")


class TestTwoNamesAMaskedEnvironmentShowsAlike(Recovery):
    """Two names that differ in the case of a letter are one name once
    masked, so the environment tells them apart itself. The component of a
    node so told apart is still that node's when a namesake of its own
    comes."""

    FIRST = "Mail John@corp.example.com"
    SECOND = "Mail john@corp.example.com"

    def test_the_component_is_renamed_in_place_where_a_namesake_renames(self) -> None:
        classified = Classification.name_kind

        def name_kind(known: Any, source: str, resource_type: str) -> str:
            if resource_type == "Application":
                return KIND_TEXT
            return classified(known, source, resource_type)

        days: Sequence[Sequence[ResourceNode]] = (
            [named("a", "d1", self.FIRST)],
            [named("a", "d1", self.FIRST), named("b", "d2", self.SECOND)],
            [
                named("a", "d1", self.FIRST),
                named("b", "d2", self.SECOND),
                named("c", "d3", self.FIRST),
            ],
            [named("a", "d1", self.FIRST)],
            [named("a", "d1", self.FIRST)],
        )
        for flags, priorities in SETUPS:
            with (
                self.subTest(priorities=priorities),
                patch.object(Classification, "name_kind", name_kind),
            ):
                self.setUp()
                self.start(flags, *priorities)
                first: Dict[int, str] = {}
                for day in days:
                    self.run_day(*[named(n.id, str(n.parent_id), n.name) for n in day])
                    for priority in self.in_place():
                        first.setdefault(priority, self.by_node(priority)["a"])
                        self.assertEqual(self.by_node(priority)["a"], first[priority])
                        self.assertEqual(self.deletes(priority), [])
                        self.assertIn(first[priority], self.ids(priority))
                for _ in range(GC_STALE_DAYS_LIMIT + 2):
                    self.run_day(named("a", "d1", self.FIRST))
                for priority in self.in_place():
                    self.assertEqual(self.by_node(priority)["a"], first[priority])

    def written_from(self, priority: int) -> List[str]:
        """The node each component of the test was last written from."""
        found: List[str] = []
        for component in self.servers[priority].components_in(WS):
            fields: Dict[str, Any] = component.get("customFields") or {}
            if fields.get("Active_State"):
                found.append(str(fields["Active_State"]))
        return sorted(found)

    def test_each_of_two_names_shown_alike_gains_a_namesake_in_one_run(self) -> None:
        """Both former names are one name once masked. Each component is
        still found, by the mark of the name it was pushed under, and is
        renamed in place: none is made beside it."""
        classified = Classification.name_kind
        third = "Mail JOHN@corp.example.com"

        def name_kind(known: Any, source: str, resource_type: str) -> str:
            if resource_type == "Application":
                return KIND_TEXT
            return classified(known, source, resource_type)

        both = [("a", "d1", self.FIRST), ("b", "d2", self.SECOND)]
        sequences: Sequence[Sequence[Sequence[Tuple[str, str, str]]]] = (
            (
                both,
                [*both, ("c", "d2", self.FIRST), ("f", "d1", self.SECOND)],
                [
                    ("a", "d2", self.FIRST),
                    ("b", "d1", self.SECOND),
                    ("c", "d1", self.FIRST),
                    ("f", "d2", self.SECOND),
                ],
                [("a", "d2", self.FIRST), ("b", "d1", self.SECOND)],
            ),
            (
                [both[0]],
                both,
                [*both, ("e", "d3", third)],
                [*both, ("e", "d3", third), ("c", "d3", self.FIRST), ("f", "d1", self.SECOND)],
                [both[0], ("e", "d3", third), ("f", "d1", self.SECOND)],
                [both[0]],
            ),
        )
        for days in sequences:
            for flags, priorities in SETUPS[1:3]:
                with (
                    self.subTest(days=len(days), priorities=priorities),
                    patch.object(Classification, "name_kind", name_kind),
                ):
                    self.setUp()
                    self.start(flags, *priorities)
                    first: Dict[int, Dict[str, str]] = {p: {} for p in priorities}
                    seen: List[str] = []
                    for day in days:
                        self.run_day(*[named(*node) for node in day])
                        seen = sorted({*seen, *(f"node-{node[0]}" for node in day)})
                        for priority in priorities:
                            now = self.by_node(priority)
                            for node in now:
                                first[priority].setdefault(node, now[node])
                            self.assertEqual(now, first[priority])
                            # One component for each node there ever was.
                            self.assertEqual(self.written_from(priority), seen)
                            self.assertEqual(self.deletes(priority), [])


class TestAnEnvironmentWhoseRenameFails(Recovery):
    """The environment the run reads, or the primary, refuses its renames:
    the tree is not pushed that run, and the runs that follow leave every
    node on its own component in both, whatever came and went meanwhile.
    An environment pushed by name is asked no rename, so has none to
    refuse."""

    def refused(self, refusing: Sequence[int], tree: Mapping[str, str]) -> None:
        """One run of ``tree`` in which each of ``refusing`` refuses its renames."""
        with contextlib.ExitStack() as stack:
            for priority in refusing:
                stack.enter_context(self.refusing_renames(priority))
            stack.enter_context(patch("ardoq_sync.sync.multi_client.time.sleep"))
            self.run_day(*(payments(node, parent) for node, parent in tree.items()))

    def wrong_once_all_answer(
        self,
        flags: Optional[Mapping[str, bool]],
        priorities: Sequence[int],
        first: Mapping[str, str],
        lagging: Sequence[Tuple[Sequence[int], Mapping[str, str]]],
        last: Mapping[str, str],
    ) -> List[Any]:
        """What is wrong after ``first`` was pushed, each run of ``lagging``
        (who refuses its renames, and the tree) and three runs of ``last``
        that every environment answers: a node of every tree that is not on
        the component it had where a namesake renames in place, a delete
        anywhere, a run that is not steady, or a rename still written down."""
        self.setUp()
        self.start(flags, *priorities)
        self.refused((), first)
        written = {priority: self.by_node(priority) for priority in self.in_place()}
        stayed = set(first) & set(last)
        for refusing, tree in lagging:
            self.refused(refusing, tree)
            stayed &= set(tree)
        for _ in range(3):
            self.refused((), last)
        wrong: List[Any] = []
        for priority in priorities:
            now = self.by_node(priority)
            wrong += [
                (priority, node, held, now.get(node))
                for node, held in written.get(priority, {}).items()
                if node in stayed and now.get(node) != held
            ]
            if self.deletes(priority):
                wrong.append((priority, "deleted"))
            if renames_sent(self.servers[priority]):
                wrong.append((priority, "not steady"))
        if any(key in NOT_LEFT for key in self.record()):
            wrong.append("left")
        self.tearDown()
        return wrong

    def test_the_run_after_renames_what_the_one_the_run_reads_refused(self) -> None:
        self.start(MASKING_ON, 5, PROD)
        self.run_day(named("a", "d1"))
        written = {p: self.by_node(p) for p in (5, PROD)}
        with self.assertLogs("ardoq_sync", logging.ERROR) as logs:
            self.refused((PROD,), {"a": "d1", "b": "d2"})
        self.assertIn("the tree is not pushed this run", "\n".join(logs.output))
        # The primary was renamed first; the other holds the name it had.
        self.assertEqual(len(renames_sent(self.servers[5])), 1)
        self.assertEqual(self.names_by_node(PROD), {"a": "Payments"})
        self.assertEqual(len(self.record()[RENAMING_KEY]), 2)
        self.assertNotIn("a", self.record().get(NAMES_KEY, {}))
        # Refused again: the same rename, of the same component, and no other.
        self.refused((PROD,), {"a": "d1", "b": "d2"})
        self.assertEqual(renames_sent(self.servers[5]), [])
        self.assertEqual(self.names_by_node(PROD), {"a": "Payments"})
        with self.assertLogs("ardoq_sync", logging.INFO) as logs:
            self.run_day(named("a", "d1"), named("b", "d2"))
        self.assertEqual(
            [
                (e["environment"], int(e["count"]))
                for e in audits(logs, "ardoq.duplicate_names.renamed")
            ],
            [("prod.ardoq.test", 1)],
        )
        self.assertEqual(self.names_by_node(PROD)["a"], "Payments (Retail)")
        self.assertEqual(self.record()[NAMES_KEY]["a"], "Payments (Retail)")
        self.assertNotIn(RENAMING_KEY, self.record())
        for priority in (5, PROD):
            self.assertEqual(self.by_node(priority)["a"], written[priority]["a"])
            self.assertEqual(self.deletes(priority), [])
        # The name it had is marked: an environment pushed by name would hold
        # a component under it, and the rename was made outside a run's own.
        self.assertEqual(sorted(self.marks), ["Payments"])

    def test_a_primary_that_refuses_leaves_the_one_the_run_reads_unsent(self) -> None:
        self.start(MASKING_ON, 5, PROD)
        self.run_day(named("a", "d1"))
        written = {p: self.by_node(p) for p in (5, PROD)}
        with self.assertLogs("ardoq_sync", logging.ERROR):
            self.refused((5,), {"a": "d1", "b": "d2"})
        self.assertEqual(renames_sent(self.servers[PROD]), [])
        # Planned and written down for both, made in neither.
        self.assertEqual(len(self.record()[RENAMING_KEY]), 2)
        for _ in range(2):
            self.run_day(named("a", "d1"), named("b", "d2"))
        for priority in (5, PROD):
            self.assertEqual(self.by_node(priority)["a"], written[priority]["a"])
            self.assertEqual(self.deletes(priority), [])
        self.assertEqual(self.names_by_node(PROD)["a"], "Payments (Retail)")

    def test_a_namesake_that_leaves_and_returns_while_one_refuses(self) -> None:
        for refusing in (PROD, 5):
            for priorities in READ_BESIDE_PRIMARY:
                with self.subTest(refusing=refusing, priorities=priorities):
                    lagging = (((refusing,), {"a": "d1"}), ((refusing,), PAIR))
                    wrong = self.wrong_once_all_answer(MASKING_ON, priorities, PAIR, lagging, PAIR)
                    self.assertEqual(wrong, [])

    def test_two_refused_runs_with_a_newcomer(self) -> None:
        three = {"a": "d3", "b": "d1", "c": "d2"}
        for refusing in (PROD, 5):
            for priorities in READ_BESIDE_PRIMARY:
                for last in (three, PAIR, THREE):
                    with self.subTest(refusing=refusing, priorities=priorities, last=last):
                        lagging = (((refusing,), three),) * 2
                        wrong = self.wrong_once_all_answer(
                            MASKING_ON, priorities, PAIR, lagging, last
                        )
                        self.assertEqual(wrong, [])

    def test_one_that_refuses_through_arrivals_and_departures(self) -> None:
        cases = [
            (refusing, first, second, last)
            for refusing in ((PROD,), (5,), (5, PROD))
            for first in (PAIR, THREE)
            for second in LAG_MOVES
            for last in LAG_MOVES
            if second != first
        ]
        wrong: List[Any] = []
        for refusing, first, second, last in some_of(cases, SAMPLE):
            found = self.wrong_once_all_answer(
                MASKING_ON, (5, PROD), first, ((refusing, second),) * 2, last
            )
            if found:
                wrong.append((refusing, first, second, last, found))
        self.assertEqual(wrong, [])

    def test_the_only_environment_that_refuses_and_then_another_tree(self) -> None:
        wrong: List[Any] = []
        for flags, priorities in ((None, (PROD,)), (MASKING_ON, (DEV,)), (MASKING_ON, (PROD, DEV))):
            for second in LAG_MOVES[1:]:
                for last in LAG_MOVES:
                    found = self.wrong_once_all_answer(
                        flags, priorities, PAIR, ((priorities[:1], second),), last
                    )
                    if found:
                        wrong.append((priorities, second, last, found))
        self.assertEqual(wrong, [])


class TestTheMaskingSwitch(Recovery):
    """The switch that masks every environment but production is turned: the
    run then reads another environment, or has another to rename beside the
    one it reads, than the record was written for. That run drops the record
    and pushes by name, as the first run of a tree; the run after renames
    in place again."""

    def switched(self, on: bool) -> None:
        self.flags = MASKING_ON if on else None

    def test_the_run_of_the_switch_renames_nothing_and_the_next_renames_in_place(self) -> None:
        for priorities in READ_BESIDE_PRIMARY:
            for on in (False, True):
                with self.subTest(priorities=priorities, switched_on=on):
                    self.setUp()
                    self.start(None if on else MASKING_ON, *priorities)
                    self.run_day(*pair())
                    places = list(self.record()[PLACES_KEY])
                    self.assertEqual(len(places), 1 if on else 2)
                    self.switched(on)
                    with self.assertLogs("ardoq_sync", logging.INFO) as logs:
                        self.run_day(*exchanged())
                    dropped = audits(logs, "aligner.pushed_names.dropped")
                    self.assertEqual(
                        [(e["cause"], int(e["count"])) for e in dropped], [("places", 1)]
                    )
                    self.assertIn(
                        "is not read (it was written for other Ardoq environments than this "
                        "run reads and has as its primary)",
                        "\n".join(logs.output),
                    )
                    # The switch names every component anew, by its own
                    # rename; none is renamed for a namesake.
                    self.assertEqual(audits(logs, "ardoq.duplicate_names.renamed"), [])
                    self.assertEqual(len(self.record()[PLACES_KEY]), 2 if on else 1)
                    self.assertNotEqual(self.record()[PLACES_KEY], places)
                    # A switch alone, then a rename: in place, where the run
                    # reads now and in the primary.
                    written = {p: self.by_node(p) for p in self.in_place()}
                    with self.assertLogs("ardoq_sync", logging.INFO) as logs:
                        self.run_day(*pair())
                    self.assertEqual(audits(logs, "aligner.pushed_names.dropped"), [])
                    for priority in self.in_place():
                        self.assertEqual(len(renames_sent(self.servers[priority])), 2)
                        self.assertEqual(self.by_node(priority), written[priority])
                    self.assert_pushed_by_name()

    def test_a_switch_that_changes_neither_environment_keeps_the_record(self) -> None:
        # Production is the primary and holds real names either way.
        self.start(MASKING_ON, PROD, DEV)
        self.run_day(named("a", "d1"))
        first = self.by_node(PROD)["a"]
        self.switched(False)
        with self.assertLogs("ardoq_sync", logging.INFO) as logs:
            self.run_day(named("a", "d1"), named("b", "d2"))
        self.assertEqual(audits(logs, "aligner.pushed_names.dropped"), [])
        self.assertEqual(self.by_node(PROD)["a"], first)
        self.assertEqual(len(renames_sent(self.servers[PROD])), 1)

    def test_a_switch_after_a_run_that_was_stopped_or_refused(self) -> None:
        """What a run wrote down is dropped with the record it was written
        in: nothing is settled from it, nothing raised, and every run from
        the switch on ends as a run does that never kept a record."""
        pair = {"a": "d1", "b": "d2"}
        exchanged = {"a": "d2", "b": "d1"}
        for on in (False, True):
            for stop in (BETWEEN, *STOPS[1:]):
                with self.subTest(switched_on=on, stop=stop):
                    self.setUp()
                    self.start(None if on else MASKING_ON, 5, PROD)
                    self.run_day(*(payments(n, p) for n, p in pair.items()))
                    self.stopped_run(stop, *(payments(n, p) for n, p in exchanged.items()))
                    self.switched(on)
                    with self.assertLogs("ardoq_sync", logging.INFO) as logs:
                        self.run_day(*(payments(n, p) for n, p in exchanged.items()))
                    self.assertEqual(len(audits(logs, "aligner.pushed_names.dropped")), 1)
                    self.assertEqual(audits(logs, "ardoq.duplicate_names.let_go"), [])
                    self.assertNotIn(RENAMING_KEY, self.record())
                    for _ in range(2):
                        self.run_day(*(payments(n, p) for n, p in exchanged.items()))
                    for priority in (5, PROD):
                        self.assertEqual(renames_sent(self.servers[priority]), [])
                        now = self.by_node(priority)
                        self.assertEqual(len(set(now.values())), len(now))


class TestAStateTheReleaseBeforeWrote(Recovery):
    """The first run of this release finds a state without a record, as the
    release before it left it, and names told apart by a digest cut where the
    limit fell."""

    def test_the_first_run_writes_the_record_and_the_next_renames_in_place(self) -> None:
        for flags, priorities in SETUPS:
            with self.subTest(priorities=priorities):
                self.setUp()
                self.start(flags, *priorities)
                with patch("ardoq_sync.models.with_digest", digest_cut_inside_a_word):
                    self.run_day(named("a", "d1"), named("b", "d2"))
                # As that release left it: it kept no record.
                del self.state[PUSHED_NAMES_STATE_KEY]
                written = {p: self.by_node(p) for p in priorities}
                ids = {p: self.ids(p) for p in priorities}
                self.run_day(named("a", "d1"), named("b", "d2"))
                for priority in priorities:
                    self.assertEqual(self.ids(priority), ids[priority])
                    self.assertEqual(renames_sent(self.servers[priority]), [])
                self.assertEqual(self.record()[NAMES_KEY]["a"], "Payments (Retail)")
                self.assertEqual(len(self.record()[SEEN_KEY]) % 12, 0)
                self.run_day(named("a", "d1"))
                for priority in self.in_place():
                    self.assertEqual(self.by_node(priority)["a"], written[priority]["a"])
                    self.assertEqual(len(renames_sent(self.servers[priority])), 1)
                self.assert_pushed_by_name()

    def test_a_namesake_that_comes_in_the_first_run_itself_makes_a_component(self) -> None:
        # The documented limit: without a record nothing says what the node
        # was pushed under, and it is pushed as one no push has seen.
        self.start(None, PROD)
        self.run_day(named("a", "d1"))
        del self.state[PUSHED_NAMES_STATE_KEY]
        first = self.by_node(PROD)["a"]
        self.run_day(named("a", "d1"), named("b", "d2"))
        self.assertNotEqual(self.by_node(PROD)["a"], first)
        self.assertEqual(renames_sent(self.servers[PROD]), [])
        self.assertEqual(list(self.marks), ["Payments"])


# Each deployment the recorded sequences were run in.
BY_NAME_DEPLOYMENTS: Mapping[str, Tuple[Optional[Mapping[str, bool]], Tuple[int, ...]]] = {
    "both6": (MASKING_ON, (PROD, DEV)),
    "rp3": (MASKING_ON, (5, PROD, DEV)),
    "q3": (None, (PROD, QA, DEV)),
}
BY_NAME_TREES: Mapping[int, Mapping[str, str]] = {
    **TREES,
    7: {"a": "d2", "b": "d1", "c": "d3"},
    8: {"a": "d3", "b": "d2"},
}


class TestAnEnvironmentPushedByNameIsSentWhatItWasBefore(Recovery):
    """An environment that is neither the one the run reads nor the primary
    is pushed as it was before a namesake's coming or going renamed anything
    (ADR 0069). ``RECORDED`` holds what the release before this change sent
    each such environment, and left there, for sequences of trees: runs
    stopped at a write ahead, environments that refuse a rename, a namesake
    that leaves and returns meanwhile, two such runs with a newcomer, and a
    masking switch. A run that was stopped, or in which the environment the
    run reads refused, was not made there; here it must send such an
    environment nothing. No sequence is one in which a node is pushed under
    an earlier name, which every environment is then pushed under
    (``docs/testing.md``)."""

    RECORDED = (
        Path(__file__).parent
        / "data"
        / "duplicate_names_pushed_by_name_before_rename_in_place.json"
    )

    def one_run(
        self, day: int, tree: int, stop: Optional[Sequence[Any]], refusing: Sequence[int]
    ) -> None:
        """The run of ``day``, stopped or refused as the sequence says."""
        for priority in self.priorities:
            self.servers[priority].batch_requests.clear()
        self.written_ahead = 0
        if stop is not None:
            setattr(self, str(stop[0]), int(stop[1]))
        nodes = [payments(node, parent) for node, parent in BY_NAME_TREES[tree].items()]
        try:
            with contextlib.ExitStack() as stack:
                for priority in refusing:
                    stack.enter_context(self.refusing_renames(priority))
                stack.enter_context(patch("ardoq_sync.sync.multi_client.time.sleep"))
                self.marks = self.run_once(
                    self.flags, estate(*nodes), self.marks, self.state, days=day
                )
        except Stopped:
            pass
        finally:
            self.stop_before_ahead = self.stop_after_ahead = self.written_ahead = 0

    def asked(self, priority: int) -> Optional[List[int]]:
        """How many renames and deletes the last run sent ``priority``; none
        where it sent nothing at all."""
        requests = self.servers[priority].batch_requests
        if not requests:
            return None
        return [len(renames_sent(self.servers[priority])), len(self.deletes(priority))]

    def written_in_order(self, priority: int) -> List[str]:
        """The node each component was last written from, in the order the
        components were made."""
        made: List[Tuple[int, str]] = []
        for component in self.servers[priority].components_in(WS):
            fields: Dict[str, Any] = component.get("customFields") or {}
            if fields.get("Active_State"):
                number = int(str(component["_id"]).split("-")[1])
                made.append((number, str(fields["Active_State"])[len("node-") :]))
        return [node for _, node in sorted(made)]

    def test_it_is_sent_and_left_what_the_release_before_sent_and_left(self) -> None:
        recorded: List[Dict[str, Any]] = json.loads(self.RECORDED.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(recorded), 80)
        for row in recorded:
            start, steps, last, switch = row["case"]
            flags, priorities = BY_NAME_DEPLOYMENTS[row["deployment"]]
            with self.subTest(deployment=row["deployment"], case=row["case"]):
                self.setUp()
                self.start(flags, *priorities)
                by_name = self.by_name()
                self.assertEqual(sorted(row["by_name"]), sorted(str(p) for p in by_name))
                plan = [(start, None, ()), *steps, *([(last, None, ())] * 4)]
                for day, (tree, stop, refusing) in enumerate(plan):
                    if switch and day == len(steps) + 1:
                        self.flags = None if self.flags else MASKING_ON
                    self.one_run(day, tree, stop, refusing)
                    for priority in by_name:
                        before = row["by_name"][str(priority)]["runs"][day]
                        if before is None:
                            # Not made before: nothing may be sent here either.
                            self.assertIsNone(self.asked(priority), (day, priority))
                        else:
                            self.assertEqual(self.asked(priority), before, (day, priority))
                for priority in by_name:
                    self.assertEqual(
                        self.written_in_order(priority), row["by_name"][str(priority)]["on"]
                    )
                self.assertEqual(sorted(self.marks), row["marks"])
                self.tearDown()
