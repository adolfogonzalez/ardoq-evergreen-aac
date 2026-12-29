"""The two switches of the model aligner, over runs on successive days: off, nothing
is deleted and every protection still holds (ADR 0088)."""

import copy
import unittest
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any, Dict, List, Sequence, Set, Tuple
from unittest.mock import MagicMock, PropertyMock, patch

import test_cloud_network_runs as runs
from _testsupport import FakeFlags, make_node
from test_manager import TreeStub, bare_manager
from test_masked_connector_payloads import _BORROWED, CASES, FLAT, TREES

from ardoq_sync.config import Config
from ardoq_sync.models import ResourceNode
from ardoq_sync.source_descriptors import SOURCES
from ardoq_sync.sync.aligner import ORPHAN_STATE_KEY
from ardoq_sync.sync.manager_handoff import SyncRunState
from ardoq_sync.sync.run_switches import PinnedFlags
from ardoq_sync.sync.tree_alignment import restart_marks_while_off, start_saved_marks_over
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_ALIGNER_ORPHAN_DELETION,
    FF_FEATURE_MODEL_ALIGNER,
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
)

SWITCHES = (FF_FEATURE_MODEL_ALIGNER, FF_FEATURE_ALIGNER_ORPHAN_DELETION)
SOURCE = "Estate"
# So many beside what a test takes away that no breaker trips.
PADDING = tuple(f"host-{number}" for number in range(12))
OFF_EVENT = "aligner.deletion.off"


def tree(names: Sequence[str]) -> List[ResourceNode]:
    return [
        make_node("root", "Estate", source=SOURCE, resource_type="Account"),
        *(
            make_node(
                name, name, depth=1, source=SOURCE, parent_id="root", resource_type="Instance"
            )
            for name in (*names, *PADDING)
        ),
    ]


class SwitchRuns(runs.RunsTest):
    def day(self, day: int, *names: str, **switches: bool) -> None:
        self.push(TreeStub(tree(names), SOURCE), day, FakeFlags(**switches))

    def draw(self, name: str, description: str) -> str:
        """A component the source did not write."""
        identifier = f"c-drawn-{len(self.server.components)}"
        self.server.components[identifier] = {
            "_id": identifier,
            "name": name,
            "typeId": "ct-general",
            "rootWorkspace": self.workspace,
            "description": description,
        }
        return identifier


class TestTheGracePeriod(SwitchRuns):
    def test_what_was_marked_before_a_switch_went_off_is_not_deleted_when_it_is_on_again(
        self,
    ) -> None:
        for switch in SWITCHES:
            with self.subTest(switch):
                self.setUp()
                self.day(0, "web")
                self.day(1)
                self.assertEqual(self.marked(), {"web"})
                for day in (5, 19):
                    self.day(day, **{switch: False})
                for day in (20, 25):
                    self.day(day)
                    self.assertIn("web", self.held(), day)
                self.day(26)
                self.assertNotIn("web", self.held())

    def test_one_that_was_back_while_a_switch_was_off_starts_as_any_other(self) -> None:
        for switch in SWITCHES:
            with self.subTest(switch):
                self.setUp()
                self.day(0, "web")
                self.day(1)
                self.day(10, "web", **{switch: False})
                self.assertEqual(self.marked(), set())
                for day in (11, 17):
                    self.day(day)
                    self.assertIn("web", self.held(), day)
                self.day(18)
                self.assertNotIn("web", self.held())

    def test_what_goes_missing_while_a_switch_is_off_is_neither_marked_nor_deleted(self) -> None:
        for switch in SWITCHES:
            with self.subTest(switch):
                self.setUp()
                self.day(0, "web")
                for day in (1, 9, 30):
                    self.day(day, **{switch: False})
                    self.assertIn("web", self.held(), day)
                    self.assertEqual(self.marked(), set(), day)

    def test_a_source_that_returns_no_tree_keeps_its_components_and_its_marks(self) -> None:
        for switch in SWITCHES:
            with self.subTest(switch):
                self.setUp()
                self.day(0, "web")
                self.day(1)
                held = set(self.held())
                self.push(TreeStub([], SOURCE), 30, FakeFlags(**{switch: False}))
                self.assertEqual((set(self.held()), self.marked()), (held, {"web"}))
                self.assertIn("Deletion is switched off", self.logged)


class TestNoOtherOwnerIsTakenOver(SwitchRuns):
    def test_a_name_another_source_or_a_person_holds_is_qualified(self) -> None:
        for switches in ({}, *({switch: False} for switch in SWITCHES)):
            with self.subTest(switches):
                self.setUp()
                theirs = {
                    self.draw("web", "Text\n\nSource: ServiceNow | Type: Server"): "web",
                    self.draw("hand", "Drawn by an architect"): "hand",
                }
                before = {key: dict(self.server.components[key]) for key in theirs}
                self.day(0, "web", "hand", **switches)
                for key, name in theirs.items():
                    kept = self.server.components[key]
                    self.assertEqual(kept["name"], name)
                    self.assertEqual(kept["description"], before[key]["description"])
                self.assertLessEqual({"web (Estate)", "hand (Estate)"}, set(self.held()))


class TestEveryConnector(SwitchRuns):
    """The rule is in the push every source shares, so each connector's own trees
    are run through it: the four clouds, VMware and every other source of a tree."""

    def test_the_trees_of_every_connector_keep_both_protections(self) -> None:
        # A source added to the registry without a tree here fails the first line.
        self.assertEqual({*CASES, *FLAT}, {source.name for source in SOURCES})
        for connector in sorted({tree for trees in CASES.values() for tree in trees}):
            nodes = self.built(connector)
            for switch in SWITCHES:
                with self.subTest(connector, switch=switch):
                    self.setUp()
                    self.keeps_both(nodes, switch)

    def built(self, connector: str) -> List[ResourceNode]:
        """The connector's tree; what its builder set up is not left to the next one."""
        settings = Config.current()
        nodes = TREES[connector]()
        while _BORROWED:
            _BORROWED.pop().doCleanups()
        Config.bind(settings)
        return nodes

    def keeps_both(self, nodes: List[ResourceNode], switch: str) -> None:
        """A component an architect drew is not taken over by the first push, made
        with ``switch`` off; and what goes missing is deleted only after the switch
        has been on again for the grace period."""
        # Without its description, which may hold a key that says what it is a copy of.
        source, like = nodes[-1].source, replace(nodes[-1], description="")
        gone = replace(like, id="gone", name="gone")
        rest = [*nodes, *(replace(like, id=f"more-{name}", name=name) for name in PADDING)]
        drawn, ours = self.draw("gone", "Drawn by an architect"), f"gone ({source})"
        off = {switch: False}
        self.push(TreeStub([*rest, gone], source), 0, FakeFlags(**off))
        self.assertIn(ours, self.held())
        for day, switches, held in (
            (1, {}, True),
            (30, off, True),
            (31, {}, True),
            (38, {}, False),
        ):
            self.push(TreeStub(rest, source), day, FakeFlags(**switches))
            self.assertEqual(ours in self.held(), held, day)
        kept = self.server.components[drawn]
        self.assertEqual((kept["name"], kept["description"]), ("gone", "Drawn by an architect"))


class TestOneRun(SwitchRuns):
    def test_what_was_saved_starts_over_as_a_run_begins(self) -> None:
        now, old = runs.DAY.isoformat(), "2026-01-01"
        saved = {ORPHAN_STATE_KEY: {"ws|S": {"a": old, "b": old}, "odd": 3}, "else": 1}
        over = {"ws|S": {"a": now, "b": now}, "odd": 3}
        for switches, kept in ({}, saved), *(({switch: False}, None) for switch in SWITCHES):
            with self.subTest(switches):
                state = bare_manager([], FakeFlags(**switches)).state
                state.store, read = MagicMock(), copy.deepcopy(saved)
                start_saved_marks_over(state, read, runs.DAY)
                if kept is not None:
                    state.store.save_state.assert_not_called()
                    self.assertEqual((read, state.loaded), (kept, {}))
                    continue
                state.store.save_state.assert_called_once_with({**saved, ORPHAN_STATE_KEY: over})
                self.assertEqual(read, {**saved, ORPHAN_STATE_KEY: over})
                self.assertEqual(state.loaded, {ORPHAN_STATE_KEY: over})

    def test_a_state_that_cannot_be_saved_ahead_does_not_stop_the_run(self) -> None:
        state = bare_manager([], FakeFlags(**{SWITCHES[0]: False})).state
        state.store = MagicMock()
        state.store.save_state.side_effect = OSError("no volume")
        read = {ORPHAN_STATE_KEY: {"ws|S": {"a": "2026-01-01"}}}
        with self.assertLogs(level="ERROR") as logged:
            start_saved_marks_over(state, read, runs.DAY)
        self.assertIn("could not be started over", logged.output[0])
        # The run's save is then joined on what it read.
        self.assertEqual(read, {ORPHAN_STATE_KEY: {"ws|S": {"a": "2026-01-01"}}})
        self.assertEqual(state.loaded, {})

    def test_nothing_is_saved_where_there_is_nothing_to_start_over(self) -> None:
        reads: Sequence[Dict[str, Any]] = (
            {},
            {ORPHAN_STATE_KEY: "x"},
            {ORPHAN_STATE_KEY: {}},
        )
        for read in reads:
            with self.subTest(read):
                state = bare_manager([], FakeFlags(**{SWITCHES[0]: False})).state
                state.store = MagicMock()
                start_saved_marks_over(state, dict(read), runs.DAY)
                state.store.save_state.assert_not_called()
        # Nor by a run that publishes nothing.
        state = bare_manager([], FakeFlags(**{SWITCHES[0]: False})).state
        state.store = MagicMock()
        with patch.object(SyncRunState, "publishes", PropertyMock(return_value=False)):
            start_saved_marks_over(state, {ORPHAN_STATE_KEY: {"ws|S": {"a": "x"}}}, runs.DAY)
        state.store.save_state.assert_not_called()

    def test_the_flags_parts_of_a_run_share_are_read_once_however_they_change(self) -> None:
        for flag, unset in (
            (FF_FEATURE_SITE_ROTATION_ATTESTATION, False),
            *((switch, True) for switch in SWITCHES),
        ):
            with self.subTest(flag):
                live = FakeFlags()
                pinned = PinnedFlags(live)
                changed = {flag: not unset, "feature.other.enabled": True}
                with patch.object(live, "_overrides", changed):
                    self.assertEqual(pinned.is_enabled(flag, not unset), unset)
                    # Any other flag is read as it stands.
                    self.assertTrue(pinned.is_enabled("feature.other.enabled"))
                with patch.object(live, "close") as closed:
                    pinned.close()
                closed.assert_called_once_with()

    def test_an_environment_is_caught_up_only_by_a_run_that_deletes(self) -> None:
        cases: Sequence[Tuple[Dict[str, bool], Set[str], bool]] = (
            ({}, set(), True),
            # A breaker held back a source: what that environment missed may be its.
            ({}, {SOURCE}, False),
            *(({switch: False}, set[str](), False) for switch in SWITCHES),
        )
        for switches, held_back, whole in cases:
            with self.subTest(switches=switches, held_back=held_back):
                manager = bare_manager([], FakeFlags(**switches))
                manager.state.ardoq = ardoq = MagicMock()
                manager.state.withheld_this_run = held_back
                manager._drifted_environments(True)
                ardoq.drifted_environments.assert_called_once_with(full_run=whole)


class TestWhatIsSaid(SwitchRuns):
    def test_each_run_with_a_switch_off_says_so_and_no_other_does(self) -> None:
        self.day(0, "web")
        self.day(1)
        self.assertEqual(self.events(OFF_EVENT), [])
        self.assertNotIn("No component a model tree no longer holds", self.logged)
        cases: Tuple[Tuple[Dict[str, bool], bool, bool], ...] = (
            ({FF_FEATURE_MODEL_ALIGNER: False}, False, True),
            ({FF_FEATURE_ALIGNER_ORPHAN_DELETION: False}, True, False),
        )
        for switches, aligner, deletion in cases:
            with self.subTest(switches):
                self.day(2, **switches)
                self.assertEqual(
                    self.events(OFF_EVENT),
                    [
                        {
                            "run_id": None,
                            "model_aligner": aligner,
                            "orphan_deletion": deletion,
                            "marks": 1,
                        }
                    ],
                )
                words = (
                    f"the model aligner is {'on' if aligner else 'off'} and orphan deletion "
                    f"is {'on' if deletion else 'off'}. 1 component(s)"
                )
                self.assertIn(words, self.logged)

    def state(self, marks: Any) -> Any:
        manager = bare_manager([], FakeFlags(**{FF_FEATURE_MODEL_ALIGNER: False}))
        manager.state.audit = MagicMock()
        manager.state.orphan_marks = marks
        return manager.state

    def test_a_run_that_publishes_nothing_says_and_changes_nothing(self) -> None:
        state = self.state({"ws|S": {"a": "2026-01-01"}})
        with patch.object(SyncRunState, "publishes", PropertyMock(return_value=False)):
            restart_marks_while_off(state, runs.DAY)
        self.assertEqual(state.orphan_marks, {"ws|S": {"a": "2026-01-01"}})
        state.audit.log.assert_not_called()

    def test_marks_that_could_not_be_read_stay_unread(self) -> None:
        state = self.state(None)
        restart_marks_while_off(state, runs.DAY + timedelta(days=1))
        self.assertIsNone(state.orphan_marks)
        self.assertEqual(state.audit.log.call_args.kwargs["marks"], 0)

    def test_every_mark_starts_over_at_the_time_of_the_run(self) -> None:
        now = runs.DAY + timedelta(days=3)
        state = self.state({"ws|S": {"a": "2026-01-01", "b": "no date"}, "ws|T": {"c": "x"}})
        restart_marks_while_off(state, now)
        since = {name: at for marks in state.orphan_marks.values() for name, at in marks.items()}
        self.assertEqual(
            {name: datetime.fromisoformat(at) for name, at in since.items()},
            dict.fromkeys("abc", now),
        )


if __name__ == "__main__":
    unittest.main()
