"""The steps of the tree stage (ADR 0066): their order, when each applies, and
where in a tree's turn the runner runs them."""

import copy
import dataclasses
import logging
import unittest
from typing import Any, Dict, List, Mapping, Sequence, Tuple
from unittest.mock import MagicMock, patch

from _seeded_connector_trees import SEEDED
from _testsupport import ConfigSandbox, FakeFlags, as_mock, make_node
from test_manager import StubConnector, TreeStub, bare_manager

from ardoq_sync.connectors.contract import ReadReport
from ardoq_sync.models import ResourceNode
from ardoq_sync.source_descriptors import SOURCE_NAMES
from ardoq_sync.sync.cmdb_steps import CmdbNotes
from ardoq_sync.sync.merged_records import MergedRecords
from ardoq_sync.sync.tree_alignment import TreePush
from ardoq_sync.sync.tree_stamps import CodeNotes
from ardoq_sync.sync.tree_step import AddedFormerNames, Phase, TreeRun, TreeStep, run_steps
from ardoq_sync.sync.tree_steps import TREE_STEPS, TREE_STEPS_BY_NAME, step_names
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_CMDB_FIRST,
    FF_FEATURE_DATA_ARCHITECTURE,
    FF_FEATURE_KUBERNETES_CLOUD_LINKS,
    FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE,
    FF_FEATURE_MESSAGING_INTERNALS,
    FF_FEATURE_NETWORK_EXPOSURE,
    FF_FEATURE_TERRAFORM_STATE_LINKS,
)

# The steps, in the order they run, each with its phase. A step reads what the
# steps before it wrote, so a line moved here is a change of behaviour.
ORDER: Tuple[Tuple[str, Phase], ...] = (
    ("code_coverage", Phase.READ),
    ("data_stores", Phase.READ),
    ("messaging", Phase.READ),
    ("cmdb_coverage", Phase.READ),
    ("cloud_footing", Phase.READ),
    ("role_resources", Phase.READ),
    ("runner_links", Phase.READ),
    ("admitted_resources", Phase.READ),
    ("exposure_criticality", Phase.READ),
    ("designs", Phase.READ),
    ("corrected_names", Phase.BEFORE_COPY),
    ("vendors", Phase.AFTER_COPY),
    ("cmdb_unsettled", Phase.AFTER_COPY),
    ("folded_records", Phase.AFTER_COPY),
    ("software_inventory", Phase.AFTER_PUSH),
    ("folded_records_settled", Phase.AFTER_PUSH),
)

CLOUDS = frozenset({"Azure", "AWS", "GCP", "OCI"})
CMDB_NAMED = CLOUDS | {"VMware", "Ansible"}
EVERY_SOURCE = frozenset(SOURCE_NAMES)

# With every feature on and everything read ahead, the sources each step
# applies to. A step that applies to every source decides the rest inside.
APPLIES_TO: Mapping[str, frozenset[str]] = {
    "code_coverage": EVERY_SOURCE,
    "data_stores": EVERY_SOURCE,
    "messaging": EVERY_SOURCE,
    "cmdb_coverage": CMDB_NAMED | {"ServiceNow"},
    "cloud_footing": frozenset({"Kubernetes"}),
    "role_resources": frozenset({"AwsIam"}),
    "runner_links": frozenset({"GCPIdentity"}),
    "admitted_resources": frozenset({"OCIIdentity"}),
    "exposure_criticality": CLOUDS,
    "designs": frozenset({"Lucidchart"}),
    "corrected_names": frozenset({"ServiceNow"}),
    "vendors": frozenset({"ServiceNow"}),
    "cmdb_unsettled": CMDB_NAMED | {"ServiceNow"},
    "software_inventory": frozenset({"ServiceNow"}),
    "folded_records": CMDB_NAMED | {"ServiceNow"},
    "folded_records_settled": CMDB_NAMED | {"ServiceNow"},
}

# What switches each step off for every source: a flag, or nothing read ahead.
FLAGS: Mapping[str, str] = {
    "data_stores": FF_FEATURE_DATA_ARCHITECTURE,
    "messaging": FF_FEATURE_MESSAGING_INTERNALS,
    "cloud_footing": FF_FEATURE_KUBERNETES_CLOUD_LINKS,
    "exposure_criticality": FF_FEATURE_NETWORK_EXPOSURE,
    "designs": FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE,
}
ALL_ON: Dict[str, bool] = {flag: True for flag in FLAGS.values()}

# The stamps the old runner called for every tree, each of which returned at
# once for a source that was not its own. They are held to that by name: a
# step added since is asked whether it applies and owes the others nothing.
CALLED_FOR_EVERY_TREE: Tuple[str, ...] = (
    "data_stores",
    "messaging",
    "cloud_footing",
    "role_resources",
    "runner_links",
    "admitted_resources",
    "exposure_criticality",
    "designs",
)
# The flags the old runner read for every tree and then asked the source: a
# flag service that cannot answer one stops the stage at the first tree.
READ_FOR_EVERY_TREE: Mapping[str, str] = {
    "cloud_footing": FF_FEATURE_KUBERNETES_CLOUD_LINKS,
    "exposure_criticality": FF_FEATURE_NETWORK_EXPOSURE,
}


class Unanswered(FakeFlags):
    """A flag service that cannot answer for one flag, and says so as the
    real client does."""

    def __init__(self, unanswered: str, **overrides: bool) -> None:
        super().__init__(**overrides)
        self.unanswered = unanswered

    def is_enabled(self, flag_key: str, default: bool = False) -> bool:
        if flag_key == self.unanswered:
            self.calls.append(flag_key)
            raise ConfigurationError(f"Flag evaluation failed for {flag_key!r}")
        return super().is_enabled(flag_key, default)


def run_with(flags: Mapping[str, bool], read_ahead: bool = True) -> TreeRun:
    """A run with ``flags``, the designs read, and, with ``read_ahead``, the
    HCP Terraform tree and the map of data elements as a step would have left
    them."""
    designs_on = flags.get(FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE, False)

    def is_designs(source: str) -> bool:
        return source == "Lucidchart" and designs_on

    design = MagicMock()
    design.is_designs.side_effect = is_designs
    mgr = bare_manager([], FakeFlags(**flags))
    if read_ahead:
        mgr.state.merged = MergedRecords(MagicMock())
    run = TreeRun(mgr.state, mgr.trees.run.gaps, design, MagicMock())
    if read_ahead:
        run.note(CodeNotes).managed = MagicMock()
        run.note(CmdbNotes).elements = MagicMock()
    return run


class Recorded(TreeStep):
    """A step that says when it ran, and for which sources it was asked to."""

    def __init__(self, name: str, phase: Phase, seen: List[str], sources: Sequence[str]) -> None:
        self.name = name
        self.phase = phase
        self._seen = seen
        self._sources = sources

    def read_ahead(self, run: TreeRun, ordered: Sequence[Any]) -> Mapping[str, List[ResourceNode]]:
        self._seen.append(f"{self.name}: read ahead")
        return {}

    def applies(self, source: str, run: TreeRun) -> bool:
        return source in self._sources

    def stamp(self, run: TreeRun, connector: Any, nodes: List[ResourceNode]) -> None:
        self._seen.append(f"{self.name}: {connector.source_name} {self.phase.value} {len(nodes)}")

    def finish(self, run: TreeRun, ordered: Sequence[Any]) -> None:
        self._seen.append(f"{self.name}: finish")


class TestTheRegistry(unittest.TestCase):
    def test_the_steps_are_listed_in_the_order_they_run(self) -> None:
        self.assertEqual(tuple((step.name, step.phase) for step in TREE_STEPS), ORDER)
        self.assertEqual(list(TREE_STEPS_BY_NAME), [name for name, _ in ORDER])

    def test_the_phases_come_in_the_order_of_a_tree_s_turn(self) -> None:
        turn = [Phase.READ, Phase.BEFORE_COPY, Phase.AFTER_COPY, Phase.AFTER_PUSH]
        self.assertEqual(list(Phase), turn)
        phases = [turn.index(phase) for _, phase in ORDER]
        self.assertEqual(phases, sorted(phases))

    def test_a_step_without_a_name_of_its_own_is_refused(self) -> None:
        seen: List[str] = []
        first = Recorded("same", Phase.READ, seen, ())
        for steps in (
            [first, Recorded("same", Phase.READ, seen, ())],
            [Recorded("", Phase.READ, seen, ())],
        ):
            with self.subTest(names=[step.name for step in steps]), self.assertRaises(ValueError):
                step_names(steps)
        self.assertEqual(step_names([first]), {"same": first})

    def test_a_step_that_overrides_nothing_cannot_run(self) -> None:
        run = run_with({})
        step = TreeStep()
        self.assertEqual(step.read_ahead(run, []), {})
        step.finish(run, [])
        with self.assertRaises(NotImplementedError):
            step.applies("AWS", run)
        with self.assertRaises(NotImplementedError):
            step.stamp(run, StubConnector("AWS"), [])


class TestWhenAStepApplies(ConfigSandbox):
    # The seeded builders set settings; the sandbox puts them back.
    def test_each_step_applies_to_its_sources_and_to_no_other(self) -> None:
        self.assertEqual(set(APPLIES_TO), set(TREE_STEPS_BY_NAME))
        run = run_with(ALL_ON)
        for step in TREE_STEPS:
            with self.subTest(step=step.name):
                applies = {source for source in SOURCE_NAMES if step.applies(source, run)}
                self.assertEqual(applies, APPLIES_TO[step.name] & EVERY_SOURCE)

    def test_a_step_behind_a_flag_applies_to_nothing_with_the_flag_off(self) -> None:
        for name, flag in FLAGS.items():
            with self.subTest(step=name):
                run = run_with({**ALL_ON, flag: False})
                step = TREE_STEPS_BY_NAME[name]
                self.assertEqual([s for s in SOURCE_NAMES if step.applies(s, run)], [])
                # Its own flag alone switches it on.
                alone = run_with({flag: True})
                self.assertEqual(
                    {s for s in SOURCE_NAMES if step.applies(s, alone)}, APPLIES_TO[name]
                )

    def test_a_step_that_reads_ahead_applies_to_nothing_before_it_has(self) -> None:
        run = run_with(ALL_ON, read_ahead=False)
        for name in (
            "code_coverage",
            "cmdb_coverage",
            "cmdb_unsettled",
            "folded_records",
            "folded_records_settled",
        ):
            with self.subTest(step=name):
                step = TREE_STEPS_BY_NAME[name]
                self.assertEqual([s for s in SOURCE_NAMES if step.applies(s, run)], [])

    def test_a_tree_the_comparison_judged_is_not_left_unsettled(self) -> None:
        run = run_with(ALL_ON)
        unsettled = TREE_STEPS_BY_NAME["cmdb_unsettled"]
        self.assertTrue(unsettled.applies("AWS", run))
        run.note(CmdbNotes).compared.add("AWS")
        self.assertFalse(unsettled.applies("AWS", run))
        self.assertTrue(unsettled.applies("Azure", run))

    def test_a_stamp_changes_nothing_of_a_tree_it_does_not_apply_to(self) -> None:
        """The old runner called every stamp for every tree and each returned
        at once for a source that was not its own. Not calling it is the same
        only if that is so: each seeded tree, stamped by every step that says
        it does not apply, is as it was."""
        self.assertGreaterEqual(len(SEEDED), 15)
        checked = 0
        for source, build in SEEDED.items():
            nodes = build()
            if not nodes:
                continue
            name = nodes[0].source
            for step_name in CALLED_FOR_EVERY_TREE:
                step = TREE_STEPS_BY_NAME[step_name]
                self.assertIs(step.phase, Phase.READ)
                run = run_with(ALL_ON)
                if step.applies(name, run):
                    continue
                before = copy.deepcopy(nodes)
                with self.subTest(tree=source, step=step.name), self.assertNoLogs(level="INFO"):
                    step.stamp(run, TreeStub(nodes, name), nodes)
                    self.assertEqual(nodes, before)
                    checked += 1
        self.assertGreater(checked, 60)


class TestAFlagThatCannotBeRead(unittest.TestCase):
    """A flag the old runner read for every tree is still read for every
    tree: when the flag service cannot answer, the stage stops at the first
    tree, before anything is copied or pushed, whichever sources the run
    holds. Asked after the source, the flag would go unread in a run without
    that source, and be read only once other trees were in Ardoq."""

    RUNS: Sequence[Sequence[str]] = (
        ("ServiceNow", "AWS", "VMware"),
        ("ServiceNow", "AWS", "Kubernetes", "ArchitectureAsCode"),
        ("ServiceNow", "VMware", "GitHub"),
        ("GitHub",),
    )

    def test_the_step_reads_its_flag_for_a_source_that_is_not_its_own(self) -> None:
        self.assertEqual(set(READ_FOR_EVERY_TREE), {"cloud_footing", "exposure_criticality"})
        for name, flag in READ_FOR_EVERY_TREE.items():
            step = TREE_STEPS_BY_NAME[name]
            for source in sorted(SOURCE_NAMES):
                with self.subTest(step=name, source=source):
                    flags = Unanswered(flag)
                    mgr = bare_manager([], flags)
                    run = TreeRun(mgr.state, mgr.trees.run.gaps, MagicMock(), MagicMock())
                    with self.assertRaises(ConfigurationError):
                        step.applies(source, run)
                    self.assertEqual(flags.calls, [flag])
                    # And once, whatever it answers.
                    for answer in (True, False):
                        answered = FakeFlags(**{flag: answer})
                        mgr = bare_manager([], answered)
                        run = TreeRun(mgr.state, mgr.trees.run.gaps, MagicMock(), MagicMock())
                        step.applies(source, run)
                        self.assertEqual(answered.calls, [flag])

    def test_the_stage_stops_before_any_tree_is_copied_or_pushed(self) -> None:
        for flag in READ_FOR_EVERY_TREE.values():
            for sources in self.RUNS:
                with self.subTest(flag=flag, sources=sources):
                    connectors: List[Any] = [
                        TreeStub([make_node(name, name, source=name)], name, workspace=f"ws-{name}")
                        for name in sources
                    ]
                    flags = Unanswered(flag)
                    mgr = bare_manager(connectors, flags)
                    mgr.state.orphan_marks = {}
                    as_mock(mgr.state.store.read_source_raw).return_value = None
                    as_mock(mgr.state.ardoq.fetch_components).return_value = []
                    with self.assertRaises(ConfigurationError):
                        mgr.trees.push_model_trees()
                    as_mock(mgr.state.ardoq.push_model_tree).assert_not_called()
                    as_mock(mgr.state.store.write_source_raw).assert_not_called()
                    self.assertEqual(mgr.state.pushed_trees, {})
                    self.assertEqual(set(mgr.state.push_failures), set())
                    self.assertEqual(flags.calls.count(flag), 1)


class TestRunningTheSteps(unittest.TestCase):
    def test_only_the_steps_of_the_phase_that_apply_run_and_in_the_order_listed(self) -> None:
        seen: List[str] = []
        steps = [
            Recorded("a", Phase.READ, seen, ["AWS"]),
            Recorded("b", Phase.AFTER_COPY, seen, ["AWS"]),
            Recorded("c", Phase.READ, seen, ["Azure"]),
            Recorded("d", Phase.READ, seen, ["AWS", "Azure"]),
        ]
        run = run_with({})
        run_steps(steps, Phase.READ, run, StubConnector("AWS"), [make_node("n", "N")])
        self.assertEqual(seen, ["a: AWS read 1", "d: AWS read 1"])
        del seen[:]
        run_steps(list(reversed(steps)), Phase.READ, run, StubConnector("Azure"), [])
        self.assertEqual(seen, ["d: Azure read 0", "c: Azure read 0"])
        del seen[:]
        run_steps(steps, Phase.AFTER_COPY, run, StubConnector("AWS"), [])
        self.assertEqual(seen, ["b: AWS after_copy 0"])
        del seen[:]
        run_steps(steps, Phase.AFTER_PUSH, run, StubConnector("AWS"), [])
        self.assertEqual(seen, [])

    def test_a_run_s_notes_are_its_own_and_are_forgotten_when_the_next_starts(self) -> None:
        run = run_with({}, read_ahead=False)
        note = run.note(CmdbNotes)
        self.assertIs(run.note(CmdbNotes), note)
        self.assertIsNot(run.note(CodeNotes), note)
        note.compared.add("AWS")
        run.unread_ahead.add("AWS")
        run.start()
        self.assertEqual(run.note(CmdbNotes).compared, set())
        self.assertEqual(run.unread_ahead, set())


class TestTheRunnerRunsTheRegistry(unittest.TestCase):
    """The runner goes down the registry at each point of a tree's turn."""

    def steps(self, seen: List[str], sources: Sequence[str]) -> List[TreeStep]:
        return [Recorded(phase.value, phase, seen, sources) for phase in Phase]

    def run_trees(self, connectors: List[Any], sources: Sequence[str], held: Any = ()) -> List[str]:
        seen: List[str] = []
        mgr = bare_manager(connectors, FakeFlags())
        mgr.state.orphan_marks = {}
        as_mock(mgr.state.store.read_source_raw).return_value = None

        def copied(*_: object) -> None:
            seen.append("copy")

        def pushed(*_: object) -> None:
            seen.append("push")

        as_mock(mgr.state.store.write_source_raw).side_effect = copied
        as_mock(mgr.state.ardoq.fetch_components).return_value = list(held)
        as_mock(mgr.state.ardoq.push_model_tree).side_effect = pushed
        with (
            patch("ardoq_sync.sync.manager_trees.TREE_STEPS", self.steps(seen, sources)),
            self.assertLogs(level=logging.INFO),
        ):
            logging.getLogger("test").info("run")
            mgr.trees.push_model_trees()
        return seen

    def test_a_tree_meets_each_phase_at_its_point_of_the_turn(self) -> None:
        tree = [make_node("root", "Root", source="AWS"), make_node("a", "A", source="AWS")]
        seen = self.run_trees([TreeStub(tree, "AWS", workspace="ws")], ["AWS"])
        ahead = [f"{phase.value}: read ahead" for phase in Phase]
        finish = [f"{phase.value}: finish" for phase in Phase]
        self.assertEqual(
            seen,
            [
                *ahead,
                "read: AWS read 2",
                "before_copy: AWS before_copy 2",
                "copy",
                "after_copy: AWS after_copy 2",
                "push",
                "after_push: AWS after_push 2",
                *finish,
            ],
        )

    def test_a_step_that_does_not_apply_to_the_source_never_runs(self) -> None:
        tree = [make_node("root", "Root", source="AWS")]
        seen = self.run_trees([TreeStub(tree, "AWS", workspace="ws")], ["Azure"])
        self.assertEqual([line for line in seen if "AWS" in line], [])
        self.assertEqual([line for line in seen if line in ("copy", "push")], ["copy", "push"])

    def test_each_tree_has_its_turn_whole_before_the_next(self) -> None:
        first = TreeStub([make_node("a", "A", source="AWS")], "AWS", workspace="ws-a")
        second = TreeStub([make_node("z", "Z", source="Azure")], "Azure", workspace="ws-z")
        seen = self.run_trees([first, second], ["AWS", "Azure"])
        turns = [line.split(": ")[1].split(" ")[0] for line in seen if " " in line and ":" in line]
        turns = [name for name in turns if name in ("AWS", "Azure")]
        self.assertEqual(turns, ["AWS"] * 4 + ["Azure"] * 4)

    def test_a_source_confirmed_to_hold_nothing_is_whole_with_an_empty_tree(self) -> None:
        seen = self.run_trees([TreeStub([], "AWS", workspace="ws")], ["AWS"])
        self.assertEqual(
            [line for line in seen if "AWS" in line],
            ["read: AWS read 0", "after_push: AWS after_push 0"],
        )
        self.assertNotIn("push", seen)

    def test_a_tree_ardoq_refused_is_not_taken_as_pushed(self) -> None:
        seen: List[str] = []
        tree = [make_node("root", "Root", source="AWS")]
        mgr = bare_manager([TreeStub(tree, "AWS", workspace="ws")], FakeFlags())
        mgr.state.orphan_marks = {}
        as_mock(mgr.state.store.read_source_raw).return_value = None
        as_mock(mgr.state.ardoq.fetch_components).return_value = []
        as_mock(mgr.state.ardoq.push_model_tree).side_effect = RuntimeError("refused")
        with (
            patch("ardoq_sync.sync.manager_trees.TREE_STEPS", self.steps(seen, ["AWS"])),
            self.assertLogs(level=logging.ERROR),
        ):
            mgr.trees.push_model_trees()
        self.assertIn("after_copy: AWS after_copy 1", seen)
        self.assertNotIn("after_push: AWS after_push 1", seen)
        self.assertIn("AWS", mgr.state.push_failures)

    def test_each_run_starts_with_no_note_of_the_last(self) -> None:
        class Noting(Recorded):
            def read_ahead(self, run: TreeRun, ordered: Sequence[Any]) -> Mapping[str, Any]:
                notes = run.note(CmdbNotes)
                self._seen.append(
                    f"compared {sorted(notes.compared)} unread {sorted(run.unread_ahead)}"
                )
                notes.compared.add("AWS")
                run.unread_ahead.add("Gone")
                return {}

        seen: List[str] = []
        mgr = bare_manager([], FakeFlags())
        with patch(
            "ardoq_sync.sync.manager_trees.TREE_STEPS", [Noting("noting", Phase.READ, seen, [])]
        ):
            mgr.trees.push_model_trees()
            mgr.trees.push_model_trees()
        self.assertEqual(
            [line for line in seen if line.startswith("compared")],
            [
                "compared [] unread []",
                "compared [] unread []",
            ],
        )

    def test_a_step_that_fails_inside_the_push_fails_that_source_alone(self) -> None:
        class Failing(Recorded):
            def stamp(self, run: TreeRun, connector: Any, nodes: List[ResourceNode]) -> None:
                raise RuntimeError("no")

        seen: List[str] = []
        first = TreeStub([make_node("a", "A", source="AWS")], "AWS", workspace="ws-a")
        second = TreeStub([make_node("z", "Z", source="Azure")], "Azure", workspace="ws-z")
        mgr = bare_manager([first, second], FakeFlags())
        mgr.state.orphan_marks = {}
        as_mock(mgr.state.store.read_source_raw).return_value = None
        as_mock(mgr.state.ardoq.fetch_components).return_value = []
        steps: List[TreeStep] = [
            Failing("names", Phase.BEFORE_COPY, seen, ["AWS"]),
            Recorded("after", Phase.AFTER_PUSH, seen, ["AWS", "Azure"]),
        ]
        with (
            patch("ardoq_sync.sync.manager_trees.TREE_STEPS", steps),
            self.assertLogs(level=logging.ERROR) as logs,
        ):
            mgr.trees.push_model_trees()
        self.assertIn("[AWS] Model-tree push failed", "\n".join(logs.output))
        self.assertEqual(mgr.state.push_failures, {"AWS"})
        self.assertEqual(
            [line for line in seen if "after_push" in line], ["after: Azure after_push 1"]
        )


if __name__ == "__main__":
    unittest.main()


class Counted(TreeStub):
    """A tree source that counts how often its tree is read."""

    def __init__(self, tree: Any, name: str, workspace: str) -> None:
        super().__init__(tree, name, workspace=workspace)
        self.reads = 0

    def fetch_resource_tree(self) -> List[ResourceNode]:
        self.reads += 1
        return super().fetch_resource_tree()


class Ahead(Recorded):
    """A step that reads the trees of ``sources`` before any is pushed."""

    def read_ahead(self, run: TreeRun, ordered: Sequence[Any]) -> Mapping[str, List[ResourceNode]]:
        return {
            c.source_name: [make_node("ahead", "Ahead", source=c.source_name)]
            for c in ordered
            if c.source_name in self._sources
        }


class TestATreeReadAhead(unittest.TestCase):
    """A tree a step reads before the push is read once: its failure is
    recorded once and said once, and the read is handed to one turn."""

    def run_trees(self, connectors: List[Any], flag: str) -> Tuple[Any, List[logging.LogRecord]]:
        mgr = bare_manager(connectors, FakeFlags(**{flag: True}))
        mgr.state.orphan_marks = {}
        as_mock(mgr.state.store.read_source_raw).return_value = None
        as_mock(mgr.state.ardoq.fetch_components).return_value = []
        with self.assertLogs("test.SyncManager", logging.INFO) as logs:
            logging.getLogger("test.SyncManager").info("run")
            mgr.trees.push_model_trees()
        return mgr, [r for r in logs.records if r.levelno >= logging.WARNING]

    def test_a_code_tree_that_cannot_be_read_ahead_fails_once_and_is_not_read_again(self) -> None:
        code = Counted(RuntimeError("down"), "TerraformCloud", "ws-code")
        cloud = Counted([make_node("a", "A", source="AWS")], "AWS", "ws-aws")
        mgr, said = self.run_trees([cloud, code], FF_FEATURE_TERRAFORM_STATE_LINKS)
        self.assertEqual((code.reads, cloud.reads), (1, 1))
        self.assertEqual(mgr.state.failed_sources, {"TerraformCloud"})
        self.assertEqual(mgr.state.failed_trees, {"TerraformCloud"})
        self.assertEqual(
            [(r.levelname, r.getMessage()) for r in said],
            [
                ("ERROR", "[TerraformCloud] Model-tree read failed: down"),
                (
                    "WARNING",
                    "[TerraformCloud] Extraction failed this run; its tree is not built "
                    "from a second read.",
                ),
            ],
        )
        self.assertEqual(sorted(mgr.state.pushed_trees), ["AWS"])

    def test_a_discovery_tree_that_cannot_be_read_ahead_is_said_once_and_passed_over(self) -> None:
        cmdb = Counted([make_node("ci", "CI", source="ServiceNow")], "ServiceNow", "ws-cmdb")
        cloud = Counted(RuntimeError("down"), "AWS", "ws-aws")
        mgr, said = self.run_trees([cmdb, cloud], FF_FEATURE_CMDB_FIRST)
        self.assertEqual((cmdb.reads, cloud.reads), (1, 1))
        self.assertEqual(mgr.trees.run.unread_ahead, {"AWS"})
        self.assertEqual(mgr.state.failed_trees, {"AWS"})
        # Its turn says nothing more: the failure was recorded when it was read.
        self.assertEqual(
            [(r.levelname, r.getMessage()) for r in said if "[AWS]" in r.getMessage()],
            [("ERROR", "[AWS] Model-tree read failed: down")],
        )
        self.assertEqual(mgr.state.push_failures, set())

    def test_a_tree_read_ahead_is_handed_to_one_turn_and_no_other(self) -> None:
        first = Counted([make_node("a", "A", source="AWS")], "AWS", "ws-a")
        second = Counted([make_node("b", "B", source="AWS")], "AWS", "ws-b")
        seen: List[str] = []
        mgr = bare_manager([first, second], FakeFlags())
        mgr.state.orphan_marks = {}
        as_mock(mgr.state.store.read_source_raw).return_value = None
        as_mock(mgr.state.ardoq.fetch_components).return_value = []
        steps: List[TreeStep] = [
            Ahead("ahead", Phase.READ, seen, ["AWS"]),
            Recorded("read", Phase.READ, seen, ["AWS"]),
        ]
        with patch("ardoq_sync.sync.manager_trees.TREE_STEPS", steps):
            mgr.trees.push_model_trees()
        self.assertEqual((first.reads, second.reads), (0, 1))
        pushed = [
            [node.id for node in call.args[0]]
            for call in as_mock(mgr.state.ardoq.push_model_tree).call_args_list
        ]
        self.assertEqual(pushed, [["ahead"], ["b"]])


class TestWhatTheLastRunCouldNotRead(unittest.TestCase):
    def test_a_run_starts_without_the_causes_the_last_run_was_given(self) -> None:
        connector = StubConnector("AWS", workspace="ws")
        connector.report = ReadReport(unread_causes={"bucket": "refused"})
        mgr = bare_manager([connector], FakeFlags())
        copy_of = mgr.trees.copy
        with patch("ardoq_sync.sync.tree_copy.report_unread") as report:
            copy_of.note_causes("ws", connector)
            copy_of.report()
            copy_of.start_run()
            copy_of.report()
        self.assertEqual(
            [call.args[1] for call in report.call_args_list],
            [{"ws|AWS": {"bucket": "refused"}}, {}],
        )


class TestWhatTheRunnerTellsTheAligner(unittest.TestCase):
    """Each of the three pushes, of a tree, of an empty read and of a source
    whose records are a flat catalogue, says all the run knows of the read."""

    LISTED: Mapping[str, Sequence[str]] = {"bucket": ("kept",)}
    LINES: Mapping[str, str] = {"bucket": "Not read"}
    FORMER: Mapping[str, str] = {"a": "A cut"}
    AS_READ: Mapping[str, str] = {"a": "A as read"}

    def pushes(self, tree: List[ResourceNode], records: Sequence[Dict[str, Any]]) -> TreePush:
        connector = TreeStub(tree, "AWS", workspace="ws")
        mgr = bare_manager([connector], FakeFlags())
        mgr.state.orphan_marks = {}
        as_mock(mgr.state.store.read_source_raw).return_value = None
        if records:
            mgr.state.extracted_records["AWS"] = list(records)
        runner = mgr.trees
        unread: Tuple[frozenset[str], Dict[str, Any]] = (frozenset({"bucket"}), {})
        with (
            patch("ardoq_sync.sync.manager_trees.align_tree", return_value=True) as align,
            patch("ardoq_sync.sync.manager_trees.read_tree", return_value=tree),
            patch("ardoq_sync.sync.manager_trees.former_names_of", return_value=self.FORMER),
            patch("ardoq_sync.sync.manager_trees.names_as_read_of", return_value=self.AS_READ),
            patch.object(runner._gaps, "stated", return_value=unread),
            patch.object(runner._gaps, "listed_whole", return_value=self.LISTED),
            patch.object(runner._gaps, "holds_every_type", return_value=True),
            patch.object(runner._design, "retired_owners", return_value=("retired",)),
            patch.object(runner._design, "rewritten_owners", return_value=("rewritten",)),
            patch.object(runner.copy, "unread_lines", return_value=self.LINES),
            patch.object(runner.copy, "keep_as_read", return_value=True),
        ):
            runner.push_model_trees()
        align.assert_called_once()
        push = align.call_args.args[2]
        assert isinstance(push, TreePush)
        return push

    def said(self, push: TreePush) -> Dict[str, Any]:
        told = {f.name: getattr(push, f.name) for f in dataclasses.fields(push)}
        del told["now"], told["nodes"]
        return told

    def test_a_tree_is_pushed_with_everything_the_run_knows_of_its_read(self) -> None:
        tree = [make_node("a", "A", source="AWS")]
        push = self.pushes(tree, ())
        self.assertEqual([node.id for node in push.nodes], ["a"])
        self.assertEqual(
            self.said(push),
            {
                "workspace_id": "ws",
                "source": "AWS",
                "also_owned": ("retired",),
                "replaced": (),
                "unread_types": frozenset({"bucket"}),
                "unread_lines": self.LINES,
                "listed_whole": self.LISTED,
                "every_type": True,
                "fold": False,
                "rewritten": ("rewritten",),
                "former_names": self.FORMER,
                "names_as_read": self.AS_READ,
                "untold_types": None,
                "stood_for": {},
            },
        )

    def test_a_tree_is_pushed_with_the_former_names_a_step_noted_too(self) -> None:
        tree = [make_node("a", "A", source="AWS")]
        steps = run_steps

        def noting(
            found: Any, phase: Phase, run: TreeRun, connector: Any, nodes: List[ResourceNode]
        ) -> None:
            steps(found, phase, run, connector, nodes)
            if phase is Phase.AFTER_COPY:
                run.note(AddedFormerNames).state("AWS", {"v": "V cut"})
                run.note(AddedFormerNames).state("Azure", {"w": "W cut"})

        with patch("ardoq_sync.sync.manager_trees.run_steps", side_effect=noting):
            push = self.pushes(tree, ())
        self.assertEqual(push.former_names, {**self.FORMER, "v": "V cut"})

    def test_an_empty_read_is_aligned_with_what_it_could_not_list(self) -> None:
        push = self.pushes([], ())
        self.assertEqual(push.nodes, [])
        self.assertEqual(
            self.said(push),
            {
                "workspace_id": "ws",
                "source": "AWS",
                "also_owned": ("retired",),
                "replaced": (),
                "unread_types": frozenset({"bucket"}),
                "unread_lines": self.LINES,
                "listed_whole": self.LISTED,
                "every_type": True,
                "fold": False,
                "rewritten": ("rewritten",),
                "former_names": None,
                "names_as_read": None,
                "untold_types": None,
                "stood_for": {},
            },
        )

    def test_a_flat_catalogue_s_tree_is_aligned_as_empty_under_its_owners(self) -> None:
        push = self.pushes([], [{"name": "row"}])
        self.assertEqual(push.nodes, [])
        self.assertEqual(
            self.said(push),
            {
                "workspace_id": "ws",
                "source": "AWS",
                "also_owned": ("retired",),
                "replaced": (),
                "unread_types": (),
                "unread_lines": None,
                "listed_whole": None,
                "every_type": False,
                "fold": False,
                "rewritten": ("rewritten",),
                "former_names": None,
                "names_as_read": None,
                "untold_types": None,
                "stood_for": None,
            },
        )
